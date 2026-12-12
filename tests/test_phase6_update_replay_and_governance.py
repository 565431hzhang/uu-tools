"""Phase 6 regression tests: cross-version update replay (`uu_update_replay.py`), PE `.pdata` dynamic RVA
re-anchoring, simulated v4.51 schema/RVA drift detection, Frida prologue drift protection, and 3-client rule sync."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import export_gv_pb_proto as ex  # noqa: E402
import uu_artifact_inspector as insp  # noqa: E402
import uu_update_replay as ur  # noqa: E402
import uu_wire_codec as wc  # noqa: E402

BASELINE_JSON = ROOT / "notes" / "baseline_v450_anchors.json"
FRIDA_SCRIPT = SCRIPTS_DIR / "frida_uu_observer.js"
PLAYBOOK_MD = ROOT / "notes" / "15_update_replay_and_subagent_discipline.md"


def test_baseline_v450_anchors_integrity_and_live_zero_drift_audit(tmp_path: Path) -> None:
    assert BASELINE_JSON.is_file(), f"Missing baseline anchor snapshot: {BASELINE_JSON}"
    base = json.loads(BASELINE_JSON.read_text(encoding="utf-8"))
    assert base["schema_version"] == 1
    assert len(base["ios"]["components"]) == 5
    assert len(base["windows"]["components"]) == 14
    assert base["windows"]["gv_pb"]["message_count"] == 178
    assert base["windows"]["gv_pb"]["enum_count"] == 51

    st_anc = base["windows"]["dynamic_anchors"]["streamer_dll"]
    assert st_anc["controller_table_rva"] == "0x12e7e90"
    assert st_anc["controlled_table_rva"] == "0x12e7dd0"
    assert st_anc["slog_v1_encrypt_record_rva"] == "0xd29860"
    assert st_anc["slog_v1_encrypt_record_prologue"] == "40555356488d6c24"

    gvs_anc = base["windows"]["dynamic_anchors"]["gameviewer_server_exe"]
    assert gvs_anc["mipc_send_rva"] == "0xb34610"
    assert gvs_anc["slog_v2_compress_record_rva"] == "0x266850"
    assert gvs_anc["mipc_send_prologue"] == "48895c240848896c"

    win_dir = ROOT / "scratch" / "win_extract"
    ios_dir = ROOT / "scratch" / "ipa_extract" / "Payload" / "nrd-ios-client.app"
    if not win_dir.is_dir() or not ios_dir.is_dir():
        if os.environ.get("UU_REQUIRE_SAMPLES"):
            pytest.fail(f"Missing unpacked local binaries under {win_dir} or {ios_dir}")
        return

    out_audit = tmp_path / "live_audit.json"
    rc = ur.main(
        [
            "audit",
            "--baseline",
            str(BASELINE_JSON),
            "--ios-app",
            str(ios_dir),
            "--win-dir",
            str(win_dir),
            "--out",
            str(out_audit),
        ]
    )
    assert rc == 0
    audit = json.loads(out_audit.read_text(encoding="utf-8"))
    assert audit["component_triage"]["ios"]["modified"] == []
    assert audit["component_triage"]["windows"]["modified"] == []
    assert audit["gv_pb_diff"]["ios"]["has_drift"] is False
    assert audit["gv_pb_diff"]["windows"]["has_drift"] is False
    assert audit["invariant_alerts"] == []
    assert audit["recommended_actions"] == ["all_hashes_and_anchors_match_v450_baseline: skip_redundant_reanalysis"]

    out_prof = tmp_path / "frida_prof.json"
    out_js = tmp_path / "frida_prof.js"
    rc_fp = ur.main(
        ["emit-frida-profile", "--win-dir", str(win_dir), "--out", str(out_prof), "--js-out", str(out_js)]
    )
    assert rc_fp == 0
    assert "globalThis.UU_FRIDA_PROFILE =" in out_js.read_text(encoding="utf-8")


def test_simulated_v451_update_drift_detection_and_gv_pb_diff() -> None:
    base = json.loads(BASELINE_JSON.read_text(encoding="utf-8"))
    sim_v451 = copy.deepcopy(base)

    # Simulate GameViewerServer.exe rebuild in v4.51.0: new SHA-256, shifted mipc_send_rva, new gv_pb message/tag
    sim_v451["windows"]["components"]["$_38_/GameViewerServer.exe"]["sha256"] = "f" * 64
    sim_v451["windows"]["dynamic_anchors"]["gameviewer_server_exe"]["mipc_send_rva"] = "0xb49100"
    sim_v451["windows"]["gv_pb"]["messages"]["AiAssistFrame"] = {"1": "session_id", "2": "prompt"}
    sim_v451["windows"]["gv_pb"]["messages"]["Message"]["29"] = "ai_assist_frame"
    sim_v451["windows"]["invariants"]["rsfec_210b_table_sha256"] = "a" * 64

    diff = ur.diff_snapshots(base, sim_v451)
    assert diff["component_triage"]["windows"]["modified"] == ["$_38_/GameViewerServer.exe"]
    assert len(diff["component_triage"]["windows"]["unchanged"]) == 13
    assert diff["rva_migrations"]["gameviewer_server_exe"]["mipc_send_rva"] == {
        "status": "MIGRATED",
        "old": "0xb34610",
        "new": "0xb49100",
    }
    assert diff["gv_pb_diff"]["windows"]["has_drift"] is True
    assert diff["gv_pb_diff"]["windows"]["added_messages"] == ["AiAssistFrame"]
    assert diff["gv_pb_diff"]["windows"]["modified_messages"]["Message"]["added_tags"] == {"29": "ai_assist_frame"}
    assert any("rsfec_210b_table_sha256 changed" in alert for alert in diff["invariant_alerts"])
    assert any("gv_pb_schema_changed_on_windows" in act for act in diff["recommended_actions"])
    assert any("gameviewer_server_exe_rva_shifted" in act for act in diff["recommended_actions"])


def test_frida_dynamic_export_table_follower_profile_override_and_prologue_drift_guard(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    node_exe = shutil.which("node")
    if node_exe is None:
        pytest.skip("node.exe not installed on host")

    term_frame = list(wc.encode_term_frame(0x02, "ver\r\n", session_id=5))
    mipc_json = list(b'{"cmd":42,"upgrade_ready":true}')

    # In simulated v4.51 streamer.dll:
    # Export ExchangeControllerInterface is at RVA 0xa50000; at +0x10 it executes `48 8d 05 e9 ff 9f 00`
    # (`lea rax, [rip + 0x9fffe9]`), pointing dynamically to shifted controllerTable at RVA 0x1450000!
    disp32 = 0x1450000 - (0xA50000 + 0x10 + 7)
    disp_bytes = list(int(disp32).to_bytes(4, "little", signed=True))
    export_code = [0x90] * 0x10 + [0x48, 0x8D, 0x05, *disp_bytes, 0xC3]

    harness = tmp_path / "mock_v451_frida.js"
    harness.write_text(
        f"""
const fs = require("fs");
const vm = require("vm");

function makePtr(addr, backing, tableMap) {{
  return {{
    _addr: BigInt(addr),
    _buf: backing || null,
    _table: tableMap || null,
    isNull() {{ return this._addr === 0n; }},
    toString() {{ return "0x" + this._addr.toString(16); }},
    toInt32() {{ return Number(BigInt.asIntN(32, this._addr)); }},
    compare(other) {{ return this._addr < other._addr ? -1 : (this._addr > other._addr ? 1 : 0); }},
    add(off) {{
      const nextAddr = this._addr + BigInt(off);
      const key = "0x" + nextAddr.toString(16);
      if (this._table && this._table[key]) {{
        return this._table[key];
      }}
      return makePtr(nextAddr, null, this._table);
    }},
    readPointer() {{
      return (this._buf && this._buf._addr !== undefined) ? this._buf : makePtr(0n);
    }},
    readByteArray(len) {{
      if (!this._buf || Array.isArray(this._buf) === false) return null;
      return Uint8Array.from(this._buf.slice(0, len)).buffer;
    }},
    readUtf8String(len) {{
      if (!this._buf || Array.isArray(this._buf) === false) return "";
      return Buffer.from(this._buf.slice(0, len)).toString("utf8");
    }},
  }};
}}

const code = fs.readFileSync({json.dumps(str(FRIDA_SCRIPT))}, "utf8");

// Run 1: Simulated v4.51 WITHOUT UU_FRIDA_PROFILE:
// - streamer.dll export dynamically resolves shifted controllerTable @ 0x181450000 (slot 12 = 0x180b12340)
// - GameViewerServer.exe at stale v4.50 RVA 0x140b34610 has mid-instruction bytes -> must safely SKIP!
const sendBinV451 = makePtr(0x180b12340n);
const stMap = {{
  "0x181450060": makePtr(0x181450060n, sendBinV451), // 0x181450000 + 12 * 8
  "0x180d29860": makePtr(0x180d29860n, [0xcc, 0xcc, 0x90, 0x90, 0x0f, 0x0b, 0x90, 0x90]),
}};
const gvsStaleMap = {{
  "0x140b34610": makePtr(0x140b34610n, [0x90, 0x90, 0xcc, 0xcc, 0x0f, 0x0b, 0x90, 0x90]),
  "0x140266850": makePtr(0x140266850n, [0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc]),
}};
const exchCtrlV451 = makePtr(0x180a50000n, {json.dumps(export_code)}, stMap);
const hooks1 = {{}};
const ctx1 = {{
  console, Date, JSON, Object, Array, Uint8Array, Math, Set,
  Process: {{
    platform: "windows",
    arch: "x64",
    pointerSize: 8,
    findModuleByName(name) {{
      if (name === "streamer.dll") {{
        return {{
          base: makePtr(0x180000000n, null, stMap),
          size: 0x1800000,
          findExportByName(exp) {{ return exp === "ExchangeControllerInterface" ? exchCtrlV451 : null; }},
        }};
      }}
      if (name === "GameViewerServer.exe") {{
        return {{ base: makePtr(0x140000000n, null, gvsStaleMap), size: 0x2200000 }};
      }}
      return null;
    }},
  }},
  Module: {{ findExportByName() {{ return null; }} }},
  Interceptor: {{ attach(ptr, cb) {{ hooks1[ptr.toString()] = cb; }} }},
}};
vm.runInNewContext(code, ctx1);

if (!hooks1["0x180b12340"]) {{ throw new Error("Dynamic export rip+disp32 table follower failed!"); }}
if (hooks1["0x140b34610"]) {{ throw new Error("Stale RVA with mismatched prologue should have been skipped!"); }}
const termBuf = {json.dumps(term_frame)};
hooks1["0x180b12340"].onEnter([makePtr(1n), makePtr(0x5000n, termBuf), makePtr(BigInt(termBuf.length))]);

// Run 2: Simulated v4.51 WITH preloaded globalThis.UU_FRIDA_PROFILE (re-anchored to 0xb49100)
const gvsProfMap = {{
  "0x140b49100": makePtr(0x140b49100n, [0x48, 0x89, 0x5c, 0x24, 0x10, 0x55, 0x56, 0x57]),
}};
const hooks2 = {{}};
const ctx2 = {{
  console, Date, JSON, Object, Array, Uint8Array, Math, Set,
  UU_FRIDA_PROFILE: {{
    gameviewer_server_exe: {{
      ipcServerSendRva: 0xb49100,
      ipcServerSendPrologueHex: "48895c2410555657",
      slogV2CompressRecordRva: 0x270000,
      slogV2CompressRecordPrologueHex: "deadbeefdeadbeef",
    }},
  }},
  Process: {{
    platform: "windows",
    arch: "x64",
    pointerSize: 8,
    findModuleByName(name) {{
      if (name === "GameViewerServer.exe") {{
        return {{ base: makePtr(0x140000000n, null, gvsProfMap), size: 0x2200000 }};
      }}
      return null;
    }},
  }},
  Module: {{ findExportByName() {{ return null; }} }},
  Interceptor: {{ attach(ptr, cb) {{ hooks2[ptr.toString()] = cb; }} }},
}};
ctx2.globalThis = ctx2;
vm.runInNewContext(code, ctx2);

if (!hooks2["0x140b49100"]) {{ throw new Error("Profile-overridden RVA 0x140b49100 failed to attach!"); }}
const mipcBuf = {json.dumps(mipc_json)};
hooks2["0x140b49100"].onEnter([makePtr(0x1000n), makePtr(0x6000n, mipcBuf), makePtr(BigInt(mipcBuf.length))]);
""",
        encoding="utf-8",
    )

    proc = subprocess.run([node_exe, str(harness)], capture_output=True, text=True, encoding="utf-8", check=False)
    assert proc.returncode == 0, f"Node mock failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"

    records = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip().startswith("{")]
    skipped = [r for r in records if r.get("kind") == "hook_skipped_version_drift"]
    assert len(skipped) >= 2
    assert any(r["hook"] == "GameViewerServer.exe!IpcServerChannel::send" for r in skipped)

    jsonl_path = tmp_path / "v451_capture.jsonl"
    jsonl_path.write_text(proc.stdout, encoding="utf-8")
    assert wc.main(["decode", "--jsonl", str(jsonl_path)]) == 0
    decoded = json.loads(capsys.readouterr().out)
    assert [d["protocol"] for d in decoded] == ["uu_term", "uu_mipc"]
    assert decoded[1]["cmd"] == 42


def test_update_replay_sop_and_docs_exist() -> None:
    assert PLAYBOOK_MD.is_file()
    pb_txt = PLAYBOOK_MD.read_text(encoding="utf-8")
    for token in ("uu_update_replay.py", "baseline_v450_anchors.json", "verifyPrologueOrSkip"):
        assert token in pb_txt, f"Missing {token!r} in update-replay SOP"


def test_all_scripts_cli_help_and_windows_only_gvpb_export(tmp_path: Path) -> None:
    proto_before = (ROOT / "notes" / "gv_pb.proto").read_bytes()
    cli_scripts = (
        "export_gv_pb_proto.py",
        "extract_macho_metadata.py",
        "triage_ipa_bundle.py",
        "triage_win_installer.py",
        "uu_artifact_inspector.py",
        "uu_update_replay.py",
        "uu_wire_codec.py",
    )
    for sname in cli_scripts:
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS_DIR / sname), "--help"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            check=False,
        )
        assert proc.returncode == 0, f"{sname} --help failed: {proc.stderr}"
        assert "usage:" in proc.stdout.lower(), f"{sname} --help missing argparse usage output"

    # Ensure --help never mutates notes/gv_pb.proto
    assert (ROOT / "notes" / "gv_pb.proto").read_bytes() == proto_before

    # Verify zero-offset dynamic FileDescriptorProto scan + --win-only export on GameViewer.exe (79.7 MB)
    gv_ui_exe = ROOT / "scratch" / "win_extract" / "$_38_" / "GameViewer.exe"
    if not gv_ui_exe.is_file():
        if os.environ.get("UU_REQUIRE_SAMPLES"):
            pytest.fail(f"Missing unpacked GameViewer.exe: {gv_ui_exe}")
        return
    assert gv_ui_exe.is_file()

    win_proto = tmp_path / "win_only_gv_pb.proto"
    win_json = tmp_path / "win_only_schema.json"
    rc = ex.main(
        [
            "--win-only",
            "--win-binary",
            str(gv_ui_exe),
            "--out-proto",
            str(win_proto),
            "--out-json",
            str(win_json),
        ]
    )
    assert rc == 0
    win_codec = wc.GvPbCodec(win_proto)
    raw = win_codec.encode({"left": 1, "top": 2, "width": 800, "height": 600}, "WinRect")
    assert win_codec.decode(raw, "WinRect")["fields"]["width"] == 800


def test_artifact_inspector_pcap_extract_covers_all_7_protocols(tmp_path: Path) -> None:
    pkts = wc.build_sample_packets(include_phase5=True)
    assert len(pkts) == 9
    pcapng_p = tmp_path / "all_7_protocols.pcapng"
    insp.write_sample_pcapng(pcapng_p, pkts)

    extracted = insp.extract_uu_frames_from_capture(pcapng_p.read_bytes())
    assert len(extracted) == 9
    got_protos = [rec["decoded"]["protocol"] for rec in extracted]
    assert got_protos == [
        "uu_kcp",
        "uu_kcp_rsfec",
        "uu_kcp_feedback",
        "uu_term",
        "gv_pb",
        "uu_quic_dc",
        "uu_mipc",
        "uu_niepush",
        "uu_soac",
    ]


def test_all_markdown_links_and_proto_snippets_match_authoritative_schema() -> None:
    md_files = sorted(
        list(ROOT.glob("*.md"))
        + list((ROOT / "docs").glob("*.md"))
        + list((ROOT / "notes").glob("*.md"))
        + list((ROOT / "samples").glob("*.md"))
        + list((ROOT / "scratch").glob("*.md"))
    )
    link_re = re.compile(r"\[[^\]]+\]\((?!https?://|file://|conversation://|#)([^)]+)\)")
    for md in md_files:
        txt = md.read_text(encoding="utf-8")
        for m in link_re.finditer(txt):
            tgt = m.group(1).split("#", 1)[0].strip()
            if not tgt or "<" in tgt:
                continue
            resolved = (md.parent / tgt).resolve()
            assert resolved.exists(), f"Broken relative Markdown link in {md.relative_to(ROOT)}: {tgt}"

    pool = wc.GvPbCodec(ROOT / "notes" / "gv_pb.proto").pool
    msg_re = re.compile(r"message\s+([A-Za-z0-9_]+)\s*\{([^}]+)\}")
    fld_re = re.compile(r"\b([a-z0-9_]+)\s*=\s*(\d+)\s*;")
    for note_md in sorted((ROOT / "notes").glob("*.md")):
        txt = note_md.read_text(encoding="utf-8")
        for mm in msg_re.finditer(txt):
            mname, body = mm.group(1), mm.group(2)
            try:
                desc = pool.FindMessageTypeByName(f"gv_pb.{mname}")
            except KeyError:
                continue
            for fm in fld_re.finditer(body):
                fname, fnum = fm.group(1), int(fm.group(2))
                actual = desc.fields_by_name.get(fname)
                if actual is not None:
                    assert actual.number == fnum, (
                        f"Stale proto tag in {note_md.name} {mname}.{fname}: "
                        f"doc={fnum} vs gv_pb.proto={actual.number}"
                    )


def test_win_bin_dir_resolves_installed_bin_and_nsis_layouts(tmp_path: Path) -> None:
    installed_root = tmp_path / "GameViewer"
    (installed_root / "bin").mkdir(parents=True)
    (installed_root / "bin" / "GameViewerServer.exe").write_bytes(b"MZ")
    assert ur._resolve_win_bin_dir(installed_root) == installed_root / "bin"

    nsis_root = tmp_path / "win_extract"
    (nsis_root / "$_38_").mkdir(parents=True)
    assert ur._resolve_win_bin_dir(nsis_root) == nsis_root / "$_38_"
