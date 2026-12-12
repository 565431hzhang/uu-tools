"""Phase 5 regression tests: authoritative gv_pb.proto 0-diff calibration, Windows Upgrade/mipc/SLOG v2,
iOS NGPush NiePush & soac gzip_sdp L1 anchors, 7-protocol tshark dissector, and read-only Frida GVS hooks."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import export_gv_pb_proto as ex  # noqa: E402
import uu_artifact_inspector as insp  # noqa: E402
import uu_wire_codec as wc  # noqa: E402

LUA_SCRIPT = SCRIPTS_DIR / "uu_remote_dissector.lua"
FRIDA_SCRIPT = SCRIPTS_DIR / "frida_uu_observer.js"
WIN_EXTRACT_DIR = ROOT / "scratch" / "win_extract" / "$_38_"
IOS_APP_DIR = ROOT / "scratch" / "ipa_extract" / "Payload" / "nrd-ios-client.app"


def _find_tshark() -> str | None:
    found = shutil.which("tshark")
    if found:
        return found
    for cand in (
        Path(r"C:\Program Files\Wireshark\tshark.exe"),
        Path.home() / "Tools" / "Wireshark" / "tshark.exe",
        Path.home() / "Tools" / "bin" / "tshark.CMD",
    ):
        if cand.is_file():
            return str(cand)
    return None


def test_gvpb_proto_zero_diff_calibration_against_windows_descriptors() -> None:
    codec = wc.GvPbCodec(ROOT / "notes" / "gv_pb.proto")

    # 1. Explicitly assert critical calibrated types & proto3_optional synthetic oneofs
    win_rect = codec.pool.FindMessageTypeByName("gv_pb.WinRect")
    assert [(f.number, f.name) for f in win_rect.fields] == [
        (1, "left"),
        (2, "top"),
        (3, "width"),
        (4, "height"),
        (5, "pixel_width"),
        (6, "pixel_height"),
    ]

    srr = codec.pool.FindMessageTypeByName("gv_pb.SettingRangeResolution")
    assert srr.fields_by_number[9].name == "range_resolution_width"
    assert srr.fields_by_number[9].message_type.full_name == "gv_pb.MinMax"
    assert srr.fields_by_number[12].name == "list_resolution"
    assert srr.fields_by_number[12].message_type.full_name == "gv_pb.Resolution"

    ff_qos = codec.pool.FindEnumTypeByName("gv_pb.FF_Qos_Stat")
    assert [(v.number, v.name) for v in ff_qos.values] == [
        (0, "FF_QOS_STAT_UNKNOWN"),
        (1, "FF_QOS_STAT_INIT_VERION"),
    ]
    ff_upd = codec.pool.FindEnumTypeByName("gv_pb.FF_UpdateAcquire")
    assert [(v.number, v.name) for v in ff_upd.values] == [
        (0, "FF_UPDATE_ACQUIRE_UNKNOWN"),
        (1, "FF_UPDATE_ACQUIRE_INIT_VERION"),
    ]

    ct_enum = codec.pool.FindEnumTypeByName("gv_pb.ClientType")
    assert ct_enum.values_by_name["Client_LINUX"].number == 5

    mumu_setting = codec.pool.FindMessageTypeByName("gv_pb.MumuSetting")
    assert mumu_setting.fields_by_name["setting_range"].containing_oneof is not None
    assert mumu_setting.fields_by_name["setting_range"].containing_oneof.name == "_setting_range"

    # Round-trip calibrated WinRect
    raw_rect = codec.encode(
        {"left": -10, "top": 20, "width": 1920, "height": 1080, "pixel_width": 3840, "pixel_height": 2160},
        "WinRect",
    )
    dec_rect = codec.decode(raw_rect, "WinRect")
    assert dec_rect["fields"] == {
        "left": -10,
        "top": 20,
        "width": 1920,
        "height": 1080,
        "pixel_width": 3840,
        "pixel_height": 2160,
    }

    # 2. If unpacked GameViewerServer.exe is present locally, assert 0 diffs across ALL 14 FileDescriptorProtos
    gvs_path = WIN_EXTRACT_DIR / "GameViewerServer.exe"
    if not gvs_path.is_file():
        if os.environ.get("UU_REQUIRE_SAMPLES"):
            pytest.fail(f"Missing unpacked GameViewerServer.exe: {gvs_path}")
        return

    win_fds = ex.extract_windows_gvpb_descriptors(gvs_path)
    assert len(win_fds) == 14

    win_msgs: dict[str, list[tuple[int, str, int, int, bool]]] = {}
    win_enums: dict[str, list[tuple[int, str]]] = {}

    def _walk_msg(prefix: str, dm) -> None:  # type: ignore[no-untyped-def]
        fq = f"{prefix}.{dm.name}" if prefix else dm.name
        win_msgs[fq] = sorted(
            [(f.number, f.name, int(f.label), int(f.type), bool(f.proto3_optional)) for f in dm.field],
            key=lambda item: item[0],
        )
        for child in dm.nested_type:
            if not child.options.map_entry:
                _walk_msg(fq, child)
        for ce in dm.enum_type:
            win_enums[f"{fq}.{ce.name}"] = [(v.number, v.name) for v in ce.value]

    for wfd in win_fds:
        for wm in wfd.message_type:
            _walk_msg("", wm)
        for we in wfd.enum_type:
            win_enums[we.name] = [(v.number, v.name) for v in we.value]

    assert len(win_msgs) == 178
    assert len(win_enums) == 51

    for mname, exp_fields in win_msgs.items():
        desc = codec.pool.FindMessageTypeByName(f"gv_pb.{mname}")
        got_fields = sorted(
            [
                (
                    f.number,
                    f.name,
                    3 if f.is_repeated else 1,
                    int(f.type),
                    bool(f.containing_oneof and f.containing_oneof.name == f"_{f.name}"),
                )
                for f in desc.fields
            ],
            key=lambda item: item[0],
        )
        assert got_fields == exp_fields, f"gv_pb.{mname} wire descriptor drift"

    for ename, w_vals in win_enums.items():
        lookup_name = f"gv_pb.{ename}Enum" if ename.endswith(".Type") else f"gv_pb.{ename}"
        edesc = codec.pool.FindEnumTypeByName(lookup_name)
        got_vals = [(v.number, v.name) for v in edesc.values]
        assert got_vals == w_vals, f"gv_pb.{ename} enum value drift"


def test_windows_upgrade_mipc_psexec_and_slog_v2_l1_anchors_and_roundtrip() -> None:
    # 1. SLOG v2 round-trip across >1024 records (verifies mod-1024 Z_SYNC_FLUSH dictionary reset!)
    priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    sample_logs = [f"[{i:04d}] [IPC.Server] mipc session heartbeat ok" for i in range(1030)]
    slog_v2_bytes = insp.encode_slog_file(
        sample_logs,
        version=2,
        key_id="nrd-client-log-2026-08",
        rsa_pubkey_pem=pub_pem,
    )
    parsed_v2 = insp.parse_slog_bytes(slog_v2_bytes, rsa_privkey_pem=priv_pem)
    assert parsed_v2["version"] == 2
    assert parsed_v2["decrypted"] is True
    assert parsed_v2["record_count"] == 1030
    assert parsed_v2["records"][0]["plaintext"] == sample_logs[0]
    assert parsed_v2["records"][1023]["plaintext"] == sample_logs[1023]
    assert parsed_v2["records"][1024]["plaintext"] == sample_logs[1024]
    assert parsed_v2["records"][1029]["plaintext"] == sample_logs[1029]

    if not WIN_EXTRACT_DIR.is_dir():
        if os.environ.get("UU_REQUIRE_SAMPLES"):
            pytest.fail(f"Missing unpacked Windows binaries under {WIN_EXTRACT_DIR}")
        pytest.skip("Local unpacked Windows binaries not present")

    upg_path = WIN_EXTRACT_DIR / "Upgrade.exe"
    uninst_path = WIN_EXTRACT_DIR / "Uninstall.exe"
    gvs_path = WIN_EXTRACT_DIR / "GameViewerServer.exe"
    assert upg_path.is_file() and uninst_path.is_file() and gvs_path.is_file()

    upg_bytes = upg_path.read_bytes()
    assert len(upg_bytes) == 30_478_840
    assert hashlib.sha256(upg_bytes).hexdigest() == "1199be21fd91b5003da51852497caeccdf28b8735caa06196cbafe2bcddc3ec9"
    assert b"-----BEGIN PUBLIC KEY-----" in upg_bytes
    assert "Check md5 error".encode("utf-16-le") in upg_bytes or b"Check md5 error" in upg_bytes
    assert b"upgrade_package_verification" in upg_bytes
    assert b"upgrade_release_file_validation" in upg_bytes
    assert b"NetEase (Hangzhou) Network Co., Ltd".decode("ascii").encode("utf-16-le") in upg_bytes
    assert b"--enable-rpc=true" in upg_bytes or "--enable-rpc=true".encode("utf-16-le") in upg_bytes

    gvs_bytes = gvs_path.read_bytes()
    assert b"bak path is unavailable or is a reparse point" in gvs_bytes
    assert b"prepared bak or Upgrade.exe is unavailable or is a reparse point" in gvs_bytes
    assert b"ipc_server_send result=rejected reason=message_too_large bytes=" in gvs_bytes
    assert " -accepteula -d -i \"".encode("utf-16-le") in gvs_bytes
    # L1 check:cmp esi, 0x80000 (81 fe 00 00 08 00) in IpcServerChannel::send @ fileoff 0xb33a6a
    assert gvs_bytes[0xB33A6A : 0xB33A6A + 6] == bytes.fromhex("81fe00000800")
    # L1 check: mov edx, 2 (ba 02 00 00 00) in SLOG v2 header writer @ fileoff 0x26a56a
    assert gvs_bytes[0x26A56A : 0x26A56A + 5] == bytes.fromhex("ba02000000")


def test_ios_ngpush_niepush_tls_and_soac_gzip_sdp_l1_anchors() -> None:
    if not IOS_APP_DIR.is_dir():
        if os.environ.get("UU_REQUIRE_SAMPLES"):
            pytest.fail(f"Missing unpacked iOS IPA under {IOS_APP_DIR}")
        pytest.skip("Local unpacked iOS IPA not present")

    ngp_path = IOS_APP_DIR / "Frameworks" / "NGPush.framework" / "NGPush"
    ios_path = IOS_APP_DIR / "nrd-ios-client"
    assert ngp_path.is_file() and ios_path.is_file()

    ngp_bytes = ngp_path.read_bytes()
    assert len(ngp_bytes) == 2_624_112
    assert b"sdk_version_ngpush_3.9.1" in ngp_bytes
    assert b"https://sdkgate.pushv3." in ngp_bytes
    assert b"proto_sdkgate.PreRegisterRequest" in ngp_bytes
    assert b"proto_sdkgate.ReceiveNotification" in ngp_bytes
    # 14-command jump table @ 0x198c90
    assert ngp_bytes[0x198C90 : 0x198C90 + 14] == bytes.fromhex("2b000204070b0f1317191d202428")

    ios_bytes = ios_path.read_bytes()
    # L1 check: deflateInit2_ arguments @ fileoff 0x14806cc..0x14806dc (mov w2,#8; mov w3,#0x1f; mov w4,#8; mov w5,#0)
    assert ios_bytes[0x14806CC : 0x14806CC + 16] == bytes.fromhex("02018052e30380520401805205008052")


def test_phase5_7protocol_codec_tshark_dissector_and_frida_gvs_mock(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Round-trip uu_mipc (session-bound vs global cmd classification & 512 KiB cap)
    mipc_sess = wc.encode_mipc_frame({"cmd": 14, "room_id": "r-100"})
    dec_mipc = wc.decode_auto(mipc_sess)
    assert dec_mipc["protocol"] == "uu_mipc"
    assert dec_mipc["cmd"] == 14
    assert dec_mipc["is_session_message"] is True

    mipc_glob = wc.encode_mipc_frame({"cmd": 1, "ui_ready": True})
    assert wc.decode_auto(mipc_glob)["is_session_message"] is False
    with pytest.raises(ValueError, match="512 KiB"):
        wc.encode_mipc_frame(b"x" * (wc.MIPC_MAX_FRAME_LEN - 11))

    # 2. Round-trip uu_niepush (10B Big-Endian header, tag formula & proto_sdkgate fields)
    nie_pkt = wc.encode_niepush_packet(3, 2, b"\x0a\x09user_9901\x10\x01", sequence=42, code=0)
    dec_nie = wc.decode_auto(nie_pkt)
    assert dec_nie["protocol"] == "uu_niepush"
    assert dec_nie["command_name"] == "bindAccount"
    assert dec_nie["code_name"] == "success"
    assert dec_nie["tag"] == (3 * 100 + 2) * 10000 + 42
    assert dec_nie["proto_sdkgate_fields"][0]["utf8"] == "user_9901"

    # 3. Round-trip uu_soac (Socket.IO v4 42["soac", {...}] + RFC 1952 gzip_sdp decompression)
    raw_sdp = (
        "v=0\r\n"
        "a=ice-ufrag:uu4501\r\n"
        "a=fingerprint:sha-256 11:22:33:44\r\n"
        "a=x-uuremote-quic-version:1\r\n"
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
    )
    soac_pkt = wc.encode_soac_packet({"type": "offer", "ice_id": "ice-77"}, sdp_text=raw_sdp, ack_id=15)
    dec_soac = wc.decode_auto(soac_pkt)
    assert dec_soac["protocol"] == "uu_soac"
    assert dec_soac["ack_id"] == 15
    assert dec_soac["signaling_type"] == "offer"
    assert dec_soac["sdp_text"] == raw_sdp
    assert dec_soac["sdp_summary"]["ice_ufrag"] == "uu4501"
    assert "x-uuremote-quic-version:1" in dec_soac["sdp_summary"]["custom_transport_attrs"]

    # 4. Verify Wireshark/tshark dissects all 9 packets across all 7 UU protocols
    tshark = _find_tshark()
    if tshark is not None:
        pcap_p5 = tmp_path / "phase5_all7.pcap"
        assert wc.main(["write-sample-pcap", "--include-phase5", "--out", str(pcap_p5)]) == 0
        capsys.readouterr()
        p_ts = subprocess.run(
            [tshark, "-X", f"lua_script:{LUA_SCRIPT}", "-r", str(pcap_p5)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        assert p_ts.returncode == 0, f"tshark failed: {p_ts.stdout}\n{p_ts.stderr}"
        for expected_proto in (
            "UU-KCP",
            "UU-TERM",
            "UU-GVPB",
            "UU-QUIC-DC",
            "UU-MIPC",
            "UU-NIEPUSH",
            "UU-SOAC",
        ):
            assert expected_proto in p_ts.stdout, f"Missing {expected_proto} in tshark output:\n{p_ts.stdout}"

    # 5. Verify GameViewerServer.exe read-only Frida hooks in Node mock -> uu_wire_codec.py --jsonl
    node_exe = shutil.which("node")
    if node_exe is not None:
        harness = tmp_path / "mock_gvs_frida.js"
        mipc_json_bytes = list(b'{"cmd":9,"assist_code":"881204"}')
        slog_msg_bytes = list(b"[SLOGv2] GameViewerServer session started")
        harness.write_text(
            f"""
const fs = require("fs");
const vm = require("vm");

function makePtr(addr, backing, u32Val) {{
  return {{
    _addr: BigInt(addr),
    _buf: backing || null,
    _u32: u32Val || 0,
    isNull() {{ return this._addr === 0n; }},
    toString() {{ return "0x" + this._addr.toString(16); }},
    toInt32() {{ return Number(BigInt.asIntN(32, this._addr)); }},
    compare(other) {{ return this._addr < other._addr ? -1 : (this._addr > other._addr ? 1 : 0); }},
    add(off) {{
      if (Number(off) === 8 && this._u32) {{
        return makePtr(this._addr + 8n, null, this._u32);
      }}
      return makePtr(this._addr + BigInt(off));
    }},
    readPointer() {{ return this._buf || makePtr(0n); }},
    readU32() {{ return this._u32; }},
    readByteArray(len) {{
      if (!this._buf) return null;
      return Uint8Array.from(this._buf.slice(0, len)).buffer;
    }},
    readUtf8String(len) {{
      if (!this._buf) return "";
      return Buffer.from(this._buf.slice(0, len)).toString("utf8");
    }},
  }};
}}

const code = fs.readFileSync({json.dumps(str(FRIDA_SCRIPT))}, "utf8");
const hooks = {{}};
const gvsBase = makePtr(0x140000000n);
const ctx = {{
  console, Date, JSON, Object, Array, Uint8Array, Math, Set,
  Process: {{
    platform: "windows",
    arch: "x64",
    pointerSize: 8,
    findModuleByName(name) {{
      if (name === "GameViewerServer.exe") {{
        return {{ base: gvsBase, size: 0x2200000 }};
      }}
      return null;
    }},
  }},
  Module: {{ findExportByName() {{ return null; }} }},
  Interceptor: {{
    attach(ptr, cb) {{ hooks[ptr.toString()] = cb; }},
  }},
}};
vm.runInNewContext(code, ctx);

// Trigger IpcServerChannel::send (0x140b34610)
const jsonBuf = {json.dumps(mipc_json_bytes)};
hooks["0x140b34610"].onEnter([makePtr(0x1000n), makePtr(0x2000n, jsonBuf), makePtr(BigInt(jsonBuf.length))]);

// Trigger EncryptedLogSink::CompressRecord (0x140266850)
const logBuf = {json.dumps(slog_msg_bytes)};
const strPtr = makePtr(0x3000n, logBuf);
const svPtr = makePtr(0x4000n, strPtr, logBuf.length);
hooks["0x140266850"].onEnter([makePtr(0x1000n), makePtr(0x1100n), svPtr]);
""",
            encoding="utf-8",
        )
        p_node = subprocess.run(
            [node_exe, str(harness)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        assert p_node.returncode == 0, f"Node mock failed: {p_node.stderr}"
        events = [json.loads(ln) for ln in p_node.stdout.splitlines() if ln.strip().startswith("{")]
        slog_ev = [e for e in events if e.get("kind") == "slog_plaintext"]
        assert len(slog_ev) == 1
        assert slog_ev[0]["slog_version"] == 2
        assert "GameViewerServer session started" in slog_ev[0]["message_preview"]

        jsonl_p = tmp_path / "gvs_capture.jsonl"
        jsonl_p.write_text(p_node.stdout, encoding="utf-8")
        assert wc.main(["decode", "--jsonl", str(jsonl_p)]) == 0
        decoded_frames = json.loads(capsys.readouterr().out)
        assert len(decoded_frames) == 1
        assert decoded_frames[0]["protocol"] == "uu_mipc"
        assert decoded_frames[0]["cmd"] == 9
        assert decoded_frames[0]["is_session_message"] is True
