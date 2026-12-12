"""Deterministic Phase-4 regression tests for Windows triage, uu_artifact_inspector.py, and frida_uu_observer.js."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding as asym_padding, rsa
import pytest

import triage_win_installer as tw
import uu_artifact_inspector as ai
import uu_wire_codec as wc

ROOT = Path(__file__).resolve().parents[1]
WIN_INSTALLER = ROOT / "samples" / "uuyc_4.50.0.exe"
WIN_EXTRACT = ROOT / "scratch" / "win_extract"
FRIDA_SCRIPT = ROOT / "scripts" / "frida_uu_observer.js"


def test_windows_installer_baseline_and_streamer_dll_c_abi_parity() -> None:
    samples_readme = (ROOT / "samples" / "README.md").read_text(encoding="utf-8")
    expected_sha = "6a4cefc0d9b9e33acdb1017e31c705703616a42bc01f3684f8757a819fc23d5d"
    assert "uuyc_4.50.0.exe" in samples_readme
    assert f"sha256:{expected_sha}" in samples_readme

    if not WIN_INSTALLER.is_file() or not WIN_EXTRACT.is_dir():
        pytest.skip("Gitignored Windows installer or scratch/win_extract not present")

    assert WIN_INSTALLER.stat().st_size == 99_513_272
    h = hashlib.sha256()
    with WIN_INSTALLER.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    assert h.hexdigest() == expected_sha

    streamer_dll = WIN_EXTRACT / "$_38_" / "streamer.dll"
    assert streamer_dll.is_file()
    raw = streamer_dll.read_bytes()
    pe = tw.parse_pe_metadata(raw)
    assert pe is not None
    assert pe["arch"] == "x64"
    assert pe["image_base"] == "0x180000000"
    assert "ExchangeControllerInterface" in pe["exports_sample"]
    assert "ExchangeControlledInterface" in pe["exports_sample"]

    # Verify Controller C ABI table @ RVA 0x12e7e90 (21 slots) & Controlled table @ RVA 0x12e7dd0 (23 slots)
    ctrl_off = tw._rva_to_offset(0x12E7E90, pe["sections"])
    controlled_off = tw._rva_to_offset(0x12E7DD0, pe["sections"])
    assert ctrl_off is not None and controlled_off is not None
    ctrl_slots = [va - 0x180000000 for (va,) in struct.iter_unpack("<Q", raw[ctrl_off : ctrl_off + 21 * 8])]
    assert ctrl_slots[10:14] == [0xA2D450, 0xA2D4A0, 0xA2D4F0, 0xA2D540]
    controlled_slots = [
        va - 0x180000000 for (va,) in struct.iter_unpack("<Q", raw[controlled_off : controlled_off + 23 * 8])
    ]
    assert controlled_slots[8:12] == [0xA2DD70, 0xA2DDC0, 0xA2DE10, 0xA2DE60]

    # Verify kernel driver uuycinput.sys ECS5 P-521 ECDSA-SHA512 signature over GameViewerServer.exe & DriverHelper.exe
    drv_raw = (WIN_EXTRACT / "$_38_" / "drivers" / "uuycinput" / "uuycinput.sys").read_bytes()
    ecs5_idx = drv_raw.find(b"ECS5\x42\x00\x00\x00")
    assert ecs5_idx == 0x52D0
    ecs5_blob = drv_raw[ecs5_idx : ecs5_idx + 140]
    for exe_rel, sig_rel in [
        ("GameViewerServer.exe", "GameViewerServer.exe.sig"),
        ("drivers/DriverHelper.exe", "drivers/DriverHelper.exe.sig"),
    ]:
        ver_res = ai.verify_windows_kernel_sig(
            (WIN_EXTRACT / "$_38_" / exe_rel).read_bytes(),
            (WIN_EXTRACT / "$_38_" / sig_rel).read_bytes(),
            ecs5_blob,
        )
        assert ver_res["valid"] is True

    # WI-015 L1 binary anchors: GameViewerService, mipc pipe, PortMappingService, Rust uuyc-mux, IDD GUID & HID desc
    svc_raw = (WIN_EXTRACT / "$_38_" / "GameViewerService.exe").read_bytes()
    assert svc_raw[0x602460 : 0x602460 + 34].decode("utf-16-le") == "GameViewerService"
    gvs_raw = (WIN_EXTRACT / "$_38_" / "GameViewerServer.exe").read_bytes()
    expected_pipe = r"Global\GAMEVIEWER-IPC-SERVER-8C83A13E-D2C4-450C-B69E-6427B73FBD7B"
    assert gvs_raw[0x171C410 : 0x171C410 + len(expected_pipe) * 2].decode("utf-16-le") == expected_pipe
    assert gvs_raw[0x175AA10 : 0x175AA10 + 18].decode("utf-16-le") == ":/Default"
    assert b"port_mapping" in gvs_raw[0x1762F70 : 0x1762F70 + 96]

    mux_raw = (WIN_EXTRACT / "$_38_" / "uuyc-mux.exe").read_bytes()
    assert b"uuyc-mux is the standalone uuyc multiplexer." in mux_raw[0x782267 : 0x782267 + 64]

    idd_raw = (WIN_EXTRACT / "$_38_" / "drivers" / "GameViewerIddDriver" / "GameViewerIddDriver.dll").read_bytes()
    assert struct.unpack_from("<IHH", idd_raw, 0x95D0) == (0xC5710012, 0xF569, 0x4079)
    assert drv_raw[0x5E80 : 0x5E80 + 8] == bytes.fromhex("05010906a1018501")


def test_mars_xlog_ecdh_tea16_raw_deflate_zstd_and_mmap3_recovery() -> None:
    svr_priv = ec.generate_private_key(ec.SECP256K1())
    svr_priv_hex = f"{svr_priv.private_numbers().private_value:064x}"
    svr_nums = svr_priv.public_key().public_numbers()
    svr_pub_hex = (svr_nums.x.to_bytes(32, "big") + svr_nums.y.to_bytes(32, "big")).hex()

    # Block 1: 0x07 (Async + Raw Deflate + secp256k1 ECDH + 16-round TEA, including non-8B-aligned tail)
    msg1 = "[I][2026-12-08 05:50:00][Room] connect success sid=101 odd-tail-xyz!"
    b1 = ai.encode_xlog_block(msg1, magic_start=0x07, seq=1, server_pubkey_64_hex=svr_pub_hex)

    # Block 2: intentional sequence jump seq=4 in 0x0C (Async + Zstd + ECDH + 16-round TEA)
    msg2 = "[W][2026-12-08 05:50:03][QUIC] path challenge retry=1"
    b2 = ai.encode_xlog_block(msg2, magic_start=0x0C, seq=4, server_pubkey_64_hex=svr_pub_hex)

    # Block 3: 0x09 (Async + Raw Deflate unencrypted) followed by .mmap3 zero-padding
    msg3 = "[D][2026-12-08 05:50:05][Term] resize 120x32"
    b3 = ai.encode_xlog_block(msg3, magic_start=0x09, seq=5)

    mmap3_image = b1 + b2 + b3 + (b"\x00" * 512)
    parsed = ai.parse_xlog_bytes(mmap3_image, privkey_hex=svr_priv_hex)
    assert parsed["block_count"] == 3
    assert parsed["sequence_gaps"] == [{"expected_seq": 2, "actual_seq": 4, "offset": len(b1)}]
    assert parsed["blocks"][0]["decompressed_text"] == msg1
    assert parsed["blocks"][0]["decrypted_with"] == "secp256k1_ecdh"
    assert parsed["blocks"][1]["decompressed_text"] == msg2
    assert parsed["blocks"][2]["decompressed_text"] == msg3

    # Windows .slog (SLOG\r\n\x1a\n + RSA-3072-OAEP-SHA256 + AES-256-GCM 52B AAD chain) roundtrip
    rsa3k = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    pub_pem = rsa3k.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_pem = rsa3k.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    slog_lines = ["short log line", "compressible log " * 40]
    slog_raw = ai.encode_slog_file(slog_lines, key_id="streamer-log-2026-08", rsa_pubkey_pem=pub_pem)
    slog_meta_only = ai.parse_slog_bytes(slog_raw)
    assert slog_meta_only["key_id"] == "streamer-log-2026-08"
    assert slog_meta_only["record_count"] == 2
    assert slog_meta_only["decrypted"] is False
    slog_dec = ai.parse_slog_bytes(slog_raw, rsa_privkey_pem=priv_pem)
    assert slog_dec["decrypted"] is True
    assert [r["plaintext"] for r in slog_dec["records"]] == slog_lines


def test_http_har_swift_vs_cpp_signing_and_rsa2048_response_verifier() -> None:
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pub_pem = (
        rsa_priv.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("utf-8")
    )

    test_hmac_key = "unit-test-synthetic-24b!"
    nonce = "nonce-99887766"
    ts = "1733605000"
    headers = {
        "Authorization": "Bearer should-not-be-signed",
        "X-Param-PLAT": "3",
        "X-Param-VN": "4.50.1",
        "X-Param-System-ID": "sys-01",
        "X-Param-client-id": "cli-02",
        "X-Param-Nonce": nonce,
    }
    url = "https://api.nrd.nie.163.com/api/v1/member/entitlements?refresh=1"
    swift_can, _ = ai.build_canonical_request_string("GET", url, headers, "", variant="swift_signplugin")
    cpp_can, _ = ai.build_canonical_request_string("GET", url, headers, "", variant="cpp_lowercase")
    assert swift_can != cpp_can  # Proves pre-lowercase vs lowercase ASCII key sort difference!

    headers_with_sign = dict(headers)
    headers_with_sign["X-Param-SIGN"] = ai.compute_request_hmac_sha256(swift_can, test_hmac_key)

    rsp_body = '{"vip":true,"tier":"pro"}'
    signed_payload = f"{ts}\n{nonce}\n{rsp_body}".encode()
    rsp_sig_b64 = base64.b64encode(
        rsa_priv.sign(signed_payload, asym_padding.PKCS1v15(), hashes.SHA256())
    ).decode("ascii")

    har_doc = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": url,
                        "headers": [{"name": k, "value": v} for k, v in headers_with_sign.items()],
                    },
                    "response": {
                        "status": 200,
                        "headers": [
                            {"name": "X-Response-Timestamp", "value": ts},
                            {"name": "X-Response-Nonce", "value": nonce},
                            {"name": "X-Response-Sign", "value": rsp_sig_b64},
                        ],
                        "content": {"text": rsp_body},
                    },
                }
            ],
        }
    }

    report = ai.inspect_http_dump(har_doc, hmac_key=test_hmac_key, rsa_pubkey_pem=rsa_pub_pem)
    ent = report["entries"][0]
    assert ent["sort_order_differs"] is True
    assert ent["request_hmac_valid"] is True
    assert ent["matched_variant"] == "swift_signplugin"
    assert ent["response_rsa_verification"]["valid"] is True

    # Tampered response nonce must be rejected
    har_doc["log"]["entries"][0]["response"]["headers"][1]["value"] = "wrong-nonce"
    bad_rep = ai.inspect_http_dump(har_doc, hmac_key=test_hmac_key, rsa_pubkey_pem=rsa_pub_pem)
    assert bad_rep["entries"][0]["response_rsa_verification"]["valid"] is False
    assert bad_rep["entries"][0]["response_rsa_verification"]["reason"] == "nonce_mismatch"


def test_offline_storage_mmkv_aes_cbc_member_gcm_and_dpapi() -> None:
    # 1. Tencent MMKV raw binary parsing
    mmkv_bytes = ai.encode_mmkv_raw({"last_device": "WIN-HOST-01", "resume_task": '{"offset":204800}'})
    mmkv_parsed = ai.parse_mmkv_bytes(mmkv_bytes)
    assert mmkv_parsed["live_key_count"] == 2
    assert mmkv_parsed["entries"]["last_device"]["utf8"] == "WIN-HOST-01"

    # 2. iOS AES-128-CBC (Key == IV) seed derivation
    key16 = ai.derive_ios_cbc_key16("uid_12345")
    ct_b64 = ai.encrypt_ios_aes_cbc_keyiv("anon_dev_987654", key16)
    assert ai.decrypt_ios_aes_cbc_keyiv(ct_b64, key16) == b"anon_dev_987654"

    # 3. MemberPermissionEnvelope AES.GCM with user-bound AAD
    gcm_key = bytes(range(32))
    sealed = ai.seal_member_permission_gcm(b'{"fps_144":true}', gcm_key, "u_42")
    assert ai.open_member_permission_gcm(sealed, gcm_key, "u_42") == b'{"fps_144":true}'
    with pytest.raises(InvalidTag):
        ai.open_member_permission_gcm(sealed, gcm_key, "u_other")

    # 4. Windows DPAPI blob header inspection (zero host credential calls)
    desc_utf16 = "UURemoteToken\x00".encode("utf-16-le")
    fake_dpapi = (
        ai.DPAPI_BLOB_PREFIX
        + struct.pack("<IIHH", 1, 0x11223344, 0x5566, 0x7788)
        + bytes.fromhex("99aabbccddeeff00")
        + struct.pack("<II", 0x20000001, len(desc_utf16))
        + desc_utf16
        + struct.pack("<I", 0x00006610)  # CALG_AES_256
    )
    dpapi_info = ai.inspect_dpapi_blob(b"prefix:" + fake_dpapi)
    assert dpapi_info is not None
    assert dpapi_info["dpapi_detected"] is True
    assert dpapi_info["description"] == "UURemoteToken"
    assert dpapi_info["cipher_alg_id"] == "0x00006610"


def test_pcapng_batch_frame_extraction_cli(tmp_path: Path) -> None:
    pcapng_path = tmp_path / "capture.pcapng"
    jsonl_path = tmp_path / "extracted.jsonl"
    sample_pkts = wc.build_sample_packets()
    ai.write_sample_pcapng(pcapng_path, sample_pkts)

    assert ai.main(["pcap-extract", "--file", str(pcapng_path), "--out-jsonl", str(jsonl_path)]) == 0
    lines = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 6
    protocols = [rec["decoded"]["protocol"] for rec in lines]
    assert protocols == ["uu_kcp", "uu_kcp_rsfec", "uu_kcp_feedback", "uu_term", "gv_pb", "uu_quic_dc"]


def test_frida_observer_node_mock_pipeline(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert FRIDA_SCRIPT.is_file()

    node_exe = shutil.which("node")
    if node_exe is None:
        pytest.skip("node.exe not installed on host")

    term_bytes = wc.encode_term_frame(0x02, "whoami\n", session_id=3)
    gvpb_bytes = wc.get_gvpb_codec().encode(
        {"seq": 55, "port_mapping_frame": {"session_id": 10, "rule_id": 1, "stream_id": 7, "type": "SYN_ACK"}},
        "Message",
    )

    harness = tmp_path / "run_mock_frida.js"
    harness.write_text(
        f"""
const fs = require("fs");
const vm = require("vm");

function makePtr(addr, backing) {{
  return {{
    _addr: BigInt(addr),
    _buf: backing || null,
    isNull() {{ return this._addr === 0n; }},
    toString() {{ return "0x" + this._addr.toString(16); }},
    toInt32() {{ return Number(BigInt.asIntN(32, this._addr)); }},
    compare(other) {{ return this._addr < other._addr ? -1 : (this._addr > other._addr ? 1 : 0); }},
    add(off) {{
      const nextAddr = this._addr + BigInt(off);
      return makePtr(nextAddr, this._table ? this._table[Number(off)] : null);
    }},
    readPointer() {{
      return this._buf || makePtr(0n);
    }},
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

// 1. Simulate iOS (darwin / arm64)
const iosHooks = {{}};
const sendTermImpl = makePtr(0x100cd2df8n);
const xlogImpl = makePtr(0x1013baa38n);
const ccHmacImpl = makePtr(0x190001000n);
const ctxIos = {{
  console, Date, JSON, Object, Array, Uint8Array, Math, Set,
  Process: {{
    platform: "darwin",
    arch: "arm64",
    pointerSize: 8,
    findModuleByName(name) {{
      if (name === "nrd-ios-client") {{
        return {{ findExportByName(exp) {{ return exp.includes("xlogger_Write") ? xlogImpl : null; }} }};
      }}
      return null;
    }},
  }},
  // Frida 17 removed Module.findExportByName in favor of Module.findGlobalExportByName
  Module: {{ findGlobalExportByName(exp) {{ return exp === "CCHmac" ? ccHmacImpl : null; }} }},
  ObjC: {{
    available: true,
    classes: {{
      StreamerManager: {{
        "- sendBinaryData:size:toHandle:": {{ implementation: sendTermImpl }},
      }},
    }},
  }},
  Interceptor: {{
    attach(target, cbs) {{ iosHooks[target.toString()] = cbs; }},
  }},
}};
vm.runInNewContext(code, ctxIos);
const termBuf = Buffer.from({json.dumps(term_bytes.hex())}, "hex");
iosHooks["0x100cd2df8"].onEnter([
  makePtr(1n), makePtr(2n), makePtr(0x2000n, termBuf), makePtr(BigInt(termBuf.length)), makePtr(7n),
]);
const canonBuf = Buffer.from("GET/api/v1/user/infox-param-plat=3", "utf8");
iosHooks["0x190001000"].onEnter([
  makePtr(2n), makePtr(0x9999n), makePtr(24n), makePtr(0x3000n, canonBuf),
  makePtr(BigInt(canonBuf.length)), makePtr(0x4000n),
]);

// 2. Simulate Windows (windows / x64) ExchangeControllerInterface + slot[11] SendTextData
const winHooks = {{}};
const exchCtrlPtr = makePtr(0x180a2a950n);
const sendTextFnPtr = makePtr(0x180a2d4a0n);
const ctrlTablePtr = makePtr(0x1812e7e90n);
ctrlTablePtr.add = function(off) {{
  if (off === 11 * 8) return {{ readPointer: () => sendTextFnPtr }};
  return {{ readPointer: () => makePtr(0n) }};
}};
const streamerBase = makePtr(0x180000000n);
streamerBase.add = function(off) {{
  if (off === 0x12e7e90) return Object.assign(ctrlTablePtr, {{ compare: () => -1 }});
  return makePtr(0x180000000n + BigInt(off));
}};
const ctxWin = {{
  console, Date, JSON, Object, Array, Uint8Array, Math, Set,
  Process: {{
    platform: "windows",
    arch: "x64",
    pointerSize: 8,
    findModuleByName(name) {{
      if (name === "streamer.dll") {{
        return {{
          base: streamerBase,
          size: 0x1400000,
          findExportByName(exp) {{ return exp === "ExchangeControllerInterface" ? exchCtrlPtr : null; }},
        }};
      }}
      return null;
    }},
  }},
  Interceptor: {{
    attach(target, cbs) {{ winHooks[target.toString()] = cbs; }},
  }},
}};
console.log("____FRIDA_ASCII_BANNER_LINE_TO_SKIP____");
vm.runInNewContext(code, ctxWin);
const pbBuf = Buffer.from({json.dumps(gvpb_bytes.hex())}, "hex");
winHooks["0x180a2d4a0"].onEnter([makePtr(12n), makePtr(0x5000n, pbBuf), makePtr(BigInt(pbBuf.length))]);
""",
        encoding="utf-8",
    )

    proc = subprocess.run(
        [node_exe, str(harness)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 0, f"Node mock Frida harness failed:\n{proc.stderr}"
    assert "unit-test" not in proc.stdout

    capture_jsonl = tmp_path / "frida_live.jsonl"
    capture_jsonl.write_text(proc.stdout, encoding="utf-8")

    # Pipe raw Frida output (with banner + metadata events + wire frames) straight into uu_wire_codec!
    capsys.readouterr()
    assert wc.main(["decode", "--jsonl", str(capture_jsonl)]) == 0
    decoded_frames = json.loads(capsys.readouterr().out)
    assert len(decoded_frames) == 2
    assert decoded_frames[0]["protocol"] == "uu_term"
    assert decoded_frames[0]["payload_text"] == "whoami\n"
    assert decoded_frames[1]["protocol"] == "gv_pb"
    assert decoded_frames[1]["fields"]["seq"] == "55"
