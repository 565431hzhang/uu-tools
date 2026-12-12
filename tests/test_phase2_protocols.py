"""Deterministic Phase-2 tests for gv_pb.proto schema reconstruction and WI-006..WI-009 L1 binary anchors."""
from __future__ import annotations

import os
from pathlib import Path
import struct
import zipfile

import pytest

import export_gv_pb_proto as proto_mod

ROOT = Path(__file__).resolve().parents[1]
IPA_PATH = ROOT / "samples" / "UU_4.50.1_decrypted.ipa"
APP_DIR = ROOT / "scratch" / "ipa_extract" / "Payload" / "nrd-ios-client.app"


def _ensure_main_binary() -> Path:
    if not IPA_PATH.is_file():
        if os.environ.get("UU_REQUIRE_SAMPLES"):
            pytest.fail(f"Missing baseline IPA: {IPA_PATH}")
        pytest.skip("Local baseline IPA not present")
    bin_path = APP_DIR / "nrd-ios-client"
    if not bin_path.is_file():
        out_dir = ROOT / "scratch" / "ipa_extract"
        out_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(IPA_PATH, "r") as zf:
            zf.extractall(out_dir)
    return bin_path


def test_gv_pb_proto_exporter_100_percent_namemap_coverage() -> None:
    bin_path = _ensure_main_binary()
    proto_text, summary = proto_mod.build_proto_and_schema(bin_path)

    assert proto_text.startswith("// Auto-reconstructed from nrd-ios-client 4.50.1")
    assert 'syntax = "proto3";' in proto_text
    assert "package gv_pb;" in proto_text

    counts = summary["counts"]
    assert counts["total_gvpb_fieldmd_records"] == 249
    assert counts["messages"] == 178
    assert counts["enums"] == 51
    assert counts["oneofs"] == 15
    assert counts["messages_with_exact_namemap"] == 172
    assert counts["enums_with_exact_namemap"] == 51

    # Verify remaining 6 messages without _NameMap are genuinely 0-field empty structs
    no_nm = sorted(name for name, info in summary["messages"].items() if info["namemap_vm"] is None)
    assert no_nm == [
        "CheckEnvReq",
        "ClipboardFormatListResponse",
        "QuickLaunchScanRequest",
        "QuitSuperScreenRequest",
        "TerminalSessionChanged",
        "UpdateScreenSaverRequest",
    ]
    for empty_name in no_nm:
        assert summary["messages"][empty_name]["entries"] == []

    # Verify top-level gv_pb.Message wire tags
    msg_info = summary["messages"]["Message"]
    assert msg_info["fieldmd_vm"] == "0x1024dad44"
    assert msg_info["namemap_vm"] == "0x10298dd78"
    msg_oneof = next(ent for ent in msg_info["entries"] if ent["kind"] == "oneof")
    branch_tags = {br["name"]: br["number"] for br in msg_oneof["branches"]}
    assert len(branch_tags) == 26
    assert branch_tags["input_event"] == 20
    assert branch_tags["rpc_request"] == 21
    assert branch_tags["rpc_response"] == 22
    assert branch_tags["port_mapping_frame"] == 27
    assert branch_tags["terminal_session_changed"] == 28

    # Verify RpcRequest (29 branches, tags 2..30) and RpcResponse (25 branches, tag 25 skipped)
    req_oneof = next(ent for ent in summary["messages"]["RpcRequest"]["entries"] if ent["kind"] == "oneof")
    rsp_oneof = next(ent for ent in summary["messages"]["RpcResponse"]["entries"] if ent["kind"] == "oneof")
    assert [br["number"] for br in req_oneof["branches"]] == list(range(2, 31))
    rsp_tags = [br["number"] for br in rsp_oneof["branches"]]
    assert len(rsp_tags) == 25
    assert 25 not in rsp_tags
    assert rsp_tags[-3:] == [24, 26, 27]


def test_phase2_rpc_crypto_and_storage_l1_anchors() -> None:
    bin_path = _ensure_main_binary()
    data = bin_path.read_bytes()

    # WI-006: Control-plane HTTP JSON Transport RPC route & PbApi source path
    assert data[0x233EF80 : 0x233EF80 + 31] == b"/api/v1/transport/rpc/response\x00"
    assert data[0x22E5360 : 0x22E5360 + 44] == b"nrd_ios_client/TransportRequestHandler.swift"
    assert data[0x232FD50 : 0x232FD50 + 26] == b"nrd_ios_client/PbApi.swift"

    # WI-009: Keychain secret name, AES-GCM AAD prefixes, and RSA-2048 response verification PEM
    assert data[0x22C5540 : 0x22C5540 + 39] == b"NTES#memberPermissionCacheDeviceSecret\x00"
    assert data[0x22C5420 : 0x22C5420 + 28] == b"member_permission_snapshot_\x00"
    assert data[0x22C55F0 : 0x22C55F0 + 28] == b"nrd_member_permission_cache|"
    assert data[0x22C5610 : 0x22C5610 + 23] == b"nrd_member_launch_gate|"
    assert data[0x22C58D0 : 0x22C58D0 + 26] == b"-----BEGIN PUBLIC KEY-----"

    # WI-009: C++ HMAC-SHA256 headers, 24-byte client key slot, and OpenSSL EVP_sha256() descriptor
    assert data[0x239D77D : 0x239D77D + 13] == b"x-param-sign\x00"
    assert data[0x239D7A4 : 0x239D7A4 + 11] == b"x-param-sv\x00"
    assert data[0x239D7AF : 0x239D7AF + 14] == b"x-param-nonce\x00"
    key_end = data.find(b"\x00", 0x239D7BD)
    assert key_end - 0x239D7BD == 24
    assert data[0x239D7BD:key_end].isascii()
    nid, pkey_nid, md_size, _flags = struct.unpack_from("<iiii", data, 0x27BF350)
    assert (nid, pkey_nid, md_size) == (672, 668, 32)

    # WI-009: nrd_ios_client.AES _CCCrypt options (mov w1, #0 [AES128]; mov w2, #1 [PKCS7 CBC])
    insn_alg, insn_opt = struct.unpack_from("<II", data, 0x8913B4)
    assert insn_alg == 0x52800001  # mov w1, #0
    assert insn_opt == 0x52800022  # mov w2, #1

    # WI-009: MMKV namespace anchors
    assert data[0x2349720 : 0x2349720 + 20] == b"Device_AppList_MMKV\x00"
    assert data[0x22D78E0 : 0x22D78E0 + 17] == b"fileTransferMap_\x00"

    # WI-008: BINARY_DATA_CHANNEL 16-byte "TERM" decoder magic & 1 MiB payload cap (0x1003849f4..0x100384ad0)
    assert struct.unpack_from("<I", data, 0x3849F4)[0] == 0x7101511F  # cmp w8, #0x54 ('T')
    assert struct.unpack_from("<I", data, 0x384A08)[0] == 0x7101151F  # cmp w8, #0x45 ('E')
    assert struct.unpack_from("<I", data, 0x384AD0)[0] == 0x714402FF  # cmp w23, #0x100, lsl #12 (1 MiB)

    # WI-008: FileTransferUploadOperation 200 KiB chunk constant (0x32000 @ 0x10067d0fc..0x10067d100)
    ft_mov, ft_movk = struct.unpack_from("<II", data, 0x67D0FC)
    assert (ft_mov, ft_movk) == (0x52840009, 0x72A00069)  # mov w9, #0x2000; movk w9, #0x3, lsl #16

    # WI-007: CONTROL_DATA_CHANNEL 512 KiB cap, KCP "PCK"+ver magic, 28B header, and libinput slots 26..31
    assert struct.unpack_from("<I", data, 0x144E8F0)[0] == 0xF142007F  # cmp x3, #0x80, lsl #12 (512 KiB)
    kcp_mov, kcp_movk = struct.unpack_from("<II", data, 0x1A1CCDC)
    assert (kcp_mov, kcp_movk) == (0x52886A09, 0x72A00969)  # "PCK" (0x004B4350)
    assert struct.unpack_from("<I", data, 0x1A1CD14)[0] == 0xF1007029  # subs x9, x1, #0x1c (28B header)
    assert data[0x242060E : 0x242060E + 35] == b"SLOTMULTIRELEASE:26:27:28:29:30:31\x00"
