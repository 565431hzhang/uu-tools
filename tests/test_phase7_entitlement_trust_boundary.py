"""Phase 7 static reverse-engineering tests: GameViewerServer.exe ControllerUserEntitlementState
state machine, 23-feature table, built_in_free switch, and zero-caller REST proof."""
from __future__ import annotations

from pathlib import Path
import struct
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import triage_win_installer as tw  # noqa: E402
import uu_update_replay as ur  # noqa: E402
import uu_wire_codec as wc  # noqa: E402

GVS_EXE = ROOT / "scratch" / "win_extract" / "$_38_" / "GameViewerServer.exe"
NOTES_16 = ROOT / "notes" / "16_controlled_host_entitlement_trust_boundary.md"

EXPECTED_23_FEATURES: list[tuple[int, str, int]] = [
    (0, "screen_quality", 0),
    (1, "screen_refresh_rate", 1),
    (2, "screen_custom_bitrate", 2),
    (3, "keymapping", 3),
    (4, "device_keyboard", 3),
    (5, "device_mouse", 3),
    (6, "device_gamepad", 4),
    (7, "multi_window", 4),
    (8, "screensaver", 5),
    (9, "screen_wall", 4),
    (10, "relay_connection", 4),
    (11, "file_transport", 2),
    (12, "clipboard_file_transport", 2),
    (13, "international_connect", 4),
    (14, "multi_channel", 4),
    (15, "screen_true_color", 4),
    (16, "screen_hdr", 4),
    (17, "screen_virtual", 4),
    (18, "second_screen", 4),
    (19, "screen_super", 4),
    (20, "privacy_enhanced", 4),
    (21, "viewing_mode", 4),
    (22, "port_mapping", 2),
]


def _load_gvs() -> tuple[bytes, list[dict[str, int | str]], int]:
    if not GVS_EXE.is_file():
        pytest.skip("Unpacked GameViewerServer.exe not present in scratch/win_extract")
    raw = GVS_EXE.read_bytes()
    pe = tw.parse_pe_metadata(raw)
    return raw, pe["sections"], int(pe["image_base"], 16)


def test_gvpb_entitlement_sync_schema_invariants() -> None:
    pool = wc.GvPbCodec().pool

    connect_opts = pool.FindMessageTypeByName("gv_pb.ConnectOptions")
    co_fields = {f.number: f for f in connect_opts.fields}
    assert co_fields[13].name == "entitlement_data"
    assert co_fields[13].type == co_fields[13].TYPE_STRING
    assert co_fields[14].name == "current_server_time"
    assert co_fields[14].type == co_fields[14].TYPE_INT64
    field_names = {f.name for f in connect_opts.fields}
    assert not any(tok in name for name in field_names for tok in ("sign", "sig", "hmac", "token"))

    rpc_req = pool.FindMessageTypeByName("gv_pb.RpcRequest")
    req_fields = {f.number: f for f in rpc_req.fields}
    assert req_fields[30].name == "user_entitlement_sync_req"
    assert req_fields[30].message_type.full_name == "gv_pb.UserEntitlementSyncRequest"

    sync_req = pool.FindMessageTypeByName("gv_pb.UserEntitlementSyncRequest")
    sync_fields = {f.number: f.name for f in sync_req.fields}
    assert sync_fields == {1: "entitlement_data", 2: "current_server_time"}

    rpc_rsp = pool.FindMessageTypeByName("gv_pb.RpcResponse")
    rsp_fields = {f.number: f for f in rpc_rsp.fields}
    assert rsp_fields[27].name == "user_entitlement_sync_rsp"
    assert rsp_fields[27].message_type.full_name == "gv_pb.UserEntitlementSyncResponse"


def test_gvs_23_feature_table_and_fail_open_switch_anchors() -> None:
    raw, secs, img_base = _load_gvs()

    tbl_fo = ur._rva_to_fo(secs, 0x1825170)
    assert tbl_fo is not None
    idx_fo = ur._rva_to_fo(secs, 0xAF7CAC)
    jmp_fo = ur._rva_to_fo(secs, 0xAF7C94)
    assert idx_fo is not None and jmp_fo is not None

    jmp_targets = list(struct.unpack_from("<6I", raw, jmp_fo))
    assert jmp_targets == [0xAF7B16, 0xAF7BD3, 0xAF7C00, 0xAF7C58, 0xAF7C47, 0xAF7C1B]

    parsed_features: list[tuple[int, str, int]] = []
    for i in range(23):
        fid, _pad, key_va, key_len = struct.unpack_from("<IIQQ", raw, tbl_fo + i * 24)
        key_fo = ur._rva_to_fo(secs, key_va - img_base)
        assert key_fo is not None
        key_str = raw[key_fo : key_fo + key_len].decode("ascii")
        assert raw[key_fo + key_len] == 0
        switch_case = raw[idx_fo + fid]
        parsed_features.append((fid, key_str, switch_case))

    assert parsed_features == EXPECTED_23_FEATURES

    # Out-of-range index 23 routes to Case 3 (NotConfigured)
    assert raw[idx_fo + 23] == 3
    # Fail-open policy log literal in .rdata
    assert b"source=built_in_free fallback_policy=fail_open" in raw

    # Case 2 (NumericLimitConstraint @ 0xAF7C00): sets optional.has_value = 0 (unlimited)
    case2_fo = ur._rva_to_fo(secs, 0xAF7C00)
    assert case2_fo is not None
    assert raw[case2_fo : case2_fo + 5] == bytes.fromhex("c644242800")

    # Case 4 (BoolConstraint @ 0xAF7C47): sets allowed = 1 (true) & variant_index = 2
    case4_fo = ur._rva_to_fo(secs, 0xAF7C47)
    assert case4_fo is not None
    assert raw[case4_fo : case4_fo + 8] == bytes.fromhex("c645b701c645df02")


def test_gvs_entitlement_entrypoints_and_unreferenced_rest_endpoint() -> None:
    raw, secs, img_base = _load_gvs()
    pdata = ur._parse_pe_pdata(raw, secs)
    pdata_starts = {entry[0] for entry in pdata}

    expected_starts = {
        0x440360,  # ControllerUserEntitlementState::ctor
        0x4404A0,  # ControllerUserEntitlementState::nowServerTime
        0x440D30,  # ControllerUserEntitlementState::lookup
        0x441BA0,  # ControllerUserEntitlementState::isFeatureAllowed
        0x441FA0,  # ControllerUserEntitlementState::fallbackToBuiltInFree
        0x442120,  # ControllerUserEntitlementState::updateFromJson
        0x4571E0,  # VideoSession::handleConnectOptions
        0x4595D0,  # VideoSession::resolveAutoQualityEntitlementLimit
        0x459C40,  # VideoSession::resolveDisplayRuntimePolicy
        0x45C810,  # VideoSession::applyCaptureParams
        0x45E870,  # VideoSession::setCaptureFps
        0x461C90,  # VideoSession::onEntitlementSyncData
        0x477630,  # VideoModule RPC handler (UserEntitlementSyncRequest)
        0x54B1D0,  # VideoCaptureSettings::validateAndClampFps
        0x54D130,  # VideoCaptureSettings::updateCodecCapabilities
        0xAF7AB0,  # buildBuiltInFreeFeature
        0xB7AF40,  # shared nrd_business GET /api/v1/member/entitlements (dead in GVS)
    }
    assert expected_starts.issubset(pdata_starts)

    text_sec = next(s for s in secs if s["name"] == ".text")
    rdata_sec = next(s for s in secs if s["name"] == ".rdata")
    text_rva = int(text_sec["virtual_address"])
    text_fo = int(text_sec["raw_ptr"])
    text_size = min(int(text_sec["virtual_size"]), int(text_sec["raw_size"]))
    text_bytes = raw[text_fo : text_fo + text_size]

    # Map all E9 jump thunks in .text ILT region (0x1000..0x8FFFF) targeting a given RVA
    def find_ilt_thunks(target_rva: int) -> set[int]:
        thunks: set[int] = set()
        ilt_len = min(0x90000 - text_rva, len(text_bytes) - 5)
        for off in range(0, ilt_len):
            if text_bytes[off] == 0xE9:
                (disp,) = struct.unpack_from("<i", text_bytes, off + 1)
                if (text_rva + off + 5 + disp) & 0xFFFFFFFF == target_rva:
                    thunks.add(text_rva + off)
        return thunks

    def find_e8_callers(targets: set[int]) -> list[int]:
        callers: list[int] = []
        pos = 0
        while True:
            idx = text_bytes.find(b"\xe8", pos)
            if idx == -1 or idx + 5 > len(text_bytes):
                break
            (disp,) = struct.unpack_from("<i", text_bytes, idx + 1)
            dst = (text_rva + idx + 5 + disp) & 0xFFFFFFFF
            if dst in targets:
                callers.append(text_rva + idx)
            pos = idx + 1
        return callers

    # 1. Dead shared-library REST endpoint 0xB7AF40 has 0 E8 callers and 0 .rdata vtable entries
    rest_targets = {0xB7AF40} | find_ilt_thunks(0xB7AF40)
    assert find_e8_callers(rest_targets) == []
    rdata_fo = int(rdata_sec["raw_ptr"])
    rdata_size = min(int(rdata_sec["virtual_size"]), int(rdata_sec["raw_size"]))
    assert struct.pack("<Q", img_base + 0xB7AF40) not in raw[rdata_fo : rdata_fo + rdata_size]

    # 2. VideoSession::onEntitlementSyncData (0x461C90, ILT 0x7455) has exactly 2 call sites
    sync_thunks = find_ilt_thunks(0x461C90)
    assert 0x7455 in sync_thunks
    sync_callers = find_e8_callers({0x461C90} | sync_thunks)
    assert sync_callers == [0x4574B1, 0x4777EF]

    # 3. applyCaptureParams (0x45C810) skips resolveAutoQualityEntitlementLimit (0x4595D0)
    # whenever internal frame_quality ([rax+0x2c]) != 0 (Auto)
    gate_fo = ur._rva_to_fo(secs, 0x45CBF8)
    assert gate_fo is not None
    assert raw[gate_fo : gate_fo + 6] == bytes.fromhex("83782c007515")
    call_fo = ur._rva_to_fo(secs, 0x45CC05)
    assert call_fo is not None
    assert raw[call_fo] == 0xE8
    (rel,) = struct.unpack_from("<i", raw, call_fo + 1)
    assert (0x45CC05 + 5 + rel) & 0xFFFFFFFF == 0x4595D0


def test_notes16_documentation_invariants() -> None:
    assert NOTES_16.is_file()
    text = NOTES_16.read_text(encoding="utf-8")
    for _, key, _ in EXPECTED_23_FEATURES:
        assert f"`{key}`" in text
    for required in ("ControllerUserEntitlementState", "fallback_policy=fail_open", "0x1825170", "0xaf7ab0"):
        assert required in text
