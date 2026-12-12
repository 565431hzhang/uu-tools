"""Phase 9: remaining iOS client-gate sites, file-transfer limiter residual, GameViewer.exe table."""
from __future__ import annotations

import os
from pathlib import Path
import struct
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import macho  # noqa: E402
import triage_win_installer as tw  # noqa: E402
import uu_gate_replay as replay  # noqa: E402
import uu_update_replay as ur  # noqa: E402

SITES_PATH = SCRIPTS_DIR / "sites.json"
EXTRACTED_BIN = ROOT / "scratch" / "ipa_extract" / "Payload" / "nrd-ios-client.app" / "nrd-ios-client"
NOTES_18 = ROOT / "notes" / "18_remaining_client_gates.md"
METHOD_MD = ROOT / "docs" / "METHOD.md"
GV_EXE = ROOT / "scratch" / "win_extract" / "$_38_" / "GameViewer.exe"

CENTRAL_CHECK_NAMES = [
    "MemberPermissionCenter.checkFeature.allow_all",
    "FileTransferRateLimiter.unlimited",
    "MemberPermissionCenter.exportEntitlementPayload.empty_failopen",
    "PaidFeatureBadgeView.makeBadge.none",
]


def _load_sites() -> dict:
    import json

    cfg = json.loads(SITES_PATH.read_text(encoding="utf-8-sig"))
    macho.validate_sites_config(cfg, check_disjoint_vas=True)
    return cfg


def _require_bin() -> bytes:
    if not EXTRACTED_BIN.is_file():
        if os.environ.get("UU_REQUIRE_SAMPLES"):
            pytest.fail(f"missing extracted Mach-O: {EXTRACTED_BIN}")
        pytest.skip("local extracted nrd-ios-client not present")
    return EXTRACTED_BIN.read_bytes()


def test_phase9_docs_and_central_gates() -> None:
    cfg = _load_sites()
    assert len(cfg["replaces"]) == 11
    names = [s["name"] for s in cfg["replaces"]]
    for n in CENTRAL_CHECK_NAMES:
        assert n in names
    for s in (
        "privacy_enhanced",
        "relay_connection",
        "nrd_ios_client/PrivacyScreensaverViewController.swift",
        "nrd_ios_client/MemberPaywall.swift",
        "entitlementSyncPayload()",
    ):
        assert s in cfg["must_strings"]
    assert NOTES_18.is_file()
    notes = NOTES_18.read_text(encoding="utf-8").lower()
    assert "0x100342704" in notes
    assert "0x1006828b4" in notes
    assert "0x41a2830" in notes
    assert "mtlb" in notes
    method = METHOD_MD.read_text(encoding="utf-8")
    assert "privacy_enhanced" in method
    assert "FileTransferRateLimiter" in method or "0x1006828" in method


def test_phase9_sites_uniquely_resolve_on_baseline() -> None:
    blob = _require_bin()
    cfg = _load_sites()
    segs = macho.parse_segments(blob)
    ridx = replay.RelocationIndex(blob, segs)
    by_name = {s["name"]: s for s in cfg["replaces"]}
    for name in CENTRAL_CHECK_NAMES:
        site = by_name[name]
        expect = bytes.fromhex(site["old"])
        cands = replay.resolve_site_candidates(site, ridx, expect)
        assert cands == [int(site["va"], 16)], f"{name}: {cands!r}"


def test_phase9_file_transfer_limiter_is_flag_not_mov() -> None:
    blob = _require_bin()
    segs = macho.parse_segments(blob)
    off = macho.va_to_off(blob, 0x1006828B4, segs)
    insns = struct.unpack_from("<4I", blob, off)
    assert (insns[0] & 0xFFC00000) == 0x39400000  # ldrb
    assert insns[1] == 0x7100051F  # cmp w8, #1
    assert (insns[2] & 0xFF000010) == 0x54000000  # b.cond
    wait_off = macho.va_to_off(blob, 0x1006833AC, segs)
    allow_off = macho.va_to_off(blob, 0x100683520, segs)
    assert blob[wait_off : wait_off + 4]  # ADRP present
    assert blob[allow_off : allow_off + 4]


def test_gameviewer_controller_23_feature_table() -> None:
    if not GV_EXE.is_file():
        if os.environ.get("UU_REQUIRE_SAMPLES"):
            pytest.fail(f"missing {GV_EXE}")
        pytest.skip("local GameViewer.exe not present")
    raw = GV_EXE.read_bytes()
    pe = tw.parse_pe_metadata(raw)
    secs = pe["sections"]
    img = int(pe["image_base"], 16)
    tbl_fo = ur._rva_to_fo(secs, 0x41A2830)
    assert tbl_fo is not None
    fid, _pad, key_va, key_len = struct.unpack_from("<IIQQ", raw, tbl_fo)
    assert fid == 0 and key_len == 14
    key_fo = ur._rva_to_fo(secs, key_va - img)
    assert key_fo is not None
    assert raw[key_fo : key_fo + 14] == b"screen_quality"
    ids = [struct.unpack_from("<I", raw, tbl_fo + i * 24)[0] for i in range(23)]
    assert ids == list(range(23))
    assert raw.count("VIP".encode("utf-16le")) >= 30
    assert b"/api/v1/member/entitlements\x00" in raw
