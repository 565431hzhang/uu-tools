"""Phase 11 (post-v2 audit): direct-repository screensaver & FileTransfer speed-limit banner gates."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import macho  # noqa: E402
import uu_gate_replay as replay  # noqa: E402

SITES_PATH = SCRIPTS_DIR / "sites.json"
NOTES_21 = ROOT / "notes" / "21_strict_remaining_gates_audit.md"
EXTRACTED_BIN = ROOT / "scratch" / "ipa_extract" / "Payload" / "nrd-ios-client.app" / "nrd-ios-client"
SIDELOAD_IPA = ROOT / "scratch" / "ios_test" / "UU_4.50.1_gates_sideload.ipa"

NEW_BYPASS_SITES = (
    "MemberScreensaverEntitlement.presetStatus",
    "MemberScreensaverEntitlement.customStatusZero",
    "FileTransferViewModel.isSpeedLimited",
)


def _require_bin() -> bytes:
    if not EXTRACTED_BIN.is_file():
        if os.environ.get("UU_REQUIRE_SAMPLES"):
            pytest.fail(f"missing extracted Mach-O: {EXTRACTED_BIN}")
        pytest.skip("local extracted nrd-ios-client not present")
    return EXTRACTED_BIN.read_bytes()


def test_phase11_docs_and_bypass_sites_present() -> None:
    cfg = json.loads(SITES_PATH.read_text(encoding="utf-8"))
    macho.validate_sites_config(cfg)
    assert len(cfg["replaces"]) == 11
    names = {s["name"] for s in cfg["replaces"]}
    for name in NEW_BYPASS_SITES:
        assert name in names
    assert NOTES_21.is_file()
    doc = NOTES_21.read_text(encoding="utf-8").lower()
    for token in (
        "0x100025bc4",
        "0x1000261a4",
        "0x100231cf8",
        "0x1000296e4",
        "0x100404760",
        "mtlb",
    ):
        assert token in doc


def test_phase11_bypass_sites_uniquely_resolve_on_baseline() -> None:
    blob = _require_bin()
    cfg = json.loads(SITES_PATH.read_text(encoding="utf-8"))
    segs = macho.parse_segments(blob)
    ridx = replay.RelocationIndex(blob, segs)
    by_name = {s["name"]: s for s in cfg["replaces"]}
    for name in NEW_BYPASS_SITES:
        site = by_name[name]
        expect = bytes.fromhex(site["old"])
        cands = replay.resolve_site_candidates(site, ridx, expect)
        assert cands == [int(site["va"], 16)], f"{name}: {cands!r}"


def test_phase11_patched_sideload_ipa_verified() -> None:
    if not SIDELOAD_IPA.is_file():
        if os.environ.get("UU_REQUIRE_SAMPLES"):
            pytest.fail(f"missing patched sideload IPA: {SIDELOAD_IPA}")
        pytest.skip("local patched sideload IPA not present")
    blob, detected_ver = macho.extract_bin_from_ipa(SIDELOAD_IPA, "Payload/nrd-ios-client.app/nrd-ios-client")
    cfg = json.loads(SITES_PATH.read_text(encoding="utf-8"))
    ok_patched, lines = replay.verify_fully_patched(blob, cfg, detected_version=detected_ver)
    report = "\n".join(lines)
    assert ok_patched, report
    for name in NEW_BYPASS_SITES:
        assert any(ln.startswith("ALREADY_PATCHED") and name in ln for ln in lines), report
