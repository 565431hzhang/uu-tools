"""Phase 10: remaining 23-feature client gates added to sites.json."""
from __future__ import annotations

import os
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import macho  # noqa: E402
import uu_gate_replay as replay  # noqa: E402

SITES_PATH = SCRIPTS_DIR / "sites.json"
EXTRACTED_BIN = ROOT / "scratch" / "ipa_extract" / "Payload" / "nrd-ios-client.app" / "nrd-ios-client"
NOTES_19 = ROOT / "notes" / "19_unresolved_feature_gates.md"
METHOD_MD = ROOT / "docs" / "METHOD.md"

OPTION_GATE_NAMES = [
    "MemberPermissionCenter.resolveOptionStatuses.skip_lookup",
    "MemberPermissionCenter.resolveOptionStatuses.nonempty_dict",
    "MemberPermissionCenter.resolveOptionStatuses.skip_dict_find",
    "MemberPermissionCenter.resolveOptionStatuses.force_allowed",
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


def test_phase10_docs_and_option_sites() -> None:
    cfg = _load_sites()
    assert len(cfg["replaces"]) == 11
    names = [s["name"] for s in cfg["replaces"]]
    for n in OPTION_GATE_NAMES:
        assert n in names
    for s in (
        "checkSuperScreenMemberPermission()",
        "downgradeSelectedPlanIfNeeded(platform:)",
        "sendGamepadUpdateControl(model:)",
        "https://adl.netease.com/d/g/uuremote/c/key_mouse_guide",
    ):
        assert s in cfg["must_strings"]
    assert NOTES_19.is_file()
    notes = NOTES_19.read_text(encoding="utf-8").lower()
    assert "0x100017420" in notes
    assert "0x1000f820c" in notes
    assert "0x1003496fc" in notes
    assert "0x1006828b4" in notes
    method = METHOD_MD.read_text(encoding="utf-8")
    assert "super_screen" in method or "超级屏" in method
    assert "11 处" in method


def test_phase10_sites_uniquely_resolve_on_baseline() -> None:
    blob = _require_bin()
    cfg = _load_sites()
    segs = macho.parse_segments(blob)
    ridx = replay.RelocationIndex(blob, segs)
    by_name = {s["name"]: s for s in cfg["replaces"]}
    for name in OPTION_GATE_NAMES:
        site = by_name[name]
        expect = bytes.fromhex(site["old"])
        cands = replay.resolve_site_candidates(site, ridx, expect)
        assert cands == [int(site["va"], 16)], f"{name}: {cands!r}"


def test_phase10_full_replay_unchanged() -> None:
    blob = _require_bin()
    cfg = _load_sites()
    status, _updated, lines = replay.inspect_binary(blob, cfg)
    report = "\n".join(lines)
    assert status == 0, report
    assert not any(ln.startswith("CHANGED") for ln in lines), report
