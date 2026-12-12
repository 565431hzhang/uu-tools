"""Phase 8: iOS VIP UI client-gate sites.json, replay, and scratch-only lab patching."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import macho  # noqa: E402
import patch_ios_gates as patcher  # noqa: E402
import uu_gate_replay as replay  # noqa: E402

SITES_PATH = SCRIPTS_DIR / "sites.json"
EXTRACTED_BIN = ROOT / "scratch" / "ipa_extract" / "Payload" / "nrd-ios-client.app" / "nrd-ios-client"
BASELINE_IPA = ROOT / "samples" / "UU_4.50.1_decrypted.ipa"
METHOD_MD = ROOT / "docs" / "METHOD.md"
UPDATE_MD = ROOT / "docs" / "UPDATE-REPLAY.md"
NOTES_17 = ROOT / "notes" / "17_ios_client_gate_replay.md"


def _load_sites() -> dict:
    cfg = json.loads(SITES_PATH.read_text(encoding="utf-8-sig"))
    macho.validate_sites_config(cfg, check_disjoint_vas=True)
    return cfg


def _require_bin() -> bytes:
    if not EXTRACTED_BIN.is_file():
        if os.environ.get("UU_REQUIRE_SAMPLES"):
            pytest.fail(f"missing extracted Mach-O: {EXTRACTED_BIN}")
        pytest.skip("local extracted nrd-ios-client not present")
    return EXTRACTED_BIN.read_bytes()


def test_sites_json_contract_and_docs_exist() -> None:
    cfg = _load_sites()
    assert cfg["version"] == "4.50.1"
    assert cfg["bin_member"] == "Payload/nrd-ios-client.app/nrd-ios-client"
    assert cfg["stubs"] == []
    assert cfg["do_not_patch"] == []
    assert len(cfg["replaces"]) == 11
    names = [s["name"] for s in cfg["replaces"]]
    for required in (
        "MemberPermissionCenter.checkFeature.allow_all",
        "MemberPermissionCenter.resolveOptionStatuses.skip_lookup",
        "MemberPermissionCenter.resolveOptionStatuses.nonempty_dict",
        "MemberPermissionCenter.resolveOptionStatuses.skip_dict_find",
        "MemberPermissionCenter.resolveOptionStatuses.force_allowed",
        "FileTransferRateLimiter.unlimited",
        "MemberPermissionCenter.exportEntitlementPayload.empty_failopen",
        "PaidFeatureBadgeView.makeBadge.none",
        "MemberScreensaverEntitlement.presetStatus",
        "MemberScreensaverEntitlement.customStatusZero",
        "FileTransferViewModel.isSpeedLimited",
    ):
        assert required in names
    for site in cfg["replaces"]:
        assert site["old"] != site["new"]
        assert site["sig"]["ins_offset"] == 0
        if site.get("anchor") is not None:
            assert site["anchor"]["kind"] in ("cstring_xref", "cstring_xref_range")
    assert METHOD_MD.is_file()
    assert UPDATE_MD.is_file()
    assert NOTES_17.is_file()
    assert (ROOT / "notes" / "20_central_permission_engine_fix.md").is_file()
    assert (ROOT / "notes" / "21_strict_remaining_gates_audit.md").is_file()
    notes = NOTES_17.read_text(encoding="utf-8")
    assert "0x10001a558" in notes.lower()
    assert "MTLB" in notes
    method = METHOD_MD.read_text(encoding="utf-8")
    assert "uu_gate_replay.py" in method
    assert "patch_ios_gates.py" in method
    assert "samples/" in method


def test_validate_sites_config_rejects_abi_hazards() -> None:
    cfg = _load_sites()
    bad_stub = copy.deepcopy(cfg)
    bad_stub["stubs"] = [
        {
            "name": "hazard.trampoline",
            "va": "0x100004000",
            "old": "14000014d503201f",
            "sig": {
                "ins_offset": 0,
                "val": "00000014",
                "mask": "000000fc",
            },
        }
    ]
    with pytest.raises(SystemExit, match="unconditional 'b'"):
        macho.validate_sites_config(bad_stub, check_disjoint_vas=True)

    bad_rd = copy.deepcopy(cfg)
    bad_rd["replaces"][0]["old"] = "e80313aa"  # mov x8, x19
    bad_rd["replaces"][0]["new"] = "00008052"  # mov w0, #0
    with pytest.raises(SystemExit, match="destination register mismatch"):
        macho.validate_sites_config(bad_rd, check_disjoint_vas=True)

    bad_cbz = copy.deepcopy(cfg)
    bad_cbz["replaces"][0]["old"] = "00000034"
    bad_cbz["replaces"][0]["new"] = "1f2003d5"
    with pytest.raises(SystemExit, match="CBZ/CBNZ"):
        macho.validate_sites_config(bad_cbz, check_disjoint_vas=True)


def test_baseline_replay_exit_zero_on_extracted_bin() -> None:
    blob = _require_bin()
    cfg = _load_sites()
    status, _updated, lines = replay.inspect_binary(blob, cfg)
    report = "\n".join(lines)
    assert status == 0, report
    assert not any(ln.startswith("CHANGED") for ln in lines), report
    assert all(ln.startswith("UNCHANGED") for ln in lines if "MemberPermissionCenter." in ln and " va=" in ln)


def test_patch_blob_roundtrip_and_verify_patched(tmp_path: Path) -> None:
    blob = _require_bin()
    cfg = _load_sites()
    data = bytearray(blob)
    log = patcher.patch_blob(data, sites_cfg=cfg)
    assert len(log) == len(cfg["replaces"])
    ok, lines = replay.verify_fully_patched(bytes(data), cfg)
    assert ok, "\n".join(lines)
    out_bin = tmp_path / "nrd-ios-client.gates"
    out_bin.write_bytes(data)
    rc = replay.main(["--bin", str(out_bin), "--verify-patched"])
    assert rc == 0


def test_patch_ios_gates_refuses_samples_output(tmp_path: Path) -> None:
    blob = _require_bin()
    src = tmp_path / "nrd-ios-client"
    src.write_bytes(blob)
    samples_out = ROOT / "samples" / "UU_4.50.1_gates.ipa"
    with pytest.raises(SystemExit, match="refusing to write"):
        patcher.main(
            [
                "--no-ipa",
                "--bin",
                str(src),
                "--patched-bin",
                str(samples_out),
            ]
        )


def test_ipa_replay_matches_extracted_bin() -> None:
    if not BASELINE_IPA.is_file():
        if os.environ.get("UU_REQUIRE_SAMPLES"):
            pytest.fail(f"missing baseline IPA: {BASELINE_IPA}")
        pytest.skip("local baseline IPA not present")
    rc = replay.main(["--ipa", str(BASELINE_IPA)])
    assert rc == 0
