"""Phase 12: Windows PC PE64 controller & host entitlement gates replay, lab patching, and Frida hooks."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import shutil
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import patch_win_gates as win_patch  # noqa: E402
import uu_win_gate_replay as win_replay  # noqa: E402

WIN_SITES_PATH = SCRIPTS_DIR / "win_sites.json"
NOTES_22 = ROOT / "notes" / "22_windows_pc_controller_and_host_gates.md"
WIN_EXTRACT_DIR = ROOT / "scratch" / "win_extract" / "$_38_"
WIN_TEST_DIR = ROOT / "scratch" / "win_test"


def _require_win_extract() -> Path:
    if not (WIN_EXTRACT_DIR / "GameViewer.exe").is_file() or not (WIN_EXTRACT_DIR / "GameViewerServer.exe").is_file():
        if os.environ.get("UU_REQUIRE_SAMPLES"):
            pytest.fail(f"missing extracted Windows PEs under {WIN_EXTRACT_DIR}")
        pytest.skip("local extracted Windows PEs not present")
    return WIN_EXTRACT_DIR


def test_win_sites_schema_and_docs_exist() -> None:
    cfg = json.loads(WIN_SITES_PATH.read_text(encoding="utf-8"))
    win_replay.validate_win_sites_config(cfg)
    assert cfg["version"] == "4.50.0"
    assert cfg["arch"] == "x86_64"
    assert set(cfg["targets"].keys()) == {"GameViewer.exe", "GameViewerServer.exe"}
    assert len(cfg["targets"]["GameViewer.exe"]["replaces"]) == 3
    assert len(cfg["targets"]["GameViewerServer.exe"]["replaces"]) == 2
    assert NOTES_22.is_file()
    doc = NOTES_22.read_text(encoding="utf-8")
    for token in ("0x106c251", "0x16dd063", "0x106ca37", "0xaf7af3", "0x440d92", "WinVerifyTrust"):
        assert token in doc


def test_win_sites_uniquely_resolve_on_extracted_pes() -> None:
    wdir = _require_win_extract()
    cfg = json.loads(WIN_SITES_PATH.read_text(encoding="utf-8"))
    for exe_name, tcfg in cfg["targets"].items():
        blob = (wdir / exe_name).read_bytes()
        _ibase, secs = win_replay.parse_pe64(blob)
        for site in tcfg["replaces"]:
            cands = win_replay.resolve_pe_site_candidates(blob, secs, site)
            assert cands == [int(site["rva"], 16)], f"{exe_name}/{site['name']}: {cands!r}"

    status, _upd, lines = win_replay.inspect_all_targets(wdir, cfg)
    assert status == 0, "\n".join(lines)


def test_win_patch_refuses_samples_and_external_dirs() -> None:
    with pytest.raises(ValueError, match="samples"):
        win_patch.ensure_safe_lab_dir(ROOT / "samples" / "out")
    with pytest.raises(ValueError, match="scratch"):
        win_patch.ensure_safe_lab_dir(ROOT / "scripts" / "out")


def test_win_lab_patch_roundtrip_and_frida_hooks(tmp_path: Path) -> None:
    wdir = _require_win_extract()
    cfg = json.loads(WIN_SITES_PATH.read_text(encoding="utf-8"))

    # Copy to isolated temp scratch dir inside workspace scratch only for test? Wait: tmp_path is outside scratch,
    # so test patch_pe_target + verify_patched directly in-memory/tmp_path, and verify built scratch/win_test/ too!
    patched_dir = tmp_path / "win_patched"
    patched_dir.mkdir(parents=True, exist_ok=True)
    for exe_name, tcfg in cfg["targets"].items():
        src = wdir / exe_name
        patched_bytes, log = win_patch.patch_pe_target(src.read_bytes(), exe_name, tcfg)
        assert len(patched_bytes) == src.stat().st_size
        assert len(log) == len(tcfg["replaces"])
        (patched_dir / exe_name).write_bytes(patched_bytes)

    status, _upd, lines = win_replay.inspect_all_targets(patched_dir, cfg, verify_patched=True)
    assert status == 0, "\n".join(lines)

    js_text = win_replay.render_frida_win_hooks_js(cfg)
    for token in (
        "GameViewer.exe",
        "GameViewerServer.exe",
        "0x106c251",
        "0x16dd063",
        "0xaf7af3",
        "Memory.patchCode",
        "resolveLoadedModule",
    ):
        assert token in js_text

    bad_hex = copy.deepcopy(cfg)
    bad_hex["targets"]["GameViewer.exe"]["replaces"][0]["rva"] = "106c251"
    with pytest.raises(ValueError, match="0x"):
        win_replay.validate_win_sites_config(bad_hex)

    bad_dup = copy.deepcopy(cfg)
    bad_dup["targets"]["GameViewerServer.exe"]["replaces"][0]["name"] = (
        bad_dup["targets"]["GameViewer.exe"]["replaces"][0]["name"]
    )
    with pytest.raises(ValueError, match="duplicate site name"):
        win_replay.validate_win_sites_config(bad_dup)

    if WIN_TEST_DIR.is_dir():
        st2, _u2, ln2 = win_replay.inspect_all_targets(WIN_TEST_DIR, cfg, verify_patched=True)
        assert st2 == 0, "\n".join(ln2)
        assert (WIN_TEST_DIR / "frida_win_gates.js").is_file()

    # Keep tmp clean on Windows
    shutil.rmtree(patched_dir, ignore_errors=True)


def test_resolve_win_dir_layout_variants(tmp_path: Path) -> None:
    targets = ("GameViewer.exe", "GameViewerServer.exe")

    flat_dir = tmp_path / "flat"
    flat_dir.mkdir()
    (flat_dir / "GameViewer.exe").write_bytes(b"MZ")
    assert win_replay.resolve_win_dir(flat_dir, targets) == flat_dir

    nsis_dir = tmp_path / "nsis"
    (nsis_dir / "$_38_").mkdir(parents=True)
    (nsis_dir / "$_38_" / "GameViewer.exe").write_bytes(b"MZ")
    assert win_replay.resolve_win_dir(nsis_dir, targets) == nsis_dir / "$_38_"

    bin_dir = tmp_path / "installed"
    (bin_dir / "bin").mkdir(parents=True)
    (bin_dir / "bin" / "GameViewerServer.exe").write_bytes(b"MZ")
    assert win_replay.resolve_win_dir(bin_dir, targets) == bin_dir / "bin"

    empty_dir = tmp_path / "missing"
    empty_dir.mkdir()
    assert win_replay.resolve_win_dir(empty_dir, targets) == empty_dir

    if WIN_EXTRACT_DIR.is_dir() and (WIN_EXTRACT_DIR / "GameViewer.exe").is_file():
        cfg = json.loads(WIN_SITES_PATH.read_text(encoding="utf-8"))
        status, _upd, lines = win_replay.inspect_all_targets(ROOT / "scratch" / "win_extract", cfg)
        assert status == 0, "\n".join(lines)
