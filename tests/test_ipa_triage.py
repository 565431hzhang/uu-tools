"""Deterministic tests for scripts/triage_ipa_bundle.py and scripts/extract_macho_metadata.py."""
from __future__ import annotations

import os
from pathlib import Path
import zipfile

import pytest

import extract_macho_metadata as meta_mod
import triage_ipa_bundle as triage_mod

ROOT = Path(__file__).resolve().parents[1]
IPA_PATH = ROOT / "samples" / "UU_4.50.1_decrypted.ipa"
APP_DIR = ROOT / "scratch" / "ipa_extract" / "Payload" / "nrd-ios-client.app"


def _ensure_extracted() -> Path:
    if not IPA_PATH.is_file():
        if os.environ.get("UU_REQUIRE_SAMPLES"):
            pytest.fail(f"Missing baseline IPA: {IPA_PATH}")
        pytest.skip("Local baseline IPA not present")
    if not (APP_DIR / "nrd-ios-client").is_file():
        out_dir = ROOT / "scratch" / "ipa_extract"
        out_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(IPA_PATH, "r") as zf:
            zf.extractall(out_dir)
    return APP_DIR


def test_macho_triage_all_five_binaries_decrypted_and_typed() -> None:
    _ensure_extracted()
    report = triage_mod.triage_bundle(ROOT)
    assert report["bundle_summary"]["bundle_id"] == "com.netease.uuremote"
    assert report["bundle_summary"]["short_version"] == "4.50.1"
    assert report["bundle_summary"]["build_version"] == "213"

    # ATS explicitly allows arbitrary loads and 0.0.0.0/0 HTTP exception
    ats = report["bundle_summary"]["ats"]
    assert ats.get("NSAllowsArbitraryLoads") is True
    assert "0.0.0.0/0" in (ats.get("NSExceptionDomains") or {})

    # 5 shipped .xcconfig files present in bundle
    assert set(report["shipped_xcconfigs"].keys()) == {
        "Adhoc.xcconfig",
        "Appstore.adhoc.xcconfig",
        "Appstore.xcconfig",
        "Appstore_TF.xcconfig",
        "Debug.xcconfig",
    }

    binaries = report["binaries"]
    assert set(binaries.keys()) == set(triage_mod.BINARIES_REL)
    for rel_bin, binfo in binaries.items():
        assert binfo["cputype"] == "0x100000c", f"Expected arm64 for {rel_bin}"
        assert binfo["encryption_info_64"]["cryptid"] == 0, f"Expected decrypted cryptid=0 for {rel_bin}"

    # Main executable embedded entitlements and size
    main_bin = binaries["nrd-ios-client"]
    assert main_bin["file_size"] == 46_957_792
    ents = main_bin["codesign"]["entitlements"]
    assert ents.get("application-identifier") == "9699UND7H5.com.netease.uuremote"
    assert "applinks:uuyc-dp.webapp.163.com" in (ents.get("com.apple.developer.associated-domains") or [])

    # StreamerCore.framework is an empty __TEXT.__text==0 stub umbrella framework
    sc_bin = binaries["Frameworks/StreamerCore.framework/StreamerCore"]
    assert sc_bin["file_size"] == 35_520
    assert sc_bin["notable_sections"].get("__TEXT.__text") == 0


def test_macho_metadata_indexer_framework_and_main_counts() -> None:
    app_dir = _ensure_extracted()
    sc_meta = meta_mod.index_binary(app_dir / "Frameworks/StreamerCore.framework/StreamerCore")
    assert sc_meta["counts"]["exports"] == 0
    assert sc_meta["counts"]["objc_classes_total"] == 0

    pk_meta = meta_mod.index_binary(app_dir / "Frameworks/PurchaseKit.framework/PurchaseKit")
    assert pk_meta["counts"]["exports"] == 20
    assert pk_meta["counts"]["objc_classes_total"] == 52

    main_meta = meta_mod.index_binary(app_dir / "nrd-ios-client")
    assert main_meta["counts"]["objc_classes_total"] > 2000
    assert main_meta["counts"]["exports"] > 900
    assert main_meta["counts"]["source_paths"] > 1400


def test_streaming_core_l1_anchors_and_silent_wav() -> None:
    import struct
    import wave

    app_dir = _ensure_extracted()
    data = (app_dir / "nrd-ios-client").read_bytes()

    # Exact fileoff == vmaddr - 0x100000000 for __TEXT / __DATA_CONST anchors verified in r2
    assert data[0x23A0830 : 0x23A0830 + 16] == b"streamer/V5.1.3\x00"
    assert data[0x238F172 : 0x238F172 + 10] == b"5405.1.39\x00"
    assert data[0x239F288 : 0x239F288 + 21] == b"CONTROL_DATA_CHANNEL\x00"
    assert data[0x239F924 : 0x239F924 + 18] == b"TEXT_DATA_CHANNEL\x00"
    assert data[0x239F975 : 0x239F975 + 20] == b"BINARY_DATA_CHANNEL\x00"
    assert data[0x239F9CA : 0x239F9CA + 22] == b"STREAMER_DATA_CHANNEL\x00"
    assert data[0x239FA23 : 0x239FA23 + 18] == b"FILE_DATA_CHANNEL\x00"
    assert data[0x214DF28 : 0x214DF28 + 4] == b"MTLB"
    assert data[0x2396412 : 0x2396412 + 26] == b"-----BEGIN PUBLIC KEY-----"

    # Entry-aligned GetController (0x10141b860) prologue stp x29, x30, [sp, -0x10]!
    insn0 = struct.unpack_from("<I", data, 0x141B860)[0]
    assert insn0 == 0xA9BF7BFD

    with wave.open(str(app_dir / "backgroudSound.wav"), "rb") as wf:
        assert (wf.getnchannels(), wf.getsampwidth(), wf.getframerate(), wf.getnframes()) == (1, 1, 6000, 18000)
        assert set(wf.readframes(wf.getnframes())) == {128}
