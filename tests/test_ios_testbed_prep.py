"""Unit and baseline integration tests for scripts/prepare_ios_test_ipa.py."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
import gzip
import os
from pathlib import Path
import plistlib
import struct
import sys
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID
import lief
import pytest

import prepare_ios_test_ipa as prep

ROOT = Path(__file__).resolve().parents[1]
BASELINE_IPA = ROOT / "samples" / "UU_4.50.1_decrypted.ipa"
EXTRACTED_MAIN_BIN = ROOT / "scratch" / "ipa_extract" / "Payload" / "nrd-ios-client.app" / "nrd-ios-client"


def _build_synthetic_arm64_macho(
    *,
    filetype: int = prep.MH_EXECUTE,
    cryptid: int = 0,
    cpu_type: int = prep.CPU_TYPE_ARM64,
    first_sect_off: int = 0x1000,
) -> bytes:
    """Construct a minimal valid 64-bit Mach-O with one __TEXT.__text section and LC_ENCRYPTION_INFO_64."""
    seg_cmd_size = 72 + 80
    enc_cmd_size = 24
    sizeofcmds = seg_cmd_size + enc_cmd_size
    total_size = first_sect_off + 64
    buf = bytearray(total_size)

    # mach_header_64
    struct.pack_into(
        "<IIIIIIII",
        buf,
        0,
        prep.MH_MAGIC_64,
        cpu_type,
        0,
        filetype,
        2,
        sizeofcmds,
        0x00200085,
        0,
    )
    # LC_SEGMENT_64 (__TEXT + __text at first_sect_off)
    seg_off = 32
    struct.pack_into(
        "<II16sQQQQiiii",
        buf,
        seg_off,
        prep.LC_SEGMENT_64,
        seg_cmd_size,
        b"__TEXT\x00",
        0x100000000,
        total_size,
        0,
        total_size,
        5,
        5,
        1,
        0,
    )
    struct.pack_into(
        "<16s16sQQIIIIIIII",
        buf,
        seg_off + 72,
        b"__text\x00",
        b"__TEXT\x00",
        0x100000000 + first_sect_off,
        64,
        first_sect_off,
        2,
        0,
        0,
        0x80000400,
        0,
        0,
        0,
    )
    # LC_ENCRYPTION_INFO_64
    enc_off = seg_off + seg_cmd_size
    struct.pack_into(
        "<IIIIII",
        buf,
        enc_off,
        prep.LC_ENCRYPTION_INFO_64,
        enc_cmd_size,
        first_sect_off,
        64,
        cryptid,
        0,
    )
    # Deterministic ARM64 `ret` (d65f03c0) instructions in __text
    buf[first_sect_off : first_sect_off + 16] = b"\xc0\x03\x5f\xd6" * 4
    return bytes(buf)


def _wrap_universal_fat(arm64_slice: bytes) -> bytes:
    """Wrap an arm64 slice + synthetic x86_64 slice inside a big-endian Universal FAT header."""
    x86_slice = _build_synthetic_arm64_macho(filetype=prep.MH_DYLIB, cpu_type=0x01000007, first_sect_off=0x400)
    off0 = 0x1000
    off1 = ((off0 + len(arm64_slice) + 0xFFF) // 0x1000) * 0x1000
    out = bytearray(off1 + len(x86_slice))
    struct.pack_into(">II", out, 0, prep.FAT_MAGIC, 2)
    struct.pack_into(">IIIII", out, 8, prep.CPU_TYPE_ARM64, 0, off0, len(arm64_slice), 12)
    struct.pack_into(">IIIII", out, 28, 0x01000007, 3, off1, len(x86_slice), 12)
    out[off0 : off0 + len(arm64_slice)] = arm64_slice
    out[off1 : off1 + len(x86_slice)] = x86_slice
    return bytes(out)


def _make_ephemeral_cert_and_p12(
    *,
    cn: str = "Apple Development: Test Lab",
    team_id: str = "LABTEAM123",
    password: str = "unit-test-pass",
    days_valid: int = 30,
) -> tuple[bytes, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    if days_valid >= 0:
        not_before = now - timedelta(days=1)
        not_after = now + timedelta(days=days_valid)
    else:
        not_before = now + timedelta(days=days_valid - 10)
        not_after = now + timedelta(days=days_valid)

    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, team_id),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .sign(key, hashes.SHA256())
    )
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    enc = (
        serialization.BestAvailableEncryption(password.encode("utf-8"))
        if password
        else serialization.NoEncryption()
    )
    p12_bytes = pkcs12.serialize_key_and_certificates(b"lab-cert", key, cert, None, enc)
    return cert_der, p12_bytes


def _make_synthetic_mobileprovision(
    *,
    cert_der: bytes,
    app_identifier: str = "LABTEAM123.com.lab.uuremote",
    udids: list[str] | None = None,
    provisions_all: bool = False,
    days_valid: int = 30,
) -> bytes:
    now = datetime.now(UTC)
    team_id = app_identifier.split(".", 1)[0]
    plist_dict = {
        "Name": "UU Lab Test Profile",
        "UUID": "11111111-2222-3333-4444-555555555555",
        "AppIDName": "UU Lab App",
        "TeamIdentifier": [team_id],
        "TeamName": "UU Test Lab",
        "CreationDate": now - timedelta(days=1),
        "ExpirationDate": now + timedelta(days=days_valid),
        "DeveloperCertificates": [cert_der],
        "Entitlements": {
            "application-identifier": app_identifier,
            "com.apple.developer.team-identifier": team_id,
            "get-task-allow": True,
        },
        "ProvisionsAllDevices": provisions_all,
    }
    if udids is not None:
        plist_dict["ProvisionedDevices"] = udids
    xml_body = plistlib.dumps(plist_dict, fmt=plistlib.FMT_XML)
    # Wrap inside synthetic CMS/DER header+trailer bytes like real .mobileprovision files
    return b"\x30\x82\x04\x00\x06\x09*\x86H\x86\xf7\r\x01\x07\x02" + xml_body + b"\x00\x00"


def test_stop_gates_protect_samples_and_reject_encrypted_macho(tmp_path: Path) -> None:
    fake_src = tmp_path / "src.ipa"
    fake_src.write_bytes(b"PK\x03\x04")

    with pytest.raises(ValueError, match="overwrite source IPA"):
        prep._assert_safe_output_path(fake_src, fake_src)

    with pytest.raises(ValueError, match="read-only samples/"):
        prep._assert_safe_output_path(fake_src, ROOT / "samples" / "patched.ipa")

    enc_macho = _build_synthetic_arm64_macho(cryptid=1)
    with pytest.raises(ValueError, match="cryptid=1"):
        prep.verify_macho_arm64_decrypted(enc_macho, "encrypted_sample")

    x86_only = _build_synthetic_arm64_macho(cpu_type=0x01000007)
    with pytest.raises(ValueError, match="no arm64 Mach-O slice"):
        prep.verify_macho_arm64_decrypted(x86_only, "x86_sample")


def test_surgical_dylib_injection_preserves_sections_and_parses_in_lief() -> None:
    orig = _build_synthetic_arm64_macho(filetype=prep.MH_EXECUTE, first_sect_off=0x1000)
    patched, injected = prep.inject_load_dylib_inplace(orig, prep.GADGET_INSTALL_NAME)
    assert injected is True
    assert len(patched) == len(orig)
    # __text bytes at 0x1000..end must remain bit-for-bit identical
    assert patched[0x1000:] == orig[0x1000:]

    # Second pass is idempotent
    patched_again, injected_again = prep.inject_load_dylib_inplace(patched, prep.GADGET_INSTALL_NAME)
    assert injected_again is False
    assert patched_again == patched

    # Cross-check with LIEF Mach-O parser
    parsed = lief.MachO.parse(list(patched))
    assert parsed is not None
    libs = [lib.name for lib in parsed.at(0).libraries]
    assert prep.GADGET_INSTALL_NAME in libs


def test_mobileprovision_and_p12_preflight_validation() -> None:
    cert_der, p12_bytes = _make_ephemeral_cert_and_p12(password="s3cr3t!")
    other_der, other_p12 = _make_ephemeral_cert_and_p12(password="s3cr3t!")

    prof_explicit = _make_synthetic_mobileprovision(
        cert_der=cert_der,
        app_identifier="LABTEAM123.com.lab.customuu",
        udids=["00008110-0011223344556677"],
    )
    info = prep.inspect_mobileprovision(
        prof_explicit,
        check_udid="00008110-0011223344556677",
    )
    assert info["is_expired"] is False
    assert info["recommended_bundle_id"] == "com.lab.customuu"
    assert info["bundle_id_resolution"] == "aligned_to_explicit_profile_app_id"
    assert info["checked_udid_included"] is True
    assert info["get_task_allow"] is True

    p12_ok = prep.verify_p12(p12_bytes, "s3cr3t!", profile_info=info)
    assert p12_ok["matches_mobileprovision"] is True
    assert p12_ok["is_expired"] is False

    # Mismatched .p12 must report matches_mobileprovision == False
    p12_mismatch = prep.verify_p12(other_p12, "s3cr3t!", profile_info=info)
    assert p12_mismatch["matches_mobileprovision"] is False
    assert other_der != cert_der

    # Wildcard profile keeps com.netease.uuremote
    prof_wild = _make_synthetic_mobileprovision(cert_der=cert_der, app_identifier="LABTEAM123.*")
    wild_info = prep.inspect_mobileprovision(prof_wild)
    assert wild_info["recommended_bundle_id"] == "com.netease.uuremote"

    # Wrong password raises ValueError
    with pytest.raises(ValueError, match="Failed to unlock .p12"):
        prep.verify_p12(p12_bytes, "wrong-pass", profile_info=info)


def test_end_to_end_prepare_with_gzipped_fat_gadget_and_mock_zsign(tmp_path: Path) -> None:
    src_ipa = tmp_path / "source_decrypted.ipa"
    main_bin = _build_synthetic_arm64_macho(filetype=prep.MH_EXECUTE, first_sect_off=0x1000)
    fw_bin = _build_synthetic_arm64_macho(filetype=prep.MH_DYLIB, first_sect_off=0x1000)
    empty_sc = _build_synthetic_arm64_macho(filetype=prep.MH_DYLIB, first_sect_off=0x1000)
    info_plist = {
        "CFBundleExecutable": "nrd-ios-client",
        "CFBundleIdentifier": "com.netease.uuremote",
        "CFBundleShortVersionString": "4.50.1",
    }
    with zipfile.ZipFile(src_ipa, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Payload/nrd-ios-client.app/Info.plist", plistlib.dumps(info_plist, fmt=plistlib.FMT_XML))
        zf.writestr("Payload/nrd-ios-client.app/nrd-ios-client", main_bin)
        zf.writestr("Payload/nrd-ios-client.app/SC_Info/nrd-ios-client.sinf", b"fairplay-leftover")
        zf.writestr("Payload/nrd-ios-client.app/Frameworks/NGPush.framework/NGPush", fw_bin)
        zf.writestr("Payload/nrd-ios-client.app/Frameworks/NGPush.framework/SC_Info/NGPush.sinf", b"nested-sinf")
        zf.writestr("Payload/nrd-ios-client.app/Frameworks/StreamerCore.framework/StreamerCore", empty_sc)
        zf.writestr("iTunesMetadata.plist", b"<plist/>")
        zf.writestr("META-INF/com.apple.ZipMetadata.plist", b"<plist/>")

    # Gzipped Universal FAT FridaGadget.dylib.gz
    fat_gadget = _wrap_universal_fat(_build_synthetic_arm64_macho(filetype=prep.MH_DYLIB, first_sect_off=0x1000))
    gadget_gz = tmp_path / "frida-gadget-17.25.2-ios-universal.dylib.gz"
    gadget_gz.write_bytes(gzip.compress(fat_gadget))

    cert_der, p12_bytes = _make_ephemeral_cert_and_p12(password="labpass")
    prof_bytes = _make_synthetic_mobileprovision(
        cert_der=cert_der,
        app_identifier="LABTEAM123.com.lab.uuremote",
        provisions_all=True,
    )
    p12_file = tmp_path / "cert.p12"
    prof_file = tmp_path / "dev.mobileprovision"
    p12_file.write_bytes(p12_bytes)
    prof_file.write_bytes(prof_bytes)

    # Create a deterministic mock zsign wrapper script (.cmd on Windows, .sh on POSIX)
    mock_py = tmp_path / "mock_zsign.py"
    mock_py.write_text(
        "import shutil, sys, zipfile\n"
        "args = sys.argv[1:]\n"
        "out_idx = args.index('-o')\n"
        "prof_idx = args.index('-m')\n"
        "out_ipa = args[out_idx + 1]\n"
        "prof = args[prof_idx + 1]\n"
        "src_ipa = args[-1]\n"
        "shutil.copyfile(src_ipa, out_ipa)\n"
        "with zipfile.ZipFile(out_ipa, 'a') as z:\n"
        "    z.write(prof, 'Payload/nrd-ios-client.app/embedded.mobileprovision')\n"
        "    z.writestr('Payload/nrd-ios-client.app/_CodeSignature/CodeResources', b'<plist/>')\n",
        encoding="utf-8",
    )
    if os.name == "nt":
        zsign_shim = tmp_path / "mock_zsign.cmd"
        zsign_shim.write_text(f'@"{sys.executable}" -B "{mock_py}" %*\r\n', encoding="utf-8")
    else:
        zsign_shim = tmp_path / "mock_zsign.sh"
        zsign_shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" -B "{mock_py}" "$@"\n', encoding="utf-8")
        zsign_shim.chmod(0o755)

    prep_out = tmp_path / "prepared.ipa"
    signed_out = tmp_path / "signed.ipa"
    summary = prep.prepare_test_ipa(
        ipa_path=src_ipa,
        out_path=prep_out,
        mobileprovision_path=prof_file,
        p12_path=p12_file,
        p12_password="labpass",
        drop_empty_streamercore=True,
        gadget_dylib_path=gadget_gz,
        sign_with_zsign=True,
        zsign_bin=str(zsign_shim),
        signed_out_path=signed_out,
    )

    assert summary["effective_bundle_id"] == "com.lab.uuremote"
    assert summary["stripped_sc_info_entries"] == 2
    assert summary["stripped_store_metadata_entries"] == 2
    assert summary["stripped_streamercore_entries"] == 1
    assert summary["gadget_injected"] is True
    assert summary["zsign"] is not None
    assert signed_out.is_file()

    with zipfile.ZipFile(prep_out, "r") as zprep:
        names = set(zprep.namelist())
        assert "Payload/nrd-ios-client.app/SC_Info/nrd-ios-client.sinf" not in names
        assert "Payload/nrd-ios-client.app/Frameworks/NGPush.framework/SC_Info/NGPush.sinf" not in names
        assert "iTunesMetadata.plist" not in names
        assert "META-INF/com.apple.ZipMetadata.plist" not in names
        assert "Payload/nrd-ios-client.app/Frameworks/StreamerCore.framework/StreamerCore" not in names
        assert "Payload/nrd-ios-client.app/Frameworks/FridaGadget.dylib" in names
        assert "Payload/nrd-ios-client.app/Frameworks/FridaGadget.config" in names
        out_plist = plistlib.loads(zprep.read("Payload/nrd-ios-client.app/Info.plist"))
        assert out_plist["CFBundleIdentifier"] == "com.lab.uuremote"
        assert out_plist["UIFileSharingEnabled"] is True
        exec_patched = zprep.read("Payload/nrd-ios-client.app/nrd-ios-client")
        rep = prep.verify_macho_arm64_decrypted(exec_patched, "patched_main")
        assert prep.GADGET_INSTALL_NAME in rep["arm64_slices"][0]["dylibs"]


def test_real_baseline_main_macho_passes_stop_gate_and_spare_pad_audit() -> None:
    if not EXTRACTED_MAIN_BIN.is_file() and not BASELINE_IPA.is_file():
        pytest.skip("Local gitignored baseline IPA not present")
    if EXTRACTED_MAIN_BIN.is_file():
        raw = EXTRACTED_MAIN_BIN.read_bytes()
    else:
        with zipfile.ZipFile(BASELINE_IPA, "r") as zf:
            raw = zf.read("Payload/nrd-ios-client.app/nrd-ios-client")

    rep = prep.verify_macho_arm64_decrypted(raw, "nrd-ios-client", expected_filetype=prep.MH_EXECUTE)
    sl = rep["arm64_slices"][0]
    assert sl["cryptid"] == 0
    assert sl["spare_header_pad"] >= 4096
