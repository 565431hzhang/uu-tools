#!/usr/bin/env python3
"""Deterministic iOS testbed IPA preparer, FridaGadget injector, and .p12/.mobileprovision signer.

Features:
  1. `inspect-sign`: Offline audit of `.mobileprovision` (CMS-embedded plist) and `.p12` (PKCS#12):
     - Extracts Team ID, ExpirationDate, Entitlements (`application-identifier`, `get-task-allow`),
       ProvisionedDevices UDIDs, and `DeveloperCertificates` SHA-256 fingerprints.
     - Cryptographically verifies `.p12` password, certificate expiration, and exact DER SHA-256
       match against `.mobileprovision` `DeveloperCertificates` without leaking key material.
     - Automatically resolves the required `CFBundleIdentifier` (preserving `com.netease.uuremote`
       on wildcard profiles or switching to the profile's explicit App ID to prevent `0xe8008016`).
  2. `prepare`: Non-destructive lab IPA repackaging into `scratch/` (refuses writes to `samples/`):
     - Stop Gate: verifies every app/framework Mach-O contains an `arm64` slice with `cryptid == 0`.
     - Strips App Store FairPlay leftover `SC_Info/` (prevents iOS 16-18 `0xe800801c` install error).
     - Enables `UIFileSharingEnabled` & `LSSupportsOpeningDocumentsInPlace` in `Info.plist` so
       `pymobiledevice3 apps pull` can retrieve `.xlog` and `MMKV` artifacts on non-jailbroken iOS.
     - Optional surgical `LC_LOAD_DYLIB` (`@executable_path/Frameworks/FridaGadget.dylib`) injection
       into spare Mach-O header zero-padding (preserving `__swift5_*` relative pointers and
       `LC_DYLD_CHAINED_FIXUPS` offsets), supporting raw `.dylib` or `.dylib.gz` inputs plus
       non-blocking `FridaGadget.config` (`on_load: "resume"`).
     - Optional `--sign` step invoking `zsign` after pre-flight `.p12` + `.mobileprovision` checks.
"""
from __future__ import annotations

import argparse
from datetime import UTC, datetime
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Any
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
SAMPLES_DIR = (ROOT / "samples").resolve()
DEFAULT_IPA = SAMPLES_DIR / "UU_4.50.1_decrypted.ipa"
DEFAULT_OBSERVER_JS = ROOT / "scripts" / "frida_uu_observer.js"

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA
CPU_TYPE_ARM64 = 0x0100000C
MH_EXECUTE = 0x2
MH_DYLIB = 0x6

LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_LAZY_LOAD_DYLIB = 0x20
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
DYLIB_CMDS = frozenset({LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB})

GADGET_INSTALL_NAME = "@executable_path/Frameworks/FridaGadget.dylib"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _iter_macho_slices(data: bytes) -> list[tuple[int, int, int]]:
    """Return `(offset, size, cpu_type)` slices for thin 64-bit or Universal FAT Mach-O data."""
    if len(data) < 32:
        raise ValueError(f"Buffer too small to be a Mach-O binary ({len(data)} bytes)")
    magic_le = struct.unpack_from("<I", data, 0)[0]
    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_le == MH_MAGIC_64:
        cpu_type = struct.unpack_from("<I", data, 4)[0]
        return [(0, len(data), cpu_type)]
    if magic_be in (FAT_MAGIC, FAT_MAGIC_64) or magic_le in (FAT_CIGAM, FAT_CIGAM_64):
        is_64 = magic_be == FAT_MAGIC_64 or magic_le == FAT_CIGAM_64
        endian = ">" if magic_be in (FAT_MAGIC, FAT_MAGIC_64) else "<"
        nfat = struct.unpack_from(f"{endian}I", data, 4)[0]
        if nfat == 0 or nfat > 32:
            raise ValueError(f"Invalid FAT Mach-O slice count: {nfat}")
        slices: list[tuple[int, int, int]] = []
        pos = 8
        entry_size = 32 if is_64 else 20
        for _ in range(nfat):
            if pos + entry_size > len(data):
                raise ValueError("Truncated FAT Mach-O header")
            if is_64:
                cpu_type, _sub, off, size, _align, _res = struct.unpack_from(f"{endian}IIQQII", data, pos)
            else:
                cpu_type, _sub, off, size, _align = struct.unpack_from(f"{endian}IIIII", data, pos)
            if off + size > len(data):
                raise ValueError(f"FAT slice out of bounds (off={off}, size={size}, total={len(data)})")
            slices.append((int(off), int(size), int(cpu_type)))
            pos += entry_size
        return slices
    raise ValueError(f"Unsupported Mach-O magic: 0x{magic_le:08x}")


def verify_macho_arm64_decrypted(
    data: bytes,
    label: str,
    *,
    expected_filetype: int | None = None,
) -> dict[str, Any]:
    """Enforce Stop Gate: Mach-O must contain an `arm64` slice with `cryptid == 0`."""
    slices = _iter_macho_slices(data)
    arm64_slices = [s for s in slices if s[2] == CPU_TYPE_ARM64]
    if not arm64_slices:
        cpus = [f"0x{s[2]:08x}" for s in slices]
        raise ValueError(f"Stop Gate ({label}): no arm64 Mach-O slice found (slices={cpus})")

    slice_reports: list[dict[str, Any]] = []
    for sl_off, sl_size, _cpu in arm64_slices:
        sl = memoryview(data)[sl_off : sl_off + sl_size]
        if len(sl) < 32:
            raise ValueError(f"Stop Gate ({label}): truncated arm64 slice at {sl_off}")
        magic, cpu, sub, filetype, ncmds, sizeofcmds, flags, _res = struct.unpack_from("<IIIIIIII", sl, 0)
        if magic != MH_MAGIC_64:
            raise ValueError(f"Stop Gate ({label}): arm64 slice is not MH_MAGIC_64 (0x{magic:08x})")
        if expected_filetype is not None and filetype != expected_filetype:
            raise ValueError(
                f"Stop Gate ({label}): unexpected Mach-O filetype 0x{filetype:x} (expected 0x{expected_filetype:x})"
            )
        if 32 + sizeofcmds > len(sl):
            raise ValueError(f"Stop Gate ({label}): load commands exceed slice bounds")

        cryptid = 0
        has_encryption_cmd = False
        min_sect_off: int | None = None
        dylibs: list[str] = []

        off = 32
        for _ in range(ncmds):
            if off + 8 > 32 + sizeofcmds:
                raise ValueError(f"Stop Gate ({label}): truncated load command header at +{off}")
            cmd, cmdsize = struct.unpack_from("<II", sl, off)
            if cmdsize < 8 or off + cmdsize > 32 + sizeofcmds:
                raise ValueError(f"Stop Gate ({label}): invalid load command size {cmdsize} at +{off}")

            if cmd == LC_ENCRYPTION_INFO_64 and cmdsize >= 24:
                has_encryption_cmd = True
                _coff, _csz, cid, _pad = struct.unpack_from("<IIII", sl, off + 8)
                cryptid = int(cid)
            elif cmd == LC_ENCRYPTION_INFO and cmdsize >= 20:
                has_encryption_cmd = True
                _coff, _csz, cid = struct.unpack_from("<III", sl, off + 8)
                cryptid = int(cid)
            elif cmd == LC_SEGMENT_64 and cmdsize >= 72:
                _seg, _vma, _vms, _fo, _fs, _mp, _ip, nsects, _sf = struct.unpack_from("<16sQQQQiiii", sl, off + 8)
                for idx in range(nsects):
                    s_off = off + 72 + idx * 80
                    if s_off + 80 > off + cmdsize:
                        break
                    _sn, _gn, _svma, ssize, sfoff = struct.unpack_from("<16s16sQQI", sl, s_off)
                    if ssize > 0 and sfoff > 0 and (min_sect_off is None or sfoff < min_sect_off):
                        min_sect_off = int(sfoff)
            elif cmd in DYLIB_CMDS and cmdsize >= 24:
                name_off = struct.unpack_from("<I", sl, off + 8)[0]
                if 24 <= name_off < cmdsize:
                    raw_name = bytes(sl[off + name_off : off + cmdsize]).split(b"\x00", 1)[0]
                    dylibs.append(raw_name.decode("utf-8", errors="replace"))
            off += cmdsize

        if cryptid != 0:
            raise ValueError(
                f"Stop Gate ({label}): FairPlay encryption active (LC_ENCRYPTION_INFO cryptid={cryptid} != 0)"
            )

        effective_min_sect = min_sect_off if min_sect_off is not None else len(sl)
        spare_pad = max(0, effective_min_sect - (32 + sizeofcmds))
        slice_reports.append(
            {
                "slice_offset": sl_off,
                "slice_size": sl_size,
                "cpu_type": cpu,
                "cpu_subtype": sub,
                "filetype": filetype,
                "flags": flags,
                "ncmds": ncmds,
                "sizeofcmds": sizeofcmds,
                "has_encryption_info": has_encryption_cmd,
                "cryptid": cryptid,
                "min_section_offset": min_sect_off,
                "spare_header_pad": spare_pad,
                "dylibs": dylibs,
            }
        )

    return {
        "label": label,
        "is_fat": len(slices) > 1,
        "total_slices": len(slices),
        "arm64_slices": slice_reports,
    }


def inject_load_dylib_inplace(
    data: bytes,
    install_name: str = GADGET_INSTALL_NAME,
    *,
    weak: bool = False,
    label: str = "executable",
) -> tuple[bytes, bool]:
    """Surgically insert `LC_LOAD_DYLIB` into Mach-O spare header zero-padding without moving sections."""
    report = verify_macho_arm64_decrypted(data, label, expected_filetype=MH_EXECUTE)
    name_bytes = install_name.encode("utf-8") + b"\x00"
    raw_len = 24 + len(name_bytes)
    cmdsize = (raw_len + 7) & ~7
    cmd_code = LC_LOAD_WEAK_DYLIB if weak else LC_LOAD_DYLIB
    cmd_blob = (
        struct.pack("<IIIIII", cmd_code, cmdsize, 24, 2, 0x00010000, 0x00010000)
        + name_bytes
        + (b"\x00" * (cmdsize - raw_len))
    )

    buf = bytearray(data)
    injected_any = False
    for sl_info in report["arm64_slices"]:
        if install_name in sl_info["dylibs"]:
            continue
        sl_off = int(sl_info["slice_offset"])
        ncmds = int(sl_info["ncmds"])
        sizeofcmds = int(sl_info["sizeofcmds"])
        spare_pad = int(sl_info["spare_header_pad"])
        if spare_pad < cmdsize:
            raise ValueError(
                f"Insufficient Mach-O header padding in {label}: need {cmdsize} B, have {spare_pad} B"
            )
        ins_off = sl_off + 32 + sizeofcmds
        existing_pad = bytes(buf[ins_off : ins_off + cmdsize])
        if existing_pad != b"\x00" * cmdsize:
            raise ValueError(f"Non-zero bytes encountered in Mach-O header pad of {label} at +0x{ins_off:x}")
        buf[ins_off : ins_off + cmdsize] = cmd_blob
        struct.pack_into("<II", buf, sl_off + 16, ncmds + 1, sizeofcmds + cmdsize)
        injected_any = True

    out_bytes = bytes(buf)
    post = verify_macho_arm64_decrypted(out_bytes, label, expected_filetype=MH_EXECUTE)
    for sl_info in post["arm64_slices"]:
        if install_name not in sl_info["dylibs"]:
            raise RuntimeError(f"Post-injection verification failed: {install_name} missing in {label}")
    return out_bytes, injected_any


def _extract_plist_from_mobileprovision(raw: bytes) -> dict[str, Any]:
    start = raw.find(b"<?xml")
    if start < 0:
        start = raw.find(b"<plist")
    end_tag = b"</plist>"
    end = raw.find(end_tag, max(0, start))
    if start < 0 or end < 0:
        raise ValueError("Invalid .mobileprovision file: embedded XML plist not found")
    xml_bytes = raw[start : end + len(end_tag)]
    obj = plistlib.loads(xml_bytes)
    if not isinstance(obj, dict):
        raise ValueError("Invalid .mobileprovision plist root object")
    return obj


def _bundle_id_matches_pattern(bundle_id: str, pattern: str) -> bool:
    if pattern == "*":
        return bool(bundle_id)
    if pattern.endswith(".*"):
        prefix = pattern[:-2]
        return bundle_id == prefix or bundle_id.startswith(prefix + ".")
    return bundle_id == pattern


def resolve_effective_bundle_id(
    bundle_id_pattern: str,
    original_bundle_id: str,
    requested_bundle_id: str | None = None,
) -> tuple[str, str]:
    """Return `(effective_bundle_id, reason)` aligned with `.mobileprovision` `application-identifier`."""
    if requested_bundle_id:
        if not _bundle_id_matches_pattern(requested_bundle_id, bundle_id_pattern):
            raise ValueError(
                f"Requested --bundle-id {requested_bundle_id!r} incompatible with "
                f".mobileprovision pattern {bundle_id_pattern!r}"
            )
        return requested_bundle_id, "explicit_cli"
    if _bundle_id_matches_pattern(original_bundle_id, bundle_id_pattern):
        return original_bundle_id, "preserved_original_wildcard_match"
    if bundle_id_pattern.endswith(".*"):
        derived = f"{bundle_id_pattern[:-2]}.uuremote"
        return derived, "derived_from_prefix_wildcard"
    return bundle_id_pattern, "aligned_to_explicit_profile_app_id"


def inspect_mobileprovision(
    profile_bytes: bytes,
    *,
    original_bundle_id: str = "com.netease.uuremote",
    requested_bundle_id: str | None = None,
    check_udid: str | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    now = now_utc or datetime.now(UTC)
    plist = _extract_plist_from_mobileprovision(profile_bytes)
    entitlements = plist.get("Entitlements", {})
    if not isinstance(entitlements, dict):
        entitlements = {}

    app_ident = str(entitlements.get("application-identifier", ""))
    if "." in app_ident:
        ent_team, bundle_pattern = app_ident.split(".", 1)
    else:
        ent_team, bundle_pattern = "", app_ident or "*"

    effective_bundle_id, bundle_reason = resolve_effective_bundle_id(
        bundle_pattern,
        original_bundle_id,
        requested_bundle_id,
    )

    exp_raw = plist.get("ExpirationDate")
    cre_raw = plist.get("CreationDate")
    exp_dt = exp_raw.replace(tzinfo=UTC) if isinstance(exp_raw, datetime) and exp_raw.tzinfo is None else exp_raw
    cre_dt = cre_raw.replace(tzinfo=UTC) if isinstance(cre_raw, datetime) and cre_raw.tzinfo is None else cre_raw
    is_expired = bool(isinstance(exp_dt, datetime) and exp_dt <= now)

    dev_certs_raw = plist.get("DeveloperCertificates", [])
    cert_summaries: list[dict[str, Any]] = []
    cert_sha256s: list[str] = []
    for idx, item in enumerate(dev_certs_raw):
        der = bytes(item)
        digest = hashlib.sha256(der).hexdigest()
        cert_sha256s.append(digest)
        try:
            cert = x509.load_der_x509_certificate(der)
            cert_summaries.append(
                {
                    "index": idx,
                    "sha256": digest,
                    "subject": cert.subject.rfc4514_string(),
                    "not_valid_after_utc": cert.not_valid_after_utc.isoformat(),
                    "is_expired": cert.not_valid_after_utc <= now,
                }
            )
        except ValueError:
            cert_summaries.append({"index": idx, "sha256": digest, "subject": "<unparsed>"})

    provisions_all = bool(plist.get("ProvisionsAllDevices", False))
    devices = [str(d) for d in plist.get("ProvisionedDevices", [])]
    udid_included: bool | None = None
    if check_udid:
        target = check_udid.strip().lower()
        udid_included = provisions_all or any(d.strip().lower() == target for d in devices)

    return {
        "name": str(plist.get("Name", "")),
        "uuid": str(plist.get("UUID", "")),
        "app_id_name": str(plist.get("AppIDName", "")),
        "team_identifiers": [str(t) for t in plist.get("TeamIdentifier", [])],
        "team_name": str(plist.get("TeamName", "")),
        "entitlement_team_id": ent_team,
        "application_identifier": app_ident,
        "bundle_id_pattern": bundle_pattern,
        "recommended_bundle_id": effective_bundle_id,
        "bundle_id_resolution": bundle_reason,
        "get_task_allow": bool(entitlements.get("get-task-allow", False)),
        "aps_environment": str(entitlements.get("aps-environment", "")),
        "creation_date_utc": cre_dt.isoformat() if isinstance(cre_dt, datetime) else "",
        "expiration_date_utc": exp_dt.isoformat() if isinstance(exp_dt, datetime) else "",
        "is_expired": is_expired,
        "provisions_all_devices": provisions_all,
        "provisioned_devices_count": len(devices),
        "provisioned_devices": devices,
        "checked_udid": check_udid,
        "checked_udid_included": udid_included,
        "developer_cert_sha256s": cert_sha256s,
        "developer_certificates": cert_summaries,
    }


def verify_p12(
    p12_bytes: bytes,
    password: str | None,
    *,
    profile_info: dict[str, Any] | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Verify PKCS#12 password, leaf certificate validity, and `.mobileprovision` match (no key leak)."""
    now = now_utc or datetime.now(UTC)
    candidates: list[bytes | None]
    if password is None:
        candidates = [None, b""]
    elif password == "":
        candidates = [b"", None]
    else:
        candidates = [password.encode("utf-8")]

    last_err: Exception | None = None
    priv_key = None
    cert = None
    extra_certs = []
    for pw_bytes in candidates:
        try:
            priv_key, cert, extra_certs = pkcs12.load_key_and_certificates(p12_bytes, pw_bytes)
            last_err = None
            break
        except ValueError as exc:
            last_err = exc

    if last_err is not None:
        raise ValueError(f"Failed to unlock .p12 certificate (check password): {last_err}") from last_err
    if priv_key is None or cert is None:
        raise ValueError("Invalid .p12 archive: missing private key or leaf signing certificate")

    der = cert.public_bytes(serialization.Encoding.DER)
    sha256 = hashlib.sha256(der).hexdigest()
    is_expired = cert.not_valid_after_utc <= now
    matches_profile: bool | None = None
    if profile_info is not None:
        matches_profile = sha256 in set(profile_info.get("developer_cert_sha256s", []))

    return {
        "has_private_key": True,
        "leaf_sha256": sha256,
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial_number": hex(cert.serial_number),
        "not_valid_before_utc": cert.not_valid_before_utc.isoformat(),
        "not_valid_after_utc": cert.not_valid_after_utc.isoformat(),
        "is_expired": is_expired,
        "ca_chain_count": len(extra_certs or []),
        "matches_mobileprovision": matches_profile,
    }


def _assert_safe_output_path(ipa_path: Path, out_path: Path) -> None:
    src = ipa_path.resolve()
    dst = out_path.resolve()
    if dst == src:
        raise ValueError(f"Stop Gate: refusing to overwrite source IPA in-place ({dst})")
    if dst == SAMPLES_DIR or SAMPLES_DIR in dst.parents:
        raise ValueError(f"Stop Gate: refusing to write inside read-only samples/ directory ({dst})")


def _load_gadget_bytes(gadget_path: Path) -> bytes:
    raw = gadget_path.read_bytes()
    if len(raw) >= 2 and raw[0] == 0x1F and raw[1] == 0x8B:
        raw = gzip.decompress(raw)
    verify_macho_arm64_decrypted(raw, f"FridaGadget ({gadget_path.name})", expected_filetype=MH_DYLIB)
    return raw


def build_gadget_config(
    *,
    mode: str = "listen",
    host: str = "127.0.0.1",
    port: int = 27042,
    on_load: str = "resume",
    script_filename: str = "frida_uu_observer.js",
) -> dict[str, Any]:
    if mode == "listen":
        return {
            "interaction": {
                "type": "listen",
                "address": host,
                "port": int(port),
                "on_load": on_load,
            }
        }
    if mode == "script":
        return {
            "interaction": {
                "type": "script",
                "path": script_filename,
            }
        }
    raise ValueError(f"Unsupported gadget mode: {mode!r}")


def _discover_zsign(explicit_bin: str | None) -> Path | None:
    if explicit_bin:
        cand = Path(explicit_bin)
        return cand if cand.is_file() else None
    env_bin = os.environ.get("ZSIGN_BIN")
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)
    which = shutil.which("zsign") or shutil.which("zsign.exe")
    if which:
        return Path(which)
    for fallback in (
        ROOT / "tools" / "bin" / "zsign.exe",
        Path.home() / "Tools" / "bin" / "zsign.exe",
        Path.home() / "Tools" / "zsign" / "zsign.exe",
    ):
        if fallback.is_file():
            return fallback
    return None


def prepare_test_ipa(
    *,
    ipa_path: Path,
    out_path: Path,
    mobileprovision_path: Path | None = None,
    p12_path: Path | None = None,
    p12_password: str | None = None,
    requested_bundle_id: str | None = None,
    enable_file_sharing: bool = True,
    drop_empty_streamercore: bool = False,
    gadget_dylib_path: Path | None = None,
    weak_gadget: bool = False,
    gadget_mode: str = "listen",
    gadget_host: str = "127.0.0.1",
    gadget_port: int = 27042,
    gadget_on_load: str = "resume",
    observer_script_path: Path = DEFAULT_OBSERVER_JS,
    sign_with_zsign: bool = False,
    zsign_bin: str | None = None,
    signed_out_path: Path | None = None,
    check_udid: str | None = None,
) -> dict[str, Any]:
    if not ipa_path.is_file():
        raise FileNotFoundError(f"Source IPA not found: {ipa_path}")
    _assert_safe_output_path(ipa_path, out_path)
    if signed_out_path is not None:
        _assert_safe_output_path(ipa_path, signed_out_path)

    with zipfile.ZipFile(ipa_path, "r") as zin:
        names = zin.namelist()
        info_candidates = [
            n for n in names if n.startswith("Payload/") and n.endswith(".app/Info.plist") and n.count("/") == 2
        ]
        if len(info_candidates) != 1:
            raise ValueError(f"Expected exactly 1 top-level Payload/*.app/Info.plist, found: {info_candidates}")
        info_entry = info_candidates[0]
        app_prefix = info_entry[: -len("Info.plist")]
        info_plist = plistlib.loads(zin.read(info_entry))
        if not isinstance(info_plist, dict):
            raise ValueError("Invalid Info.plist root dictionary")

        exec_name = str(info_plist.get("CFBundleExecutable", ""))
        orig_bundle_id = str(info_plist.get("CFBundleIdentifier", ""))
        if not exec_name:
            raise ValueError("Info.plist missing CFBundleExecutable")
        exec_entry = f"{app_prefix}{exec_name}"
        if exec_entry not in names:
            raise ValueError(f"Main executable missing from IPA archive: {exec_entry}")

        profile_report: dict[str, Any] | None = None
        p12_report: dict[str, Any] | None = None
        if mobileprovision_path is not None:
            profile_report = inspect_mobileprovision(
                mobileprovision_path.read_bytes(),
                original_bundle_id=orig_bundle_id,
                requested_bundle_id=requested_bundle_id,
                check_udid=check_udid,
            )
            effective_bundle_id = str(profile_report["recommended_bundle_id"])
            bundle_reason = str(profile_report["bundle_id_resolution"])
            if profile_report["checked_udid_included"] is False:
                raise ValueError(
                    f"Target UDID {check_udid} is NOT listed in .mobileprovision ProvisionedDevices"
                )
        elif requested_bundle_id:
            effective_bundle_id = requested_bundle_id
            bundle_reason = "explicit_cli"
        else:
            effective_bundle_id = orig_bundle_id
            bundle_reason = "unchanged"

        if p12_path is not None:
            p12_report = verify_p12(p12_path.read_bytes(), p12_password, profile_info=profile_report)
            if profile_report is not None and not p12_report["matches_mobileprovision"]:
                raise ValueError(
                    f".p12 certificate (sha256={p12_report['leaf_sha256']}) does NOT match any "
                    f"DeveloperCertificate inside {mobileprovision_path}"
                )

        if sign_with_zsign:
            if p12_path is None or mobileprovision_path is None:
                raise ValueError("--sign requires both --p12 and --mobileprovision")
            assert profile_report is not None and p12_report is not None
            if profile_report["is_expired"]:
                raise ValueError(
                    f".mobileprovision expired on {profile_report['expiration_date_utc']}"
                )
            if p12_report["is_expired"]:
                raise ValueError(f".p12 certificate expired on {p12_report['not_valid_after_utc']}")

        # Verify main executable and all embedded framework Mach-Os (Stop Gate: arm64 + cryptid == 0)
        macho_checks: list[dict[str, Any]] = []
        exec_bytes = zin.read(exec_entry)
        macho_checks.append(verify_macho_arm64_decrypted(exec_bytes, exec_entry, expected_filetype=MH_EXECUTE))

        fw_prefix = f"{app_prefix}Frameworks/"
        for entry in names:
            if not entry.startswith(fw_prefix) or entry.endswith("/"):
                continue
            rel_fw = entry[len(fw_prefix) :]
            parts = rel_fw.split("/")
            if len(parts) == 2 and parts[0].endswith(".framework") and parts[1] == parts[0][: -len(".framework")]:
                if drop_empty_streamercore and parts[0] == "StreamerCore.framework":
                    continue
                macho_checks.append(verify_macho_arm64_decrypted(zin.read(entry), entry))

        gadget_injected = False
        gadget_raw: bytes | None = None
        gadget_cfg_bytes: bytes | None = None
        if gadget_dylib_path is not None:
            gadget_raw = _load_gadget_bytes(gadget_dylib_path)
            exec_bytes, gadget_injected = inject_load_dylib_inplace(
                exec_bytes,
                GADGET_INSTALL_NAME,
                weak=weak_gadget,
                label=exec_entry,
            )
            cfg = build_gadget_config(
                mode=gadget_mode,
                host=gadget_host,
                port=gadget_port,
                on_load=gadget_on_load,
            )
            gadget_cfg_bytes = (json.dumps(cfg, indent=2) + "\n").encode("utf-8")

        info_plist["CFBundleIdentifier"] = effective_bundle_id
        if enable_file_sharing:
            info_plist["UIFileSharingEnabled"] = True
            info_plist["LSSupportsOpeningDocumentsInPlace"] = True
        updated_info_bytes = plistlib.dumps(info_plist, fmt=plistlib.FMT_BINARY)

        out_path.parent.mkdir(parents=True, exist_ok=True)
        stripped_sc_info = 0
        stripped_store_metadata = 0
        stripped_streamercore = 0
        skip_gadget_entries = {
            f"{fw_prefix}FridaGadget.dylib",
            f"{fw_prefix}FridaGadget.config",
            f"{fw_prefix}frida_uu_observer.js",
        }

        with tempfile.NamedTemporaryFile(
            prefix="uu_prep_", suffix=".ipa", dir=str(out_path.parent), delete=False
        ) as tmp_fh:
            tmp_ipa = Path(tmp_fh.name)

        try:
            with zipfile.ZipFile(tmp_ipa, "w", compression=zipfile.ZIP_DEFLATED) as zout:
                for zinfo in zin.infolist():
                    en = zinfo.filename
                    parts = PurePosixPath(en).parts
                    if drop_empty_streamercore and en.startswith(f"{fw_prefix}StreamerCore.framework"):
                        stripped_streamercore += 1
                        continue
                    if "SC_Info" in parts:
                        stripped_sc_info += 1
                        continue
                    is_watch_dir = (
                        len(parts) >= 3
                        and parts[0] == "Payload"
                        and parts[1].endswith(".app")
                        and parts[2] == "Watch"
                    )
                    if parts and (parts[0] in ("META-INF", "iTunesMetadata.plist", "iTunesArtwork") or is_watch_dir):
                        stripped_store_metadata += 1
                        continue
                    if gadget_raw is not None and en in skip_gadget_entries:
                        continue
                    if en == info_entry:
                        zout.writestr(zinfo, updated_info_bytes)
                    elif en == exec_entry:
                        zout.writestr(zinfo, exec_bytes)
                    else:
                        zout.writestr(zinfo, zin.read(en))

                if gadget_raw is not None and gadget_cfg_bytes is not None:
                    zout.writestr(f"{fw_prefix}FridaGadget.dylib", gadget_raw)
                    zout.writestr(f"{fw_prefix}FridaGadget.config", gadget_cfg_bytes)
                    if gadget_mode == "script":
                        if not observer_script_path.is_file():
                            raise FileNotFoundError(f"Observer script not found: {observer_script_path}")
                        zout.writestr(f"{fw_prefix}frida_uu_observer.js", observer_script_path.read_bytes())

            shutil.move(str(tmp_ipa), str(out_path))
        finally:
            if tmp_ipa.exists():
                tmp_ipa.unlink()

    zsign_result: dict[str, Any] | None = None
    if sign_with_zsign:
        assert p12_path is not None and mobileprovision_path is not None
        resolved_zsign = _discover_zsign(zsign_bin)
        if resolved_zsign is None:
            raise RuntimeError(
                "zsign executable not found on PATH. "
                "Provide --zsign-bin <path/to/zsign.exe> or sign the prepared IPA "
                f"({out_path}) with Sideloadly / zsign using your .p12 + .mobileprovision."
            )
        final_signed = signed_out_path or out_path.with_name(out_path.stem + "_signed.ipa")
        _assert_safe_output_path(ipa_path, final_signed)
        final_signed.parent.mkdir(parents=True, exist_ok=True)
        cmd = [
            str(resolved_zsign),
            "-k",
            str(p12_path),
            "-m",
            str(mobileprovision_path),
            "-b",
            effective_bundle_id,
            "-o",
            str(final_signed),
        ]
        if p12_password:
            cmd.extend(["-p", p12_password])
        cmd.append(str(out_path))
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
        if proc.returncode != 0 or not final_signed.is_file():
            raise RuntimeError(
                f"zsign failed (exit={proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        with zipfile.ZipFile(final_signed, "r") as zsigned:
            snames = set(zsigned.namelist())
            has_embed = f"{app_prefix}embedded.mobileprovision" in snames
            has_crs = f"{app_prefix}_CodeSignature/CodeResources" in snames
            if not (has_embed and has_crs):
                raise RuntimeError(
                    f"zsign output verification failed (embedded.mobileprovision={has_embed}, "
                    f"CodeResources={has_crs})"
                )
        zsign_result = {
            "zsign_bin": str(resolved_zsign),
            "signed_ipa": str(final_signed),
            "signed_sha256": _sha256_file(final_signed),
            "signed_size_bytes": final_signed.stat().st_size,
        }

    return {
        "source_ipa": str(ipa_path),
        "source_sha256": _sha256_file(ipa_path),
        "prepared_ipa": str(out_path),
        "prepared_sha256": _sha256_file(out_path),
        "prepared_size_bytes": out_path.stat().st_size,
        "app_bundle_prefix": app_prefix,
        "executable": exec_entry,
        "original_bundle_id": orig_bundle_id,
        "effective_bundle_id": effective_bundle_id,
        "bundle_id_resolution": bundle_reason,
        "file_sharing_enabled": enable_file_sharing,
        "stripped_sc_info_entries": stripped_sc_info,
        "stripped_store_metadata_entries": stripped_store_metadata,
        "stripped_streamercore_entries": stripped_streamercore,
        "macho_verified_count": len(macho_checks),
        "gadget_injected": gadget_injected,
        "gadget_dylib_included": gadget_dylib_path is not None,
        "gadget_mode": gadget_mode if gadget_dylib_path is not None else None,
        "mobileprovision": profile_report,
        "p12": p12_report,
        "zsign": zsign_result,
    }


def _resolve_p12_password(args: argparse.Namespace) -> str | None:
    if getattr(args, "p12_pass", None) is not None:
        return str(args.p12_pass)
    env_name = getattr(args, "p12_pass_env", None)
    if env_name:
        return os.environ.get(env_name)
    return None


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Deterministic iOS testbed IPA preparer, FridaGadget injector, and .p12/.mobileprovision signer."
    )
    sub = parser.add_subparsers(dest="subcmd", required=True)

    p_insp = sub.add_parser(
        "inspect-sign",
        help="Offline pre-flight check of .mobileprovision and optional .p12 certificate pair.",
    )
    p_insp.add_argument("--mobileprovision", type=Path, required=True, help="Path to .mobileprovision file.")
    p_insp.add_argument("--p12", type=Path, help="Optional path to .p12 signing certificate.")
    p_insp.add_argument("--p12-pass", help="Password for .p12 (prefer --p12-pass-env to avoid shell history).")
    p_insp.add_argument("--p12-pass-env", help="Environment variable holding the .p12 password.")
    p_insp.add_argument("--bundle-id", help="Optional target CFBundleIdentifier to check against profile.")
    p_insp.add_argument("--udid", help="Optional iOS device UDID to verify against ProvisionedDevices.")
    p_insp.add_argument("--json", action="store_true", help="Emit structured JSON report.")

    p_prep = sub.add_parser(
        "prepare",
        help="Prepare clean/FridaGadget-injected test IPA under scratch/ and optionally sign via zsign.",
    )
    p_prep.add_argument("--ipa", type=Path, default=DEFAULT_IPA, help="Read-only source decrypted IPA.")
    p_prep.add_argument(
        "--out",
        type=Path,
        default=ROOT / "scratch" / "ios_test" / "UU_4.50.1_prepared_unsigned.ipa",
        help="Output path for prepared IPA (must be outside samples/).",
    )
    p_prep.add_argument("--mobileprovision", type=Path, help="Optional .mobileprovision to auto-align Bundle ID.")
    p_prep.add_argument("--p12", type=Path, help="Optional .p12 to verify against .mobileprovision (or sign).")
    p_prep.add_argument("--p12-pass", help="Password for .p12 (prefer --p12-pass-env).")
    p_prep.add_argument("--p12-pass-env", help="Environment variable holding the .p12 password.")
    p_prep.add_argument("--bundle-id", help="Explicit CFBundleIdentifier override.")
    p_prep.add_argument("--udid", help="Optional iOS device UDID to assert in ProvisionedDevices.")
    p_prep.add_argument("--no-file-sharing", action="store_true", help="Do not set UIFileSharingEnabled in Info.plist.")
    p_prep.add_argument(
        "--drop-empty-streamercore",
        action="store_true",
        help="Omit unlinked zero-code Frameworks/StreamerCore.framework from output IPA.",
    )
    p_prep.add_argument(
        "--gadget-dylib",
        type=Path,
        help="Optional FridaGadget.dylib (or frida-gadget-*-ios-universal.dylib.gz) to inject.",
    )
    p_prep.add_argument("--weak-gadget", action="store_true", help="Use LC_LOAD_WEAK_DYLIB instead of LC_LOAD_DYLIB.")
    p_prep.add_argument(
        "--gadget-mode",
        choices=("listen", "script"),
        default="listen",
        help="FridaGadget interaction mode (default: listen on 127.0.0.1:27042 with on_load=resume).",
    )
    p_prep.add_argument("--gadget-host", default="127.0.0.1", help="FridaGadget listen address.")
    p_prep.add_argument("--gadget-port", type=int, default=27042, help="FridaGadget listen port.")
    p_prep.add_argument(
        "--gadget-on-load",
        choices=("resume", "wait"),
        default="resume",
        help="FridaGadget listen behavior on app startup (default: resume).",
    )
    p_prep.add_argument(
        "--sign",
        action="store_true",
        help="Sign prepared IPA via zsign using --p12/--mobileprovision.",
    )
    p_prep.add_argument("--zsign-bin", help="Explicit path to zsign executable.")
    p_prep.add_argument("--signed-out", type=Path, help="Output path for zsign-signed IPA.")
    p_prep.add_argument("--manifest-out", type=Path, help="Optional JSON manifest path.")
    p_prep.add_argument("--json", action="store_true", help="Emit JSON summary to stdout.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.subcmd == "inspect-sign":
        prof = inspect_mobileprovision(
            args.mobileprovision.read_bytes(),
            requested_bundle_id=args.bundle_id,
            check_udid=args.udid,
        )
        p12_info = None
        if args.p12 is not None:
            p12_info = verify_p12(args.p12.read_bytes(), _resolve_p12_password(args), profile_info=prof)
        payload = {"mobileprovision": prof, "p12": p12_info}
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(f"Profile Name          : {prof['name']} ({prof['uuid']})")
            print(f"Team                  : {prof['team_name']} ({', '.join(prof['team_identifiers'])})")
            print(f"App ID Pattern        : {prof['application_identifier']}")
            print(f"Recommended Bundle ID : {prof['recommended_bundle_id']} ({prof['bundle_id_resolution']})")
            print(f"get-task-allow        : {prof['get_task_allow']}")
            print(f"Expiration (UTC)      : {prof['expiration_date_utc']} (expired={prof['is_expired']})")
            print(
                f"Provisioned Devices   : {prof['provisioned_devices_count']} "
                f"(enterprise_all={prof['provisions_all_devices']})"
            )
            if prof["checked_udid"] is not None:
                print(f"Checked UDID Included : {prof['checked_udid_included']} ({prof['checked_udid']})")
            if p12_info is not None:
                print(f"P12 Subject           : {p12_info['subject']}")
                print(f"P12 Expiration (UTC)  : {p12_info['not_valid_after_utc']} (expired={p12_info['is_expired']})")
                print(f"P12 Matches Profile   : {p12_info['matches_mobileprovision']}")
        if prof["is_expired"]:
            return 2
        if prof["checked_udid_included"] is False:
            return 3
        if p12_info is not None and (p12_info["is_expired"] or not p12_info["matches_mobileprovision"]):
            return 4
        return 0

    if args.subcmd == "prepare":
        summary = prepare_test_ipa(
            ipa_path=args.ipa,
            out_path=args.out,
            mobileprovision_path=args.mobileprovision,
            p12_path=args.p12,
            p12_password=_resolve_p12_password(args),
            requested_bundle_id=args.bundle_id,
            enable_file_sharing=not args.no_file_sharing,
            drop_empty_streamercore=args.drop_empty_streamercore,
            gadget_dylib_path=args.gadget_dylib,
            weak_gadget=args.weak_gadget,
            gadget_mode=args.gadget_mode,
            gadget_host=args.gadget_host,
            gadget_port=args.gadget_port,
            gadget_on_load=args.gadget_on_load,
            sign_with_zsign=args.sign,
            zsign_bin=args.zsign_bin,
            signed_out_path=args.signed_out,
            check_udid=args.udid,
        )
        if args.manifest_out is not None:
            args.manifest_out.parent.mkdir(parents=True, exist_ok=True)
            args.manifest_out.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if args.json:
            print(json.dumps(summary, indent=2, ensure_ascii=False))
        else:
            print(f"[OK] Prepared IPA      : {summary['prepared_ipa']} ({summary['prepared_size_bytes']} B)")
            print(f"     Effective BundleID: {summary['effective_bundle_id']} ({summary['bundle_id_resolution']})")
            print(f"     Mach-Os Verified  : {summary['macho_verified_count']} (all arm64, cryptid=0)")
            print(f"     Stripped SC_Info  : {summary['stripped_sc_info_entries']} entries")
            print(f"     FridaGadget       : injected={summary['gadget_injected']} (mode={summary['gadget_mode']})")
            if summary["zsign"] is not None:
                print(f"[OK] Signed IPA        : {summary['zsign']['signed_ipa']}")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
