#!/usr/bin/env python3
"""Deterministic offline Mach-O & IPA bundle triage script for UU tools (nrd-ios-client 4.50.1).

Extracts Mach-O load commands (LC_UUID, LC_BUILD_VERSION, LC_ENCRYPTION_INFO_64 cryptid,
LC_LOAD_DYLIB, LC_RPATH, segments/sections, embedded LC_CODE_SIGNATURE XML entitlements),
Info.plist metadata, and SHA-256 hashes for all 5 binaries into scratch/triage/bundle_triage.json.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import plistlib
import struct
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x02
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_RPATH = 0x8000001C
LC_UUID = 0x1B
LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO_64 = 0x2C
LC_MAIN = 0x80000028
LC_BUILD_VERSION = 0x32

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xFADE7172

BINARIES_REL: tuple[str, ...] = (
    "nrd-ios-client",
    "Frameworks/StreamerCore.framework/StreamerCore",
    "Frameworks/NGUFoundation.framework/NGUFoundation",
    "Frameworks/NGPush.framework/NGPush",
    "Frameworks/PurchaseKit.framework/PurchaseKit",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _cstr(buf: bytes) -> str:
    nul = buf.find(b"\x00")
    raw = buf[:nul] if nul >= 0 else buf
    return raw.decode("utf-8", errors="replace").strip()


def _fmt_ver(packed: int) -> str:
    return f"{(packed >> 16) & 0xFFFF}.{(packed >> 8) & 0xFF}.{packed & 0xFF}"


def parse_code_signature_entitlements(data: bytes, cs_off: int, cs_size: int) -> dict[str, Any]:
    blob = data[cs_off : cs_off + cs_size]
    out: dict[str, Any] = {
        "offset": cs_off,
        "size": cs_size,
        "has_xml_entitlements": False,
        "has_der_entitlements": False,
        "entitlements": {},
        "entitlements_raw_xml": "",
    }
    if len(blob) < 12:
        return out
    magic, length, count = struct.unpack_from(">III", blob, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE:
        return out
    for idx in range(count):
        idx_off = 12 + idx * 8
        if idx_off + 8 > len(blob):
            break
        _slot_type, sub_off = struct.unpack_from(">II", blob, idx_off)
        if sub_off + 8 > len(blob) or sub_off > length:
            continue
        sub_magic, sub_len = struct.unpack_from(">II", blob, sub_off)
        if sub_magic == CSMAGIC_EMBEDDED_ENTITLEMENTS and sub_off + sub_len <= len(blob):
            xml_bytes = blob[sub_off + 8 : sub_off + sub_len]
            out["has_xml_entitlements"] = True
            out["entitlements_raw_xml"] = xml_bytes.decode("utf-8", errors="replace").strip()
            try:
                out["entitlements"] = plistlib.loads(xml_bytes)
            except Exception as exc:
                out["entitlements_parse_error"] = str(exc)
        elif sub_magic == CSMAGIC_EMBEDDED_DER_ENTITLEMENTS:
            out["has_der_entitlements"] = True
    return out


def parse_macho_64(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    if len(data) < 32:
        raise ValueError(f"File too small for Mach-O 64 header: {path}")
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _reserved = struct.unpack_from(
        "<IIIIIIII", data, 0
    )
    if magic != MH_MAGIC_64:
        raise ValueError(f"Unexpected Mach-O magic 0x{magic:08x} in {path}")

    segments: list[dict[str, Any]] = []
    dylibs: list[dict[str, str]] = []
    rpaths: list[str] = []
    uuid_hex = ""
    encryption: dict[str, int] = {"cryptoff": 0, "cryptsize": 0, "cryptid": -1}
    symtab_info: dict[str, int] = {}
    entry_off: int | None = None
    build_ver: dict[str, Any] = {}
    codesig: dict[str, Any] = {}

    off = 32
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize < 8 or off + cmdsize > len(data):
            break
        cmd_buf = data[off : off + cmdsize]

        if cmd == LC_SEGMENT_64 and len(cmd_buf) >= 72:
            segname, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, _sflags = struct.unpack_from(
                "<16sQQQQiiii", cmd_buf, 8
            )
            sects: list[dict[str, Any]] = []
            for s_idx in range(nsects):
                s_off = 72 + s_idx * 80
                if s_off + 80 > len(cmd_buf):
                    break
                sectname, _seg, addr, size, soff, _align, _reloff, _nreloc, sflags = struct.unpack_from(
                    "<16s16sQQIIIII", cmd_buf, s_off
                )
                sects.append(
                    {
                        "name": _cstr(sectname),
                        "vmaddr": f"0x{addr:x}",
                        "size": size,
                        "fileoff": soff,
                        "flags": f"0x{sflags:x}",
                    }
                )
            segments.append(
                {
                    "name": _cstr(segname),
                    "vmaddr": f"0x{vmaddr:x}",
                    "vmsize": vmsize,
                    "fileoff": fileoff,
                    "filesize": filesize,
                    "initprot": initprot,
                    "maxprot": maxprot,
                    "sections": sects,
                }
            )
        elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB) and len(cmd_buf) >= 24:
            str_off = struct.unpack_from("<I", cmd_buf, 8)[0]
            kind = (
                "weak"
                if cmd == LC_LOAD_WEAK_DYLIB
                else ("reexport" if cmd == LC_REEXPORT_DYLIB else "required")
            )
            if str_off < len(cmd_buf):
                dylibs.append({"path": _cstr(cmd_buf[str_off:]), "kind": kind})
        elif cmd == LC_RPATH and len(cmd_buf) >= 12:
            str_off = struct.unpack_from("<I", cmd_buf, 8)[0]
            if str_off < len(cmd_buf):
                rpaths.append(_cstr(cmd_buf[str_off:]))
        elif cmd == LC_UUID and len(cmd_buf) >= 24:
            uuid_hex = cmd_buf[8:24].hex()
        elif cmd == LC_ENCRYPTION_INFO_64 and len(cmd_buf) >= 24:
            cryptoff, cryptsize, cryptid, _pad = struct.unpack_from("<IIII", cmd_buf, 8)
            encryption = {"cryptoff": cryptoff, "cryptsize": cryptsize, "cryptid": cryptid}
        elif cmd == LC_SYMTAB and len(cmd_buf) >= 24:
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", cmd_buf, 8)
            symtab_info = {"symoff": symoff, "nsyms": nsyms, "stroff": stroff, "strsize": strsize}
        elif cmd == LC_MAIN and len(cmd_buf) >= 24:
            entry_off = struct.unpack_from("<Q", cmd_buf, 8)[0]
        elif cmd == LC_BUILD_VERSION and len(cmd_buf) >= 24:
            platform, minos, sdk, _ntools = struct.unpack_from("<IIII", cmd_buf, 8)
            build_ver = {"platform": platform, "minos": _fmt_ver(minos), "sdk": _fmt_ver(sdk)}
        elif cmd == LC_CODE_SIGNATURE and len(cmd_buf) >= 16:
            cs_off, cs_size = struct.unpack_from("<II", cmd_buf, 8)
            codesig = parse_code_signature_entitlements(data, cs_off, cs_size)

        off += cmdsize

    section_map: dict[str, int] = {}
    for seg in segments:
        for sect in seg["sections"]:
            section_map[f"{seg['name']}.{sect['name']}"] = int(sect["size"])

    return {
        "file_size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "cputype": f"0x{cputype:x}",
        "cpusubtype": f"0x{cpusubtype:x}",
        "filetype": filetype,
        "flags": f"0x{flags:x}",
        "uuid": uuid_hex,
        "entry_offset": f"0x{entry_off:x}" if entry_off is not None else None,
        "build_version": build_ver,
        "encryption_info_64": encryption,
        "symtab": symtab_info,
        "rpaths": rpaths,
        "dylibs": dylibs,
        "codesign": codesig,
        "notable_sections": {
            k: v
            for k, v in section_map.items()
            if any(tok in k for tok in ("objc", "swift", "cstring", "const", "text", "ustring"))
        },
        "segments": segments,
    }


def triage_bundle(
    root: Path,
    *,
    ipa_path: Path | None = None,
    app_dir: Path | None = None,
) -> dict[str, Any]:
    ipa_path = ipa_path or (root / "samples" / "UU_4.50.1_decrypted.ipa")
    app_dir = app_dir or (root / "scratch" / "ipa_extract" / "Payload" / "nrd-ios-client.app")
    if not app_dir.is_dir():
        raise FileNotFoundError(f"Missing extracted app bundle at {app_dir}")

    info_plist = plistlib.loads((app_dir / "Info.plist").read_bytes())
    privacy_plist = (
        plistlib.loads((app_dir / "PrivacyInfo.xcprivacy").read_bytes())
        if (app_dir / "PrivacyInfo.xcprivacy").is_file()
        else {}
    )

    xcconfigs: dict[str, str] = {}
    for xc in sorted(app_dir.glob("*.xcconfig")):
        xcconfigs[xc.name] = xc.read_text(encoding="utf-8", errors="replace")

    binaries: dict[str, Any] = {}
    for rel_bin in BINARIES_REL:
        b_path = app_dir / rel_bin
        binaries[rel_bin] = parse_macho_64(b_path)

    bundles = sorted(p.name for p in app_dir.glob("*.bundle") if p.is_dir())

    ipa_rel = ipa_path.relative_to(root).as_posix() if ipa_path.is_relative_to(root) else str(ipa_path)
    report: dict[str, Any] = {
        "baseline_ipa": {
            "path": ipa_rel,
            "size": ipa_path.stat().st_size if ipa_path.is_file() else None,
            "sha256": sha256_file(ipa_path) if ipa_path.is_file() else None,
        },
        "bundle_summary": {
            "bundle_id": info_plist.get("CFBundleIdentifier"),
            "display_name": info_plist.get("CFBundleDisplayName"),
            "executable": info_plist.get("CFBundleExecutable"),
            "short_version": info_plist.get("CFBundleShortVersionString"),
            "build_version": info_plist.get("CFBundleVersion"),
            "min_os_version": info_plist.get("MinimumOSVersion"),
            "url_types": info_plist.get("CFBundleURLTypes", []),
            "queried_url_schemes": info_plist.get("LSApplicationQueriesSchemes", []),
            "ats": info_plist.get("NSAppTransportSecurity", {}),
            "background_modes": info_plist.get("UIBackgroundModes", []),
            "bonjour_services": info_plist.get("NSBonjourServices", []),
            "local_network_usage": info_plist.get("NSLocalNetworkUsageDescription"),
            "camera_usage": info_plist.get("NSCameraUsageDescription"),
            "microphone_usage": info_plist.get("NSMicrophoneUsageDescription"),
            "bluetooth_usage": info_plist.get("NSBluetoothAlwaysUsageDescription"),
            "embedded_resource_bundles": bundles,
        },
        "privacy_manifest": privacy_plist,
        "shipped_xcconfigs": xcconfigs,
        "binaries": binaries,
    }
    return report


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Offline Mach-O & iOS IPA bundle triage indexer.")
    parser.add_argument("--ipa", type=Path, default=root / "samples" / "UU_4.50.1_decrypted.ipa")
    parser.add_argument(
        "--app-dir",
        type=Path,
        default=root / "scratch" / "ipa_extract" / "Payload" / "nrd-ios-client.app",
    )
    parser.add_argument("--out", type=Path, default=root / "scratch" / "triage" / "bundle_triage.json")
    args = parser.parse_args(argv)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    report = triage_bundle(root, ipa_path=args.ipa, app_dir=args.app_dir)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")

    print(f"WROTE={args.out}")
    for rel_bin, binfo in report["binaries"].items():
        enc = binfo["encryption_info_64"]
        nsyms = binfo["symtab"].get("nsyms", 0)
        ent_keys = sorted((binfo["codesign"].get("entitlements") or {}).keys())
        print(
            f"BIN={rel_bin} size={binfo['file_size']} sha256={binfo['sha256'][:16]}... "
            f"cryptid={enc['cryptid']} nsyms={nsyms} dylibs={len(binfo['dylibs'])} "
            f"entitlements={ent_keys}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
