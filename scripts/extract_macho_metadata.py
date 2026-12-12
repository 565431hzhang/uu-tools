#!/usr/bin/env python3
"""Deterministic Mach-O metadata, Swift/ObjC reflection, and string/symbol indexer.

Parses __cstring, __swift5_reflstr, __swift5_typeref, __objc_classname, __objc_methname,
and LC_SYMTAB symbols across all 5 binaries into scratch/triage/metadata_index.json so
downstream analysis and verification scripts operate on exact binary offsets.
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from pathlib import Path
from typing import Any

from triage_ipa_bundle import BINARIES_REL, MH_MAGIC_64

sys.dont_write_bytecode = True

URL_RE = re.compile(
    r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}"
    r"|wss?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}"
)
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:163\.com|126\.net|netease\.com|uu\.163\.com|nie\.netease\.com)\b",
    re.I,
)
API_PATH_RE = re.compile(
    r"(?:^|[\"'` ])(/(?:api|v[1-9]|uuremote|nrd|client|user|device|auth|order|pay|stream|turn|signal)"
    r"[A-Za-z0-9_./-]{3,140})"
)
PROTO_RE = re.compile(
    r"\b(?:pb|proto|webrtc|stun|turn|sdp|ice|dtls|srtp|data_channel|datachannel|codec|h264|h265|hevc|av1|opus)\b",
    re.I,
)
CRYPTO_RE = re.compile(
    r"\b(?:AES|RSA|HMAC|SHA256|SHA1|MD5|CCCrypt|SecKey|EVP_|SSL_|TLS|chacha20|ed25519|x25519"
    r"|sign|signature|secret|client_key)\b",
    re.I,
)
STORAGE_RE = re.compile(r"\b(?:MMKV|Keychain|NSUserDefaults|UserDefaults|sqlite|CoreData|xlog|mars)\b", re.I)
SWIFT_MODULE_CLASS_RE = re.compile(r"^_TtC[0-9]+[A-Za-z0-9_]+$")


def _split_nul_strings(buf: bytes, min_len: int = 3) -> list[str]:
    out: list[str] = []
    for raw in buf.split(b"\x00"):
        if len(raw) < min_len:
            continue
        try:
            s = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if s.isprintable():
            out.append(s)
    return out


def _get_section_bytes(data: bytes) -> dict[str, tuple[int, int, bytes]]:
    magic, _cpu, _sub, _ft, ncmds, _sz, _fl, _res = struct.unpack_from("<IIIIIIII", data, 0)
    if magic != MH_MAGIC_64:
        return {}
    out: dict[str, tuple[int, int, bytes]] = {}
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize < 8 or off + cmdsize > len(data):
            break
        if cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
            seg_raw, _vma, _vms, _fo, _fs, _mp, _ip, nsects, _sf = struct.unpack_from("<16sQQQQiiii", data, off + 8)
            seg = seg_raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            for idx in range(nsects):
                s_off = off + 72 + idx * 80
                if s_off + 80 > off + cmdsize:
                    break
                sect_raw, _s, vma, size, foff = struct.unpack_from("<16s16sQQI", data, s_off)
                sect = sect_raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                if foff + size <= len(data):
                    out[f"{seg}.{sect}"] = (vma, foff, data[foff : foff + size])
        off += cmdsize
    return out


def _parse_symtab(data: bytes) -> dict[str, list[str]]:
    magic, _cpu, _sub, _ft, ncmds, _sz, _fl, _res = struct.unpack_from("<IIIIIIII", data, 0)
    if magic != MH_MAGIC_64:
        return {"imports": [], "exports": [], "local_Sample": []}
    off = 32
    symoff = nsyms = stroff = strsize = 0
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == 0x02 and cmdsize >= 24:  # LC_SYMTAB
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", data, off + 8)
            break
        off += cmdsize
    if not nsyms or symoff + nsyms * 16 > len(data) or stroff + strsize > len(data):
        return {"imports": [], "exports": [], "locals": []}

    strtab = data[stroff : stroff + strsize]
    imports: set[str] = set()
    exports: set[str] = set()
    locals_list: list[str] = []
    for i in range(nsyms):
        n_strx, n_type, _n_sect, _n_desc, n_value = struct.unpack_from("<IBBHQ", data, symoff + i * 16)
        if n_strx >= strsize:
            continue
        end = strtab.find(b"\x00", n_strx)
        raw_name = strtab[n_strx:end] if end >= 0 else strtab[n_strx:]
        name = raw_name.decode("utf-8", errors="replace")
        if not name or name == "<redacted>":
            continue
        is_ext = bool(n_type & 0x01)
        n_type_field = n_type & 0x0E
        if n_type_field == 0x0 and is_ext:  # N_UNDF
            imports.add(name)
        elif is_ext and n_value != 0:
            exports.add(name)
        elif len(locals_list) < 500:
            locals_list.append(name)
    return {
        "imports": sorted(imports),
        "exports": sorted(exports),
        "locals_sample": locals_list,
    }


def index_binary(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    sects = _get_section_bytes(data)
    syms = _parse_symtab(data)

    objc_classes = _split_nul_strings(sects.get("__TEXT.__objc_classname", (0, 0, b""))[2], min_len=2)
    objc_methods = _split_nul_strings(sects.get("__TEXT.__objc_methname", (0, 0, b""))[2], min_len=2)
    swift_refl = _split_nul_strings(sects.get("__TEXT.__swift5_reflstr", (0, 0, b""))[2], min_len=2)
    swift_typerefs = _split_nul_strings(sects.get("__TEXT.__swift5_typeref", (0, 0, b""))[2], min_len=3)
    cstrings = _split_nul_strings(sects.get("__TEXT.__cstring", (0, 0, b""))[2], min_len=4)

    urls: set[str] = set()
    domains: set[str] = set()
    api_paths: set[str] = set()
    proto_hits: list[str] = []
    crypto_hits: list[str] = []
    storage_hits: list[str] = []
    source_paths: set[str] = set()

    for s in cstrings:
        for m in URL_RE.finditer(s):
            urls.add(m.group(0))
        for m in DOMAIN_RE.finditer(s):
            domains.add(m.group(0).lower())
        for m in API_PATH_RE.finditer(s):
            api_paths.add(m.group(1))
        if (".cpp" in s or ".swift" in s or ".mm" in s or ".cc" in s or ".hpp" in s) and len(s) < 220:
            if "/" in s or "\\" in s or s.endswith((".swift", ".cpp", ".mm", ".cc")):
                source_paths.add(s)
        if len(s) <= 200:
            if PROTO_RE.search(s) and len(proto_hits) < 400:
                proto_hits.append(s)
            if CRYPTO_RE.search(s) and len(crypto_hits) < 300:
                crypto_hits.append(s)
            if STORAGE_RE.search(s) and len(storage_hits) < 200:
                storage_hits.append(s)

    swift_objc_classes = [c for c in objc_classes if SWIFT_MODULE_CLASS_RE.match(c)]
    native_objc_classes = [c for c in objc_classes if not SWIFT_MODULE_CLASS_RE.match(c)]

    return {
        "counts": {
            "imports": len(syms["imports"]),
            "exports": len(syms["exports"]),
            "objc_classes_total": len(objc_classes),
            "objc_classes_swift": len(swift_objc_classes),
            "objc_classes_native": len(native_objc_classes),
            "objc_methods": len(objc_methods),
            "swift_refl_fields": len(swift_refl),
            "swift_typerefs": len(swift_typerefs),
            "cstrings": len(cstrings),
            "urls": len(urls),
            "domains": len(domains),
            "api_paths": len(api_paths),
            "source_paths": len(source_paths),
        },
        "urls": sorted(urls),
        "domains": sorted(domains),
        "api_paths": sorted(api_paths),
        "source_paths": sorted(source_paths)[:500],
        "swift_objc_classes": sorted(swift_objc_classes),
        "native_objc_classes": sorted(native_objc_classes),
        "swift_refl_sample": swift_refl[:600],
        "imports": syms["imports"],
        "exports": syms["exports"],
        "proto_strings_sample": sorted(set(proto_hits))[:350],
        "crypto_strings_sample": sorted(set(crypto_hits))[:250],
        "storage_strings_sample": sorted(set(storage_hits))[:180],
    }


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Offline Mach-O Swift/ObjC reflection and string/symbol indexer.")
    parser.add_argument(
        "--app-dir",
        type=Path,
        default=root / "scratch" / "ipa_extract" / "Payload" / "nrd-ios-client.app",
    )
    parser.add_argument("--out-dir", type=Path, default=root / "scratch" / "triage")
    args = parser.parse_args(argv)

    app_dir = args.app_dir
    triage_dir = args.out_dir
    triage_dir.mkdir(parents=True, exist_ok=True)

    full_index: dict[str, Any] = {}
    for rel_bin in BINARIES_REL:
        info = index_binary(app_dir / rel_bin)
        full_index[rel_bin] = info
        slug = Path(rel_bin).name.lower()
        (triage_dir / f"meta_{slug}.json").write_text(
            json.dumps(info, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        print(f"INDEXED={rel_bin} counts={info['counts']}")

    (triage_dir / "metadata_index.json").write_text(
        json.dumps(full_index, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
