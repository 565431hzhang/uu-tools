#!/usr/bin/env python3
"""Deterministic offline NSIS / PE triage indexer for Windows UU Remote (`samples/uuyc_4.50.0.exe`).

Catalogs all extracted files under `scratch/win_extract/`, parses PE32/PE32+ headers, sections,
security mitigations (ASLR, DEP/NX, CFG, Authenticode security directory), export tables, imported DLLs,
and compiler/runtime fingerprints (MSVC C++, Go `pclntab`, Rust, Qt5, WebView2), writing
`scratch/triage/win_triage.json`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Any

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
INSTALLER_PATH = ROOT / "samples" / "uuyc_4.50.0.exe"
EXTRACT_DIR = ROOT / "scratch" / "win_extract"
OUT_JSON = ROOT / "scratch" / "triage" / "win_triage.json"

FIRST_PARTY_NAMES = frozenset(
    {
        "GameViewer.exe",
        "GameViewerServer.exe",
        "GameViewerService.exe",
        "GameViewerHealthd.exe",
        "GameViewerLauncher.exe",
        "streamer.dll",
        "StreamerCodecDetector.exe",
        "uuyc-cli.exe",
        "uuyc-mux.exe",
        "conpty_bridge.exe",
        "cleanup_utils.exe",
        "Upgrade.exe",
        "Uninstall.exe",
        "DriverHelper.exe",
        "GameViewerIddDriver.dll",
        "uuycinput.sys",
        "uuycinputmf.sys",
        "nevaudio.sys",
        "Nevaudiosdk.dll",
        "nemu-api.dll",
        "remote-nemu-api.dll",
        "nrd_renderer_ipc.dll",
        "UURemoteHelper.dll",
    }
)


def _rva_to_offset(rva: int, sections: list[dict[str, Any]]) -> int | None:
    for sec in sections:
        va = sec["virtual_address"]
        vsz = max(sec["virtual_size"], sec["raw_size"])
        if va <= rva < va + vsz:
            off = sec["raw_ptr"] + (rva - va)
            if off < sec["raw_ptr"] + sec["raw_size"]:
                return off
    return None


def _read_cstr(buf: bytes, off: int | None, max_len: int = 256) -> str:
    if off is None or off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off, min(len(buf), off + max_len))
    raw = buf[off : (end if end != -1 else min(len(buf), off + max_len))]
    return raw.decode("utf-8", "replace")


def parse_pe_metadata(data: bytes) -> dict[str, Any] | None:
    if len(data) < 0x100 or data[:2] != b"MZ":
        return None
    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return None

    machine, num_sections, timestamp, _sym_ptr, _num_syms, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, e_lfanew + 4
    )
    opt_off = e_lfanew + 24
    if opt_off + opt_size > len(data) or opt_size < 24:
        return None

    (magic,) = struct.unpack_from("<H", data, opt_off)
    is_pe64 = magic == 0x20B
    if not is_pe64 and magic != 0x10B:
        return None

    arch = {0x8664: "x64", 0x014C: "x86", 0xAA64: "arm64"}.get(machine, f"0x{machine:04x}")
    if is_pe64:
        (entry_rva,) = struct.unpack_from("<I", data, opt_off + 16)
        (image_base,) = struct.unpack_from("<Q", data, opt_off + 24)
        subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
        (num_rva_sizes,) = struct.unpack_from("<I", data, opt_off + 108)
        dd_off = opt_off + 112
    else:
        (entry_rva,) = struct.unpack_from("<I", data, opt_off + 16)
        (image_base,) = struct.unpack_from("<I", data, opt_off + 28)
        subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
        (num_rva_sizes,) = struct.unpack_from("<I", data, opt_off + 92)
        dd_off = opt_off + 96

    data_dirs: list[tuple[int, int]] = []
    for i in range(min(num_rva_sizes, 16)):
        if dd_off + (i + 1) * 8 <= opt_off + opt_size:
            data_dirs.append(struct.unpack_from("<II", data, dd_off + i * 8))
        else:
            data_dirs.append((0, 0))

    sec_table_off = opt_off + opt_size
    sections: list[dict[str, Any]] = []
    for i in range(num_sections):
        soff = sec_table_off + i * 40
        if soff + 40 > len(data):
            break
        raw_name, vsz, va, rawsz, rawptr = struct.unpack_from("<8sIIII", data, soff)
        (schars,) = struct.unpack_from("<I", data, soff + 36)
        sname = raw_name.split(b"\x00", 1)[0].decode("ascii", "replace")
        sections.append(
            {
                "name": sname,
                "virtual_address": va,
                "virtual_size": vsz,
                "raw_ptr": rawptr,
                "raw_size": rawsz,
                "characteristics": f"0x{schars:08x}",
            }
        )

    # Exports (DataDirectory[0])
    exports: list[str] = []
    exp_rva, exp_sz = data_dirs[0] if len(data_dirs) > 0 else (0, 0)
    if exp_rva and exp_sz:
        eoff = _rva_to_offset(exp_rva, sections)
        if eoff is not None and eoff + 40 <= len(data):
            num_funcs, num_names, _funcs_rva, names_rva, _ords_rva = struct.unpack_from("<IIIII", data, eoff + 20)
            noff = _rva_to_offset(names_rva, sections)
            if noff is not None:
                for idx in range(min(num_names, 500)):
                    if noff + (idx + 1) * 4 > len(data):
                        break
                    (nrva,) = struct.unpack_from("<I", data, noff + idx * 4)
                    ename = _read_cstr(data, _rva_to_offset(nrva, sections))
                    if ename:
                        exports.append(ename)

    # Imports (DataDirectory[1])
    imported_dlls: list[str] = []
    imp_rva, imp_sz = data_dirs[1] if len(data_dirs) > 1 else (0, 0)
    if imp_rva and imp_sz:
        ioff = _rva_to_offset(imp_rva, sections)
        if ioff is not None:
            pos = ioff
            while pos + 20 <= len(data) and len(imported_dlls) < 200:
                oft, _ts, _fwd, name_rva, ft = struct.unpack_from("<IIIII", data, pos)
                if oft == 0 and name_rva == 0 and ft == 0:
                    break
                dname = _read_cstr(data, _rva_to_offset(name_rva, sections))
                if dname:
                    imported_dlls.append(dname)
                pos += 20

    # Security / Authenticode (DataDirectory[4] uses raw file offset!)
    sec_off, sec_sz = data_dirs[4] if len(data_dirs) > 4 else (0, 0)

    # Runtime / compiler fingerprint
    runtime_tags: list[str] = []
    if b"go1." in data and (b"runtime.main" in data or any(s["name"] == ".symtab" for s in sections)):
        idx_go = data.find(b"go1.")
        go_ver = data[idx_go : idx_go + 16].split(b"\x00", 1)[0].decode("ascii", "ignore")
        runtime_tags.append(f"Go({go_ver[:12]})")
    if b"rust_eh_personality" in data or b"/rustc/" in data:
        runtime_tags.append("Rust")
    if any(d.lower().startswith("qt5") for d in imported_dlls):
        runtime_tags.append("Qt5")
    if any("webview2" in d.lower() for d in imported_dlls) or b"CreateCoreWebView2Environment" in data:
        runtime_tags.append("WebView2")
    if any(d.lower() in ("ntoskrnl.exe", "wdFLdr.sys".lower()) for d in imported_dlls) or subsystem == 1:
        runtime_tags.append("WindowsDriver")
    if not runtime_tags:
        runtime_tags.append("MSVC_C_CPP")

    return {
        "arch": arch,
        "pe64": is_pe64,
        "image_base": f"0x{image_base:x}",
        "entry_rva": f"0x{entry_rva:x}",
        "subsystem": subsystem,
        "characteristics": f"0x{characteristics:04x}",
        "mitigations": {
            "aslr": bool(dll_chars & 0x0040),
            "high_entropy_va": bool(dll_chars & 0x0020),
            "dep_nx": bool(dll_chars & 0x0100),
            "cfg": bool(dll_chars & 0x4000),
            "authenticode_present": bool(sec_off and sec_sz),
            "authenticode_size": sec_sz,
        },
        "runtime_tags": runtime_tags,
        "sections": sections,
        "export_count": len(exports),
        "exports_sample": exports[:60],
        "imported_dlls": imported_dlls,
    }


def build_win_triage(
    installer_path: Path = INSTALLER_PATH,
    extract_dir: Path = EXTRACT_DIR,
    out_json: Path = OUT_JSON,
) -> dict[str, Any]:
    if not extract_dir.is_dir():
        raise FileNotFoundError(f"Missing extracted Windows directory: {extract_dir}")

    installer_info: dict[str, Any] = {"present": installer_path.is_file()}
    if installer_path.is_file():
        raw_inst = installer_path.read_bytes()
        inst_rel = (
            installer_path.relative_to(ROOT).as_posix()
            if installer_path.is_relative_to(ROOT)
            else str(installer_path)
        )
        installer_info.update(
            {
                "path": inst_rel,
                "size": len(raw_inst),
                "sha256": hashlib.sha256(raw_inst).hexdigest(),
                "nsis_header_offset": f"0x{raw_inst.find(b'NullsoftInst'):x}",
            }
        )

    files = sorted(p for p in extract_dir.rglob("*") if p.is_file())
    first_party_binaries: list[dict[str, Any]] = []
    all_entries: list[dict[str, Any]] = []
    streamer_cfg: Any = None

    for fp in files:
        rel = fp.relative_to(extract_dir).as_posix()
        raw = fp.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        entry: dict[str, Any] = {
            "rel_path": rel,
            "name": fp.name,
            "size": len(raw),
            "sha256": sha,
            "first_party": fp.name in FIRST_PARTY_NAMES or fp.suffix.lower() == ".sig",
        }
        if fp.name == "streamer-config.json":
            try:
                streamer_cfg = json.loads(raw.decode("utf-8"))
            except Exception:
                streamer_cfg = raw.decode("utf-8", "replace")

        pe = parse_pe_metadata(raw)
        if pe is not None:
            entry["pe"] = pe
            if fp.name in FIRST_PARTY_NAMES:
                first_party_binaries.append(
                    {
                        "rel_path": rel,
                        "name": fp.name,
                        "size": len(raw),
                        "sha256": sha,
                        "arch": pe["arch"],
                        "image_base": pe["image_base"],
                        "runtime_tags": pe["runtime_tags"],
                        "mitigations": pe["mitigations"],
                        "text_size": next((s["virtual_size"] for s in pe["sections"] if s["name"] == ".text"), 0),
                        "export_count": pe["export_count"],
                        "exports_sample": pe["exports_sample"],
                        "imported_dlls": pe["imported_dlls"],
                    }
                )
        all_entries.append(entry)

    report = {
        "installer": installer_info,
        "total_extracted_files": len(all_entries),
        "total_uncompressed_bytes": sum(e["size"] for e in all_entries),
        "streamer_config": streamer_cfg,
        "first_party_pe_count": len(first_party_binaries),
        "first_party_binaries": first_party_binaries,
        "files": all_entries,
    }
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline Windows NSIS / PE triage indexer for UU Remote.")
    parser.add_argument("--installer", type=Path, default=INSTALLER_PATH, help="Path to NSIS installer .exe")
    parser.add_argument("--extract-dir", type=Path, default=EXTRACT_DIR, help="Path to unpacked NSIS payload directory")
    parser.add_argument("--out", type=Path, default=OUT_JSON, help="Output triage JSON path")
    args = parser.parse_args(argv)

    rep = build_win_triage(installer_path=args.installer, extract_dir=args.extract_dir, out_json=args.out)
    print(
        json.dumps(
            {
                "installer_sha256": rep["installer"].get("sha256"),
                "total_extracted_files": rep["total_extracted_files"],
                "total_uncompressed_bytes": rep["total_uncompressed_bytes"],
                "first_party_pe_count": rep["first_party_pe_count"],
                "streamer_config": rep["streamer_config"],
                "first_party_summary": [
                    {
                        "name": b["name"],
                        "size": b["size"],
                        "arch": b["arch"],
                        "runtime": b["runtime_tags"],
                        "exports": b["export_count"],
                    }
                    for b in rep["first_party_binaries"]
                ],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
