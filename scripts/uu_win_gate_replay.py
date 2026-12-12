"""Verify, relocate, or emit Frida runtime hooks for Windows PC PE64 client/host gates.

Exit codes:
  0 = all targets unchanged (or --verify-patched succeeded, or --update-sites applied)
  3 = method unchanged, RVAs slid uniquely; re-run with --update-sites before patching
  2 = method changed (or missing/invalid PE64); re-analyze before applying
  1 = usage / missing config error
"""
from __future__ import annotations

import argparse
import copy
import json
from collections.abc import Iterable
from pathlib import Path
import struct
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_WIN_DIR = ROOT / "scratch" / "win_extract" / "$_38_"
DEFAULT_SITES_PATH = Path(__file__).with_name("win_sites.json")

IMAGE_FILE_MACHINE_AMD64 = 0x8664
PE32_PLUS_MAGIC = 0x20B

UNCHANGED = "UNCHANGED"
SLID = "SLID"
CHANGED = "CHANGED"
ALREADY = "ALREADY_PATCHED"


def parse_pe64(blob: bytes) -> tuple[int, list[tuple[str, int, int, int, int, int]]]:
    """Return (image_base, [(name, rva, vsize, raw_off, raw_size, characteristics), ...])."""
    if len(blob) < 0x100 or blob[:2] != b"MZ":
        raise ValueError("not a PE executable (missing MZ header)")
    e_lfanew = struct.unpack_from("<I", blob, 0x3C)[0]
    if e_lfanew + 24 > len(blob):
        raise ValueError("truncated PE header")
    sig, machine, nsects = struct.unpack_from("<IHH", blob, e_lfanew)
    if sig != 0x00004550:
        raise ValueError(f"invalid PE signature {sig:#x}")
    if machine != IMAGE_FILE_MACHINE_AMD64:
        raise ValueError(f"unsupported PE machine {machine:#x}; x86_64 ({IMAGE_FILE_MACHINE_AMD64:#x}) required")
    opt_sz = struct.unpack_from("<H", blob, e_lfanew + 20)[0]
    opt_off = e_lfanew + 24
    if opt_off + opt_sz > len(blob) or opt_sz < 32:
        raise ValueError("truncated PE optional header")
    magic = struct.unpack_from("<H", blob, opt_off)[0]
    if magic != PE32_PLUS_MAGIC:
        raise ValueError(f"unsupported PE optional magic {magic:#x}; PE32+ required")
    image_base = struct.unpack_from("<Q", blob, opt_off + 24)[0]
    sec_off = opt_off + opt_sz
    if sec_off + nsects * 40 > len(blob):
        raise ValueError("truncated PE section table")
    secs: list[tuple[str, int, int, int, int, int]] = []
    for i in range(nsects):
        off = sec_off + i * 40
        name = blob[off : off + 8].split(b"\0", 1)[0].decode("ascii", "replace")
        vsz, va, rsz, rptr, _, _, _, _, ch = struct.unpack_from("<9I", blob, off + 8)
        secs.append((name, va, vsz, rptr, rsz, ch))
    return image_base, secs


def rva_to_off(secs: list[tuple[str, int, int, int, int, int]], rva: int) -> int | None:
    """Convert RVA inside a PE64 section to raw file offset, or None."""
    for _n, va, vsz, rptr, rsz, _ch in secs:
        span = min(vsz, rsz) if vsz else rsz
        if va <= rva < va + span:
            return rptr + (rva - va)
    return None


def get_text_section(secs: list[tuple[str, int, int, int, int, int]]) -> tuple[int, int, int]:
    """Return (rva, raw_off, raw_size) of the executable .text section."""
    for n, va, vsz, rptr, rsz, _ch in secs:
        if n == ".text":
            return va, rptr, min(vsz, rsz) if vsz else rsz
    raise ValueError("missing .text section in PE64")


def _parse_hex_addr(raw: Any, label: str) -> int:
    if not isinstance(raw, str) or not raw.strip() or raw.strip() != raw:
        raise ValueError(f"{label}: expected clean 0x-prefixed hex string, got {raw!r}")
    if not raw.lower().startswith("0x"):
        raise ValueError(f"{label}: hex address {raw!r} must start with '0x'")
    val = int(raw, 16)
    if val < 0:
        raise ValueError(f"{label}: hex address {raw!r} must be non-negative")
    return val


def _parse_clean_hex(raw: Any, label: str) -> bytes:
    if not isinstance(raw, str) or not raw.strip() or raw.strip() != raw:
        raise ValueError(f"{label}: expected clean hex string, got {raw!r}")
    data = bytes.fromhex(raw)
    if not data:
        raise ValueError(f"{label}: hex bytes must be non-empty")
    return data


def validate_win_sites_config(cfg: dict[str, Any]) -> None:
    """Enforce schema, byte-length parity, mask invariant, and non-overlapping RVAs."""
    if not isinstance(cfg, dict):
        raise ValueError("win_sites.json root must be a JSON object")
    version = cfg.get("version")
    if not isinstance(version, str) or not version.strip():
        raise ValueError("win_sites.json: 'version' must be a non-empty string")
    if cfg.get("arch") != "x86_64":
        raise ValueError(f"unsupported arch: {cfg.get('arch')!r}")
    targets = cfg.get("targets")
    if not isinstance(targets, dict) or not targets:
        raise ValueError("win_sites.json must contain non-empty targets mapping")

    seen_names: set[str] = set()
    for exe_name, tcfg in targets.items():
        if not isinstance(tcfg, dict):
            raise ValueError(f"{exe_name}: target config must be an object")
        must_strings = tcfg.get("must_strings")
        if not isinstance(must_strings, list) or not must_strings:
            raise ValueError(f"{exe_name}: must_strings must be a non-empty list")
        for idx, s in enumerate(must_strings):
            if not isinstance(s, str) or not s:
                raise ValueError(f"{exe_name}: must_strings[{idx}] must be a non-empty string")
        replaces = tcfg.get("replaces")
        if not isinstance(replaces, list) or not replaces:
            raise ValueError(f"{exe_name}: replaces must be a non-empty list")
        intervals: list[tuple[int, int, str]] = []
        for site in replaces:
            if not isinstance(site, dict):
                raise ValueError(f"{exe_name}: site entry must be an object")
            name = site.get("name")
            if not isinstance(name, str) or not name.strip():
                raise ValueError(f"{exe_name}: site missing non-empty 'name'")
            if name in seen_names:
                raise ValueError(f"{exe_name}/{name}: duplicate site name")
            seen_names.add(name)
            rva = _parse_hex_addr(site.get("rva"), f"{exe_name}/{name}.rva")
            if site.get("va") is not None:
                va = _parse_hex_addr(site.get("va"), f"{exe_name}/{name}.va")
                if va <= rva:
                    raise ValueError(f"{exe_name}/{name}: va {va:#x} must exceed rva {rva:#x}")
            old_b = _parse_clean_hex(site.get("old"), f"{exe_name}/{name}.old")
            new_b = _parse_clean_hex(site.get("new"), f"{exe_name}/{name}.new")
            if len(old_b) != len(new_b):
                raise ValueError(f"{exe_name}/{name}: old and new must be non-empty and equal length")
            if old_b == new_b:
                raise ValueError(f"{exe_name}/{name}: old and new must differ")
            sig = site.get("sig")
            if not isinstance(sig, dict):
                raise ValueError(f"{exe_name}/{name}: sig must be an object")
            val_b = _parse_clean_hex(sig.get("val"), f"{exe_name}/{name}.sig.val")
            msk_b = _parse_clean_hex(sig.get("mask"), f"{exe_name}/{name}.sig.mask")
            if len(val_b) != len(msk_b):
                raise ValueError(f"{exe_name}/{name}: invalid sig val/mask lengths")
            if any((v & m) != v for v, m in zip(val_b, msk_b, strict=True)):
                raise ValueError(f"{exe_name}/{name}: sig fails (val & mask) == val invariant")
            boff = sig.get("byte_offset", 0)
            if isinstance(boff, bool) or not isinstance(boff, int) or boff < 0 or boff + len(old_b) > len(val_b):
                raise ValueError(f"{exe_name}/{name}: byte_offset {boff!r} out of sig window bounds")
            intervals.append((rva, rva + len(old_b), name))
        intervals.sort()
        for idx in range(len(intervals) - 1):
            s0, e0, n0 = intervals[idx]
            s1, _e1, n1 = intervals[idx + 1]
            if e0 > s1:
                raise ValueError(f"{exe_name}: overlapping sites {n0} and {n1}")


def scan_masked_sig_rvas(
    blob: bytes,
    secs: list[tuple[str, int, int, int, int, int]],
    sig: dict[str, Any],
) -> list[int]:
    """Return sorted site RVAs in .text matching masked x86_64 `sig`."""
    t_rva, t_off, t_sz = get_text_section(secs)
    tb = blob[t_off : t_off + t_sz]
    val_b = bytes.fromhex(sig["val"])
    msk_b = bytes.fromhex(sig["mask"])
    boff = int(sig.get("byte_offset", 0))
    wlen = len(val_b)

    best_off, best_len, cur = 0, 0, 0
    for idx, m in enumerate(msk_b):
        if m == 0xFF:
            cur += 1
        else:
            if cur > best_len:
                best_len, best_off = cur, idx - cur
            cur = 0
    if cur > best_len:
        best_len, best_off = cur, len(msk_b) - cur

    hits: list[int] = []
    if best_len >= 4:
        needle = val_b[best_off : best_off + best_len]
        pos = 0
        while True:
            found = tb.find(needle, pos)
            if found < 0:
                break
            start = found - best_off
            pos = found + 1
            if 0 <= start and start + wlen <= len(tb):
                if all((tb[start + k] & msk_b[k]) == val_b[k] for k in range(wlen)):
                    hits.append(t_rva + start + boff)
    else:
        for start in range(0, len(tb) - wlen + 1):
            if all((tb[start + k] & msk_b[k]) == val_b[k] for k in range(wlen)):
                hits.append(t_rva + start + boff)
    return sorted(set(hits))


def resolve_pe_site_candidates(
    blob: bytes,
    secs: list[tuple[str, int, int, int, int, int]],
    site: dict[str, Any],
    *,
    allow_patched: bool = False,
) -> list[int]:
    """Scan .text for sig matches whose site bytes match `old` (or `new` when allow_patched)."""
    expect = bytes.fromhex(site["old"])
    already = bytes.fromhex(site["new"])
    valid: list[int] = []
    for rva in scan_masked_sig_rvas(blob, secs, site["sig"]):
        off = rva_to_off(secs, rva)
        if off is None or off + len(expect) > len(blob):
            continue
        got = blob[off : off + len(expect)]
        if got == expect or (allow_patched and got == already):
            valid.append(rva)
    return valid


def inspect_pe_target(
    blob: bytes,
    exe_name: str,
    tcfg: dict[str, Any],
    *,
    verify_patched: bool = False,
) -> tuple[int, dict[str, Any], list[str]]:
    """Inspect one PE64 target against its `win_sites.json` section."""
    image_base, secs = parse_pe64(blob)
    updated = copy.deepcopy(tcfg)
    lines: list[str] = [f"target={exe_name} image_base={image_base:#x} size={len(blob)}"]

    missing_strings = [s for s in tcfg.get("must_strings", []) if s.encode("utf-8") not in blob]
    for s in tcfg.get("must_strings", []):
        lines.append(f"{'MISS' if s in missing_strings else 'OK  '} {s!r}")

    if missing_strings:
        lines.append(f"CHANGED  {exe_name}: missing {len(missing_strings)} anchor string(s)")
        return 2, updated, lines

    changed = 0
    slid = 0
    for idx, site in enumerate(tcfg["replaces"]):
        name = site["name"]
        rva = int(site["rva"], 16)
        old_b = bytes.fromhex(site["old"])
        new_b = bytes.fromhex(site["new"])
        off = rva_to_off(secs, rva)
        if off is None or off + len(old_b) > len(blob):
            got = b""
        else:
            got = blob[off : off + len(old_b)]

        if verify_patched:
            if got == new_b:
                lines.append(f"{ALREADY:15s} {name} rva={rva:#x}")
            elif got == old_b:
                lines.append(f"UNPATCHED        {name} rva={rva:#x}")
                changed += 1
            else:
                lines.append(f"{CHANGED:15s} {name} rva={rva:#x} got={got.hex()}")
                changed += 1
            continue

        if got == old_b:
            lines.append(f"{UNCHANGED:15s} {name} rva={rva:#x}")
        elif got == new_b:
            lines.append(f"{ALREADY:15s} {name} rva={rva:#x}")
        else:
            cands = resolve_pe_site_candidates(blob, secs, site)
            if len(cands) == 1:
                new_rva = cands[0]
                slid += 1
                updated["replaces"][idx]["rva"] = f"{new_rva:#x}"
                updated["replaces"][idx]["va"] = f"{image_base + new_rva:#x}"
                lines.append(f"{SLID:15s} {name} old_rva={rva:#x} -> new_rva={new_rva:#x}")
            else:
                changed += 1
                lines.append(f"{CHANGED:15s} {name} rva={rva:#x} candidates={len(cands)}")

    if changed:
        return 2, updated, lines
    if slid:
        return 3, updated, lines
    return 0, updated, lines


def resolve_win_dir(win_dir: Path, target_names: Iterable[str] | None = None) -> Path:
    """Resolve binary folder across flat install dir, NSIS `$_38_`, or `bin/` subdirectory."""
    names = tuple(target_names) if target_names is not None else ("GameViewer.exe", "GameViewerServer.exe")
    if any((win_dir / name).is_file() for name in names):
        return win_dir
    for sub_name in ("$_38_", "bin"):
        candidate = win_dir / sub_name
        if candidate.is_dir() and any((candidate / name).is_file() for name in names):
            return candidate
    return win_dir


def inspect_all_targets(
    win_dir: Path,
    cfg: dict[str, Any],
    *,
    verify_patched: bool = False,
) -> tuple[int, dict[str, Any], list[str]]:
    """Inspect every target PE under `win_dir`, returning (status, updated_cfg, lines)."""
    validate_win_sites_config(cfg)
    resolved_dir = resolve_win_dir(win_dir, cfg["targets"].keys())
    updated_cfg = copy.deepcopy(cfg)
    all_lines: list[str] = []
    worst = 0
    for exe_name, tcfg in cfg["targets"].items():
        pe_path = resolved_dir / exe_name
        if not pe_path.is_file():
            all_lines.append(f"CHANGED  missing PE file: {pe_path}")
            return 2, updated_cfg, all_lines
        status, upd_tcfg, lines = inspect_pe_target(
            pe_path.read_bytes(),
            exe_name,
            tcfg,
            verify_patched=verify_patched,
        )
        updated_cfg["targets"][exe_name] = upd_tcfg
        all_lines.extend(lines)
        all_lines.append("")
        if status == 2:
            worst = 2
        elif status == 3 and worst == 0:
            worst = 3
    if worst == 3:
        try:
            validate_win_sites_config(updated_cfg)
        except ValueError as exc:
            all_lines.append(f"CHANGED  relocated sites failed validation: {exc}")
            return 2, updated_cfg, all_lines
    return worst, updated_cfg, all_lines


def render_frida_win_hooks_js(cfg: dict[str, Any]) -> str:
    """Render an ASLR-safe Frida live-memory patch script from validated `win_sites.json`."""
    validate_win_sites_config(cfg)
    entries = {
        exe_name: [
            {
                "name": s["name"],
                "rva": s["rva"],
                "oldHex": s["old"],
                "newHex": s["new"],
            }
            for s in tcfg["replaces"]
        ]
        for exe_name, tcfg in cfg["targets"].items()
    }
    payload = json.dumps(entries, indent=2)
    return (
        "// Auto-generated by scripts/uu_win_gate_replay.py from scripts/win_sites.json\n"
        "// Safe runtime memory hooks for Authenticode-signed Windows GameViewer.exe / GameViewerServer.exe.\n"
        "'use strict';\n\n"
        f"const WIN_GATE_TARGETS = {payload};\n\n"
        "function hexToBytes(hex) {\n"
        "  const out = [];\n"
        "  for (let i = 0; i < hex.length; i += 2) out.push(parseInt(hex.slice(i, i + 2), 16));\n"
        "  return out;\n"
        "}\n\n"
        "function bytesMatch(ptrVal, expected) {\n"
        "  try {\n"
        "    const buf = ptrVal.readByteArray(expected.length);\n"
        "    if (!buf || buf.byteLength !== expected.length) return false;\n"
        "    const raw = new Uint8Array(buf);\n"
        "    for (let i = 0; i < expected.length; i++) if (raw[i] !== expected[i]) return false;\n"
        "    return true;\n"
        "  } catch (_err) {\n"
        "    return false;\n"
        "  }\n"
        "}\n\n"
        "function resolveLoadedModule(modName) {\n"
        "  const direct = Process.findModuleByName(modName);\n"
        "  if (direct) return direct;\n"
        "  const low = modName.toLowerCase();\n"
        "  for (const m of Process.enumerateModules()) {\n"
        "    if (m.name.toLowerCase() === low) return m;\n"
        "  }\n"
        "  return null;\n"
        "}\n\n"
        "function applyWinGatePatches() {\n"
        "  for (const [modName, sites] of Object.entries(WIN_GATE_TARGETS)) {\n"
        "    const mod = resolveLoadedModule(modName);\n"
        "    if (!mod) continue;\n"
        "    console.log('[uu-win-gates] attached module=' + mod.name + ' base=' + mod.base);\n"
        "    for (const site of sites) {\n"
        "      const addr = mod.base.add(parseInt(site.rva, 16));\n"
        "      const oldBytes = hexToBytes(site.oldHex);\n"
        "      const newBytes = hexToBytes(site.newHex);\n"
        "      if (bytesMatch(addr, newBytes)) {\n"
        "        console.log('[uu-win-gates] ALREADY_PATCHED ' + site.name + ' @ ' + addr);\n"
        "        continue;\n"
        "      }\n"
        "      if (!bytesMatch(addr, oldBytes)) {\n"
        "        console.error('[uu-win-gates] DRIFT_SKIP ' + site.name + ' @ ' + addr + ' (version drift)');\n"
        "        continue;\n"
        "      }\n"
        "      Memory.patchCode(addr, newBytes.length, (code) => {\n"
        "        code.writeByteArray(newBytes);\n"
        "      });\n"
        "      console.log('[uu-win-gates] PATCHED ' + site.name + ' @ ' + addr);\n"
        "    }\n"
        "  }\n"
        "}\n\n"
        "setImmediate(applyWinGatePatches);\n"
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify or relocate Windows PC PE64 client/host gates.")
    ap.add_argument(
        "--win-dir",
        type=Path,
        default=DEFAULT_WIN_DIR,
        help="directory containing GameViewer.exe and GameViewerServer.exe",
    )
    ap.add_argument("--sites", type=Path, default=DEFAULT_SITES_PATH, help="win_sites.json path")
    ap.add_argument("--update-sites", action="store_true", help="write relocated RVAs/VAs when SLID")
    ap.add_argument("--verify-patched", action="store_true", help="require every site to be ALREADY_PATCHED")
    ap.add_argument("--emit-frida", type=Path, default=None, help="write ASLR-safe Frida live-memory hook script")
    args = ap.parse_args(argv)

    if args.update_sites and args.verify_patched:
        print("--update-sites and --verify-patched are mutually exclusive", file=sys.stderr)
        return 1
    if not args.sites.is_file():
        print(f"missing sites config {args.sites}", file=sys.stderr)
        return 1
    try:
        cfg = json.loads(args.sites.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        print(f"invalid JSON in {args.sites}: {exc}", file=sys.stderr)
        return 1

    status, updated_cfg, lines = inspect_all_targets(
        args.win_dir,
        cfg,
        verify_patched=args.verify_patched,
    )
    for ln in lines:
        print(ln)

    if args.emit_frida is not None:
        if status == 2:
            print("Refusing --emit-frida because target binaries failed verification.", file=sys.stderr)
            return 2
        emit_cfg = updated_cfg if status == 3 else cfg
        args.emit_frida.parent.mkdir(parents=True, exist_ok=True)
        args.emit_frida.write_text(render_frida_win_hooks_js(emit_cfg), encoding="utf-8", newline="\n")
        print(f"wrote Frida runtime hooks -> {args.emit_frida}")

    if args.verify_patched:
        total = sum(len(t["replaces"]) for t in cfg["targets"].values())
        if status != 0:
            print("WINDOWS PATCH INCOMPLETE OR DRIFTED — rebuild with scripts/patch_win_gates.py.")
            return 2
        print(f"WINDOWS PATCH VERIFIED ({total}/{total} sites patched).")
        return 0

    if status == 2:
        return 2
    if status == 3:
        if args.update_sites:
            tmp = args.sites.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(updated_cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
            tmp.replace(args.sites)
            print(f"RVA SLID -> updated {args.sites}")
            return 0
        print("METHOD UNCHANGED (RVA SLID). Re-run with --update-sites first.")
        return 3

    print("WINDOWS METHOD UNCHANGED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
