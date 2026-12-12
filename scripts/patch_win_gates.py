"""Build unsigned lab PE64 copies + Frida runtime hooks under scratch/win_test/.

Never modifies samples/ or external system directories (e.g. Program Files).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import uu_win_gate_replay as replay  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SCRATCH_ROOT = (ROOT / "scratch").resolve()
SAMPLES_ROOT = (ROOT / "samples").resolve()
DEFAULT_OUT_DIR = ROOT / "scratch" / "win_test"


def ensure_safe_lab_dir(out_dir: Path) -> Path:
    """Refuse outputs outside workspace scratch/ (never write samples/ or installed app dirs)."""
    resolved = out_dir.resolve()
    if resolved == SAMPLES_ROOT or SAMPLES_ROOT in resolved.parents:
        raise ValueError(f"refusing to write patched Windows binaries under samples/: {resolved}")
    if resolved != SCRATCH_ROOT and SCRATCH_ROOT not in resolved.parents:
        raise ValueError(f"refusing output outside workspace scratch/: {resolved}")
    return resolved


def patch_pe_target(blob: bytes, exe_name: str, tcfg: dict[str, object]) -> tuple[bytes, list[str]]:
    """Apply `replaces` sites to an in-memory PE64 buffer and return (patched_bytes, log)."""
    _ibase, secs = replay.parse_pe64(blob)
    buf = bytearray(blob)
    log: list[str] = []
    for site in tcfg["replaces"]:  # type: ignore[index]
        name = site["name"]
        rva = int(site["rva"], 16)
        old_b = bytes.fromhex(site["old"])
        new_b = bytes.fromhex(site["new"])
        off = replay.rva_to_off(secs, rva)
        if off is None or off + len(old_b) > len(buf):
            raise RuntimeError(f"{exe_name}/{name}: RVA {rva:#x} out of PE64 bounds")
        got = bytes(buf[off : off + len(old_b)])
        if got == new_b:
            log.append(f"ALREADY_PATCHED {exe_name}:{name} rva={rva:#x} off={off:#x}")
            continue
        if got != old_b:
            raise RuntimeError(f"{exe_name}/{name}: expected {old_b.hex()} at {rva:#x}, found {got.hex()}")
        buf[off : off + len(new_b)] = new_b
        log.append(f"PATCHED {exe_name}:{name} rva={rva:#x} off={off:#x} old={old_b.hex()} new={new_b.hex()}")
    return bytes(buf), log


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Patch Windows PC PE64 gates into scratch/win_test/ and emit Frida JS.")
    ap.add_argument(
        "--win-dir",
        type=Path,
        default=replay.DEFAULT_WIN_DIR,
        help="directory containing original GameViewer.exe / GameViewerServer.exe",
    )
    ap.add_argument("--sites", type=Path, default=replay.DEFAULT_SITES_PATH, help="win_sites.json path")
    ap.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_DIR,
        help="output directory inside scratch/ (default scratch/win_test/)",
    )
    ap.add_argument(
        "--frida-out",
        type=Path,
        default=None,
        help="optional Frida runtime hook path inside scratch/ (default <out-dir>/frida_win_gates.js)",
    )
    args = ap.parse_args(argv)

    out_dir = ensure_safe_lab_dir(args.out_dir)
    frida_out = ensure_safe_lab_dir(args.frida_out) if args.frida_out is not None else out_dir / "frida_win_gates.js"

    cfg = json.loads(args.sites.read_text(encoding="utf-8-sig"))
    win_dir = replay.resolve_win_dir(args.win_dir, cfg["targets"].keys())
    status, _updated, lines = replay.inspect_all_targets(win_dir, cfg)
    if status != 0:
        for ln in lines:
            print(ln)
        print(f"Pre-patch Windows replay check failed with status {status}; aborting.", file=sys.stderr)
        return status

    out_dir.mkdir(parents=True, exist_ok=True)
    for exe_name, tcfg in cfg["targets"].items():
        src = win_dir / exe_name
        patched_bytes, logs = patch_pe_target(src.read_bytes(), exe_name, tcfg)
        for ln in logs:
            print(ln)
        dst = out_dir / exe_name
        dst.write_bytes(patched_bytes)
        print(f"wrote {dst} ({len(patched_bytes):,} B)")

    frida_out.parent.mkdir(parents=True, exist_ok=True)
    frida_out.write_text(replay.render_frida_win_hooks_js(cfg), encoding="utf-8", newline="\n")
    print(f"wrote {frida_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
