"""Force iOS VIP UI client gates open for local lab IPAs written under scratch/."""
from __future__ import annotations

import argparse
import json
from pathlib import Path, PurePosixPath
import struct
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from macho import (  # noqa: E402
    cryptid,
    decode_b_imm,
    extract_bin_from_ipa,
    parse_segments,
    read_ipa_short_version,
    resolve_default_ipa_path,
    va_to_off,
    validate_ipa_member_path,
    validate_sites_config,
)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SITES_PATH = Path(__file__).with_name("sites.json")


def _va(s: str) -> int:
    return int(s, 16)


def patch_blob(data: bytearray, sites_cfg: dict | None = None) -> list[str]:
    sites = sites_cfg or json.loads(DEFAULT_SITES_PATH.read_text(encoding="utf-8-sig"))
    validate_sites_config(sites, check_disjoint_vas=True)
    stub = bytes.fromhex(sites["stub8"])
    raw = bytes(data)
    segs = parse_segments(raw)
    cid = cryptid(raw)
    if cid not in (0, None):
        raise SystemExit(f"refusing encrypted image cryptid={cid}")
    log: list[str] = []

    is_active_va = next(
        (_va(s["va"]) for s in sites["stubs"] if s["name"] == "EntitlementsStore.isActive"),
        None,
    )
    for guard in sites.get("do_not_patch", []):
        gva = _va(guard["va"])
        goff = va_to_off(data, gva, segs)
        gins = struct.unpack_from("<I", data, goff)[0]
        b_dest = decode_b_imm(gins, gva)
        if b_dest is None:
            raise SystemExit(
                f"{guard['name']} va={gva:#x} is no longer an unconditional b ({data[goff:goff+4].hex()}) "
                "— run scripts/uu_gate_replay.py first"
            )
        if is_active_va is not None and b_dest != is_active_va:
            raise SystemExit(
                f"{guard['name']} va={gva:#x} branches to {b_dest:#x} != "
                f"EntitlementsStore.isActive ({is_active_va:#x}) — run scripts/uu_gate_replay.py first"
            )

    for site in sites["stubs"]:
        va = _va(site["va"])
        expect = bytes.fromhex(site["old"])
        off = va_to_off(data, va, segs)
        old = bytes(data[off : off + 8])
        if old == stub:
            log.append(f"{site['name']} va={va:#x} already stub")
            print(log[-1])
            continue
        first = int.from_bytes(old[:4], "little")
        if (first & 0xFC000000) == 0x14000000:
            raise SystemExit(f"{site['name']} looks like a trampoline: {old.hex()}")
        if old != expect:
            raise SystemExit(
                f"{site['name']} va={va:#x} expected {expect.hex()} got {old.hex()} "
                "(run scripts/uu_gate_replay.py --update-sites or see docs/UPDATE-REPLAY.md)"
            )
        data[off : off + 8] = stub
        log.append(f"{site['name']} va={va:#x} off={off:#x} old={old.hex()} new={stub.hex()}")
        print(log[-1])

    for site in sites["replaces"]:
        va = _va(site["va"])
        expect = bytes.fromhex(site["old"])
        repl = bytes.fromhex(site["new"])
        off = va_to_off(data, va, segs)
        old = bytes(data[off : off + len(expect)])
        if old == repl:
            log.append(f"{site['name']} va={va:#x} already replaced")
            print(log[-1])
            continue
        if old != expect:
            raise SystemExit(
                f"{site['name']} va={va:#x} expected {expect.hex()} got {old.hex()} "
                "(method changed or VAs slid — see docs/UPDATE-REPLAY.md)"
            )
        data[off : off + len(repl)] = repl
        log.append(f"{site['name']} va={va:#x} off={off:#x} old={old.hex()} new={repl.hex()}")
        print(log[-1])
    return log


def _is_sideload_bloat_member(filename: str) -> bool:
    """Identify App Store FairPlay SC_Info, Store metadata, WatchKit, and unlinked StreamerCore stub."""
    parts = PurePosixPath(filename).parts
    if not parts:
        return False
    if parts[0] in ("META-INF", "iTunesMetadata.plist", "iTunesArtwork"):
        return True
    if "SC_Info" in parts:
        return True
    if (
        len(parts) >= 4
        and parts[0] == "Payload"
        and parts[1].endswith(".app")
        and parts[2] == "Frameworks"
        and parts[3] == "StreamerCore.framework"
    ):
        return True
    return len(parts) >= 3 and parts[0] == "Payload" and parts[1].endswith(".app") and parts[2] == "Watch"


def rebuild_ipa(
    ipa_in: Path,
    ipa_out: Path,
    patched: bytes,
    member: str,
    *,
    clean_sideload: bool = False,
) -> int:
    validate_ipa_member_path(member)
    if ipa_in.resolve() == ipa_out.resolve():
        raise SystemExit(f"refusing to overwrite input IPA in-place: {ipa_in}")
    ipa_out.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = ipa_out.with_name(f".{ipa_out.name}.tmp")
    replaced = False
    stripped_count = 0
    try:
        with zipfile.ZipFile(ipa_in, "r") as zin, zipfile.ZipFile(tmp_out, "w") as zout:
            for info in zin.infolist():
                if clean_sideload and info.filename != member and _is_sideload_bloat_member(info.filename):
                    stripped_count += 1
                    continue
                raw = patched if info.filename == member else zin.read(info.filename)
                if info.filename == member:
                    replaced = True
                new = zipfile.ZipInfo(filename=info.filename, date_time=info.date_time)
                new.compress_type = zipfile.ZIP_DEFLATED if info.filename == member else info.compress_type
                new.external_attr = info.external_attr
                new.internal_attr = info.internal_attr
                new.create_system = info.create_system
                new.comment = info.comment
                zout.writestr(new, raw)
        if not replaced:
            raise SystemExit(f"missing {member} in {ipa_in}")
        tmp_out.replace(ipa_out)
    except BaseException:
        tmp_out.unlink(missing_ok=True)
        raise
    return stripped_count


SAMPLES_DIR = (ROOT / "samples").resolve()
SCRATCH_DIR = (ROOT / "scratch").resolve()
DEFAULT_PATCHED_BIN = ROOT / "scratch" / "nrd-ios-client.gates"
DEFAULT_NOTE = ROOT / "scratch" / "ios_test" / "gate-patch.txt"


def _under(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent)
        return True
    except ValueError:
        return False


def _refuse_samples_write(path: Path, label: str) -> None:
    if _under(path, SAMPLES_DIR):
        raise SystemExit(f"refusing to write {label} under samples/: {path}")


def _default_ipa_path(
    version: str,
    bin_member: str = "Payload/nrd-ios-client.app/nrd-ios-client",
) -> Path:
    return resolve_default_ipa_path(ROOT / "samples", version, bin_member)


def _default_out_ipa_path(ipa_in: Path, version: str) -> Path:
    return ROOT / "scratch" / "ios_test" / f"UU_{version}_gates.ipa"


def _verify_ipa_version(ipa_path: Path, sites_cfg: dict, detected_ver: str | None = None) -> None:
    ver = detected_ver if detected_ver is not None else read_ipa_short_version(ipa_path, sites_cfg["bin_member"])
    pinned_ver = str(sites_cfg.get("version", ""))
    if ver and pinned_ver and ver != pinned_ver:
        raise SystemExit(
            f"IPA version {ver} != sites.json version {pinned_ver}; "
            f"run scripts/uu_gate_replay.py --ipa {ipa_path} --update-sites first"
        )


def _extract_matching_bin(ipa_path: Path, sites_cfg: dict) -> bytes:
    raw_bytes, detected_ver = extract_bin_from_ipa(ipa_path, sites_cfg["bin_member"])
    _verify_ipa_version(ipa_path, sites_cfg, detected_ver=detected_ver)
    return raw_bytes


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Patch iOS VIP UI client gates into an unsigned lab IPA under scratch/.")
    ap.add_argument(
        "--ipa",
        type=Path,
        default=None,
        help="decrypted input IPA (defaults to matching samples/*.ipa for sites.json version)",
    )
    ap.add_argument("--bin", type=Path, default=None, help="explicit Mach-O path (extracted from --ipa when omitted)")
    ap.add_argument(
        "--out",
        type=Path,
        default=None,
        help="output unsigned IPA (defaults to scratch/ios_test/UU_<ver>_gates.ipa)",
    )
    ap.add_argument("--patched-bin", type=Path, default=DEFAULT_PATCHED_BIN)
    ap.add_argument("--sites", type=Path, default=DEFAULT_SITES_PATH)
    ap.add_argument("--note", type=Path, default=DEFAULT_NOTE)
    ap.add_argument("--no-ipa", action="store_true", help="patch Mach-O binary only without rebuilding an IPA")
    ap.add_argument(
        "--clean-sideload",
        action="store_true",
        help="strip App Store SC_Info DRM, iTunes metadata, and Watch bundles during IPA rebuild",
    )
    args = ap.parse_args(argv)

    if not args.sites.is_file():
        raise SystemExit(f"missing sites config {args.sites}")
    try:
        sites_cfg = json.loads(args.sites.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"invalid JSON in {args.sites}: {exc}") from exc
    validate_sites_config(sites_cfg, check_disjoint_vas=True)
    pinned_ver = str(sites_cfg.get("version", ""))

    ipa_path: Path | None = None
    out_path: Path | None = None
    if not args.no_ipa:
        ipa_path = (
            args.ipa
            if args.ipa is not None
            else _default_ipa_path(pinned_ver, str(sites_cfg["bin_member"]))
        )
        if not ipa_path.is_file():
            raise SystemExit(f"missing input --ipa ({ipa_path}); pass --no-ipa to patch --bin only")
        out_path = args.out if args.out is not None else _default_out_ipa_path(ipa_path, pinned_ver)
        _refuse_samples_write(out_path, "output IPA")
        if ipa_path.resolve() == out_path.resolve():
            raise SystemExit(f"refusing to overwrite input IPA in-place: {ipa_path}")
        _verify_ipa_version(ipa_path, sites_cfg)

    if args.bin is not None:
        if args.bin.is_file():
            raw_bytes = args.bin.read_bytes()
        elif ipa_path is not None:
            raw_bytes = _extract_matching_bin(ipa_path, sites_cfg)
            args.bin.parent.mkdir(parents=True, exist_ok=True)
            args.bin.write_bytes(raw_bytes)
            print(f"extracted {sites_cfg['bin_member']} -> {args.bin}")
        else:
            raise SystemExit(f"missing --bin ({args.bin})")
    elif ipa_path is not None:
        raw_bytes = _extract_matching_bin(ipa_path, sites_cfg)
    else:
        default_bin = ROOT / "scratch" / "ipa_extract" / "Payload" / "nrd-ios-client.app" / "nrd-ios-client"
        if not default_bin.is_file():
            raise SystemExit(f"missing --bin ({default_bin})")
        raw_bytes = default_bin.read_bytes()

    src = bytearray(raw_bytes)
    parse_segments(bytes(src))
    cid = cryptid(bytes(src))
    if cid not in (0, None):
        raise SystemExit(f"refusing encrypted image cryptid={cid}")
    log = patch_blob(src, sites_cfg=sites_cfg)
    _refuse_samples_write(args.patched_bin, "patched Mach-O")
    _refuse_samples_write(args.note, "patch note")
    args.patched_bin.parent.mkdir(parents=True, exist_ok=True)
    args.patched_bin.write_bytes(src)
    print(f"wrote {args.patched_bin} bytes={len(src)}")
    if not args.no_ipa and ipa_path is not None and out_path is not None:
        stripped = rebuild_ipa(
            ipa_path,
            out_path,
            bytes(src),
            sites_cfg["bin_member"],
            clean_sideload=args.clean_sideload,
        )
        extra_msg = f" stripped_bloat={stripped}" if args.clean_sideload else ""
        print(f"wrote {out_path} bytes={out_path.stat().st_size}{extra_msg}")
    note = args.note
    note.parent.mkdir(parents=True, exist_ok=True)
    if args.no_ipa or out_path is None:
        ipa_line = "IPA=skipped (--no-ipa)\n"
    else:
        try:
            ipa_disp = out_path.resolve().relative_to(ROOT.resolve()).as_posix()
        except ValueError:
            ipa_disp = str(out_path)
        ipa_line = f"IPA={ipa_disp}\n"
    note.write_text(
        "unsigned patched IPA; user signs.\n" + "\n".join(log) + f"\n{ipa_line}",
        encoding="utf-8",
        newline="\n",
    )


if __name__ == "__main__":
    main()
