"""Decide whether the iOS VIP UI client-gate method still applies to decrypted nrd-ios-client.

Exit codes:
  0 = method unchanged and VAs match sites.json (or slid VAs were written via --update-sites)
  3 = method unchanged, VAs slid uniquely; re-run with --update-sites before patch_ios_gates.py
  2 = method changed (or encrypted image); research per docs/UPDATE-REPLAY.md, do not blind-patch
  1 = usage / missing input file error
"""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import struct
import sys
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from macho import (  # noqa: E402
    cryptid,
    decode_b_imm,
    decode_bl_imm,
    extract_bin_from_ipa,
    find_adrp_add_xrefs,
    find_cstring_vas,
    iter_objc_selector_imps,
    iter_symbols,
    parse_sections,
    parse_segments,
    try_va_to_off,
    va_to_off,
    validate_sites_config,
)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SITES_PATH = Path(__file__).with_name("sites.json")
UNCHANGED = "UNCHANGED"
SLID = "SLID"
CHANGED = "CHANGED"
ALREADY = "ALREADY_PATCHED"

_TRIVIAL_ANCHOR_INSNS = frozenset({
    0xD65F03C0,  # ret
    0x52800000,  # mov w0, #0
    0x52800008,  # mov w8, #0
    0x52800020,  # mov w0, #1
    0x52800028,  # mov w8, #1
    0x52800048,  # mov w8, #2
    0x910003FD,  # mov x29, sp
})


def _va(s: str) -> int:
    return int(s, 16)


def _write_sites_json(path: Path, data: dict[str, Any]) -> None:
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    tmp.replace(path)


def find_symbol_vas(syms: list[tuple[int, str]], needles: list[str]) -> list[int]:
    if not needles:
        return []
    hits = []
    for va, name in syms:
        if va == 0:
            continue
        if any(n in name for n in needles):
            hits.append(va)
    return sorted(set(hits))


def check_at(
    blob: bytes,
    segs: list[tuple[str, int, int, int, int]],
    va: int,
    expect: bytes,
    already: bytes | None = None,
) -> str:
    off = try_va_to_off(blob, va, segs)
    if off is None or off + len(expect) > len(blob):
        return CHANGED
    got = blob[off : off + len(expect)]
    if already and got == already:
        return ALREADY
    if got == expect:
        return UNCHANGED
    return CHANGED


class RelocationIndex:
    """Lazily constructed Mach-O index for relocating slid functions and patch sites."""

    def __init__(self, blob: bytes, segs: list[tuple[str, int, int, int, int]]) -> None:
        self.blob = blob
        self.segs = segs
        self.secs = parse_sections(blob)
        self.syms = iter_symbols(blob)
        self.objc_imps = iter_objc_selector_imps(blob, segs=segs, secs=self.secs)
        self._cstring_xref_cache: dict[str, list[int]] = {}
        tsec = self.secs.get(("__TEXT", "__text"))
        if tsec and tsec[2] < len(blob):
            self.text_va, self.text_sz, self.text_fo = tsec
            avail = min(self.text_sz, len(blob) - self.text_fo)
            self.n_ins = avail // 4
            self.text_blob = blob[self.text_fo : self.text_fo + self.n_ins * 4]
            self.text_u32 = struct.unpack_from(f"<{self.n_ins}I", blob, self.text_fo)
        else:
            self.text_va = self.text_sz = self.text_fo = self.n_ins = 0
            self.text_blob = b""
            self.text_u32 = ()

    def cstring_xrefs(self, text_val: str) -> list[int]:
        if text_val not in self._cstring_xref_cache:
            str_vas = find_cstring_vas(self.blob, text_val, secs=self.secs)
            self._cstring_xref_cache[text_val] = find_adrp_add_xrefs(
                self.blob, set(str_vas), secs=self.secs
            )
        return self._cstring_xref_cache[text_val]

    def match_sig_at(self, cand_va: int, sig: dict[str, Any]) -> bool:
        if not self.n_ins or (cand_va & 3) != 0:
            return False
        ins_offset = int(sig.get("ins_offset", 0))
        val_b = bytes.fromhex(sig["val"])
        msk_b = bytes.fromhex(sig["mask"])
        win_len = len(val_b) // 4
        start_va = cand_va + ins_offset * 4
        if start_va < self.text_va:
            return False
        start_idx = (start_va - self.text_va) // 4
        if start_idx < 0 or start_idx + win_len > self.n_ins:
            return False
        vals = struct.unpack(f"<{win_len}I", val_b)
        msks = struct.unpack(f"<{win_len}I", msk_b)
        return all((self.text_u32[start_idx + k] & msks[k]) == vals[k] for k in range(win_len))

    def scan_sig_vas(self, sig: dict[str, Any]) -> list[int]:
        if not self.n_ins:
            return []
        ins_offset = int(sig.get("ins_offset", 0))
        val_b = bytes.fromhex(sig["val"])
        msk_b = bytes.fromhex(sig["mask"])
        win_len = len(val_b) // 4
        vals = struct.unpack(f"<{win_len}I", val_b)
        msks = struct.unpack(f"<{win_len}I", msk_b)

        best_k = next(
            (k for k in range(win_len) if msks[k] == 0xFFFFFFFF and vals[k] not in _TRIVIAL_ANCHOR_INSNS),
            next((k for k in range(win_len) if msks[k] == 0xFFFFFFFF), -1),
        )
        hits: list[int] = []
        if best_k >= 0:
            anchor_bytes = struct.pack("<I", vals[best_k])
            pos = 0
            while True:
                found = self.text_blob.find(anchor_bytes, pos)
                if found < 0:
                    break
                pos = found + 4
                if found & 3:
                    continue
                start_idx = (found // 4) - best_k
                if 0 <= start_idx and start_idx + win_len <= self.n_ins:
                    if all((self.text_u32[start_idx + k] & msks[k]) == vals[k] for k in range(win_len)):
                        hits.append(self.text_va + (start_idx - ins_offset) * 4)
        else:
            for start_idx in range(0, self.n_ins - win_len + 1):
                if all((self.text_u32[start_idx + k] & msks[k]) == vals[k] for k in range(win_len)):
                    hits.append(self.text_va + (start_idx - ins_offset) * 4)
        return sorted(set(hits))

    def anchor_candidates(
        self,
        anchor: dict[str, Any],
        resolved_vas: dict[str, int] | None = None,
    ) -> list[int]:
        kind = anchor.get("kind")
        if kind == "objc_selector":
            return list(self.objc_imps.get(anchor["selector"], []))
        if kind == "objc_selector_after_ret":
            max_delta = int(anchor.get("max_delta", 128))
            out: list[int] = []
            for imp_va in self.objc_imps.get(anchor["selector"], []):
                fo = try_va_to_off(self.blob, imp_va, self.segs)
                if fo is None:
                    continue
                seen_ret = False
                for step in range(4, max_delta + 4, 4):
                    if fo + step + 4 > len(self.blob):
                        break
                    prev_ins = struct.unpack_from("<I", self.blob, fo + step - 4)[0]
                    if prev_ins == 0xD65F03C0:
                        seen_ret = True
                    if seen_ret:
                        out.append(imp_va + step)
            return sorted(set(out))
        if kind == "objc_selector_callee":
            max_insns = int(anchor.get("max_insns", 32))
            callees: list[int] = []
            for imp_va in self.objc_imps.get(anchor["selector"], []):
                fo = try_va_to_off(self.blob, imp_va, self.segs)
                if fo is None:
                    continue
                for step in range(0, max_insns * 4, 4):
                    if fo + step + 4 > len(self.blob):
                        break
                    ins = struct.unpack_from("<I", self.blob, fo + step)[0]
                    if ins == 0xD65F03C0:
                        break
                    target = decode_bl_imm(ins, imp_va + step)
                    if target is not None:
                        callees.append(target)
            return sorted(set(callees))
        if kind == "b_to_site":
            if not resolved_vas or not self.n_ins:
                return []
            target_va = resolved_vas.get(str(anchor["site"]))
            if target_va is None:
                return []
            return [
                self.text_va + idx * 4
                for idx, ins in enumerate(self.text_u32)
                if decode_b_imm(ins, self.text_va + idx * 4) == target_va
            ]
        if kind == "cstring_xref":
            xref_off = int(str(anchor["xref_offset"]), 16)
            excl_sel = anchor.get("exclude_objc_selector")
            excl_vas = set(self.objc_imps.get(excl_sel, [])) if excl_sel else set()
            cands = [pc - xref_off for pc in self.cstring_xrefs(anchor["cstring"]) if pc >= xref_off]
            return sorted({c for c in cands if c not in excl_vas})
        if kind == "cstring_xref_fn":
            max_back = int(anchor.get("max_back", 128))
            excl_vas: set[int] = set()
            excl_sel = anchor.get("exclude_objc_selector")
            if excl_sel:
                excl_vas.update(self.objc_imps.get(excl_sel, []))
            excl_site = anchor.get("exclude_site")
            if excl_site and resolved_vas and excl_site in resolved_vas:
                excl_vas.add(resolved_vas[excl_site])
            need_bytes = bytes.fromhex(anchor["contains_hex"]) if anchor.get("contains_hex") else None
            win_bytes = int(anchor.get("window_bytes", 256))
            cands_fn: list[int] = []
            for pc in self.cstring_xrefs(anchor["cstring"]):
                fo = try_va_to_off(self.blob, pc, self.segs)
                if fo is None:
                    continue
                for step in range(4, max_back + 4, 4):
                    if fo - step < 0:
                        break
                    prev = struct.unpack_from("<I", self.blob, fo - step)[0]
                    if prev in (0xD65F03C0, 0xD4200020) or decode_b_imm(prev, pc - step) is not None:
                        cand_va = pc - step + 4
                        if cand_va < pc and cand_va not in excl_vas:
                            if need_bytes is not None:
                                cfo = try_va_to_off(self.blob, cand_va, self.segs)
                                if cfo is None or need_bytes not in self.blob[cfo : cfo + win_bytes]:
                                    break
                            cands_fn.append(cand_va)
                        break
            return sorted(set(cands_fn))
        if kind == "cstring_xref_range":
            min_off = int(str(anchor.get("min_offset", "0x0")), 16)
            max_off = int(str(anchor.get("max_offset", "0x80")), 16)
            out_r: list[int] = []
            for pc in self.cstring_xrefs(anchor["cstring"]):
                for d in range(min_off, max_off + 4, 4):
                    out_r.append(pc + d)
            return sorted(set(out_r))
        return []


def resolve_site_candidates(
    site: dict[str, Any],
    ridx: RelocationIndex,
    expect: bytes,
    already: bytes | None = None,
    *,
    is_trampoline: bool = False,
    is_stub: bool = False,
    resolved_vas: dict[str, int] | None = None,
) -> list[int]:
    sig = site.get("sig")
    anchor = site.get("anchor")
    if anchor:
        cands = ridx.anchor_candidates(anchor, resolved_vas=resolved_vas)
        if sig:
            cands = [c for c in cands if ridx.match_sig_at(c, sig)]
    elif sig:
        cands = ridx.scan_sig_vas(sig)
    else:
        cands = find_symbol_vas(ridx.syms, site.get("symbol_needles") or [])

    valid: list[int] = []
    for cva in cands:
        off = try_va_to_off(ridx.blob, cva, ridx.segs)
        if off is None or off + len(expect) > len(ridx.blob):
            continue
        got = ridx.blob[off : off + len(expect)]
        if is_trampoline:
            if len(got) >= 4:
                ins0 = struct.unpack_from("<I", got, 0)[0]
                if decode_b_imm(ins0, cva) is not None:
                    valid.append(cva)
        elif is_stub and sig:
            ins0 = struct.unpack_from("<I", got, 0)[0]
            if (ins0 & 0xFC000000) != 0x14000000:
                valid.append(cva)
        elif got == expect or (already is not None and got == already):
            valid.append(cva)
    return sorted(set(valid))


def inspect_binary(
    blob: bytes,
    sites_cfg: dict[str, Any],
    *,
    force_relocate: bool = False,
    detected_version: str | None = None,
) -> tuple[int, dict[str, Any], list[str]]:
    """Evaluate `blob` against `sites_cfg`, returning (status_code, updated_sites, lines).

    status_code: 0 = unchanged, 3 = slid uniquely, 2 = method changed.
    """
    validate_sites_config(sites_cfg, check_disjoint_vas=not force_relocate)
    lines: list[str] = []
    updated = copy.deepcopy(sites_cfg)
    if detected_version:
        updated["version"] = detected_version
    stub_bytes = bytes.fromhex(sites_cfg["stub8"])

    segs = parse_segments(blob)
    cid = cryptid(blob)
    lines.append(
        f"size={len(blob)} cryptid={cid} pinned_version={sites_cfg['version']}"
        + (f" ipa_version={detected_version}" if detected_version else "")
    )
    if cid not in (0, None):
        lines.append("CHANGED  image is encrypted; dump a cryptid=0 binary first")
        return 2, updated, lines

    changed = 0
    slid_count = 0
    ridx: RelocationIndex | None = None

    def get_ridx() -> RelocationIndex:
        nonlocal ridx
        if ridx is None:
            ridx = RelocationIndex(blob, segs)
        return ridx

    lines.append("\n== strings ==")
    for s in sites_cfg["must_strings"]:
        ok = s.encode("ascii") in blob
        lines.append(f"{'OK' if ok else 'CHANGED'}  {s!r}")
        if not ok:
            changed += 1

    resolved_vas: dict[str, int] = {}

    lines.append("\n== stubs ==")
    for idx, site in enumerate(sites_cfg["stubs"]):
        va = _va(site["va"])
        expect = bytes.fromhex(site["old"])
        st = CHANGED if force_relocate else check_at(blob, segs, va, expect, already=stub_bytes)
        extra = ""
        if st in (UNCHANGED, ALREADY):
            resolved_vas[site["name"]] = va
        else:
            matched = resolve_site_candidates(
                site,
                get_ridx(),
                expect,
                already=stub_bytes,
                is_stub=True,
                resolved_vas=resolved_vas,
            )
            if len(matched) == 1:
                new_va = matched[0]
                new_off = va_to_off(blob, new_va, segs)
                new_got = blob[new_off : new_off + len(expect)]
                resolved_vas[site["name"]] = new_va
                updated["stubs"][idx]["va"] = f"0x{new_va:X}"
                if new_got != stub_bytes:
                    updated["stubs"][idx]["old"] = new_got.hex()
                st = SLID
                slid_count += 1
                if new_va == va and not force_relocate:
                    extra = f" -> prologue changed old={new_got.hex()}"
                else:
                    extra = f" -> new va={new_va:#x}"
            elif matched:
                extra = f" ambiguous hits={[hex(x) for x in matched[:6]]}"
        lines.append(f"{st:16} {site['name']} va={site['va']}{extra}")
        if st == CHANGED:
            changed += 1

    lines.append("\n== trampoline (must stay a b, never stub) ==")
    is_active_va = resolved_vas.get("EntitlementsStore.isActive")
    for idx, site in enumerate(sites_cfg["do_not_patch"]):
        va = _va(site["va"])
        expect = bytes.fromhex(site["old"])
        st = CHANGED if force_relocate else check_at(blob, segs, va, expect)
        extra = f" ({site['why']})"
        if st == UNCHANGED:
            off = va_to_off(blob, va, segs)
            b_dest = decode_b_imm(struct.unpack_from("<I", blob, off)[0], va)
            if is_active_va is not None and b_dest != is_active_va:
                st = CHANGED
                extra = f" (b target {b_dest:#x} != isActive {is_active_va:#x})" if b_dest else " (not a b)"
        if st == CHANGED:
            matched = resolve_site_candidates(
                site,
                get_ridx(),
                expect,
                is_trampoline=True,
                resolved_vas=resolved_vas,
            )
            if is_active_va is not None:
                matched = [
                    m
                    for m in matched
                    if decode_b_imm(
                        struct.unpack_from("<I", blob, va_to_off(blob, m, segs))[0],
                        m,
                    )
                    == is_active_va
                ]
            if len(matched) == 1:
                new_va = matched[0]
                new_off = va_to_off(blob, new_va, segs)
                new_old_hex = blob[new_off : new_off + 4].hex()
                updated["do_not_patch"][idx]["va"] = f"0x{new_va:X}"
                updated["do_not_patch"][idx]["old"] = new_old_hex
                st = SLID
                slid_count += 1
                extra = f" -> new va={new_va:#x} old={new_old_hex} ({site['why']})"
            elif matched:
                extra = f" ambiguous hits={[hex(x) for x in matched[:6]]}"
        lines.append(f"{st:16} {site['name']} va={site['va']}{extra}")
        if st == CHANGED:
            changed += 1

    lines.append("\n== replaces ==")
    for idx, site in enumerate(sites_cfg["replaces"]):
        va = _va(site["va"])
        expect = bytes.fromhex(site["old"])
        already = bytes.fromhex(site["new"])
        st = CHANGED if force_relocate else check_at(blob, segs, va, expect, already=already)
        extra = ""
        if st == CHANGED:
            matched = resolve_site_candidates(
                site,
                get_ridx(),
                expect,
                already=already,
                resolved_vas=resolved_vas,
            )
            if len(matched) == 1:
                new_va = matched[0]
                updated["replaces"][idx]["va"] = f"0x{new_va:X}"
                st = SLID
                slid_count += 1
                extra = f" -> new va={new_va:#x}"
            elif matched:
                extra = f" ambiguous hits={[hex(x) for x in matched[:6]]}"
        lines.append(f"{st:16} {site['name']} va={site['va']}{extra}")
        if st == CHANGED:
            changed += 1

    if changed:
        return 2, updated, lines
    if slid_count:
        try:
            validate_sites_config(updated, check_disjoint_vas=True)
        except SystemExit as exc:
            lines.append(f"CHANGED  relocated sites failed validation: {exc}")
            return 2, updated, lines
        return 3, updated, lines
    return 0, updated, lines


def verify_fully_patched(
    blob: bytes,
    sites_cfg: dict[str, Any],
    *,
    detected_version: str | None = None,
) -> tuple[bool, list[str]]:
    """Verify every writable site in `blob` is ALREADY_PATCHED and every trampoline is UNCHANGED."""
    status, _updated, lines = inspect_binary(blob, sites_cfg, detected_version=detected_version)
    if status != 0:
        return False, lines
    segs = parse_segments(blob)
    stub_bytes = bytes.fromhex(sites_cfg["stub8"])
    missing: list[str] = []
    for site in sites_cfg["stubs"]:
        st = check_at(blob, segs, _va(site["va"]), bytes.fromhex(site["old"]), already=stub_bytes)
        if st != ALREADY:
            missing.append(f"stubs:{site['name']} ({st})")
    for site in sites_cfg["do_not_patch"]:
        st = check_at(blob, segs, _va(site["va"]), bytes.fromhex(site["old"]))
        if st != UNCHANGED:
            missing.append(f"do_not_patch:{site['name']} ({st})")
    for site in sites_cfg["replaces"]:
        st = check_at(
            blob,
            segs,
            _va(site["va"]),
            bytes.fromhex(site["old"]),
            already=bytes.fromhex(site["new"]),
        )
        if st != ALREADY:
            missing.append(f"replaces:{site['name']} ({st})")
    if missing:
        lines.append("UNPATCHED_SITES  " + ", ".join(missing))
        return False, lines
    return True, lines


DEFAULT_BIN = ROOT / "scratch" / "ipa_extract" / "Payload" / "nrd-ios-client.app" / "nrd-ios-client"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify or relocate iOS VIP UI client-gate sites on a Mach-O or IPA.")
    src_grp = ap.add_mutually_exclusive_group()
    src_grp.add_argument("--bin", type=Path, default=None, help="decrypted thin arm64 nrd-ios-client")
    src_grp.add_argument(
        "--ipa",
        type=Path,
        default=None,
        help="decrypted IPA containing Payload/nrd-ios-client.app/nrd-ios-client",
    )
    ap.add_argument("--sites", type=Path, default=DEFAULT_SITES_PATH, help="sites.json path")
    ap.add_argument("--update-sites", action="store_true", help="write relocated VAs into sites.json when SLID")
    ap.add_argument(
        "--verify-patched",
        action="store_true",
        help="require every writable site to be ALREADY_PATCHED and trampolines UNCHANGED (exit 2 otherwise)",
    )
    ap.add_argument("--extract-bin", type=Path, default=None, help="when --ipa is given, also extract Mach-O here")
    args = ap.parse_args(argv)

    if args.update_sites and args.verify_patched:
        print("--update-sites and --verify-patched are mutually exclusive", file=sys.stderr)
        return 1
    if args.extract_bin is not None and args.ipa is None:
        print("--extract-bin requires --ipa", file=sys.stderr)
        return 1

    if not args.sites.is_file():
        print(f"missing sites config {args.sites}", file=sys.stderr)
        return 1
    try:
        sites_cfg = json.loads(args.sites.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        print(f"invalid JSON in {args.sites}: {exc}", file=sys.stderr)
        return 1
    validate_sites_config(sites_cfg, check_disjoint_vas=True)

    detected_ver: str | None = None
    if args.ipa is not None:
        if not args.ipa.is_file():
            print(f"missing {args.ipa}", file=sys.stderr)
            return 1
        blob, detected_ver = extract_bin_from_ipa(args.ipa, sites_cfg["bin_member"])
        src_label = str(args.ipa)
        if args.extract_bin is not None:
            args.extract_bin.parent.mkdir(parents=True, exist_ok=True)
            args.extract_bin.write_bytes(blob)
    else:
        bin_path = args.bin if args.bin is not None else DEFAULT_BIN
        if not bin_path.is_file():
            print(f"missing {bin_path}", file=sys.stderr)
            return 1
        blob = bin_path.read_bytes()
        src_label = str(bin_path)

    if args.verify_patched:
        pinned_ver = str(sites_cfg.get("version", ""))
        if detected_ver and pinned_ver and detected_ver != pinned_ver:
            print(
                f"file={src_label} ipa_version={detected_ver} != pinned_version={pinned_ver}",
                file=sys.stderr,
            )
            return 2
        ok_patched, patched_lines = verify_fully_patched(
            blob,
            sites_cfg,
            detected_version=detected_ver,
        )
        print(f"file={src_label} " + patched_lines[0])
        for ln in patched_lines[1:]:
            print(ln)
        print()
        if not ok_patched:
            print("PATCH INCOMPLETE OR DRIFTED — rebuild output with scripts/patch_ios_gates.py.")
            return 2
        total_w = len(sites_cfg["stubs"]) + len(sites_cfg["replaces"])
        print(f"PATCH VERIFIED ({total_w}/{total_w} writable sites patched, trampolines intact).")
        return 0

    status, updated_sites, report_lines = inspect_binary(
        blob,
        sites_cfg,
        detected_version=detected_ver,
    )
    print(f"file={src_label} " + report_lines[0])
    for ln in report_lines[1:]:
        print(ln)
    print()

    if status == 2:
        print("METHOD CHANGED. See docs/UPDATE-REPLAY.md — do not reuse old VAs.")
        return 2
    if status == 3:
        if args.update_sites:
            _write_sites_json(args.sites, updated_sites)
            print(
                f"VA SLID -> updated {args.sites} (version={updated_sites['version']}). "
                "Run: python scripts/patch_ios_gates.py"
            )
            return 0
        print(
            "METHOD UNCHANGED (VA SLID). Re-run with --update-sites to update "
            "scripts/sites.json before patch_ios_gates.py."
        )
        return 3

    if args.update_sites and detected_ver and detected_ver != sites_cfg.get("version"):
        _write_sites_json(args.sites, updated_sites)
    print("METHOD UNCHANGED. Run: python scripts/patch_ios_gates.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
