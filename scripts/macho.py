"""Minimal Mach-O 64 helpers for decrypted arm64 iOS binaries and IPAs."""
from __future__ import annotations

from pathlib import Path, PurePosixPath
import plistlib
import struct
from typing import Any
import zipfile

MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_CIGAM_64 = 0xCFFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
FAT_MAGICS = frozenset({0xCAFEBABE, 0xBEBAFECA, 0xCAFEBABF, 0xBFBAFECA})
ZIP_MAGICS = frozenset({0x04034B50, 0x06054B50, 0x02014B50})
LC_SYMTAB = 0x2
LC_SEGMENT_64 = 0x19
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
DEFAULT_BADDR = 0x100000000
ARM64_NOP = 0xD503201F
SUPPORTED_ANCHOR_KINDS = frozenset({
    "objc_selector",
    "objc_selector_after_ret",
    "objc_selector_callee",
    "b_to_site",
    "cstring_xref",
    "cstring_xref_fn",
    "cstring_xref_range",
})


def parse_segments(blob: bytes) -> list[tuple[str, int, int, int, int]]:
    if len(blob) < 32:
        raise SystemExit("truncated Mach-O header")
    magic, cputype = struct.unpack_from("<II", blob, 0)
    if magic in FAT_MAGICS:
        raise SystemExit(f"fat/universal Mach-O header ({magic:#x}); extract thin arm64 slice first")
    if magic in ZIP_MAGICS:
        raise SystemExit(f"ZIP/IPA archive header ({magic:#x}); pass --ipa instead of --bin")
    if magic in (MH_MAGIC, MH_CIGAM):
        raise SystemExit(f"32-bit/arm64_32 Mach-O header ({magic:#x}); thin 64-bit arm64 required")
    if magic != MH_MAGIC_64:
        raise SystemExit(f"unexpected macho magic {magic:#x}")
    if cputype != CPU_TYPE_ARM64:
        raise SystemExit(
            f"unsupported Mach-O cputype {cputype:#x}; thin 64-bit arm64 ({CPU_TYPE_ARM64:#x}) required"
        )
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    off = 32
    segs: list[tuple[str, int, int, int, int]] = []
    for _ in range(ncmds):
        if off + 8 > len(blob):
            break
        cmd, cmdsize = struct.unpack_from("<II", blob, off)
        if cmdsize < 8 or off + cmdsize > len(blob):
            break
        if cmd == LC_SEGMENT_64 and cmdsize >= 56:
            name = blob[off + 8 : off + 24].split(b"\0", 1)[0].decode("ascii", "replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", blob, off + 24)
            segs.append((name, vmaddr, vmsize, fileoff, filesize))
        off += cmdsize
    return segs


def parse_sections(blob: bytes) -> dict[tuple[str, str], tuple[int, int, int]]:
    """Return {(segname, sectname): (vmaddr, size, fileoff)} for 64-bit Mach-O."""
    if len(blob) < 32:
        return {}
    magic = struct.unpack_from("<I", blob, 0)[0]
    if magic != MH_MAGIC_64:
        return {}
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    off = 32
    secs: dict[tuple[str, str], tuple[int, int, int]] = {}
    for _ in range(ncmds):
        if off + 8 > len(blob):
            break
        cmd, cmdsize = struct.unpack_from("<II", blob, off)
        if cmdsize < 8 or off + cmdsize > len(blob):
            break
        if cmd == LC_SEGMENT_64 and cmdsize >= 72:
            nsects = struct.unpack_from("<I", blob, off + 64)[0]
            soff = off + 72
            for _s in range(nsects):
                if soff + 80 > off + cmdsize or soff + 80 > len(blob):
                    break
                sectname = blob[soff : soff + 16].split(b"\0", 1)[0].decode("ascii", "replace")
                segname = blob[soff + 16 : soff + 32].split(b"\0", 1)[0].decode("ascii", "replace")
                saddr, ssize, sfileoff = struct.unpack_from("<QQI", blob, soff + 32)
                secs[(segname, sectname)] = (saddr, ssize, sfileoff)
                soff += 80
        off += cmdsize
    return secs


def va_to_off(blob: bytes, va: int, segs: list[tuple[str, int, int, int, int]] | None = None) -> int:
    segs = segs or parse_segments(blob)
    for _n, vmaddr, vmsize, fileoff, filesize in segs:
        if vmaddr <= va < vmaddr + vmsize:
            rel = va - vmaddr
            if rel >= filesize:
                raise SystemExit(f"VA {va:#x} in segment but past filesize")
            return fileoff + rel
    raise SystemExit(f"VA {va:#x} not in any segment")


def try_va_to_off(
    blob: bytes,
    va: int,
    segs: list[tuple[str, int, int, int, int]],
) -> int | None:
    for _n, vmaddr, vmsize, fileoff, filesize in segs:
        if vmaddr <= va < vmaddr + vmsize:
            rel = va - vmaddr
            if rel < filesize and fileoff + rel < len(blob):
                return fileoff + rel
            return None
    return None


def off_to_va(off: int, segs: list[tuple[str, int, int, int, int]]) -> int | None:
    for _n, vmaddr, _vmsize, fileoff, filesize in segs:
        if fileoff <= off < fileoff + filesize:
            return vmaddr + (off - fileoff)
    return None


def cryptid(blob: bytes) -> int | None:
    if len(blob) < 32:
        return None
    magic = struct.unpack_from("<I", blob, 0)[0]
    if magic != MH_MAGIC_64:
        return None
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(blob):
            break
        cmd, cmdsize = struct.unpack_from("<II", blob, off)
        if cmdsize < 8 or off + cmdsize > len(blob):
            break
        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and cmdsize >= 20:
            return struct.unpack_from("<I", blob, off + 16)[0]
        off += cmdsize
    return None


def iter_symbols(blob: bytes) -> list[tuple[int, str]]:
    """Return (n_value, name) for defined LC_SYMTAB symbols."""
    if len(blob) < 32:
        return []
    magic = struct.unpack_from("<I", blob, 0)[0]
    if magic != MH_MAGIC_64:
        return []
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    off = 32
    symoff = nsyms = stroff = strsize = 0
    for _ in range(ncmds):
        if off + 8 > len(blob):
            break
        cmd, cmdsize = struct.unpack_from("<II", blob, off)
        if cmdsize < 8 or off + cmdsize > len(blob):
            break
        if cmd == LC_SYMTAB and cmdsize >= 24:
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", blob, off + 8)
        off += cmdsize
    if not nsyms:
        return []
    out: list[tuple[int, str]] = []
    for i in range(nsyms):
        s_off = symoff + i * 16
        if s_off + 16 > len(blob):
            break
        n_strx, n_type, _n_sect, _n_desc, n_value = struct.unpack_from("<IBBHQ", blob, s_off)
        if n_strx == 0 or n_strx >= strsize:
            continue
        if (n_type & 0x0E) == 0:  # N_UNDF
            continue
        end = blob.find(b"\0", stroff + n_strx, min(len(blob), stroff + strsize))
        if end < 0:
            continue
        name = blob[stroff + n_strx : end].decode("utf-8", "replace")
        out.append((n_value, name))
    return out


def read_cstr_at_va(
    blob: bytes,
    va: int,
    segs: list[tuple[str, int, int, int, int]],
    baddr: int = DEFAULT_BADDR,
) -> str:
    """Read ASCII C-string at `va` (handling plain VAs and dyld chained rebase pointers)."""
    for cand in (va, baddr | (va & 0xFFFFFFFF)):
        fo = try_va_to_off(blob, cand, segs)
        if fo is not None:
            end = blob.find(b"\0", fo, min(len(blob), fo + 256))
            if end > fo:
                raw = blob[fo:end]
                if all(0x20 <= b < 0x7F for b in raw):
                    return raw.decode("ascii")
    return ""


def iter_objc_selector_imps(
    blob: bytes,
    segs: list[tuple[str, int, int, int, int]] | None = None,
    secs: dict[tuple[str, str], tuple[int, int, int]] | None = None,
) -> dict[str, list[int]]:
    """Extract {selector_name: [imp_va, ...]} from relative and pointer ObjC method lists."""
    segs = segs or parse_segments(blob)
    secs = secs or parse_sections(blob)
    text_sec = secs.get(("__TEXT", "__text"))
    if not text_sec:
        return {}
    text_va, text_sz, _ = text_sec
    baddr = next((vm for name, vm, _, _, _ in segs if name == "__TEXT"), DEFAULT_BADDR)
    imps: dict[str, list[int]] = {}

    # 1. Relative method lists (iOS 14+/16+ __TEXT,__objc_methlist and __DATA*,__objc_const)
    for (_segname, sectname), (sva, ssz, sfo) in secs.items():
        if sectname not in ("__objc_methlist", "__objc_const") or sfo >= len(blob):
            continue
        data = blob[sfo : min(len(blob), sfo + ssz)]
        i = 0
        limit = len(data)
        while i + 8 <= limit:
            ef, count = struct.unpack_from("<II", data, i)
            is_rel = bool(ef & 0x80000000)
            entsize = ef & 0xFFFF
            if is_rel and entsize == 12 and 1 <= count <= 8192 and i + 8 + count * 12 <= limit:
                base_off = i + 8
                e0_va = sva + base_off
                _, _, imp0_rel = struct.unpack_from("<iii", data, base_off)
                if text_va <= e0_va + 8 + imp0_rel < text_va + text_sz:
                    for m_idx in range(count):
                        e_va = sva + base_off + m_idx * 12
                        n_rel, _t_rel, imp_rel = struct.unpack_from("<iii", data, base_off + m_idx * 12)
                        name_ref_va = e_va + n_rel
                        imp_va = e_va + 8 + imp_rel
                        if not (text_va <= imp_va < text_va + text_sz):
                            continue
                        sel = read_cstr_at_va(blob, name_ref_va, segs, baddr)
                        if not sel:
                            p_fo = try_va_to_off(blob, name_ref_va, segs)
                            if p_fo is not None and p_fo + 8 <= len(blob):
                                ptr_val = struct.unpack_from("<Q", blob, p_fo)[0]
                                sel = read_cstr_at_va(blob, ptr_val, segs, baddr)
                        if sel:
                            imps.setdefault(sel, []).append(imp_va)
                    i += 8 + count * 12
                    continue
            elif (
                (not is_rel)
                and sectname == "__objc_const"
                and entsize == 24
                and 1 <= count <= 4096
                and i + 8 + count * 24 <= limit
            ):
                base_off = i + 8
                _, _, imp0_p = struct.unpack_from("<QQQ", data, base_off)
                imp0_va = imp0_p if (text_va <= imp0_p < text_va + text_sz) else (baddr | (imp0_p & 0xFFFFFFFF))
                if text_va <= imp0_va < text_va + text_sz:
                    for m_idx in range(count):
                        n_p, _t_p, imp_p = struct.unpack_from("<QQQ", data, base_off + m_idx * 24)
                        imp_va = imp_p if (text_va <= imp_p < text_va + text_sz) else (baddr | (imp_p & 0xFFFFFFFF))
                        if not (text_va <= imp_va < text_va + text_sz):
                            continue
                        sel = read_cstr_at_va(blob, n_p, segs, baddr)
                        if sel:
                            imps.setdefault(sel, []).append(imp_va)
                    i += 8 + count * 24
                    continue
            i += 4

    for sel, vas in imps.items():
        imps[sel] = sorted(set(vas))
    return imps


def find_cstring_vas(
    blob: bytes,
    target: str,
    secs: dict[tuple[str, str], tuple[int, int, int]] | None = None,
) -> list[int]:
    """Find exact NUL-terminated C-string addresses in __TEXT,__cstring."""
    secs = secs or parse_sections(blob)
    csec = secs.get(("__TEXT", "__cstring"))
    if not csec:
        return []
    cva, csz, cfo = csec
    if cfo >= len(blob):
        return []
    cdata = blob[cfo : min(len(blob), cfo + csz)]
    needle = target.encode("utf-8") + b"\0"
    hits: list[int] = []
    pos = 0
    while True:
        idx = cdata.find(needle, pos)
        if idx < 0:
            break
        if idx == 0 or cdata[idx - 1] == 0:
            hits.append(cva + idx)
        pos = idx + 1
    return hits


def find_adrp_add_xrefs(
    blob: bytes,
    target_vas: set[int],
    secs: dict[tuple[str, str], tuple[int, int, int]] | None = None,
) -> list[int]:
    """Return sorted ADRP instruction VAs in __TEXT,__text forming any VA in `target_vas`."""
    if not target_vas:
        return []
    secs = secs or parse_sections(blob)
    tsec = secs.get(("__TEXT", "__text"))
    if not tsec:
        return []
    tva, tsz, tfo = tsec
    if tfo >= len(blob):
        return []
    n_ins = min(tsz, len(blob) - tfo) // 4
    if n_ins < 2:
        return []
    u32s = struct.unpack_from(f"<{n_ins}I", blob, tfo)
    target_pages = {v & ~0xFFF for v in target_vas}
    hits: list[int] = []
    for i in range(n_ins - 1):
        ins0 = u32s[i]
        if (ins0 & 0x9F000000) != 0x90000000:
            continue
        imm = (((ins0 >> 5) & 0x7FFFF) << 2) | ((ins0 >> 29) & 3)
        if imm & (1 << 20):
            imm -= 1 << 21
        pc = tva + i * 4
        page = (pc & ~0xFFF) + (imm << 12)
        if page not in target_pages:
            continue
        rd = ins0 & 0x1F
        for j in range(1, 5):
            if i + j >= n_ins:
                break
            ins1 = u32s[i + j]
            if (ins1 & 0xFF800000) == 0x91000000 and ((ins1 >> 5) & 0x1F) == rd:
                sh = 12 if ((ins1 >> 22) & 1) else 0
                imm12 = ((ins1 >> 10) & 0xFFF) << sh
                if (page + imm12) in target_vas:
                    hits.append(pc)
                    break
            if (ins1 & 0x1F) == rd and j < 4:
                break
    return sorted(set(hits))


def _decode_imm26_branch(insn: int, pc: int, opcode_val: int) -> int | None:
    if (insn & 0xFC000000) != opcode_val:
        return None
    imm26 = insn & 0x3FFFFFF
    if imm26 & 0x2000000:
        imm26 -= 0x4000000
    return pc + imm26 * 4


def decode_b_imm(insn: int, pc: int) -> int | None:
    """Decode unconditional ARM64 `b` (0x14000000) branch target."""
    return _decode_imm26_branch(insn, pc, 0x14000000)


def decode_bl_imm(insn: int, pc: int) -> int | None:
    """Decode ARM64 `bl` (0x94000000) branch-with-link target."""
    return _decode_imm26_branch(insn, pc, 0x94000000)


def _arm64_mov_dest_reg(insn: int) -> int | None:
    """Return destination general register Rd (0..30) for ARM64 MOVZ/MOVN/MOVK or unshifted MOV-register."""
    if (insn & 0x7F800000) in (0x12800000, 0x52800000, 0x72800000) or (insn & 0x7FE0FFE0) == 0x2A0003E0:
        rd = insn & 0x1F
        return rd if rd != 31 else None
    return None


def mask_arm64_insns(raw: bytes) -> tuple[bytes, bytes]:
    """Return (masked_val_bytes, mask_bytes) invariant across Mach-O page/VA slides."""
    vals = bytearray()
    msks = bytearray()
    for i in range(0, (len(raw) // 4) * 4, 4):
        ins = struct.unpack_from("<I", raw, i)[0]
        if (ins & 0x1F000000) == 0x10000000:  # ADR / ADRP
            m = 0x9F00001F
        elif (ins & 0x7C000000) == 0x14000000:  # B / BL
            m = 0xFC000000
        elif (ins & 0xFF000010) == 0x54000000:  # B.cond
            m = 0xFF00001F
        elif (ins & 0x7E000000) == 0x34000000:  # CBZ / CBNZ
            m = 0xFF00001F
        elif (ins & 0x7E000000) == 0x36000000:  # TBZ / TBNZ
            m = 0xFFF8001F
        elif (ins & 0x7F800000) == 0x11000000 and ((ins >> 5) & 0x1F) not in (29, 31):
            m = 0xFFC003FF
        elif (ins & 0x3B000000) == 0x39000000 and ((ins >> 5) & 0x1F) not in (29, 31):
            m = 0xFFC003FF
        else:
            m = 0xFFFFFFFF
        vals += struct.pack("<I", ins & m)
        msks += struct.pack("<I", m)
    return bytes(vals), bytes(msks)


def _read_ipa_plist_version(zf: zipfile.ZipFile, member: str) -> str | None:
    plist_member = "/".join(member.split("/")[:2]) + "/Info.plist"
    if plist_member not in set(zf.namelist()):
        return None
    try:
        info = plistlib.loads(zf.read(plist_member))
        if isinstance(info, dict) and info.get("CFBundleShortVersionString"):
            return str(info["CFBundleShortVersionString"])
    except Exception:
        return None
    return None


def read_ipa_short_version(
    ipa_path: Path,
    member: str = "Payload/nrd-ios-client.app/nrd-ios-client",
) -> str | None:
    """Return Info.plist CFBundleShortVersionString from an IPA without reading Mach-O bytes."""
    with zipfile.ZipFile(ipa_path, "r") as zf:
        return _read_ipa_plist_version(zf, member)


def resolve_default_ipa_path(
    samples_dir: Path,
    version: str,
    bin_member: str = "Payload/nrd-ios-client.app/nrd-ios-client",
) -> Path:
    """Resolve matching decrypted input IPA in `samples_dir` by canonical name or Info.plist version."""
    for candidate_name in (f"UU_{version}_decrypted.ipa", f"UU_{version}.ipa"):
        candidate = samples_dir / candidate_name
        if candidate.is_file():
            return candidate
    if samples_dir.is_dir():
        for ipa in sorted(samples_dir.glob("*.ipa")):
            stem = ipa.stem.lower()
            if stem.endswith("_gates") or stem.endswith("_plus") or stem.endswith("_prepared"):
                continue
            try:
                if read_ipa_short_version(ipa, bin_member) == version:
                    return ipa
            except zipfile.BadZipFile:
                continue
    return samples_dir / f"UU_{version}_decrypted.ipa"


def validate_ipa_member_path(member: Any) -> str:
    """Ensure IPA zip member path is a safe relative POSIX path with no traversal."""
    if not isinstance(member, str) or not member.strip():
        raise SystemExit("sites config: bin_member must be a non-empty relative POSIX path")
    if "\\" in member or member.startswith("/"):
        raise SystemExit(f"sites config: unsafe bin_member path {member!r}")
    parts = PurePosixPath(member).parts
    if not parts or any(p in ("", ".", "..") for p in parts):
        raise SystemExit(f"sites config: invalid bin_member path {member!r}")
    return member


def _parse_aligned_va(raw: Any, label: str, *, allow_zero: bool = False) -> int:
    if not isinstance(raw, str) or not raw.strip():
        raise SystemExit(f"{label}: va must be a non-empty 0x-prefixed hex string, got {raw!r}")
    s = raw.strip()
    if not s.lower().startswith("0x"):
        raise SystemExit(f"{label}: hex address/offset {raw!r} must carry an explicit '0x' prefix")
    try:
        va = int(s, 16)
    except ValueError as exc:
        raise SystemExit(f"{label}: invalid hex va {raw!r}") from exc
    min_va = 0 if allow_zero else 4
    if va < min_va or (va & 3) != 0:
        sign_word = "non-negative" if allow_zero else "positive"
        raise SystemExit(f"{label}: va {raw!r} must be {sign_word} and 4-byte aligned")
    return va


def _parse_pos_int(raw: Any, label: str, *, mult4: bool = False, min_val: int = 1) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise SystemExit(f"{label}: expected integer, got {raw!r}")
    if raw < min_val:
        raise SystemExit(f"{label}: expected integer >= {min_val}, got {raw}")
    if mult4 and (raw % 4) != 0:
        raise SystemExit(f"{label}: byte offset/size {raw} must be a 4-byte ARM64 instruction multiple")
    return raw


def _validate_symbol_needles(needles: Any, label: str) -> list[str]:
    if needles is None:
        return []
    if not isinstance(needles, list):
        raise SystemExit(
            f"{label}: expected a list of non-empty symbol substring needles, got {type(needles).__name__}"
        )
    for idx, item in enumerate(needles):
        if not isinstance(item, str) or not item.strip():
            raise SystemExit(f"{label}[{idx}]: symbol needle must be a non-empty string")
    return needles


def _parse_hex_bytes(
    raw: Any,
    label: str,
    *,
    exact_len: int | None = None,
    mult4: bool = True,
) -> bytes:
    if not isinstance(raw, str) or not raw.strip() or raw.strip() != raw:
        raise SystemExit(f"{label}: expected clean hex string, got {raw!r}")
    try:
        data = bytes.fromhex(raw)
    except ValueError as exc:
        raise SystemExit(f"{label}: invalid hex string {raw!r}") from exc
    if not data:
        raise SystemExit(f"{label}: hex string cannot be empty")
    if exact_len is not None and len(data) != exact_len:
        raise SystemExit(f"{label}: expected {exact_len} bytes, got {len(data)} ({raw!r})")
    if mult4 and (len(data) % 4) != 0:
        raise SystemExit(f"{label}: byte length {len(data)} is not a 4-byte ARM64 instruction multiple")
    return data


def _validate_sig(sig: Any, site_name: str) -> None:
    if not isinstance(sig, dict):
        raise SystemExit(f"{site_name}: sig must be an object")
    ins_offset = sig.get("ins_offset", 0)
    if isinstance(ins_offset, bool) or not isinstance(ins_offset, int):
        raise SystemExit(f"{site_name}: sig.ins_offset must be an integer")
    val_b = _parse_hex_bytes(sig.get("val"), f"{site_name}.sig.val", mult4=True)
    msk_b = _parse_hex_bytes(sig.get("mask"), f"{site_name}.sig.mask", mult4=True)
    if len(val_b) != len(msk_b):
        raise SystemExit(
            f"{site_name}: sig.val ({len(val_b)}B) and sig.mask ({len(msk_b)}B) must have equal length"
        )
    n_words = len(val_b) // 4
    vals = struct.unpack(f"<{n_words}I", val_b)
    msks = struct.unpack(f"<{n_words}I", msk_b)
    for idx, (v_u32, m_u32) in enumerate(zip(vals, msks, strict=True)):
        if (v_u32 & m_u32) != v_u32:
            raise SystemExit(
                f"{site_name}: sig word[{idx}] val={v_u32:#010x} has bits outside mask={m_u32:#010x}"
            )


def _validate_anchor(anchor: Any, site_name: str, declared_stub_names: set[str]) -> None:
    if not isinstance(anchor, dict):
        raise SystemExit(f"{site_name}: anchor must be an object")
    kind = anchor.get("kind")
    if kind not in SUPPORTED_ANCHOR_KINDS:
        raise SystemExit(
            f"{site_name}: unsupported anchor.kind {kind!r}; expected one of {sorted(SUPPORTED_ANCHOR_KINDS)}"
        )
    if kind in ("objc_selector", "objc_selector_after_ret", "objc_selector_callee"):
        sel = anchor.get("selector")
        if not isinstance(sel, str) or not sel:
            raise SystemExit(f"{site_name}: {kind} requires non-empty 'selector'")
        if kind == "objc_selector_after_ret" and anchor.get("max_delta") is not None:
            _parse_pos_int(anchor["max_delta"], f"{site_name}.anchor.max_delta", mult4=True, min_val=4)
        if kind == "objc_selector_callee" and anchor.get("max_insns") is not None:
            _parse_pos_int(anchor["max_insns"], f"{site_name}.anchor.max_insns", mult4=False, min_val=1)
    elif kind == "b_to_site":
        target_site = anchor.get("site")
        if not isinstance(target_site, str) or target_site not in declared_stub_names:
            raise SystemExit(
                f"{site_name}: b_to_site target {target_site!r} must name a declared stub site"
            )
    elif kind == "cstring_xref":
        if not isinstance(anchor.get("cstring"), str) or not anchor["cstring"]:
            raise SystemExit(f"{site_name}: cstring_xref requires non-empty 'cstring'")
        _parse_aligned_va(anchor.get("xref_offset"), f"{site_name}.anchor.xref_offset", allow_zero=True)
        excl_sel = anchor.get("exclude_objc_selector")
        if excl_sel is not None and (not isinstance(excl_sel, str) or not excl_sel):
            raise SystemExit(f"{site_name}.anchor.exclude_objc_selector: must be a non-empty string")
    elif kind == "cstring_xref_fn":
        if not isinstance(anchor.get("cstring"), str) or not anchor["cstring"]:
            raise SystemExit(f"{site_name}: cstring_xref_fn requires non-empty 'cstring'")
        if anchor.get("max_back") is not None:
            _parse_pos_int(anchor["max_back"], f"{site_name}.anchor.max_back", mult4=True, min_val=4)
        excl_sel = anchor.get("exclude_objc_selector")
        if excl_sel is not None and (not isinstance(excl_sel, str) or not excl_sel):
            raise SystemExit(f"{site_name}.anchor.exclude_objc_selector: must be a non-empty string")
        need_b: bytes | None = None
        if anchor.get("contains_hex") is not None:
            need_b = _parse_hex_bytes(anchor.get("contains_hex"), f"{site_name}.anchor.contains_hex", mult4=True)
        win_b = 256
        if anchor.get("window_bytes") is not None:
            win_b = _parse_pos_int(anchor["window_bytes"], f"{site_name}.anchor.window_bytes", mult4=True, min_val=4)
        if need_b is not None and win_b < len(need_b):
            raise SystemExit(
                f"{site_name}.anchor.window_bytes ({win_b}) cannot be smaller than contains_hex ({len(need_b)}B)"
            )
        excl_site = anchor.get("exclude_site")
        if excl_site is not None and (not isinstance(excl_site, str) or excl_site not in declared_stub_names):
            raise SystemExit(
                f"{site_name}: exclude_site {excl_site!r} must name a declared stub site"
            )
    elif kind == "cstring_xref_range":
        if not isinstance(anchor.get("cstring"), str) or not anchor["cstring"]:
            raise SystemExit(f"{site_name}: cstring_xref_range requires non-empty 'cstring'")
        min_off = _parse_aligned_va(
            anchor.get("min_offset", "0x0"), f"{site_name}.anchor.min_offset", allow_zero=True
        )
        max_off = _parse_aligned_va(
            anchor.get("max_offset", "0x80"), f"{site_name}.anchor.max_offset", allow_zero=True
        )
        if min_off > max_off:
            raise SystemExit(f"{site_name}: cstring_xref_range min_offset > max_offset")


def validate_sites_config(
    sites_cfg: dict[str, Any],
    *,
    check_disjoint_vas: bool = True,
) -> None:
    """Validate structural, ABI, and ARM64 patch-safety invariants on a sites.json dict."""
    if not isinstance(sites_cfg, dict):
        raise SystemExit("sites config must be a JSON object")
    version = sites_cfg.get("version")
    if not isinstance(version, str) or not version.strip():
        raise SystemExit("sites config: 'version' must be a non-empty string")
    validate_ipa_member_path(sites_cfg.get("bin_member"))
    if sites_cfg.get("baddr") is not None:
        _parse_aligned_va(sites_cfg["baddr"], "sites config baddr")

    must_strings = sites_cfg.get("must_strings")
    if not isinstance(must_strings, list) or not must_strings:
        raise SystemExit("sites config: 'must_strings' must be a non-empty list")
    for idx, s in enumerate(must_strings):
        if not isinstance(s, str) or not s or not s.isascii():
            raise SystemExit(f"sites config: must_strings[{idx}] must be a non-empty ASCII string")

    stub_bytes = _parse_hex_bytes(sites_cfg.get("stub8"), "sites config stub8", exact_len=8)
    for key in ("stubs", "do_not_patch", "replaces"):
        if not isinstance(sites_cfg.get(key), list):
            raise SystemExit(f"sites config: {key!r} must be a list")

    seen_names: set[str] = set()
    intervals: list[tuple[int, int, str, str]] = []
    declared_stub_names = {
        s["name"]
        for s in sites_cfg["stubs"]
        if isinstance(s, dict) and isinstance(s.get("name"), str) and s["name"].strip()
    }

    def register_site(grp: str, site: Any) -> tuple[str, int]:
        if not isinstance(site, dict):
            raise SystemExit(f"sites config: {grp} entry must be an object")
        name = site.get("name")
        if not isinstance(name, str) or not name.strip():
            raise SystemExit(f"sites config: {grp} entry missing non-empty 'name'")
        if name in seen_names:
            raise SystemExit(f"sites config: duplicate site name {name!r}")
        seen_names.add(name)
        va = _parse_aligned_va(site.get("va"), f"{grp}:{name}")
        _validate_symbol_needles(site.get("symbol_needles"), f"{grp}:{name}.symbol_needles")
        if site.get("sig") is not None:
            _validate_sig(site["sig"], name)
        if site.get("anchor") is not None:
            _validate_anchor(site["anchor"], name, declared_stub_names)
        return name, va

    for site in sites_cfg["stubs"]:
        name, va = register_site("stubs", site)
        low_name = name.lower()
        needles = site.get("symbol_needles") or []
        has_modify_needle = any(n.endswith("vM") or n.lower().endswith((".modify", "_modify")) for n in needles)
        if low_name.endswith((".modify", "_modify")) or has_modify_needle:
            raise SystemExit(
                f"stubs:{name}: Swift _modify coroutine cannot use an 8-byte prologue stub "
                "(corrupts continuation ABI); patch its yield register in 'replaces'"
            )
        old_b = _parse_hex_bytes(site.get("old"), f"stubs:{name}.old", exact_len=len(stub_bytes))
        if old_b == stub_bytes:
            raise SystemExit(
                f"stubs:{name}: old prologue bytes cannot equal stub8 ({stub_bytes.hex()})"
            )
        ins0 = struct.unpack_from("<I", old_b, 0)[0]
        if (ins0 & 0xFC000000) == 0x14000000:
            raise SystemExit(
                f"stubs:{name}: old prologue starts with 4-byte unconditional 'b' ({old_b[:4].hex()}); "
                "record trampolines in 'do_not_patch' and stub the branch target instead"
            )
        intervals.append((va, va + len(stub_bytes), "stubs", name))

    for site in sites_cfg["do_not_patch"]:
        name, va = register_site("do_not_patch", site)
        why = site.get("why")
        if not isinstance(why, str) or not why.strip():
            raise SystemExit(f"do_not_patch:{name}: 'why' rationale is required")
        old_b = _parse_hex_bytes(site.get("old"), f"do_not_patch:{name}.old", exact_len=4)
        ins0 = struct.unpack_from("<I", old_b, 0)[0]
        if (ins0 & 0xFC000000) != 0x14000000:
            raise SystemExit(
                f"do_not_patch:{name}: expected 4-byte ARM64 unconditional 'b' trampoline, got {old_b.hex()}"
            )
        intervals.append((va, va + 4, "do_not_patch", name))

    for site in sites_cfg["replaces"]:
        name, va = register_site("replaces", site)
        old_b = _parse_hex_bytes(site.get("old"), f"replaces:{name}.old", mult4=True)
        new_b = _parse_hex_bytes(site.get("new"), f"replaces:{name}.new", mult4=True)
        if len(old_b) != len(new_b):
            raise SystemExit(
                f"replaces:{name}: old ({len(old_b)}B) and new ({len(new_b)}B) byte lengths must match"
            )
        if old_b == new_b:
            raise SystemExit(f"replaces:{name}: old and new bytes are identical ({old_b.hex()})")
        n_ins = len(old_b) // 4
        old_words = struct.unpack(f"<{n_ins}I", old_b)
        new_words = struct.unpack(f"<{n_ins}I", new_b)
        for idx, (ow, nw) in enumerate(zip(old_words, new_words, strict=True)):
            if (ow & 0x7E000000) in (0x34000000, 0x36000000) and nw == ARM64_NOP:
                op_kind = "CBZ/CBNZ" if (ow & 0x7E000000) == 0x34000000 else "TBZ/TBNZ"
                raise SystemExit(
                    f"replaces:{name}: instruction[{idx}] replaces {op_kind} ({ow:#010x}) with NOP "
                    "(nil/tag-unwrapping crash hazard); patch the state/value register instead"
                )
            old_rd = _arm64_mov_dest_reg(ow)
            new_rd = _arm64_mov_dest_reg(nw)
            if old_rd is not None and new_rd is not None and old_rd != new_rd:
                raise SystemExit(
                    f"replaces:{name}: instruction[{idx}] destination register mismatch "
                    f"(old {ow:#010x} writes w{old_rd}/x{old_rd}, new {nw:#010x} writes w{new_rd}/x{new_rd}; "
                    "leaves target register uninitialized and clobbers wrong register)"
                )
        intervals.append((va, va + len(old_b), "replaces", name))

    if check_disjoint_vas and len(intervals) > 1:
        intervals.sort(key=lambda item: (item[0], item[1]))
        for prev, curr in zip(intervals, intervals[1:], strict=False):
            p_start, p_end, p_grp, p_name = prev
            c_start, c_end, c_grp, c_name = curr
            if c_start < p_end:
                raise SystemExit(
                    f"sites config: overlapping VA ranges between {p_grp}:{p_name} "
                    f"[{p_start:#x}, {p_end:#x}) and {c_grp}:{c_name} [{c_start:#x}, {c_end:#x})"
                )


def extract_bin_from_ipa(ipa_path: Path, member: str) -> tuple[bytes, str | None]:
    """Read Mach-O `member` and optional CFBundleShortVersionString from an IPA zip."""
    validate_ipa_member_path(member)
    with zipfile.ZipFile(ipa_path, "r") as zf:
        if member not in set(zf.namelist()):
            raise SystemExit(f"missing {member} in {ipa_path}")
        return zf.read(member), _read_ipa_plist_version(zf, member)


def load(path: Path) -> bytes:
    return path.read_bytes()
