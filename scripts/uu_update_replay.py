#!/usr/bin/env python3
"""Cross-version update replay, PE/Mach-O dynamic RVA re-anchoring, and gv_pb drift auditor.

Implements the deterministic "measure-first, re-anchor-only-what-changed" workflow for future
UU Remote releases (iOS decrypted IPA /Payload/nrd-ios-client.app and Windows NSIS unpacked PEs):
  1. Component hash triage ("先量後刀"): SHA-256 & byte-size diff across iOS Mach-Os and Windows PEs/drivers.
  2. Architecture-resilient RVA discovery (PE Export Table + `rip+disp32` + x64 `.pdata` unwind boundaries):
     - `streamer.dll`: `ExchangeControllerInterface` / `ExchangeControlledInterface` -> C ABI method tables
       (slots 10..13 & 8..11) and `SLOG v1` `BuildHeader` / `EncryptRecord`.
     - `GameViewerServer.exe`: `"mipc"` `IpcServerChannel::send`/`onRead` & `SLOG v2` `BuildHeader`/`CompressRecord`.
  3. Wire-protocol & cryptographic invariant checks (`PCK` 210B RS-FEC table, `TERM` v1, `mipc` 512 KiB cap,
     `NiePush` 14-cmd jump table, `soac` `gzip_sdp` `windowBits=31`, kernel `ECS5` P-521 `.sig` verification).
  4. Authoritative `gv_pb` schema diffing across versions (14 Windows `FileDescriptorProto`s & iOS `__swift5_fieldmd`).
  5. Dynamic Frida profile emitter (`JSON` + preloadable `globalThis.UU_FRIDA_PROFILE` JS) for `frida_uu_observer.js`.

CLI examples:
  python -B scripts/uu_update_replay.py write-baseline --out notes/baseline_v450_anchors.json
  python -B scripts/uu_update_replay.py audit --baseline notes/baseline_v450_anchors.json
  python -B scripts/uu_update_replay.py emit-frida-profile --out scratch/frida_rva_profile.json
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
from typing import Any

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import export_gv_pb_proto as ex  # noqa: E402
import triage_win_installer as tw  # noqa: E402
import uu_artifact_inspector as insp  # noqa: E402

DEFAULT_BASELINE_PATH = ROOT / "notes" / "baseline_v450_anchors.json"
DEFAULT_IOS_APP_DIR = ROOT / "scratch" / "ipa_extract" / "Payload" / "nrd-ios-client.app"
DEFAULT_WIN_EXTRACT_DIR = ROOT / "scratch" / "win_extract"

IOS_MACHO_REL_PATHS: tuple[str, ...] = (
    "nrd-ios-client",
    "Frameworks/StreamerCore.framework/StreamerCore",
    "Frameworks/NGUFoundation.framework/NGUFoundation",
    "Frameworks/NGPush.framework/NGPush",
    "Frameworks/PurchaseKit.framework/PurchaseKit",
)

WIN_KEY_PE_REL_PATHS: tuple[str, ...] = (
    "$_38_/GameViewerService.exe",
    "$_38_/GameViewerServer.exe",
    "$_38_/GameViewer.exe",
    "$_38_/streamer.dll",
    "$_38_/Upgrade.exe",
    "$_38_/Uninstall.exe",
    "$_38_/cleanup_utils.exe",
    "$_38_/uuyc-mux.exe",
    "$_38_/conpty_bridge.exe",
    "$_38_/drivers/DriverHelper.exe",
    "$_38_/drivers/GameViewerIddDriver/GameViewerIddDriver.dll",
    "$_38_/drivers/uuycinput/uuycinput.sys",
    "$_38_/drivers/uuycinput/uuycinputmf.sys",
    "$_38_/drivers/nevaudio/nevaudio.sys",
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _rva_to_fo(sections: list[dict[str, Any]], rva: int) -> int | None:
    for sec in sections:
        va = int(sec["virtual_address"])
        vsz = max(int(sec["virtual_size"]), int(sec["raw_size"]))
        if va <= rva < va + vsz:
            off = rva - va
            if off < int(sec["raw_size"]):
                return int(sec["raw_ptr"]) + off
            return None
    return None


def _fo_to_rva(sections: list[dict[str, Any]], fo: int) -> int | None:
    for sec in sections:
        rp = int(sec["raw_ptr"])
        rsz = int(sec["raw_size"])
        if rp <= fo < rp + rsz:
            return int(sec["virtual_address"]) + (fo - rp)
    return None


def _parse_pe_exports_rva_map(raw: bytes, sections: list[dict[str, Any]]) -> dict[str, int]:
    if len(raw) < 0x100 or raw[:2] != b"MZ":
        return {}
    (e_lfanew,) = struct.unpack_from("<I", raw, 0x3C)
    opt_off = e_lfanew + 24
    (magic,) = struct.unpack_from("<H", raw, opt_off)
    dd_off = opt_off + (112 if magic == 0x20B else 96)
    exp_rva, exp_sz = struct.unpack_from("<II", raw, dd_off)
    if exp_rva == 0 or exp_sz == 0:
        return {}
    exp_fo = _rva_to_fo(sections, exp_rva)
    if exp_fo is None or exp_fo + 40 > len(raw):
        return {}
    num_funcs, num_names, addr_funcs_rva, addr_names_rva, addr_ords_rva = struct.unpack_from(
        "<IIIII",
        raw,
        exp_fo + 20,
    )
    af_fo = _rva_to_fo(sections, addr_funcs_rva)
    an_fo = _rva_to_fo(sections, addr_names_rva)
    ao_fo = _rva_to_fo(sections, addr_ords_rva)
    if af_fo is None or an_fo is None or ao_fo is None:
        return {}
    out: dict[str, int] = {}
    for idx in range(min(num_names, 4096)):
        (name_rva,) = struct.unpack_from("<I", raw, an_fo + idx * 4)
        (ord_idx,) = struct.unpack_from("<H", raw, ao_fo + idx * 2)
        if ord_idx >= num_funcs:
            continue
        (fn_rva,) = struct.unpack_from("<I", raw, af_fo + ord_idx * 4)
        n_fo = _rva_to_fo(sections, name_rva)
        if n_fo is None:
            continue
        end = raw.find(b"\x00", n_fo, min(len(raw), n_fo + 256))
        if end != -1:
            out[raw[n_fo:end].decode("ascii", "replace")] = fn_rva
    return out


def _parse_pe_pdata(raw: bytes, sections: list[dict[str, Any]]) -> list[tuple[int, int, int]]:
    (e_lfanew,) = struct.unpack_from("<I", raw, 0x3C)
    opt_off = e_lfanew + 24
    (magic,) = struct.unpack_from("<H", raw, opt_off)
    if magic != 0x20B:
        return []
    exc_rva, exc_sz = struct.unpack_from("<II", raw, opt_off + 112 + 3 * 8)
    if exc_rva == 0 or exc_sz < 12:
        return []
    p_fo = _rva_to_fo(sections, exc_rva)
    if p_fo is None:
        return []
    cnt = min(exc_sz // 12, (len(raw) - p_fo) // 12)
    entries = [struct.unpack_from("<III", raw, p_fo + i * 12) for i in range(cnt)]
    entries.sort(key=lambda item: item[0])
    return entries


def _resolve_pdata_function_root(
    raw: bytes,
    sections: list[dict[str, Any]],
    pdata: list[tuple[int, int, int]],
    begins: list[int],
    interior_rva: int,
) -> int | None:
    """Resolve an interior instruction RVA to its true top-level function entry RVA via `.pdata`."""
    idx = bisect.bisect_right(begins, interior_rva) - 1
    if idx < 0:
        return None
    # Walk backward across chained MSVC SSE/unwind chunks that immediately touch the previous chunk
    while idx > 0:
        b_cur = pdata[idx][0]
        fo_cur = _rva_to_fo(sections, b_cur)
        prev_end = pdata[idx - 1][1]
        if (b_cur & 0xF) == 0 and fo_cur is not None and fo_cur > 0 and raw[fo_cur - 1] in (0xCC, 0xC3):
            return b_cur
        if prev_end == b_cur:
            idx -= 1
            continue
        break
    return pdata[idx][0]


def _find_rip_xrefs_to_rva(
    raw: bytes,
    sections: list[dict[str, Any]],
    target_rva: int,
) -> list[int]:
    hits: list[int] = []
    for sec in sections:
        if sec["name"].rstrip("\x00") != ".text":
            continue
        t_fo, t_sz, t_rva = int(sec["raw_ptr"]), int(sec["raw_size"]), int(sec["virtual_address"])
        blob = raw[t_fo : t_fo + t_sz]
        for idx in range(3, len(blob) - 4):
            # Common x64 RIP-relative opcodes: LEA (8D) or CMP/MOV with ModRM mod=00, rm=101 ([rip+disp32])
            modrm = blob[idx - 1]
            if (modrm & 0xC7) != 0x05:
                continue
            (disp,) = struct.unpack_from("<i", blob, idx)
            if t_rva + idx + 4 + disp == target_rva:
                hits.append(t_rva + idx - 3)
    return hits


def _prologue_hex(raw: bytes, sections: list[dict[str, Any]], rva: int | None, nbytes: int = 8) -> str | None:
    if rva is None:
        return None
    fo = _rva_to_fo(sections, rva)
    if fo is None or fo + nbytes > len(raw):
        return None
    return raw[fo : fo + nbytes].hex()


def _resolve_win_bin_dir(win_dir: Path) -> Path:
    """Resolve binary directory across NSIS extract (`$_38_`), live install (`bin`), or flat folder."""
    if (win_dir / "$_38_").is_dir():
        return win_dir / "$_38_"
    if (win_dir / "bin" / "GameViewerServer.exe").is_file() or (win_dir / "bin" / "streamer.dll").is_file():
        return win_dir / "bin"
    return win_dir


def resolve_windows_dynamic_anchors(win_dir: Path) -> dict[str, Any]:
    """Dynamically recover Frida & protocol RVA anchors from `streamer.dll` and `GameViewerServer.exe`."""
    base_38 = _resolve_win_bin_dir(win_dir)
    anchors: dict[str, Any] = {"streamer_dll": {}, "gameviewer_server_exe": {}}

    st_path = base_38 / "streamer.dll"
    if st_path.is_file():
        st_raw = st_path.read_bytes()
        st_pe = tw.parse_pe_metadata(st_raw)
        st_secs = st_pe["sections"]
        st_exps = _parse_pe_exports_rva_map(st_raw, st_secs)
        st_pdata = _parse_pe_pdata(st_raw, st_secs)
        st_begins = [p[0] for p in st_pdata]
        img_base = int(st_pe["image_base"], 16)

        st_info: dict[str, Any] = {
            "sha256": _sha256_bytes(st_raw),
            "size": len(st_raw),
            "image_base": st_pe["image_base"],
        }
        for exp_name, tbl_key, slots_key, slot_indices in (
            ("ExchangeControllerInterface", "controller_table_rva", "controller_send_slot_rvas", (10, 11, 12, 13)),
            ("ExchangeControlledInterface", "controlled_table_rva", "controlled_send_slot_rvas", (8, 9, 10, 11)),
        ):
            fn_rva = st_exps.get(exp_name)
            st_info[f"{exp_name}_rva"] = hex(fn_rva) if fn_rva is not None else None
            if fn_rva is not None:
                fn_fo = _rva_to_fo(st_secs, fn_rva)
                if fn_fo is not None:
                    chunk = st_raw[fn_fo : fn_fo + 192]
                    for off in range(len(chunk) - 7):
                        if chunk[off : off + 3] == b"\x48\x8d\x05":
                            (disp,) = struct.unpack_from("<i", chunk, off + 3)
                            tbl_rva = fn_rva + off + 7 + disp
                            st_info[tbl_key] = hex(tbl_rva)
                            tbl_fo = _rva_to_fo(st_secs, tbl_rva)
                            if tbl_fo is not None:
                                slot_map: dict[str, str] = {}
                                for s_idx in slot_indices:
                                    (ptr_va,) = struct.unpack_from("<Q", st_raw, tbl_fo + s_idx * 8)
                                    if ptr_va >= img_base:
                                        slot_map[str(s_idx)] = hex(ptr_va - img_base)
                                st_info[slots_key] = slot_map
                            break

        # SLOG v1 BuildHeader & EncryptRecord via "SLOG\r\n\x1a\n" xref + .pdata neighbor
        slog_pos = st_raw.find(b"SLOG\r\n\x1a\n")
        if slog_pos != -1:
            slog_str_rva = _fo_to_rva(st_secs, slog_pos)
            if slog_str_rva is not None:
                xrefs = _find_rip_xrefs_to_rva(st_raw, st_secs, slog_str_rva)
                if xrefs:
                    bh_rva = _resolve_pdata_function_root(st_raw, st_secs, st_pdata, st_begins, xrefs[0])
                    st_info["slog_v1_build_header_rva"] = hex(bh_rva) if bh_rva else None
                    if bh_rva is not None:
                        idx = bisect.bisect_right(st_begins, bh_rva)
                        while idx < len(st_pdata):
                            cand_b = st_pdata[idx][0]
                            c_fo = _rva_to_fo(st_secs, cand_b)
                            if (cand_b & 0xF) == 0 and c_fo is not None and st_raw[c_fo - 1] in (0xCC, 0xC3):
                                st_info["slog_v1_encrypt_record_rva"] = hex(cand_b)
                                st_info["slog_v1_encrypt_record_prologue"] = _prologue_hex(st_raw, st_secs, cand_b)
                                break
                            idx += 1
        anchors["streamer_dll"] = st_info

    gvs_path = base_38 / "GameViewerServer.exe"
    if gvs_path.is_file():
        gvs_raw = gvs_path.read_bytes()
        gvs_pe = tw.parse_pe_metadata(gvs_raw)
        gvs_secs = gvs_pe["sections"]
        gvs_pdata = _parse_pe_pdata(gvs_raw, gvs_secs)
        gvs_begins = [p[0] for p in gvs_pdata]
        gvs_info: dict[str, Any] = {
            "sha256": _sha256_bytes(gvs_raw),
            "size": len(gvs_raw),
            "image_base": gvs_pe["image_base"],
        }

        # 1. IpcServerChannel::send via "ipc_server_send result=rejected reason=message_too_large bytes="
        needle_send = b"ipc_server_send result=rejected reason=message_too_large bytes="
        p_send = gvs_raw.find(needle_send)
        if p_send != -1:
            s_rva = _fo_to_rva(gvs_secs, p_send)
            if s_rva is not None:
                xs = _find_rip_xrefs_to_rva(gvs_raw, gvs_secs, s_rva)
                if xs:
                    fn_send = _resolve_pdata_function_root(gvs_raw, gvs_secs, gvs_pdata, gvs_begins, xs[0])
                    gvs_info["mipc_send_rva"] = hex(fn_send) if fn_send else None
                    gvs_info["mipc_send_prologue"] = _prologue_hex(gvs_raw, gvs_secs, fn_send)

        # 2. SLOG v2 BuildHeader via "SLOG\r\n\x1a\n" & CompressRecord via `and eax, 0x3ff` (`25 ff 03 00 00`) nearby
        p_slog = gvs_raw.find(b"SLOG\r\n\x1a\n")
        if p_slog != -1:
            sl_rva = _fo_to_rva(gvs_secs, p_slog)
            if sl_rva is not None:
                xs = _find_rip_xrefs_to_rva(gvs_raw, gvs_secs, sl_rva)
                if xs:
                    bh_v2 = _resolve_pdata_function_root(gvs_raw, gvs_secs, gvs_pdata, gvs_begins, xs[0])
                    gvs_info["slog_v2_build_header_rva"] = hex(bh_v2) if bh_v2 else None
                    if bh_v2 is not None:
                        bh_fo = _rva_to_fo(gvs_secs, bh_v2)
                        if bh_fo is not None:
                            win_lo = max(0, bh_fo - 0x8000)
                            mod1024_hit = gvs_raw.find(b"\x25\xff\x03\x00\x00", win_lo, bh_fo)
                            if mod1024_hit != -1:
                                m_rva = _fo_to_rva(gvs_secs, mod1024_hit)
                                if m_rva is not None:
                                    cr_rva = _resolve_pdata_function_root(
                                        gvs_raw,
                                        gvs_secs,
                                        gvs_pdata,
                                        gvs_begins,
                                        m_rva,
                                    )
                                    gvs_info["slog_v2_compress_record_rva"] = hex(cr_rva) if cr_rva else None
                                    gvs_info["slog_v2_compress_record_prologue"] = _prologue_hex(
                                        gvs_raw,
                                        gvs_secs,
                                        cr_rva,
                                    )
        anchors["gameviewer_server_exe"] = gvs_info

    return anchors


def extract_live_snapshot(
    ios_app_dir: Path | None = DEFAULT_IOS_APP_DIR,
    win_extract_dir: Path | None = DEFAULT_WIN_EXTRACT_DIR,
) -> dict[str, Any]:
    """Build a complete cross-platform version & protocol anchor snapshot from unpacked binaries."""
    snapshot: dict[str, Any] = {
        "schema_version": 1,
        "ios": {"present": False, "components": {}, "invariants": {}, "gv_pb": {}},
        "windows": {"present": False, "components": {}, "dynamic_anchors": {}, "invariants": {}, "gv_pb": {}},
    }

    if ios_app_dir is not None and ios_app_dir.is_dir():
        snapshot["ios"]["present"] = True
        for rel in IOS_MACHO_REL_PATHS:
            p = ios_app_dir / rel
            if p.is_file():
                b = p.read_bytes()
                ext = ex.MachOSwiftProtoExtractor(p)
                text_sz = ext.sections.get("__TEXT.__text", (0, 0, 0))[2]
                # Check LC_ENCRYPTION_INFO_64 cryptid
                ncmds, _sizeofcmds = struct.unpack_from("<II", b, 16)
                off = 32
                cryptid = 0
                for _ in range(ncmds):
                    cmd, cmdsize = struct.unpack_from("<II", b, off)
                    if cmd == 0x2C:  # LC_ENCRYPTION_INFO_64
                        (_coff, _csz, cryptid) = struct.unpack_from("<III", b, off + 8)
                    off += cmdsize
                snapshot["ios"]["components"][rel] = {
                    "size": len(b),
                    "sha256": _sha256_bytes(b),
                    "cryptid": cryptid,
                    "text_size": text_sz,
                }

        main_ios = ios_app_dir / "nrd-ios-client"
        ngp_ios = ios_app_dir / "Frameworks" / "NGPush.framework" / "NGPush"
        if main_ios.is_file():
            ib = main_ios.read_bytes()
            m_st = re.search(rb"streamer/V[0-9.]+", ib)
            m_rtc = re.search(rb"5405\.1\.[0-9]+", ib)
            # 210B RS-FEC table starts with 03 01 1e 0a (k=3, m=1, loss=30, rtt=10)
            fec_pos = ib.find(bytes.fromhex("03011e0a0401190a"))
            fec_sha = _sha256_bytes(ib[fec_pos : fec_pos + 210]) if fec_pos != -1 else None
            snapshot["ios"]["invariants"] = {
                "streamer_version": m_st.group(0).decode("ascii") if m_st else None,
                "webrtc_build": m_rtc.group(0).decode("ascii") if m_rtc else None,
                "rsfec_210b_table_sha256": fec_sha,
                "soac_gzip_wbits31_present": bytes.fromhex("02018052e30380520401805205008052") in ib,
            }
            if ngp_ios.is_file():
                nb = ngp_ios.read_bytes()
                m_ng = re.search(rb"sdk_version_ngpush_[0-9.]+", nb)
                snapshot["ios"]["invariants"]["ngpush_version"] = m_ng.group(0).decode("ascii") if m_ng else None
                snapshot["ios"]["invariants"]["niepush_14cmd_jump_table_present"] = (
                    bytes.fromhex("2b000204070b0f1317191d202428") in nb
                )

            _proto_txt, schema_meta = ex.build_proto_and_schema(main_ios, win_binary_path=None)
            ios_msgs: dict[str, dict[str, str]] = {}
            for mname, minfo in sorted(schema_meta["messages"].items()):
                fmap: dict[str, str] = {}
                for ent in minfo["entries"]:
                    if ent["kind"] == "field":
                        fmap[str(ent["number"])] = ent["name"]
                    else:
                        for br in ent["branches"]:
                            fmap[str(br["number"])] = br["name"]
                ios_msgs[mname] = fmap
            ios_enums = {
                en: {str(v["number"]): v["name"] for v in einfo["values"]}
                for en, einfo in sorted(schema_meta["enums"].items())
            }
            snapshot["ios"]["gv_pb"] = {
                "message_count": len(ios_msgs),
                "enum_count": len(ios_enums),
                "messages": ios_msgs,
                "enums": ios_enums,
            }

    if win_extract_dir is not None and win_extract_dir.is_dir():
        snapshot["windows"]["present"] = True
        for rel in WIN_KEY_PE_REL_PATHS:
            p = win_extract_dir / rel
            if p.is_file():
                b = p.read_bytes()
                snapshot["windows"]["components"][rel] = {
                    "size": len(b),
                    "sha256": _sha256_bytes(b),
                }

        snapshot["windows"]["dynamic_anchors"] = resolve_windows_dynamic_anchors(win_extract_dir)
        base_38 = _resolve_win_bin_dir(win_extract_dir)
        if not snapshot["windows"]["components"]:
            for rel in WIN_KEY_PE_REL_PATHS:
                sub_rel = rel[len("$_38_/") :] if rel.startswith("$_38_/") else rel
                p = base_38 / sub_rel
                if p.is_file():
                    b = p.read_bytes()
                    snapshot["windows"]["components"][rel] = {
                        "size": len(b),
                        "sha256": _sha256_bytes(b),
                    }
        st_p = base_38 / "streamer.dll"
        gvs_p = base_38 / "GameViewerServer.exe"
        drv_p = base_38 / "drivers" / "uuycinput" / "uuycinput.sys"

        win_inv: dict[str, Any] = {}
        if st_p.is_file():
            sb = st_p.read_bytes()
            m_st = re.search(rb"streamer/V[0-9.]+", sb)
            m_rtc = re.search(rb"5405\.1\.[0-9]+", sb)
            fec_pos = sb.find(bytes.fromhex("03011e0a0401190a"))
            win_inv["streamer_version"] = m_st.group(0).decode("ascii") if m_st else None
            win_inv["webrtc_build"] = m_rtc.group(0).decode("ascii") if m_rtc else None
            win_inv["rsfec_210b_table_sha256"] = _sha256_bytes(sb[fec_pos : fec_pos + 210]) if fec_pos != -1 else None

        if gvs_p.is_file():
            gb = gvs_p.read_bytes()
            win_inv["mipc_512k_cap_present"] = bytes.fromhex("81fe00000800") in gb
            win_inv["slog_v2_magic_present"] = b"SLOG\r\n\x1a\n" in gb

            win_fds = ex.extract_windows_gvpb_descriptors(gvs_p)
            w_msgs: dict[str, dict[str, str]] = {}
            w_enums: dict[str, dict[str, str]] = {}

            def _walk_w(prefix: str, dm: Any) -> None:
                fq = f"{prefix}.{dm.name}" if prefix else dm.name
                w_msgs[fq] = {str(f.number): f.name for f in sorted(dm.field, key=lambda x: x.number)}
                for child in dm.nested_type:
                    if not child.options.map_entry:
                        _walk_w(fq, child)
                for ce in dm.enum_type:
                    w_enums[f"{fq}.{ce.name}"] = {str(v.number): v.name for v in ce.value}

            for wfd in win_fds:
                for wm in wfd.message_type:
                    _walk_w("", wm)
                for we in wfd.enum_type:
                    w_enums[we.name] = {str(v.number): v.name for v in we.value}

            snapshot["windows"]["gv_pb"] = {
                "file_descriptor_count": len(win_fds),
                "message_count": len(w_msgs),
                "enum_count": len(w_enums),
                "messages": w_msgs,
                "enums": w_enums,
            }

        if drv_p.is_file() and gvs_p.is_file() and (base_38 / "GameViewerServer.exe.sig").is_file():
            db = drv_p.read_bytes()
            ecs_pos = db.find(b"ECS5B\x00\x00\x00")
            if ecs_pos != -1 and ecs_pos + 140 <= len(db):
                ecs_blob = db[ecs_pos : ecs_pos + 140]
                win_inv["kernel_ecs5_pubkey_sha256"] = _sha256_bytes(ecs_blob)
                sig_res = insp.verify_windows_kernel_sig(
                    gvs_p.read_bytes(),
                    (base_38 / "GameViewerServer.exe.sig").read_bytes(),
                    ecs_blob,
                )
                win_inv["gvs_kernel_sig_valid"] = bool(sig_res.get("valid"))

        snapshot["windows"]["invariants"] = win_inv

    return snapshot


def diff_gv_pb_maps(
    base_gv: dict[str, Any],
    tgt_gv: dict[str, Any],
) -> dict[str, Any]:
    """Compute message/field-tag and enum diffs between two `gv_pb` snapshot dicts."""
    b_msgs = base_gv.get("messages", {})
    t_msgs = tgt_gv.get("messages", {})
    added_msgs = sorted(set(t_msgs) - set(b_msgs))
    removed_msgs = sorted(set(b_msgs) - set(t_msgs))
    modified_msgs: dict[str, Any] = {}
    for m in sorted(set(b_msgs) & set(t_msgs)):
        if b_msgs[m] != t_msgs[m]:
            b_tags, t_tags = b_msgs[m], t_msgs[m]
            modified_msgs[m] = {
                "added_tags": {k: t_tags[k] for k in sorted(set(t_tags) - set(b_tags), key=int)},
                "removed_tags": {k: b_tags[k] for k in sorted(set(b_tags) - set(t_tags), key=int)},
                "renamed_tags": {
                    k: {"from": b_tags[k], "to": t_tags[k]}
                    for k in sorted(set(b_tags) & set(t_tags), key=int)
                    if b_tags[k] != t_tags[k]
                },
            }

    b_enums = base_gv.get("enums", {})
    t_enums = tgt_gv.get("enums", {})
    modified_enums = {
        e: {"baseline": b_enums[e], "target": t_enums[e]}
        for e in sorted(set(b_enums) & set(t_enums))
        if b_enums[e] != t_enums[e]
    }
    has_drift = bool(
        added_msgs or removed_msgs or modified_msgs or (set(b_enums) ^ set(t_enums)) or modified_enums
    )
    return {
        "has_drift": has_drift,
        "added_messages": added_msgs,
        "removed_messages": removed_msgs,
        "modified_messages": modified_msgs,
        "added_enums": sorted(set(t_enums) - set(b_enums)),
        "removed_enums": sorted(set(b_enums) - set(t_enums)),
        "modified_enums": modified_enums,
    }


def diff_snapshots(baseline: dict[str, Any], target: dict[str, Any]) -> dict[str, Any]:
    """Compare a target build snapshot against `baseline_v450_anchors.json` ("先量後刀")."""
    report: dict[str, Any] = {
        "component_triage": {"ios": {}, "windows": {}},
        "rva_migrations": {},
        "gv_pb_diff": {},
        "invariant_alerts": [],
        "recommended_actions": [],
    }

    for plat in ("ios", "windows"):
        if not target.get(plat, {}).get("present"):
            continue
        b_comp = baseline.get(plat, {}).get("components", {})
        t_comp = target.get(plat, {}).get("components", {})
        unchanged, modified, added, removed = [], [], [], []
        for k in sorted(set(b_comp) | set(t_comp)):
            if k not in b_comp:
                added.append(k)
            elif k not in t_comp:
                removed.append(k)
            elif b_comp[k]["sha256"] == t_comp[k]["sha256"]:
                unchanged.append(k)
            else:
                modified.append(k)
        report["component_triage"][plat] = {
            "unchanged": unchanged,
            "modified": modified,
            "added": added,
            "removed": removed,
        }
        if plat == "ios":
            for rel, meta in t_comp.items():
                if meta.get("cryptid", 0) != 0:
                    report["invariant_alerts"].append(
                        f"iOS Mach-O {rel} is FairPlay-encrypted (cryptid={meta['cryptid']})"
                    )

        if baseline.get(plat, {}).get("gv_pb") and target.get(plat, {}).get("gv_pb"):
            gv_diff = diff_gv_pb_maps(baseline[plat]["gv_pb"], target[plat]["gv_pb"])
            report["gv_pb_diff"][plat] = gv_diff
            if gv_diff["has_drift"]:
                report["recommended_actions"].append(
                    f"gv_pb_schema_changed_on_{plat}: re-run scripts/export_gv_pb_proto.py"
                )

        b_inv = baseline.get(plat, {}).get("invariants", {})
        t_inv = target.get(plat, {}).get("invariants", {})
        for ik, iv in b_inv.items():
            if ik in t_inv and t_inv[ik] != iv:
                report["invariant_alerts"].append(f"{plat}.{ik} changed: {iv!r} -> {t_inv[ik]!r}")

    if target.get("windows", {}).get("present"):
        b_anc = baseline.get("windows", {}).get("dynamic_anchors", {})
        t_anc = target.get("windows", {}).get("dynamic_anchors", {})
        for mod_key in ("streamer_dll", "gameviewer_server_exe"):
            bm = b_anc.get(mod_key, {})
            tm = t_anc.get(mod_key, {})
            if not tm:
                continue
            mod_mig: dict[str, Any] = {}
            for k, v in bm.items():
                if k.endswith("_rva"):
                    tv = tm.get(k)
                    if tv is None:
                        mod_mig[k] = {"status": "UNRESOLVED", "old": v, "new": None}
                        report["invariant_alerts"].append(f"Windows {mod_key}.{k} failed automatic .pdata re-anchoring")
                    elif tv == v:
                        mod_mig[k] = {"status": "UNCHANGED", "rva": v}
                    else:
                        mod_mig[k] = {"status": "MIGRATED", "old": v, "new": tv}
            report["rva_migrations"][mod_key] = mod_mig
            if any(item["status"] == "MIGRATED" for item in mod_mig.values()):
                report["recommended_actions"].append(
                    f"{mod_key}_rva_shifted: run `uu_update_replay.py emit-frida-profile` before Frida attach"
                )

    if not report["recommended_actions"] and not report["invariant_alerts"]:
        report["recommended_actions"].append("all_hashes_and_anchors_match_v450_baseline: skip_redundant_reanalysis")
    return report


def build_frida_rva_profile(win_extract_dir: Path = DEFAULT_WIN_EXTRACT_DIR) -> dict[str, Any]:
    """Generate a dynamic RVA profile consumable by `scripts/frida_uu_observer.js` (`UU_FRIDA_PROFILE`)."""
    dyn = resolve_windows_dynamic_anchors(win_extract_dir)
    st = dyn.get("streamer_dll", {})
    gvs = dyn.get("gameviewer_server_exe", {})

    def _to_int(hex_s: str | None) -> int | None:
        return int(hex_s, 16) if isinstance(hex_s, str) and hex_s.startswith("0x") else None

    return {
        "profile_version": 1,
        "streamer_dll": {
            "sha256": st.get("sha256"),
            "size": st.get("size"),
            "controllerTable": _to_int(st.get("controller_table_rva")),
            "controlledTable": _to_int(st.get("controlled_table_rva")),
            "slogEncryptRecordRva": _to_int(st.get("slog_v1_encrypt_record_rva")),
            "slogEncryptRecordPrologueHex": st.get("slog_v1_encrypt_record_prologue"),
        },
        "gameviewer_server_exe": {
            "sha256": gvs.get("sha256"),
            "size": gvs.get("size"),
            "ipcServerSendRva": _to_int(gvs.get("mipc_send_rva")),
            "ipcServerSendPrologueHex": gvs.get("mipc_send_prologue"),
            "slogV2CompressRecordRva": _to_int(gvs.get("slog_v2_compress_record_rva")),
            "slogV2CompressRecordPrologueHex": gvs.get("slog_v2_compress_record_prologue"),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="UU Remote cross-version update replay & drift audit CLI.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_wb = sub.add_parser("write-baseline", help="Capture authoritative anchor baseline JSON from unpacked binaries.")
    p_wb.add_argument("--ios-app", type=Path, default=DEFAULT_IOS_APP_DIR)
    p_wb.add_argument("--win-dir", type=Path, default=DEFAULT_WIN_EXTRACT_DIR)
    p_wb.add_argument("--out", type=Path, default=DEFAULT_BASELINE_PATH)

    p_aud = sub.add_parser("audit", help="Audit an unpacked iOS/Windows build against the baseline anchor JSON.")
    p_aud.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE_PATH)
    p_aud.add_argument("--ios-app", type=Path, default=DEFAULT_IOS_APP_DIR)
    p_aud.add_argument("--win-dir", type=Path, default=DEFAULT_WIN_EXTRACT_DIR)
    p_aud.add_argument("--out", type=Path, default=None)

    p_fp = sub.add_parser("emit-frida-profile", help="Emit dynamic RVA profile JSON (and optional JS) for Frida.")
    p_fp.add_argument("--win-dir", type=Path, default=DEFAULT_WIN_EXTRACT_DIR)
    p_fp.add_argument("--out", type=Path, required=True)
    p_fp.add_argument("--js-out", type=Path, default=None)

    args = parser.parse_args(argv)
    if args.cmd == "write-baseline":
        snap = extract_live_snapshot(args.ios_app, args.win_dir)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(snap, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(
            json.dumps(
                {
                    "wrote_baseline": str(args.out),
                    "ios_components": len(snap["ios"]["components"]),
                    "windows_components": len(snap["windows"]["components"]),
                },
                ensure_ascii=False,
            )
        )
        return 0

    if args.cmd == "audit":
        base = json.loads(args.baseline.read_text(encoding="utf-8"))
        live = extract_live_snapshot(args.ios_app, args.win_dir)
        diff = diff_snapshots(base, live)
        out_txt = json.dumps(diff, ensure_ascii=False, indent=2)
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(out_txt + "\n", encoding="utf-8", newline="\n")
        print(out_txt)
        return 0

    prof = build_frida_rva_profile(args.win_dir)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(prof, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    if args.js_out is not None:
        args.js_out.parent.mkdir(parents=True, exist_ok=True)
        js_body = "// Auto-generated by scripts/uu_update_replay.py emit-frida-profile\n"
        js_body += f"globalThis.UU_FRIDA_PROFILE = {json.dumps(prof, ensure_ascii=False)};\n"
        args.js_out.write_text(js_body, encoding="utf-8", newline="\n")
    print(json.dumps({"wrote_frida_profile": str(args.out), "profile": prof}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
