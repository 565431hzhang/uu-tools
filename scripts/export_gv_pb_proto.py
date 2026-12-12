#!/usr/bin/env python3
"""Deterministic SwiftProtobuf `package gv_pb` schema & wire-tag extractor for UU tools.

Reconstructs the complete `syntax = "proto3"; package gv_pb;` specification directly from:
  1. `__TEXT.__swift5_fieldmd` + `__TEXT.__swift5_typeref` + `LC_DYLD_CHAINED_FIXUPS`
     (exact message/oneof/enum structure, nested hierarchy, and scalar/map/repeated types)
  2. Static `ContiguousArray<(Int, SwiftProtobuf._NameMap.NameDescription)>` tables in
     `__DATA_CONST` / `__DATA` + `__TEXT.__text` ADRP+ADD proximity to `"gv_pb.*"`
     (exact Protobuf wire field tag numbers and enum integer constants)

Outputs:
  - notes/gv_pb.proto
  - scratch/triage/gv_pb_schema_exact.json
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from pathlib import Path
from typing import Any

from google.protobuf import descriptor_pb2

sys.dont_write_bytecode = True

WINDOWS_GVPB_DESCRIPTOR_SPECS: tuple[tuple[str, int, int], ...] = (
    ("defines.proto", 0x01848550, 2223),
    ("feature_flag.proto", 0x01838DB0, 1843),
    ("input_event.proto", 0x0184C480, 472),
    ("port_mapping.proto", 0x0184F9C0, 246),
    ("draw.proto", 0x0184FE90, 984),
    ("notification.proto", 0x018467D0, 1318),
    ("clipboard.proto", 0x01844140, 3154),
    ("mumu.proto", 0x0184CB20, 3270),
    ("connect.proto", 0x018474E0, 1785),
    ("general.proto", 0x0183C060, 5398),
    ("main.proto", 0x018398B0, 1492),
    ("rpc_file_transfer.proto", 0x01849950, 3551),
    ("rpc_message.proto", 0x0183F720, 3976),
    ("rpc_main.proto", 0x0183A2D0, 3933),
)

CROSS_PLATFORM_ENUM_SUPERSET: dict[str, list[tuple[int, str]]] = {
    "ClientType": [(5, "Client_LINUX")],
    "CaptureConfig.ClientType": [(5, "Client_LINUX")],
}

CROSS_PLATFORM_OPTIONAL_SUBMESSAGES: frozenset[tuple[str, str]] = frozenset(
    {("MumuSetting", "setting_range")}
)


def extract_windows_gvpb_descriptors(win_exe_path: Path) -> list[descriptor_pb2.FileDescriptorProto]:
    """Dynamically scan and extract all embedded C++ `package gv_pb` `FileDescriptorProto`s from any Windows PE.

    Uses Protobuf wire-level TLV boundary walking (`\\x0a<len><name>.proto\\x12\\x05gv_pb`) rather than
    hardcoded `.rdata` file offsets, so it works unchanged across `GameViewerServer.exe`, `GameViewer.exe`,
    and future client builds (including newly added `.proto` files).
    """
    raw = win_exe_path.read_bytes()
    by_name: dict[str, descriptor_pb2.FileDescriptorProto] = {}

    def _read_varint(buf: bytes, pos: int) -> tuple[int, int] | None:
        val = 0
        shift = 0
        while pos < len(buf) and shift < 35:
            b = buf[pos]
            pos += 1
            val |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                return val, pos
            shift += 7
        return None

    valid_fd_fnums = frozenset({1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14})
    for m in re.finditer(rb"\x0a([\x07-\x40])([a-z0-9_]+\.proto)\x12\x05gv_pb", raw):
        name_len = m.group(1)[0]
        fname = m.group(2).decode("ascii")
        if name_len != len(fname):
            continue
        start = m.start()
        pos = start
        end_valid = start
        limit = min(len(raw), start + 131072)
        while pos < limit and raw[pos] != 0:
            tv = _read_varint(raw, pos)
            if tv is None:
                break
            tag, p1 = tv
            fnum, wtype = tag >> 3, tag & 0x07
            if fnum not in valid_fd_fnums:
                break
            if wtype == 2:
                lv = _read_varint(raw, p1)
                if lv is None:
                    break
                slen, p2 = lv
                if slen > 131072 or p2 + slen > len(raw):
                    break
                pos = p2 + slen
                end_valid = pos
            elif wtype == 0 and fnum in (10, 11):
                vv = _read_varint(raw, p1)
                if vv is None:
                    break
                pos = vv[1]
                end_valid = pos
            else:
                break

        if end_valid <= start:
            continue
        fd = descriptor_pb2.FileDescriptorProto()
        try:
            fd.ParseFromString(raw[start:end_valid])
        except Exception:
            continue
        if fd.name == fname and fd.package == "gv_pb" and (fd.message_type or fd.enum_type):
            by_name[fname] = fd

    if not by_name:
        raise ValueError(f"No embedded package gv_pb FileDescriptorProtos found in {win_exe_path}")
    return [by_name[k] for k in sorted(by_name)]

SWIFT_PRIMITIVE_TO_PROTO: dict[str, str] = {
    "Sb": "bool",
    "Si": "int64",
    "Su": "uint64",
    "Sf": "float",
    "Sd": "double",
    "SS": "string",
    "s5Int32V": "int32",
    "s5Int64V": "int64",
    "s6UInt32V": "uint32",
    "s6UInt64V": "uint64",
    "10Foundation4DataV": "bytes",
    "<Swift.Int32>": "int32",
    "<Swift.Int64>": "int64",
    "<Swift.UInt32>": "uint32",
    "<Swift.UInt64>": "uint64",
    "<Swift.Bool>": "bool",
    "<Swift.Float>": "float",
    "<Swift.Double>": "double",
    "<Swift.String>": "string",
    "<Foundation.Data>": "bytes",
}

PROTO_RESERVED_WORDS = frozenset({"syntax", "package", "message", "enum", "oneof", "repeated", "map", "option"})


def _norm_ident(name: str) -> str:
    base = name[:-2] if name.endswith("_p") else name
    return re.sub(r"[^a-z0-9]", "", base.lower())


def _camel_to_snake(name: str) -> str:
    s1 = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    s2 = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1)
    return s2.lower()


class MachOSwiftProtoExtractor:
    def __init__(self, binary_path: Path) -> None:
        self.data = binary_path.read_bytes()
        self.segments: list[tuple[str, int, int, int, int]] = []
        self.sections: dict[str, tuple[int, int, int]] = {}
        self.bind_imports: list[str] = []
        self._parse_load_commands()

    def _parse_load_commands(self) -> None:
        magic, _cpu, _sub, _ft, ncmds = struct.unpack_from("<IIIII", self.data, 0)
        if magic != 0xFEEDFACF:
            raise ValueError(f"Expected MH_MAGIC_64, got 0x{magic:08x}")
        off = 32
        cf_off = 0
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", self.data, off)
            if cmd == 0x80000034:  # LC_DYLD_CHAINED_FIXUPS
                cf_off = struct.unpack_from("<I", self.data, off + 8)[0]
            elif cmd == 0x19:  # LC_SEGMENT_64
                seg = self.data[off + 8 : off + 24].split(b"\x00", 1)[0].decode("utf-8", "replace")
                vma, vms, foff, fsz, _mp, _ip, nsects = struct.unpack_from("<QQQQiii", self.data, off + 24)
                self.segments.append((seg, vma, vms, foff, fsz))
                for idx in range(nsects):
                    so = off + 72 + idx * 80
                    sn = self.data[so : so + 16].split(b"\x00", 1)[0].decode("utf-8", "replace")
                    svma, ssz, sfo = struct.unpack_from("<QQI", self.data, so + 32)
                    self.sections[f"{seg}.{sn}"] = (svma, sfo, ssz)
            off += cmdsize

        if cf_off:
            _ver, _st, imp_off, sym_off, imp_cnt, imp_fmt, _sf = struct.unpack_from("<IIIIIII", self.data, cf_off)
            for idx in range(imp_cnt):
                if imp_fmt == 1:
                    val = struct.unpack_from("<I", self.data, cf_off + imp_off + idx * 4)[0]
                    noff = (val >> 9) & 0x7FFFFF
                elif imp_fmt == 2:
                    val = struct.unpack_from("<I", self.data, cf_off + imp_off + idx * 8)[0]
                    noff = (val >> 9) & 0x7FFFFF
                else:
                    val = struct.unpack_from("<Q", self.data, cf_off + imp_off + idx * 16)[0]
                    noff = (val >> 32) & 0xFFFFFFFF
                spos = cf_off + sym_off + noff
                send = self.data.find(b"\x00", spos)
                self.bind_imports.append(self.data[spos:send].decode("utf-8", "replace"))

    def vm_to_fo(self, vm: int) -> int | None:
        for _seg, sv, vms, foff, fsz in self.segments:
            if sv <= vm < sv + min(vms, fsz):
                return foff + (vm - sv)
        return None

    def fo_to_vm(self, fo: int) -> int:
        for _seg, sv, _vms, foff, fsz in self.segments:
            if foff <= fo < foff + fsz:
                return sv + (fo - foff)
        return 0x100000000 + fo

    def read_cstr(self, fo: int | None) -> str:
        if fo is None or fo < 0 or fo >= len(self.data):
            return ""
        end = self.data.find(b"\x00", fo)
        raw = self.data[fo:end] if end >= 0 else self.data[fo : fo + 256]
        return raw.decode("utf-8", "replace")

    def _decode_import_symbol_to_type(self, sym: str) -> str:
        table = {
            "_$ss5Int32VMn": "Swift.Int32",
            "_$ss5Int64VMn": "Swift.Int64",
            "_$ss6UInt32VMn": "Swift.UInt32",
            "_$ss6UInt64VMn": "Swift.UInt64",
            "_$sSbMn": "Swift.Bool",
            "_$sSfMn": "Swift.Float",
            "_$sSdMn": "Swift.Double",
            "_$sSSMn": "Swift.String",
            "_$sSiMn": "Swift.Int64",
            "_$sSuMn": "Swift.UInt64",
            "_$s10Foundation4DataVMn": "Foundation.Data",
            "_$sSDMn": "Swift.Dictionary",
            "_$sSaMn": "Swift.Array",
            "_$sSqMn": "Swift.Optional",
            "_$s13SwiftProtobuf14UnknownStorageVMn": "SwiftProtobuf.UnknownStorage",
        }
        if sym in table:
            return table[sym]
        if "Int32V" in sym:
            return "Swift.Int32"
        if "Int64V" in sym:
            return "Swift.Int64"
        if "UInt32V" in sym:
            return "Swift.UInt32"
        if "UInt64V" in sym:
            return "Swift.UInt64"
        if "4DataV" in sym:
            return "Foundation.Data"
        if "UnknownStorageV" in sym:
            return "SwiftProtobuf.UnknownStorage"
        return sym

    def _resolve_got_slot(self, got_fo: int) -> str:
        if got_fo < 0 or got_fo + 8 > len(self.data):
            return ""
        raw_ptr = struct.unpack_from("<Q", self.data, got_fo)[0]
        if raw_ptr == 0:
            return ""
        if (raw_ptr >> 63) & 1:
            ordinal = raw_ptr & 0xFFFFFF
            if 0 <= ordinal < len(self.bind_imports):
                return self._decode_import_symbol_to_type(self.bind_imports[ordinal])
            return ""
        target = raw_ptr & 0xFFFFFFFFF
        if target < 0x100000000:
            target += 0x100000000
        return self.resolve_context_descriptor(self.vm_to_fo(target))

    def resolve_context_descriptor(self, cd_fo: int | None, depth: int = 0) -> str:
        if cd_fo is None or cd_fo <= 0 or cd_fo + 12 > len(self.data) or depth > 8:
            return ""
        cd_fo &= ~1
        flags_cd, parent_rel, name_rel = struct.unpack_from("<Iii", self.data, cd_fo)
        kind = flags_cd & 0x1F
        parent_name = ""
        if parent_rel != 0:
            p_target = (cd_fo + 4) + parent_rel
            if p_target & 1:
                parent_name = self._resolve_got_slot(p_target & ~1)
            else:
                parent_name = self.resolve_context_descriptor(p_target, depth + 1)
        if kind in (0, 16, 17, 18):
            my_name = self.read_cstr((cd_fo + 8) + name_rel)
            return f"{parent_name}.{my_name}" if (parent_name and kind != 0) else my_name
        return parent_name

    def decode_typeref(self, fo: int | None) -> str:
        if fo is None or fo < 0 or fo >= len(self.data):
            return ""
        out: list[str] = []
        p = fo
        limit = min(len(self.data), fo + 256)
        while p < limit:
            b = self.data[p]
            if b == 0:
                break
            if b == 1 and p + 5 <= len(self.data):
                rel = struct.unpack_from("<i", self.data, p + 1)[0]
                out.append(f"<{self.resolve_context_descriptor((p + 1) + rel)}>")
                p += 5
            elif b == 2 and p + 5 <= len(self.data):
                rel = struct.unpack_from("<i", self.data, p + 1)[0]
                out.append(f"<{self._resolve_got_slot(((p + 1) + rel) & ~1)}>")
                p += 5
            elif 32 <= b < 127:
                out.append(chr(b))
                p += 1
            else:
                p += 1
        return "".join(out)

    def extract_gvpb_records(self) -> dict[str, dict[str, Any]]:
        _vma, f_fo, f_sz = self.sections["__TEXT.__swift5_fieldmd"]
        p = f_fo
        f_end = f_fo + f_sz
        records: dict[str, dict[str, Any]] = {}
        while p + 16 <= f_end:
            mtype_rel, _sup, kind, rec_size, num_fields = struct.unpack_from("<iiHHI", self.data, p)
            if rec_size != 12 or num_fields > 2000:
                p += 4
                continue
            tname = self.decode_typeref((p + mtype_rel) if mtype_rel != 0 else None)
            fp = p + 16
            if fp + num_fields * 12 > f_end:
                break
            fields: list[dict[str, str]] = []
            for _ in range(num_fields):
                _ff, ftype_rel, fname_rel = struct.unpack_from("<Iii", self.data, fp)
                fname = self.read_cstr((fp + 8 + fname_rel) if fname_rel != 0 else None)
                ftype = self.decode_typeref((fp + 4 + ftype_rel) if ftype_rel != 0 else None)
                fields.append({"name": fname, "swift_type": ftype})
                fp += 12
            if "GvPb_" in tname:
                clean_t = tname.strip("<>").replace("nrd_ios_client.", "")
                records[clean_t] = {
                    "fo": hex(p),
                    "vm": hex(self.fo_to_vm(p)),
                    "kind": "enum" if kind in (2, 3) else ("class" if kind == 1 else "struct"),
                    "name": clean_t,
                    "fields": fields,
                }
            p = fp

        # Merge _StorageClass fields into parent struct
        for k, rec in list(records.items()):
            if any(f["name"] == "_storage" for f in rec["fields"]):
                for k2, rec2 in records.items():
                    if k2.startswith(k + ".") and "StorageClass" in k2:
                        rec["storage_fields"] = [
                            {"name": sf["name"].lstrip("_"), "swift_type": sf["swift_type"]}
                            for sf in rec2["fields"]
                        ]
                        break
        return records

    def scan_static_namemap_arrays(self) -> list[dict[str, Any]]:
        _cv, cstr_off, cstr_sz = self.sections["__TEXT.__cstring"]
        cstr_end = cstr_off + cstr_sz
        arrays: list[dict[str, Any]] = []
        for seg_name, _vma, _vms, foff, fsz in self.segments:
            if seg_name not in ("__DATA_CONST", "__DATA"):
                continue
            pos = foff
            end_scan = foff + fsz
            while pos + 32 + 56 <= end_scan:
                cnt, cap = struct.unpack_from("<QQ", self.data, pos + 16)
                if 1 <= cnt <= 250 and cap == cnt * 2 and pos + 32 + cnt * 56 <= end_scan:
                    ok = True
                    elems: list[tuple[int, str]] = []
                    for idx in range(cnt):
                        ep = pos + 32 + idx * 56
                        tag, ptr_raw, slen, _flg = struct.unpack_from("<qQQQ", self.data, ep)
                        sfo = ptr_raw & 0xFFFFFFFF
                        if not (
                            -1000 <= tag <= 200000
                            and cstr_off <= sfo < cstr_end
                            and 1 <= slen <= 128
                            and sfo + slen <= cstr_end
                        ):
                            ok = False
                            break
                        try:
                            sname = self.data[sfo : sfo + slen].decode("utf-8")
                        except UnicodeDecodeError:
                            ok = False
                            break
                        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", sname):
                            ok = False
                            break
                        elems.append((int(tag), sname))
                    if ok:
                        arrays.append({"fo": hex(pos), "vm": hex(self.fo_to_vm(pos)), "items": elems})
                        pos += 32 + cnt * 56
                        continue
                pos += 8
        return arrays


def _clean_gvpb_type_name(swift_name: str) -> str:
    clean = swift_name.replace("nrd_ios_client.", "")
    if clean.startswith("GvPb_"):
        clean = clean[len("GvPb_") :]
    return clean


def _swift_type_to_proto(raw_type: str, *, track_optional_scalar: bool = False) -> tuple[str, str]:
    """Convert decoded Swift mangled/symbolic type into `(modifier, proto_type)`."""
    t = raw_type.strip()
    was_optional = False
    while t.endswith("Sg"):
        was_optional = True
        t = t[:-2]
    if t.startswith("<Swift.Optional>"):
        was_optional = True
        t = t[len("<Swift.Optional>") :]

    # Repeated: Say<Elem>G or <Swift.Array>...
    if t.startswith("Say") and t.endswith("G"):
        inner = t[3:-1]
        _, inner_proto = _swift_type_to_proto(inner)
        return "repeated ", inner_proto

    # Dictionary / map: SDy<K><V>G
    if t.startswith("SDy") and t.endswith("G"):
        body = t[3:-1]
        tokens = re.findall(r"<[^>]+>|s5Int32V|s5Int64V|s6UInt32V|s6UInt64V|SS|Sb|Si|Su", body)
        if len(tokens) >= 2:
            _, kt = _swift_type_to_proto(tokens[0])
            _, vt = _swift_type_to_proto(tokens[1])
            return "", f"map<{kt}, {vt}>"
        return "", "map<string, string>"

    opt_mod = "optional " if (track_optional_scalar and was_optional) else ""

    if t in SWIFT_PRIMITIVE_TO_PROTO:
        return opt_mod, SWIFT_PRIMITIVE_TO_PROTO[t]

    m = re.search(r"<([^>]+)>", t)
    if m:
        inner_sym = m.group(1)
        if f"<{inner_sym}>" in SWIFT_PRIMITIVE_TO_PROTO:
            return opt_mod, SWIFT_PRIMITIVE_TO_PROTO[f"<{inner_sym}>"]
        return "", _clean_gvpb_type_name(inner_sym)

    for k, v in SWIFT_PRIMITIVE_TO_PROTO.items():
        if k in t:
            return opt_mod, v
    return opt_mod, "bytes"


def _match_namemap(
    type_name: str,
    expected_norms: list[str],
    arrays: list[dict[str, Any]],
    used_indices: set[int],
    *,
    is_enum: bool,
) -> tuple[dict[str, tuple[int, str]], str | None]:
    if not expected_norms:
        return {}, None
    exp_sorted = sorted(expected_norms)
    exp_set = set(expected_norms)
    type_norm = _norm_ident(type_name.split(".")[-1])
    best_idx: int | None = None
    best_score = -1e9

    for idx, arr in enumerate(arrays):
        items: list[tuple[int, str]] = arr["items"]
        has_zero_tag = any(tag == 0 for tag, _ in items)
        if is_enum and not has_zero_tag:
            continue
        if not is_enum and has_zero_tag:
            continue
        arr_norms_list = [_norm_ident(n) for _, n in items]

        if not is_enum:
            # Strict 1-to-1 normalized field multiset bijection prevents smaller/suffix _NameMap collisions
            if sorted(arr_norms_list) == exp_sorted:
                score = 100.0 - (0.01 if idx in used_indices else 0.0)
                if score > best_score:
                    best_score = score
                    best_idx = idx
            continue

        arr_norms = set(arr_norms_list)
        matched_exp = 0
        for en in exp_set:
            if en in arr_norms or any(an.endswith(en) or en.endswith(an) for an in arr_norms if len(an) >= 3):
                matched_exp += 1
        matched_arr = 0
        for an in arr_norms:
            if an in exp_set or any(an.endswith(en) or en.endswith(an) for en in exp_set if len(en) >= 3):
                matched_arr += 1
        if matched_exp == 0 or matched_arr == 0:
            continue
        recall = matched_exp / max(len(exp_set), 1)
        precision = matched_arr / max(len(arr_norms), 1)
        if recall < 0.6 or precision < 0.6:
            continue
        prefix_hits = (
            sum(1 for an in arr_norms_list if type_norm and an.startswith(type_norm))
            / max(len(arr_norms_list), 1)
        )
        penalty = 0.5 if idx in used_indices else 0.0
        score = (recall * 2.0 + precision + prefix_hits * 1.5) - abs(len(items) - len(exp_set)) * 0.05 - penalty
        if score > best_score:
            best_score = score
            best_idx = idx

    if best_idx is None:
        return {}, None
    used_indices.add(best_idx)
    chosen = arrays[best_idx]
    mapping: dict[str, tuple[int, str]] = {}
    for tag, proto_name in chosen["items"]:
        mapping[_norm_ident(proto_name)] = (tag, proto_name)
    return mapping, chosen["vm"]


def build_proto_and_schema(
    binary_path: Path,
    win_binary_path: Path | None = None,
) -> tuple[str, dict[str, Any]]:
    ext = MachOSwiftProtoExtractor(binary_path)
    records = ext.extract_gvpb_records()
    namemaps = ext.scan_static_namemap_arrays()
    used_nm: set[int] = set()

    # Classify top-level & nested types
    enums_by_name: dict[str, dict[str, Any]] = {}
    oneofs_by_name: dict[str, dict[str, Any]] = {}
    messages_by_name: dict[str, dict[str, Any]] = {}

    for raw_name, rec in records.items():
        if "StorageClass" in raw_name:
            continue
        clean = _clean_gvpb_type_name(raw_name)
        if ".OneOf_" in clean:
            oneofs_by_name[clean] = rec
        elif rec["kind"] == "enum":
            enums_by_name[clean] = rec
        else:
            messages_by_name[clean] = rec

    # Resolve enums first
    resolved_enums: dict[str, dict[str, Any]] = {}
    for ename, erec in sorted(enums_by_name.items()):
        cases = [f["name"] for f in erec["fields"] if f["name"] and f["name"] != "UNRECOGNIZED"]
        nm_map, nm_vm = _match_namemap(ename, [_norm_ident(c) for c in cases], namemaps, used_nm, is_enum=True)
        resolved_cases: list[dict[str, Any]] = []
        used_vals: set[int] = set()
        if nm_map:
            # Emit directly in exact _NameMap tag order
            for _norm, (val, proto_case) in sorted(nm_map.items(), key=lambda kv: kv[1][0]):
                if val not in used_vals:
                    used_vals.add(val)
                    resolved_cases.append({"name": proto_case, "number": val})
        else:
            for idx, c in enumerate(cases):
                cname = _camel_to_snake(c).upper()
                resolved_cases.append({"name": cname, "number": idx})
        for extra_num, extra_name in CROSS_PLATFORM_ENUM_SUPERSET.get(ename, ()):
            if extra_num not in used_vals:
                used_vals.add(extra_num)
                resolved_cases.append({"name": extra_name, "number": extra_num})
        resolved_cases.sort(key=lambda item: item["number"])
        if not any(c["number"] == 0 for c in resolved_cases):
            prefix = _camel_to_snake(ename.split(".")[-1]).upper()
            resolved_cases.insert(0, {"name": f"{prefix}_UNSPECIFIED", "number": 0})
        resolved_enums[ename] = {
            "fieldmd_vm": erec["vm"],
            "namemap_vm": nm_vm,
            "values": resolved_cases,
        }

    # Resolve messages + oneofs
    resolved_messages: dict[str, dict[str, Any]] = {}
    for mname, mrec in sorted(messages_by_name.items()):
        eff_fields = mrec.get("storage_fields") or mrec["fields"]
        logical_items: list[dict[str, Any]] = []
        expected_field_norms: list[str] = []

        for f in eff_fields:
            fn = f["name"].lstrip("_")
            ft = f["swift_type"]
            if not fn or fn in ("unknownFields", "storage") or "UnknownStorage" in ft:
                continue
            oneof_match = re.search(r"<nrd_ios_client\.GvPb_([^>]*\.OneOf_[^>]+)>", ft)
            if oneof_match:
                oo_key = oneof_match.group(1)
                oo_rec = oneofs_by_name.get(oo_key)
                oo_branches: list[dict[str, str]] = []
                if oo_rec:
                    for bf in oo_rec["fields"]:
                        bn = bf["name"]
                        if not bn:
                            continue
                        _mod, bproto = _swift_type_to_proto(bf["swift_type"])
                        oo_branches.append({"swift_name": bn, "proto_type": bproto})
                        expected_field_norms.append(_norm_ident(bn))
                logical_items.append({"kind": "oneof", "oneof_name": _camel_to_snake(fn), "branches": oo_branches})
            else:
                mod, ptype = _swift_type_to_proto(ft, track_optional_scalar=True)
                logical_items.append({"kind": "field", "swift_name": fn, "modifier": mod, "proto_type": ptype})
                expected_field_norms.append(_norm_ident(fn))

        nm_map, nm_vm = _match_namemap(mname, expected_field_norms, namemaps, used_nm, is_enum=False)
        next_fallback_tag = (max((v[0] for v in nm_map.values()), default=0) + 1) if nm_map else 1
        used_tags: set[int] = set()

        def _assign_tag_and_name(
            sname: str,
            cur_nm_map: dict[str, tuple[int, str]] = nm_map,
            cur_used_tags: set[int] = used_tags,
        ) -> tuple[int, str]:
            nonlocal next_fallback_tag
            snorm = _norm_ident(sname)
            hit = cur_nm_map.get(snorm)
            if hit is None:
                for kn, kv in cur_nm_map.items():
                    if (kn.endswith(snorm) or snorm.endswith(kn)) and kv[0] not in cur_used_tags:
                        hit = kv
                        break
            if hit is not None and hit[0] > 0 and hit[0] not in cur_used_tags:
                cur_used_tags.add(hit[0])
                return hit[0], hit[1]
            while next_fallback_tag in cur_used_tags:
                next_fallback_tag += 1
            t_num = next_fallback_tag
            cur_used_tags.add(t_num)
            next_fallback_tag += 1
            p_name = _camel_to_snake(sname)
            if p_name in PROTO_RESERVED_WORDS:
                p_name += "_val"
            return t_num, p_name

        final_entries: list[dict[str, Any]] = []
        plain_fields: list[dict[str, Any]] = []
        oneof_entries: list[dict[str, Any]] = []
        for item in logical_items:
            if item["kind"] == "field":
                tag, pname = _assign_tag_and_name(item["swift_name"])
                mod = item["modifier"]
                if not mod and (mname, pname) in CROSS_PLATFORM_OPTIONAL_SUBMESSAGES:
                    mod = "optional "
                plain_fields.append(
                    {
                        "kind": "field",
                        "modifier": mod,
                        "type": item["proto_type"],
                        "name": pname,
                        "number": tag,
                    }
                )
            else:
                b_out: list[dict[str, Any]] = []
                for br in item["branches"]:
                    tag, pname = _assign_tag_and_name(br["swift_name"])
                    b_out.append({"type": br["proto_type"], "name": pname, "number": tag})
                b_out.sort(key=lambda x: x["number"])
                oneof_entries.append({"kind": "oneof", "name": item["oneof_name"], "branches": b_out})

        plain_fields.sort(key=lambda x: x["number"])
        final_entries.extend(plain_fields)
        final_entries.extend(oneof_entries)

        resolved_messages[mname] = {
            "fieldmd_vm": mrec["vm"],
            "namemap_vm": nm_vm,
            "entries": final_entries,
        }

    # Optional L1 cross-verification against Windows 14 embedded FileDescriptorProtos when available
    if win_binary_path is None:
        cand_win = Path(__file__).resolve().parents[1] / "scratch" / "win_extract" / "$_38_" / "GameViewerServer.exe"
        if cand_win.is_file():
            win_binary_path = cand_win
    windows_calibrated = False
    if win_binary_path is not None and win_binary_path.is_file():
        win_fds = extract_windows_gvpb_descriptors(win_binary_path)
        win_msg_fields: dict[str, dict[int, str]] = {}

        def _collect_win_msg(prefix: str, dm: descriptor_pb2.DescriptorProto) -> None:
            fq = f"{prefix}.{dm.name}" if prefix else dm.name
            win_msg_fields[fq] = {f.number: f.name for f in dm.field}
            for child in dm.nested_type:
                if not child.options.map_entry:
                    _collect_win_msg(fq, child)

        for wfd in win_fds:
            for wm in wfd.message_type:
                _collect_win_msg("", wm)

        for mname, minfo in resolved_messages.items():
            ios_tags: dict[int, str] = {}
            for ent in minfo["entries"]:
                if ent["kind"] == "field":
                    ios_tags[ent["number"]] = ent["name"]
                else:
                    for br in ent["branches"]:
                        ios_tags[br["number"]] = br["name"]
            if win_msg_fields.get(mname) != ios_tags:
                raise AssertionError(
                    f"Cross-platform gv_pb wire-tag mismatch on {mname}: "
                    f"iOS={ios_tags} vs Win={win_msg_fields.get(mname)}"
                )
        windows_calibrated = True

    # Build nested parent -> child ownership tree
    nested_msgs: dict[str, list[str]] = {}
    top_msgs: list[str] = []
    for mname in sorted(resolved_messages):
        if "." in mname:
            parent = mname.rsplit(".", 1)[0]
            if parent in resolved_messages:
                nested_msgs.setdefault(parent, []).append(mname)
            else:
                top_msgs.append(mname)
        else:
            top_msgs.append(mname)

    nested_enums: dict[str, list[str]] = {}
    top_enums: list[str] = []
    for ename in sorted(resolved_enums):
        if "." in ename:
            parent = ename.rsplit(".", 1)[0]
            if parent in resolved_messages:
                nested_enums.setdefault(parent, []).append(ename)
            else:
                top_enums.append(ename)
        else:
            top_enums.append(ename)

    lines: list[str] = [
        '// Auto-reconstructed from nrd-ios-client 4.50.1 (build 213) __TEXT.__swift5_fieldmd & __DATA _NameMap.',
        '// Generator: python -B scripts/export_gv_pb_proto.py',
        'syntax = "proto3";',
        "",
        "package gv_pb;",
        "",
    ]

    def _emit_enum(full_ename: str, indent: str) -> None:
        short = full_ename.split(".")[-1]
        einfo = resolved_enums[full_ename]
        nm_note = f", _NameMap @ {einfo['namemap_vm']}" if einfo["namemap_vm"] else ""
        lines.append(f"{indent}// fieldmd @ {einfo['fieldmd_vm']}{nm_note}")
        lines.append(f"{indent}enum {short} {{")
        seen_names: set[str] = set()
        for val_item in einfo["values"]:
            vname = val_item["name"]
            if vname in seen_names:
                vname = f"{vname}_{val_item['number']}"
            seen_names.add(vname)
            lines.append(f"{indent}  {vname} = {val_item['number']};")
        lines.append(f"{indent}}}")

    def _emit_message(full_mname: str, indent: str) -> None:
        short = full_mname.split(".")[-1].replace(".", "_")
        minfo = resolved_messages[full_mname]
        nm_note = f", _NameMap @ {minfo['namemap_vm']}" if minfo["namemap_vm"] else ""
        lines.append(f"{indent}// fieldmd @ {minfo['fieldmd_vm']}{nm_note}")
        lines.append(f"{indent}message {short} {{")
        for child_e in nested_enums.get(full_mname, ()):
            _emit_enum(child_e, indent + "  ")
            lines.append("")
        for child_m in nested_msgs.get(full_mname, ()):
            _emit_message(child_m, indent + "  ")
            lines.append("")
        for ent in minfo["entries"]:
            if ent["kind"] == "field":
                lines.append(f"{indent}  {ent['modifier']}{ent['type']} {ent['name']} = {ent['number']};")
            else:
                lines.append(f"{indent}  oneof {ent['name']} {{")
                for br in ent["branches"]:
                    lines.append(f"{indent}    {br['type']} {br['name']} = {br['number']};")
                lines.append(f"{indent}  }}")
        lines.append(f"{indent}}}")

    for te in top_enums:
        _emit_enum(te, "")
        lines.append("")

    for tm in top_msgs:
        _emit_message(tm, "")
        lines.append("")

    schema_summary: dict[str, Any] = {
        "counts": {
            "total_gvpb_fieldmd_records": len(records),
            "messages": len(resolved_messages),
            "enums": len(resolved_enums),
            "oneofs": len(oneofs_by_name),
            "messages_with_exact_namemap": sum(1 for m in resolved_messages.values() if m["namemap_vm"]),
            "enums_with_exact_namemap": sum(1 for e in resolved_enums.values() if e["namemap_vm"]),
            "static_namemap_arrays_total": len(namemaps),
            "windows_descriptor_calibrated": windows_calibrated,
        },
        "messages": resolved_messages,
        "enums": resolved_enums,
    }
    return "\n".join(lines).rstrip() + "\n", schema_summary


_PB_TYPE_TO_PROTO_SCALAR: dict[int, str] = {
    descriptor_pb2.FieldDescriptorProto.TYPE_DOUBLE: "double",
    descriptor_pb2.FieldDescriptorProto.TYPE_FLOAT: "float",
    descriptor_pb2.FieldDescriptorProto.TYPE_INT64: "int64",
    descriptor_pb2.FieldDescriptorProto.TYPE_UINT64: "uint64",
    descriptor_pb2.FieldDescriptorProto.TYPE_INT32: "int32",
    descriptor_pb2.FieldDescriptorProto.TYPE_FIXED64: "fixed64",
    descriptor_pb2.FieldDescriptorProto.TYPE_FIXED32: "fixed32",
    descriptor_pb2.FieldDescriptorProto.TYPE_BOOL: "bool",
    descriptor_pb2.FieldDescriptorProto.TYPE_STRING: "string",
    descriptor_pb2.FieldDescriptorProto.TYPE_BYTES: "bytes",
    descriptor_pb2.FieldDescriptorProto.TYPE_UINT32: "uint32",
    descriptor_pb2.FieldDescriptorProto.TYPE_SFIXED32: "sfixed32",
    descriptor_pb2.FieldDescriptorProto.TYPE_SFIXED64: "sfixed64",
    descriptor_pb2.FieldDescriptorProto.TYPE_SINT32: "sint32",
    descriptor_pb2.FieldDescriptorProto.TYPE_SINT64: "sint64",
}


def build_proto_from_windows_descriptors(win_binary_path: Path) -> tuple[str, dict[str, Any]]:
    """Reconstruct complete `package gv_pb` `.proto` directly from embedded Windows C++ `FileDescriptorProto`s."""
    win_fds = extract_windows_gvpb_descriptors(win_binary_path)
    lines: list[str] = [
        f"// Auto-reconstructed from Windows embedded FileDescriptorProtos ({win_binary_path.name}).",
        "// Generator: python -B scripts/export_gv_pb_proto.py --win-only",
        'syntax = "proto3";',
        "",
        "package gv_pb;",
        "",
    ]
    msg_count = 0
    enum_count = 0

    def _clean_ref(type_name: str) -> str:
        t = type_name.lstrip(".")
        if t.startswith("gv_pb."):
            t = t[len("gv_pb.") :]
        if t.endswith(".Type"):
            t = f"{t}Enum"
        return t

    def _emit_win_enum(ed: descriptor_pb2.EnumDescriptorProto, indent: str, is_nested: bool) -> None:
        nonlocal enum_count
        enum_count += 1
        ename = "TypeEnum" if (is_nested and ed.name == "Type") else ed.name
        lines.append(f"{indent}enum {ename} {{")
        for v in ed.value:
            lines.append(f"{indent}  {v.name} = {v.number};")
        lines.append(f"{indent}}}")

    def _emit_win_msg(md: descriptor_pb2.DescriptorProto, indent: str) -> None:
        nonlocal msg_count
        msg_count += 1
        lines.append(f"{indent}message {md.name} {{")
        map_entries: dict[str, tuple[str, str]] = {}
        for child_m in md.nested_type:
            if child_m.options.map_entry:
                kf = next(f for f in child_m.field if f.number == 1)
                vf = next(f for f in child_m.field if f.number == 2)
                kt = _PB_TYPE_TO_PROTO_SCALAR.get(kf.type, "string")
                vt = _PB_TYPE_TO_PROTO_SCALAR.get(vf.type) or _clean_ref(vf.type_name)
                map_entries[child_m.name] = (kt, vt)
        for child_e in md.enum_type:
            _emit_win_enum(child_e, indent + "  ", is_nested=True)
            lines.append("")
        for child_m in md.nested_type:
            if not child_m.options.map_entry:
                _emit_win_msg(child_m, indent + "  ")
                lines.append("")

        real_oneofs: dict[int, list[descriptor_pb2.FieldDescriptorProto]] = {}
        for f in md.field:
            if f.HasField("oneof_index") and not f.proto3_optional:
                real_oneofs.setdefault(f.oneof_index, []).append(f)

        for f in sorted(md.field, key=lambda item: item.number):
            if f.HasField("oneof_index") and not f.proto3_optional:
                continue
            short_t = f.type_name.rsplit(".", 1)[-1] if f.type_name else ""
            if f.label == descriptor_pb2.FieldDescriptorProto.LABEL_REPEATED and short_t in map_entries:
                kt, vt = map_entries[short_t]
                lines.append(f"{indent}  map<{kt}, {vt}> {f.name} = {f.number};")
                continue
            mod = (
                "repeated "
                if f.label == descriptor_pb2.FieldDescriptorProto.LABEL_REPEATED
                else ("optional " if f.proto3_optional else "")
            )
            ftype = _PB_TYPE_TO_PROTO_SCALAR.get(f.type) or _clean_ref(f.type_name)
            lines.append(f"{indent}  {mod}{ftype} {f.name} = {f.number};")

        for oo_idx, oo_fields in sorted(real_oneofs.items()):
            oo_name = md.oneof_decl[oo_idx].name
            lines.append(f"{indent}  oneof {oo_name} {{")
            for bf in sorted(oo_fields, key=lambda item: item.number):
                btype = _PB_TYPE_TO_PROTO_SCALAR.get(bf.type) or _clean_ref(bf.type_name)
                lines.append(f"{indent}    {btype} {bf.name} = {bf.number};")
            lines.append(f"{indent}  }}")
        lines.append(f"{indent}}}")

    for wfd in win_fds:
        for we in wfd.enum_type:
            _emit_win_enum(we, "", is_nested=False)
            lines.append("")
        for wm in wfd.message_type:
            _emit_win_msg(wm, "")
            lines.append("")

    summary = {
        "counts": {
            "source": "windows_file_descriptor_protos",
            "file_descriptors": len(win_fds),
            "messages": msg_count,
            "enums": enum_count,
            "windows_descriptor_calibrated": True,
        }
    }
    return "\n".join(lines).rstrip() + "\n", summary


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parents[1]
    default_ios = root / "scratch" / "ipa_extract" / "Payload" / "nrd-ios-client.app" / "nrd-ios-client"
    default_win = root / "scratch" / "win_extract" / "$_38_" / "GameViewerServer.exe"

    parser = argparse.ArgumentParser(
        description="Export authoritative gv_pb.proto from iOS SwiftProtobuf & Windows C++ FileDescriptorProtos."
    )
    parser.add_argument("--ios-binary", type=Path, default=default_ios, help="Path to unpacked iOS nrd-ios-client")
    parser.add_argument(
        "--win-binary",
        type=Path,
        default=None,
        help="Optional Windows PE (GameViewerServer.exe / GameViewer.exe) for C++ FileDescriptorProto calibration",
    )
    parser.add_argument(
        "--win-only",
        action="store_true",
        help="Export gv_pb.proto directly from Windows embedded FileDescriptorProtos (for Windows-only updates)",
    )
    parser.add_argument("--out-proto", type=Path, default=root / "notes" / "gv_pb.proto", help="Output .proto path")
    parser.add_argument(
        "--out-json",
        type=Path,
        default=root / "scratch" / "triage" / "gv_pb_schema_exact.json",
        help="Output schema metadata JSON path",
    )
    args = parser.parse_args(argv)

    if args.win_only:
        win_bin = args.win_binary or default_win
        if not win_bin.is_file():
            raise FileNotFoundError(f"Missing Windows binary: {win_bin}")
        proto_text, summary = build_proto_from_windows_descriptors(win_bin)
    else:
        if not args.ios_binary.is_file():
            raise FileNotFoundError(f"Missing extracted iOS binary: {args.ios_binary}")
        proto_text, summary = build_proto_and_schema(args.ios_binary, win_binary_path=args.win_binary)

    args.out_proto.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_proto.write_text(proto_text, encoding="utf-8", newline="\n")
    args.out_json.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")

    print(f"WROTE_PROTO={args.out_proto} ({len(proto_text)} bytes)")
    print(f"COUNTS={json.dumps(summary['counts'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
