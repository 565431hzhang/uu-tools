#!/usr/bin/env python3
"""Executable offline 7-protocol wire codec & CLI for UU Remote (iOS 4.50.1 & Windows 4.50.0).

Supports deterministic encoding, decoding, auto-detection, and synthetic PCAP generation for:
  1. `package gv_pb` (all 178 messages & 51 enums, including `Client_LINUX = 5` & `proto3_optional`, compiled
     dynamically in-memory from `notes/gv_pb.proto` via `google.protobuf.descriptor_pb2` without `protoc.exe`)
  2. `DcKcpTransport` (`"PCK" + ver`) over DTLS:
     - 28-byte KCP segments (`cmd` 0x51 'Q' .. 0x55 'U', 0x58 'X', compound packets, 4-byte trailing `sid/msg_type`)
     - 32-byte CM256 GF(2^8) RS-FEC parity packets (`cmd` 0x56 'V')
     - 37-byte receiver loss-feedback packets (`cmd` 0x57 'W')
  3. `BINARY_DATA_CHANNEL` 16-byte `"TERM"` v1 remote terminal frames (16 opcodes `0x01..0x10`, 1 MiB cap)
  4. `QuicTransport` P2P QUIC DataChannel stream frames (`[u32_be len(N+4)] + payload + [u16_le sid] + [u16_le type]`,
     including in-band RFC 8832 DCEP `DATA_CHANNEL_OPEN` / `DATA_CHANNEL_ACK` and recursive inner frame decoding)
  5. `uu_mipc` Windows 12-byte `"mipc"` Named Pipe frames (`magic + total_len<=512KiB + 0 + JSON{"cmd":1..43}`)
  6. `uu_niepush` iOS `NGPush` 10-byte Big-Endian `NiePushSocketPacket` frames (14 commands, `proto_sdkgate` body)
  7. `uu_soac` Socket.IO v4 `42["soac", {...}]` signaling frames with RFC 1952 `gzip_sdp` (`windowBits=31`) decode

CLI examples:
  python -B scripts/uu_wire_codec.py decode --hex 5445524d010900000000000000000000
  python -B scripts/uu_wire_codec.py write-sample-pcap --include-phase5 --out scratch/sample_uu_wire.pcap
"""
from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, field
import gzip
import json
from pathlib import Path
import re
import struct
import sys
from typing import Any

from google.protobuf import descriptor_pb2, descriptor_pool, json_format, message_factory

sys.dont_write_bytecode = True

DEFAULT_PROTO_PATH = Path(__file__).resolve().parents[1] / "notes" / "gv_pb.proto"

KCP_MAGIC = b"PCK"
KCP_DEFAULT_CONV = 0x00023356

KCP_CMD_NAMES: dict[int, str] = {
    0x51: "IKCP_CMD_PUSH",
    0x52: "IKCP_CMD_ACK",
    0x53: "IKCP_CMD_WASK",
    0x54: "IKCP_CMD_WINS",
    0x55: "IKCP_CMD_PUSH_RESEND",
    0x56: "KCP_EXT_RSFEC_PARITY",
    0x57: "KCP_EXT_LOSS_FEEDBACK",
    0x58: "KCP_EXT_DUP_OR_RECOVERED",
}

KCP_DATA_CMDS = frozenset({0x51, 0x55, 0x58})
KCP_SEGMENT_CMDS = frozenset({0x51, 0x52, 0x53, 0x54, 0x55, 0x58})

TERM_MAGIC = b"TERM"
TERM_VERSION = 1
TERM_MAX_PAYLOAD = 0x100000  # 1 MiB (@ 0x100384ad0)

TERM_TYPE_NAMES: dict[int, str] = {
    0x01: "OPEN",
    0x02: "STDIN",
    0x03: "RESIZE",
    0x04: "CLOSE",
    0x05: "STDOUT",
    0x06: "EXIT",
    0x07: "SIGNAL",
    0x08: "ERROR",
    0x09: "LIST_SESSIONS_REQ",
    0x0A: "LIST_SESSIONS_RESP",
    0x0B: "KILL_SESSION_REQ",
    0x0C: "KILL_SESSION_RESP",
    0x0D: "OPEN_RESP",
    0x0E: "UNLOCK_REQ",
    0x0F: "UNLOCK_RESP",
    0x10: "DETACH",
}

TERM_JSON_TYPES = frozenset({0x01, 0x03, 0x06, 0x08, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F})

QUIC_DC_MSG_TYPES: dict[int, str] = {
    1: "kBinary",
    2: "kControl",
    3: "kText",
}
QUIC_DC_MAX_QUEUE = 0x1000000  # 16 MiB (@ 0x101a6c5a4)

MIPC_MAGIC = b"mipc"
MIPC_MAX_FRAME_LEN = 0x80000  # 512 KiB (@ GameViewerServer.exe 0x140b3466a)
MIPC_SESSION_CMD_SET = frozenset({3, 9, 10, 11, *range(14, 42)})  # @ 0x1403dac14

NIEPUSH_COMMANDS: dict[tuple[int, int], str] = {
    (1, 1): "preRegister",
    (1, 2): "register",
    (2, 1): "login",
    (2, 2): "heartbeat",
    (10, 1): "notification",
    (10, 3): "findOfflineNotification",
    (10, 4): "receiveNotification",
    (10, 5): "clickNotification",
    (3, 1): "findToken",
    (3, 2): "bindAccount",
    (3, 3): "setFeature",
    (3, 4): "setRefuseTime",
    (3, 5): "setActivityUpdate",
    (3, 6): "setActivityStart",
}

NIEPUSH_CODES: dict[int, str] = {
    0: "success",
    1: "failed",
    400: "productNotFound",
    401: "notLogin",
    402: "clientKeyMismatch",
    403: "limit",
    404: "tokenExpire",
    999: "unknown",
}

_SCALAR_TYPE_MAP: dict[str, int] = {
    "double": descriptor_pb2.FieldDescriptorProto.TYPE_DOUBLE,
    "float": descriptor_pb2.FieldDescriptorProto.TYPE_FLOAT,
    "int64": descriptor_pb2.FieldDescriptorProto.TYPE_INT64,
    "uint64": descriptor_pb2.FieldDescriptorProto.TYPE_UINT64,
    "int32": descriptor_pb2.FieldDescriptorProto.TYPE_INT32,
    "fixed64": descriptor_pb2.FieldDescriptorProto.TYPE_FIXED64,
    "fixed32": descriptor_pb2.FieldDescriptorProto.TYPE_FIXED32,
    "bool": descriptor_pb2.FieldDescriptorProto.TYPE_BOOL,
    "string": descriptor_pb2.FieldDescriptorProto.TYPE_STRING,
    "bytes": descriptor_pb2.FieldDescriptorProto.TYPE_BYTES,
    "uint32": descriptor_pb2.FieldDescriptorProto.TYPE_UINT32,
    "sfixed32": descriptor_pb2.FieldDescriptorProto.TYPE_SFIXED32,
    "sfixed64": descriptor_pb2.FieldDescriptorProto.TYPE_SFIXED64,
    "sint32": descriptor_pb2.FieldDescriptorProto.TYPE_SINT32,
    "sint64": descriptor_pb2.FieldDescriptorProto.TYPE_SINT64,
}


@dataclass
class _AstEnum:
    name: str
    values: list[tuple[str, int]] = field(default_factory=list)


@dataclass
class _AstField:
    name: str
    type_name: str
    number: int
    repeated: bool = False
    proto3_optional: bool = False
    oneof_index: int | None = None
    map_kv: tuple[str, str] | None = None


@dataclass
class _AstMessage:
    name: str
    fields: list[_AstField] = field(default_factory=list)
    oneofs: list[str] = field(default_factory=list)
    nested_messages: list[_AstMessage] = field(default_factory=list)
    nested_enums: list[_AstEnum] = field(default_factory=list)


class GvPbCodec:
    """In-memory `proto3` compiler and binary wire codec backed directly by `notes/gv_pb.proto`."""

    def __init__(self, proto_path: Path = DEFAULT_PROTO_PATH) -> None:
        if not proto_path.is_file():
            raise FileNotFoundError(f"Missing proto file: {proto_path}")
        self.proto_path = proto_path
        self.pool = descriptor_pool.DescriptorPool()
        self._known_enums: set[str] = set()
        self._known_messages: set[str] = set()
        fd_proto = self._compile_proto_text(proto_path.read_text(encoding="utf-8"))
        self.file_desc = self.pool.Add(fd_proto)

    def _parse_block(self, lines: list[str], idx: int) -> tuple[list[_AstMessage], list[_AstEnum], int]:
        msgs: list[_AstMessage] = []
        enums: list[_AstEnum] = []
        n = len(lines)
        while idx < n:
            line = lines[idx].strip()
            idx += 1
            if not line or line.startswith("//") or line.startswith("syntax") or line.startswith("package"):
                continue
            if line == "}":
                break
            m_enum = re.match(r"^enum\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{$", line)
            if m_enum:
                e_obj = _AstEnum(name=m_enum.group(1))
                while idx < n:
                    eline = lines[idx].strip()
                    idx += 1
                    if eline == "}":
                        break
                    mv = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(-?\d+)\s*;$", eline)
                    if mv:
                        e_obj.values.append((mv.group(1), int(mv.group(2))))
                enums.append(e_obj)
                continue

            m_msg = re.match(r"^message\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{$", line)
            if m_msg:
                msg_obj = self._parse_message_body(m_msg.group(1), lines, idx)
                idx = msg_obj[1]
                msgs.append(msg_obj[0])
        return msgs, enums, idx

    def _parse_message_body(self, name: str, lines: list[str], idx: int) -> tuple[_AstMessage, int]:
        msg = _AstMessage(name=name)
        n = len(lines)
        while idx < n:
            line = lines[idx].strip()
            idx += 1
            if not line or line.startswith("//"):
                continue
            if line == "}":
                break
            m_enum = re.match(r"^enum\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{$", line)
            if m_enum:
                e_obj = _AstEnum(name=m_enum.group(1))
                while idx < n:
                    eline = lines[idx].strip()
                    idx += 1
                    if eline == "}":
                        break
                    mv = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(-?\d+)\s*;$", eline)
                    if mv:
                        e_obj.values.append((mv.group(1), int(mv.group(2))))
                msg.nested_enums.append(e_obj)
                continue

            m_sub = re.match(r"^message\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{$", line)
            if m_sub:
                sub_msg, idx = self._parse_message_body(m_sub.group(1), lines, idx)
                msg.nested_messages.append(sub_msg)
                continue

            m_oo = re.match(r"^oneof\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{$", line)
            if m_oo:
                oo_idx = len(msg.oneofs)
                msg.oneofs.append(m_oo.group(1))
                while idx < n:
                    oline = lines[idx].strip()
                    idx += 1
                    if oline == "}":
                        break
                    mf = re.match(r"^([A-Za-z0-9_.]+)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)\s*;$", oline)
                    if mf:
                        msg.fields.append(
                            _AstField(
                                name=mf.group(2),
                                type_name=mf.group(1),
                                number=int(mf.group(3)),
                                oneof_index=oo_idx,
                            )
                        )
                continue

            m_map = re.match(
                r"^map<\s*([A-Za-z0-9_.]+)\s*,\s*([A-Za-z0-9_.]+)\s*>\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)\s*;$",
                line,
            )
            if m_map:
                msg.fields.append(
                    _AstField(
                        name=m_map.group(3),
                        type_name="map",
                        number=int(m_map.group(4)),
                        repeated=True,
                        map_kv=(m_map.group(1), m_map.group(2)),
                    )
                )
                continue

            m_fld = re.match(
                r"^(repeated\s+|optional\s+)?([A-Za-z0-9_.]+)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)\s*;$",
                line,
            )
            if m_fld:
                raw_mod = (m_fld.group(1) or "").strip()
                msg.fields.append(
                    _AstField(
                        name=m_fld.group(3),
                        type_name=m_fld.group(2),
                        number=int(m_fld.group(4)),
                        repeated=(raw_mod == "repeated"),
                        proto3_optional=(raw_mod == "optional"),
                    )
                )
        return msg, idx

    def _index_symbols(self, prefix: str, msgs: list[_AstMessage], enums: list[_AstEnum]) -> None:
        for e in enums:
            self._known_enums.add(f"{prefix}.{e.name}")
        for m in msgs:
            fq = f"{prefix}.{m.name}"
            self._known_messages.add(fq)
            self._index_symbols(fq, m.nested_messages, m.nested_enums)

    def _resolve_type(self, cur_scope: str, raw_type: str) -> tuple[int, str | None]:
        if raw_type in _SCALAR_TYPE_MAP:
            return _SCALAR_TYPE_MAP[raw_type], None
        parts = cur_scope.split(".")
        for depth in range(len(parts), 0, -1):
            cand = ".".join(parts[:depth]) + "." + raw_type
            if cand in self._known_enums:
                return descriptor_pb2.FieldDescriptorProto.TYPE_ENUM, "." + cand
            if cand in self._known_messages:
                return descriptor_pb2.FieldDescriptorProto.TYPE_MESSAGE, "." + cand
        cand_pkg = f"gv_pb.{raw_type}"
        if cand_pkg in self._known_enums:
            return descriptor_pb2.FieldDescriptorProto.TYPE_ENUM, "." + cand_pkg
        return descriptor_pb2.FieldDescriptorProto.TYPE_MESSAGE, "." + cand_pkg

    def _emit_enum_proto(self, ast_e: _AstEnum, out: descriptor_pb2.EnumDescriptorProto) -> None:
        out.name = ast_e.name
        for vname, vnum in ast_e.values:
            ev = out.value.add()
            ev.name = vname
            ev.number = vnum

    def _emit_msg_proto(self, scope: str, ast_m: _AstMessage, out: descriptor_pb2.DescriptorProto) -> None:
        out.name = ast_m.name
        my_scope = f"{scope}.{ast_m.name}"
        for oo_name in ast_m.oneofs:
            od = out.oneof_decl.add()
            od.name = oo_name
        for ne in ast_m.nested_enums:
            self._emit_enum_proto(ne, out.enum_type.add())
        for nm in ast_m.nested_messages:
            self._emit_msg_proto(my_scope, nm, out.nested_type.add())

        for fld in ast_m.fields:
            fp = out.field.add()
            fp.name = fld.name
            fp.number = fld.number
            if fld.map_kv is not None:
                entry_name = "".join(part.capitalize() for part in fld.name.split("_")) + "Entry"
                entry_proto = out.nested_type.add()
                entry_proto.name = entry_name
                entry_proto.options.map_entry = True

                kf = entry_proto.field.add()
                kf.name = "key"
                kf.number = 1
                kf.label = descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL
                kt, kref = self._resolve_type(my_scope, fld.map_kv[0])
                kf.type = kt
                if kref:
                    kf.type_name = kref

                vf = entry_proto.field.add()
                vf.name = "value"
                vf.number = 2
                vf.label = descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL
                vt, vref = self._resolve_type(my_scope, fld.map_kv[1])
                vf.type = vt
                if vref:
                    vf.type_name = vref

                fp.label = descriptor_pb2.FieldDescriptorProto.LABEL_REPEATED
                fp.type = descriptor_pb2.FieldDescriptorProto.TYPE_MESSAGE
                fp.type_name = f".{my_scope}.{entry_name}"
                continue

            fp.label = (
                descriptor_pb2.FieldDescriptorProto.LABEL_REPEATED
                if fld.repeated
                else descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL
            )
            ftype, fref = self._resolve_type(my_scope, fld.type_name)
            fp.type = ftype
            if fref:
                fp.type_name = fref
            if fld.oneof_index is not None:
                fp.oneof_index = fld.oneof_index
            elif fld.proto3_optional:
                syn_od = out.oneof_decl.add()
                syn_od.name = f"_{fld.name}"
                fp.oneof_index = len(out.oneof_decl) - 1
                fp.proto3_optional = True

    def _compile_proto_text(self, text: str) -> descriptor_pb2.FileDescriptorProto:
        lines = text.splitlines()
        msgs, enums, _ = self._parse_block(lines, 0)
        self._index_symbols("gv_pb", msgs, enums)

        fd = descriptor_pb2.FileDescriptorProto()
        fd.name = "gv_pb.proto"
        fd.package = "gv_pb"
        fd.syntax = "proto3"
        for e in enums:
            self._emit_enum_proto(e, fd.enum_type.add())
        for m in msgs:
            self._emit_msg_proto("gv_pb", m, fd.message_type.add())
        return fd

    def get_class(self, message_name: str = "Message") -> Any:
        fq = message_name if message_name.startswith("gv_pb.") else f"gv_pb.{message_name}"
        desc = self.pool.FindMessageTypeByName(fq)
        return message_factory.GetMessageClass(desc)

    def encode(self, payload: dict[str, Any], message_name: str = "Message") -> bytes:
        cls = self.get_class(message_name)
        msg = json_format.ParseDict(payload, cls())
        return bytes(msg.SerializeToString())

    def decode(self, raw: bytes, message_name: str = "Message") -> dict[str, Any]:
        cls = self.get_class(message_name)
        msg = cls()
        msg.ParseFromString(raw)
        discard = cls()
        discard.CopyFrom(msg)
        discard.DiscardUnknownFields()
        has_unknown = len(discard.SerializeToString()) < len(msg.SerializeToString())
        body = json_format.MessageToDict(msg, preserving_proto_field_name=True)
        out: dict[str, Any] = {
            "protocol": "gv_pb",
            "message_type": message_name if message_name.startswith("gv_pb.") else f"gv_pb.{message_name}",
            "byte_length": len(raw),
            "fields": body,
        }
        if has_unknown:
            out["has_unknown_fields"] = True
        return out


_DEFAULT_GVPB_CODEC: GvPbCodec | None = None


def get_gvpb_codec(proto_path: Path = DEFAULT_PROTO_PATH) -> GvPbCodec:
    global _DEFAULT_GVPB_CODEC
    if _DEFAULT_GVPB_CODEC is None or _DEFAULT_GVPB_CODEC.proto_path != proto_path:
        _DEFAULT_GVPB_CODEC = GvPbCodec(proto_path)
    return _DEFAULT_GVPB_CODEC


def encode_term_frame(
    frame_type: int,
    payload: bytes | str | dict[str, Any] = b"",
    *,
    session_id: int = 0,
    flags: int = 0,
    version: int = TERM_VERSION,
) -> bytes:
    """Encode a 16-byte `BINARY_DATA_CHANNEL` `"TERM"` frame (`encode @ 0x10038451c`)."""
    if not (1 <= frame_type <= 0x10):
        raise ValueError(f"Invalid TERM frame_type: 0x{frame_type:02x}")
    if isinstance(payload, dict):
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    elif isinstance(payload, str):
        body = payload.encode("utf-8")
    else:
        body = bytes(payload)
    if len(body) > TERM_MAX_PAYLOAD:
        raise ValueError(f"TERM payload {len(body)} exceeds 1 MiB cap ({TERM_MAX_PAYLOAD})")
    header = struct.pack("<4sBBHII", TERM_MAGIC, version, frame_type, flags, session_id, len(body))
    return header + body


def decode_term_frame(raw: bytes) -> dict[str, Any]:
    """Decode a 16-byte `BINARY_DATA_CHANNEL` `"TERM"` frame (`decode @ 0x100384968`)."""
    if len(raw) < 16:
        raise ValueError(f"TERM frame shorter than 16-byte header: {len(raw)} bytes")
    magic, version, frame_type, flags, session_id, payload_len = struct.unpack_from("<4sBBHII", raw, 0)
    if magic != TERM_MAGIC:
        raise ValueError(f"Invalid TERM magic: {magic!r}")
    if version != TERM_VERSION:
        raise ValueError(f"Unsupported TERM version: {version}")
    if payload_len > TERM_MAX_PAYLOAD:
        raise ValueError(f"TERM payload_length {payload_len} exceeds 1 MiB cap ({TERM_MAX_PAYLOAD})")
    if len(raw) < 16 + payload_len:
        raise ValueError(f"Truncated TERM payload: expected {payload_len} bytes, got {len(raw) - 16}")

    body = raw[16 : 16 + payload_len]
    result: dict[str, Any] = {
        "protocol": "uu_term",
        "version": version,
        "type": frame_type,
        "type_name": TERM_TYPE_NAMES.get(frame_type, f"UNKNOWN_0x{frame_type:02x}"),
        "flags": flags,
        "session_id": session_id,
        "payload_length": payload_len,
    }
    if payload_len == 0:
        result["payload"] = ""
    elif frame_type in TERM_JSON_TYPES:
        try:
            result["payload_json"] = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            result["payload_hex"] = body.hex()
    else:
        try:
            result["payload_text"] = body.decode("utf-8")
        except UnicodeDecodeError:
            result["payload_hex"] = body.hex()
    if len(raw) > 16 + payload_len:
        result["trailing_bytes"] = len(raw) - (16 + payload_len)
    return result


def encode_kcp_segment(
    payload: bytes,
    *,
    cmd: int = 0x51,
    version: int = 2,
    conv: int = KCP_DEFAULT_CONV,
    frg: int = 0,
    wnd: int = 256,
    ts: int = 0,
    sn: int = 0,
    una: int = 0,
    append_dc_trailer: tuple[int, int] | None = (1, 1),
) -> bytes:
    """Encode a 28-byte `"PCK"+ver` KCP segment (`ikcp_encode_seg @ 0x101a1ca2c`)."""
    if cmd not in KCP_SEGMENT_CMDS:
        raise ValueError(f"Unsupported KCP segment cmd: 0x{cmd:02x}")
    seg_data = bytes(payload)
    if append_dc_trailer is not None and cmd in KCP_DATA_CMDS and frg == 0:
        sid, msg_type = append_dc_trailer
        seg_data += struct.pack("<HH", sid, msg_type)
    header = struct.pack("<3sBIBBHIIII", KCP_MAGIC, version, conv, cmd, frg, wnd, ts, sn, una, len(seg_data))
    return header + seg_data


def encode_kcp_rsfec_parity(
    parity_data: bytes,
    *,
    fec_group_id: int,
    start_kcp_sn: int,
    kcp_sn_bitmask: int,
    original_count: int,
    protected_count: int,
    fec_index: int,
    version: int = 2,
    conv: int = KCP_DEFAULT_CONV,
) -> bytes:
    """Encode a 32-byte CM256 RS-FEC parity packet (`cmd = 0x56 'V'`, `@ 0x101a1ce1c`)."""
    if not (2 <= original_count <= 20):
        raise ValueError(f"RS-FEC original_count k={original_count} out of [2, 20]")
    if not (1 <= protected_count <= original_count) or not (0 <= fec_index < protected_count):
        raise ValueError(f"Invalid RS-FEC m={protected_count} or fec_index={fec_index}")
    header = struct.pack(
        "<3sBIBIIQIBBB",
        KCP_MAGIC,
        version,
        conv,
        0x56,
        fec_group_id,
        start_kcp_sn,
        kcp_sn_bitmask,
        len(parity_data),
        original_count,
        protected_count,
        fec_index,
    )
    return header + parity_data


def encode_kcp_loss_feedback(
    *,
    total_expected_pkts: int,
    raw_lost_pkts: int,
    post_fec_lost_pkts: int,
    fec_recovered_pkts: int,
    fec_recv_pkts: int,
    dup_or_resend_pkts: int,
    feedback_seq_or_rtt: int,
    version: int = 2,
    conv: int = KCP_DEFAULT_CONV,
) -> bytes:
    """Encode a 37-byte receiver loss-feedback packet (`cmd = 0x57 'W'`, `@ 0x101a1d0fc`)."""
    return struct.pack(
        "<3sBIBIIIIIII",
        KCP_MAGIC,
        version,
        conv,
        0x57,
        total_expected_pkts,
        raw_lost_pkts,
        post_fec_lost_pkts,
        fec_recovered_pkts,
        fec_recv_pkts,
        dup_or_resend_pkts,
        feedback_seq_or_rtt,
    )


def _decode_inner_control_payload(inner: bytes, codec: GvPbCodec | None) -> dict[str, Any]:
    if not inner:
        return {"kind": "empty"}
    try:
        txt = inner.decode("utf-8")
        stripped = txt.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            return {"kind": "control_json", "json": json.loads(stripped)}
        if ":" in stripped and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in txt):
            return {"kind": "mumu_or_text_cmd", "text": txt}
    except (UnicodeDecodeError, json.JSONDecodeError):
        pass

    if codec is not None:
        try:
            dec = codec.decode(inner, "InputEvent")
            if dec["fields"] and not dec.get("has_unknown_fields"):
                return {"kind": "gv_pb.InputEvent", "fields": dec["fields"]}
        except Exception:
            pass
    return {"kind": "raw_bytes", "hex": inner.hex()}


def decode_kcp_packet(raw: bytes, *, has_dc_trailer: bool = True, codec: GvPbCodec | None = None) -> dict[str, Any]:
    """Decode a DTLS `"PCK"+ver` packet (compound 28B segments, 32B RS-FEC `'V'`, or 37B Feedback `'W'`)."""
    if len(raw) < 9:
        raise ValueError(f"Packet shorter than 9-byte PCK prefix: {len(raw)} bytes")
    magic, version, conv, cmd = struct.unpack_from("<3sBIB", raw, 0)
    if magic != KCP_MAGIC:
        raise ValueError(f"Invalid KCP magic: {magic!r} (expected b'PCK')")

    if cmd == 0x56:  # 32-byte CM256 RS-FEC parity header
        if len(raw) < 32:
            raise ValueError(f"RS-FEC 'V' packet shorter than 32-byte header: {len(raw)}")
        fgid, start_sn, bitmask, block_sz, k_cnt, m_cnt, fec_idx = struct.unpack_from("<IIQIBBB", raw, 9)
        if len(raw) < 32 + block_sz:
            raise ValueError(f"Truncated RS-FEC parity block: expected {block_sz}, got {len(raw) - 32}")
        protected_sns = [start_sn + bit for bit in range(64) if (bitmask >> bit) & 1]
        return {
            "protocol": "uu_kcp_rsfec",
            "version": version,
            "conv": f"0x{conv:08x}",
            "cmd": cmd,
            "cmd_name": KCP_CMD_NAMES[cmd],
            "fec_group_id": fgid,
            "start_kcp_sn": start_sn,
            "kcp_sn_bitmask": f"0x{bitmask:016x}",
            "protected_kcp_sns": protected_sns,
            "block_size": block_sz,
            "original_count_k": k_cnt,
            "protected_count_m": m_cnt,
            "fec_index": fec_idx,
            "parity_hex_prefix": raw[32 : min(len(raw), 48)].hex(),
        }

    if cmd == 0x57:  # 37-byte Loss Feedback packet
        if len(raw) < 37:
            raise ValueError(f"Loss feedback 'W' packet shorter than 37 bytes: {len(raw)}")
        tot, raw_lost, post_lost, recov, fec_rx, dup_rx, seq_rtt = struct.unpack_from("<IIIIIII", raw, 9)
        raw_loss_pct = round((raw_lost * 100.0) / tot, 2) if tot else 0.0
        post_loss_pct = round((post_lost * 100.0) / tot, 2) if tot else 0.0
        return {
            "protocol": "uu_kcp_feedback",
            "version": version,
            "conv": f"0x{conv:08x}",
            "cmd": cmd,
            "cmd_name": KCP_CMD_NAMES[cmd],
            "total_expected_pkts": tot,
            "raw_lost_pkts": raw_lost,
            "post_fec_lost_pkts": post_lost,
            "fec_recovered_pkts": recov,
            "fec_recv_pkts": fec_rx,
            "dup_or_resend_pkts": dup_rx,
            "feedback_seq_or_rtt": seq_rtt,
            "raw_loss_pct": raw_loss_pct,
            "post_fec_loss_pct": post_loss_pct,
        }

    # Compound 28-byte KCP segments
    offset = 0
    segments: list[dict[str, Any]] = []
    while offset < len(raw):
        if len(raw) - offset < 28:
            raise ValueError(f"Trailing {len(raw) - offset} bytes smaller than 28-byte KCP segment header")
        s_magic, s_ver, s_conv, s_cmd, frg, wnd, ts, sn, una, slen = struct.unpack_from("<3sBIBBHIIII", raw, offset)
        if s_magic != KCP_MAGIC:
            raise ValueError(f"Compound segment at +{offset} missing PCK magic: {s_magic!r}")
        if s_cmd not in KCP_SEGMENT_CMDS:
            raise ValueError(f"Unsupported KCP segment cmd 0x{s_cmd:02x} at +{offset}")
        if offset + 28 + slen > len(raw):
            raise ValueError(f"Truncated KCP segment payload at +{offset}: need {slen}, have {len(raw) - offset - 28}")

        seg_payload = raw[offset + 28 : offset + 28 + slen]
        seg_info: dict[str, Any] = {
            "version": s_ver,
            "conv": f"0x{s_conv:08x}",
            "cmd": s_cmd,
            "cmd_name": KCP_CMD_NAMES[s_cmd],
            "frg": frg,
            "wnd": wnd,
            "ts": ts,
            "sn": sn,
            "una": una,
            "len": slen,
        }
        if has_dc_trailer and s_cmd in KCP_DATA_CMDS and frg == 0 and slen >= 4:
            sid, msg_type = struct.unpack_from("<HH", seg_payload, slen - 4)
            inner = seg_payload[: slen - 4]
            seg_info["dc_trailer"] = {
                "sid": sid,
                "msg_type": msg_type,
                "msg_type_name": "kBinary" if msg_type == 1 else ("kText" if msg_type == 0 else f"unknown_{msg_type}"),
            }
            seg_info["payload"] = _decode_inner_control_payload(inner, codec)
        elif slen > 0:
            seg_info["payload_hex"] = seg_payload.hex()
        segments.append(seg_info)
        offset += 28 + slen

    return {
        "protocol": "uu_kcp",
        "segment_count": len(segments),
        "segments": segments,
    }


def encode_quic_dc_frame(
    payload: bytes | str,
    *,
    sid: int = 1,
    msg_type: int = 1,
) -> bytes:
    """Encode a P2P QUIC DataChannel stream frame (`QuicTransport::SendData @ 0x10171c62c`)."""
    if msg_type not in QUIC_DC_MSG_TYPES:
        raise ValueError(f"Unsupported QUIC DataChannel msg_type: {msg_type}")
    body = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    if len(body) > QUIC_DC_MAX_QUEUE:
        raise ValueError(f"QUIC DataChannel payload {len(body)} exceeds 16 MiB cap ({QUIC_DC_MAX_QUEUE})")
    return struct.pack(">I", len(body) + 4) + body + struct.pack("<HH", sid, msg_type)


def encode_dcep_open(
    label: str,
    *,
    channel_type: int = 0x00,
    priority: int = 256,
    reliability_param: int = 0,
    protocol: str = "",
) -> bytes:
    """Encode an in-band RFC 8832 DCEP `DATA_CHANNEL_OPEN (0x03)` control payload (`QuicDataChannel @ 0x101a6c274`)."""
    lbl = label.encode("utf-8")
    proto = protocol.encode("utf-8")
    return struct.pack("!BBHIHH", 0x03, channel_type, priority, reliability_param, len(lbl), len(proto)) + lbl + proto


def _decode_dcep_payload(body: bytes) -> dict[str, Any]:
    if not body:
        return {"dcep_type": "EMPTY"}
    mtype = body[0]
    if mtype == 0x02:
        return {"dcep_type": "DATA_CHANNEL_ACK", "opcode": 0x02}
    if mtype == 0x03 and len(body) >= 12:
        ctype, prio, rel_param, lbl_len, proto_len = struct.unpack_from("!BHIHH", body, 1)
        if len(body) >= 12 + lbl_len + proto_len:
            label = body[12 : 12 + lbl_len].decode("utf-8", "replace")
            proto = body[12 + lbl_len : 12 + lbl_len + proto_len].decode("utf-8", "replace")
            return {
                "dcep_type": "DATA_CHANNEL_OPEN",
                "opcode": 0x03,
                "channel_type": ctype,
                "priority": prio,
                "reliability_parameter": rel_param,
                "label": label,
                "protocol": proto,
            }
    return {"dcep_type": f"UNKNOWN_0x{mtype:02x}", "hex": body.hex()}


def decode_quic_dc_stream(raw: bytes, *, codec: GvPbCodec | None = None) -> dict[str, Any]:
    """Decode one or more concatenated P2P QUIC DataChannel stream frames (`QuicBase::OnStreamData @ 0x101720628`)."""
    if len(raw) < 8:
        raise ValueError(f"QUIC DataChannel stream shorter than 8-byte minimum frame: {len(raw)}")
    offset = 0
    frames: list[dict[str, Any]] = []
    while offset < len(raw):
        if len(raw) - offset < 8:
            raise ValueError(f"Trailing {len(raw) - offset} bytes smaller than 8-byte QUIC DataChannel frame envelope")
        (frame_len,) = struct.unpack_from(">I", raw, offset)
        if frame_len < 4 or frame_len - 4 > QUIC_DC_MAX_QUEUE:
            raise ValueError(f"Invalid QUIC DataChannel frame_length {frame_len} at +{offset}")
        if offset + 4 + frame_len > len(raw):
            raise ValueError(
                f"Truncated QUIC DataChannel frame at +{offset}: need {frame_len}, have {len(raw) - offset - 4}"
            )
        inner_len = frame_len - 4
        body = raw[offset + 4 : offset + 4 + inner_len]
        sid, msg_type = struct.unpack_from("<HH", raw, offset + 4 + inner_len)
        if msg_type not in QUIC_DC_MSG_TYPES:
            raise ValueError(f"Invalid QUIC DataChannel msg_type {msg_type} at +{offset}")

        frame_info: dict[str, Any] = {
            "frame_length": frame_len,
            "payload_length": inner_len,
            "sid": sid,
            "msg_type": msg_type,
            "msg_type_name": QUIC_DC_MSG_TYPES[msg_type],
        }
        if msg_type == 2:
            frame_info["dcep"] = _decode_dcep_payload(body)
        elif msg_type == 3:
            txt = body.decode("utf-8", "replace")
            try:
                frame_info["payload_json"] = json.loads(txt)
            except json.JSONDecodeError:
                frame_info["payload_text"] = txt
        else:
            if len(body) >= 16 and body[:4] == TERM_MAGIC and body[4] == TERM_VERSION:
                frame_info["inner"] = decode_term_frame(body)
            elif codec is not None and body:
                decoded_pb: dict[str, Any] | None = None
                for cand in ("Message", "InputEvent"):
                    try:
                        dec = codec.decode(body, cand)
                        if dec["fields"] and not dec.get("has_unknown_fields"):
                            decoded_pb = dec
                            break
                    except Exception:
                        continue
                if decoded_pb is not None:
                    frame_info["inner"] = decoded_pb
                else:
                    frame_info["inner"] = _decode_inner_control_payload(body, None)
            else:
                frame_info["payload_hex"] = body.hex()

        frames.append(frame_info)
        offset += 4 + frame_len

    return {
        "protocol": "uu_quic_dc",
        "frame_count": len(frames),
        "frames": frames,
    }


def _looks_like_quic_dc_stream(raw: bytes) -> bool:
    if len(raw) < 8:
        return False
    offset = 0
    while offset < len(raw):
        if len(raw) - offset < 8:
            return False
        (frame_len,) = struct.unpack_from(">I", raw, offset)
        if frame_len < 4 or frame_len - 4 > QUIC_DC_MAX_QUEUE or offset + 4 + frame_len > len(raw):
            return False
        _sid, msg_type = struct.unpack_from("<HH", raw, offset + 4 + frame_len - 4)
        if msg_type not in QUIC_DC_MSG_TYPES:
            return False
        offset += 4 + frame_len
    return True


def encode_mipc_frame(
    payload: dict[str, Any] | str | bytes,
    *,
    reserved: int = 0,
) -> bytes:
    """Encode a 12-byte Windows `"mipc"` Named Pipe frame (`GameViewerServer.exe @ 0x140b34610`)."""
    if isinstance(payload, dict):
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    elif isinstance(payload, str):
        body = payload.encode("utf-8")
    else:
        body = bytes(payload)
    total_len = 12 + len(body)
    if total_len > MIPC_MAX_FRAME_LEN:
        raise ValueError(f"mipc total_frame_len {total_len} exceeds 512 KiB cap ({MIPC_MAX_FRAME_LEN})")
    return struct.pack("<4sII", MIPC_MAGIC, total_len, reserved) + body


def decode_mipc_frame(raw: bytes) -> dict[str, Any]:
    """Decode a 12-byte Windows `"mipc"` Named Pipe frame (`GameViewerServer.exe @ 0x140b33f20`)."""
    if len(raw) < 12:
        raise ValueError(f"mipc frame shorter than 12-byte header: {len(raw)} bytes")
    magic, total_len, reserved = struct.unpack_from("<4sII", raw, 0)
    if magic != MIPC_MAGIC:
        raise ValueError(f"Invalid mipc magic: {magic!r}")
    if total_len < 12 or total_len > MIPC_MAX_FRAME_LEN:
        raise ValueError(f"Invalid mipc total_frame_len: {total_len}")
    if len(raw) < total_len:
        raise ValueError(f"Truncated mipc frame: expected {total_len} bytes, got {len(raw)}")

    payload_len = total_len - 12
    body = raw[12:total_len]
    result: dict[str, Any] = {
        "protocol": "uu_mipc",
        "total_frame_length": total_len,
        "payload_length": payload_len,
        "reserved": reserved,
    }
    try:
        txt = body.decode("utf-8")
        parsed = json.loads(txt)
        result["payload_json"] = parsed
        if isinstance(parsed, dict) and isinstance(parsed.get("cmd"), int):
            cmd_val = int(parsed["cmd"])
            result["cmd"] = cmd_val
            result["is_session_message"] = cmd_val in MIPC_SESSION_CMD_SET if 1 <= cmd_val <= 43 else False
    except (UnicodeDecodeError, json.JSONDecodeError):
        result["payload_hex"] = body.hex()
    if len(raw) > total_len:
        result["trailing_bytes"] = len(raw) - total_len
    return result


def _read_pb_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(buf) and shift < 70:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
    raise ValueError("Truncated Protobuf varint")


def _decode_generic_protobuf_fields(body: bytes) -> list[dict[str, Any]]:
    fields: list[dict[str, Any]] = []
    pos = 0
    while pos < len(body):
        tag_wire, pos = _read_pb_varint(body, pos)
        fnum = tag_wire >> 3
        wtype = tag_wire & 0x07
        if fnum <= 0:
            raise ValueError(f"Invalid Protobuf field number {fnum}")
        if wtype == 0:
            val, pos = _read_pb_varint(body, pos)
            fields.append({"field": fnum, "wire_type": "varint", "value": val})
        elif wtype == 1:
            if pos + 8 > len(body):
                raise ValueError("Truncated fixed64")
            (val,) = struct.unpack_from("<Q", body, pos)
            pos += 8
            fields.append({"field": fnum, "wire_type": "fixed64", "value": val})
        elif wtype == 2:
            slen, pos = _read_pb_varint(body, pos)
            if pos + slen > len(body):
                raise ValueError("Truncated length-delimited field")
            chunk = body[pos : pos + slen]
            pos += slen
            try:
                s_utf8 = chunk.decode("utf-8")
                if all(c.isprintable() or c in "\r\n\t" for c in s_utf8):
                    fields.append({"field": fnum, "wire_type": "bytes", "utf8": s_utf8})
                else:
                    fields.append({"field": fnum, "wire_type": "bytes", "hex": chunk.hex()})
            except UnicodeDecodeError:
                fields.append({"field": fnum, "wire_type": "bytes", "hex": chunk.hex()})
        elif wtype == 5:
            if pos + 4 > len(body):
                raise ValueError("Truncated fixed32")
            (val,) = struct.unpack_from("<I", body, pos)
            pos += 4
            fields.append({"field": fnum, "wire_type": "fixed32", "value": val})
        else:
            raise ValueError(f"Unsupported Protobuf wire_type {wtype}")
    return fields


def encode_niepush_packet(
    main_cmd: int,
    sub_cmd: int,
    body: bytes = b"",
    *,
    sequence: int = 1,
    code: int = 0,
) -> bytes:
    """Encode a 10-byte Big-Endian `NiePushSocketPacket` (`NGPush @ vm=0x65280`)."""
    if not (0 <= main_cmd <= 255 and 0 <= sub_cmd <= 255):
        raise ValueError(f"Invalid NiePush (mainCMD, subCMD)=({main_cmd}, {sub_cmd})")
    if not (0 <= sequence <= 0xFFFF) or not (0 <= code <= 0xFFFF):
        raise ValueError(f"Invalid NiePush sequence={sequence} or code={code}")
    raw_body = bytes(body)
    return struct.pack(">IBBHH", 6 + len(raw_body), main_cmd, sub_cmd, sequence, code) + raw_body


def decode_niepush_packet(raw: bytes) -> dict[str, Any]:
    """Decode a 10-byte Big-Endian `NiePushSocketPacket` (`NGPush @ vm=0x355a0 / 0x36794`)."""
    if len(raw) < 10:
        raise ValueError(f"NiePush packet shorter than 10-byte header: {len(raw)} bytes")
    pkt_len, main_cmd, sub_cmd, sequence, code = struct.unpack_from(">IBBHH", raw, 0)
    if pkt_len < 6:
        raise ValueError(f"Invalid NiePush length prefix {pkt_len} (< 6)")
    if len(raw) < 4 + pkt_len:
        raise ValueError(f"Truncated NiePush packet: expected {4 + pkt_len} bytes, got {len(raw)}")
    body_len = pkt_len - 6
    body = raw[10 : 10 + body_len]
    tag = (main_cmd * 100 + sub_cmd) * 10000 + sequence
    res: dict[str, Any] = {
        "protocol": "uu_niepush",
        "length": pkt_len,
        "main_cmd": main_cmd,
        "sub_cmd": sub_cmd,
        "command_name": NIEPUSH_COMMANDS.get((main_cmd, sub_cmd), f"unknown_{main_cmd}_{sub_cmd}"),
        "sequence": sequence,
        "code": code,
        "code_name": NIEPUSH_CODES.get(code, "unknown"),
        "tag": tag,
        "body_length": body_len,
    }
    if body:
        try:
            res["proto_sdkgate_fields"] = _decode_generic_protobuf_fields(body)
        except ValueError:
            res["body_hex"] = body.hex()
    if len(raw) > 4 + pkt_len:
        res["trailing_bytes"] = len(raw) - (4 + pkt_len)
    return res


def _looks_like_niepush_packet(raw: bytes) -> bool:
    if len(raw) < 10:
        return False
    pkt_len, main_cmd, sub_cmd, _seq, code = struct.unpack_from(">IBBHH", raw, 0)
    return (
        pkt_len >= 6
        and len(raw) == 4 + pkt_len
        and (main_cmd, sub_cmd) in NIEPUSH_COMMANDS
        and code in NIEPUSH_CODES
    )


def encode_soac_packet(
    payload: dict[str, Any],
    *,
    sdp_text: str | None = None,
    ack_id: int | None = None,
) -> bytes:
    """Encode a Socket.IO v4 `42["soac", {...}]` signaling frame with RFC 1952 `gzip_sdp` (`0x101480674`)."""
    obj = dict(payload)
    if sdp_text is not None:
        gz = gzip.compress(sdp_text.encode("utf-8"), compresslevel=6)
        obj["gzip_sdp"] = base64.b64encode(gz).decode("ascii")
    ack_prefix = str(ack_id) if ack_id is not None else ""
    body_json = json.dumps(["soac", obj], ensure_ascii=False, separators=(",", ":"))
    return f"42{ack_prefix}{body_json}".encode()


def decode_soac_packet(raw: bytes | str) -> dict[str, Any]:
    """Decode a Socket.IO v4 `42["soac", {...}]` (or raw JSON) signaling frame and decompress `gzip_sdp`."""
    txt = raw.decode("utf-8").strip() if isinstance(raw, (bytes, bytearray)) else raw.strip()
    ack_id: int | None = None
    event_name = "soac"
    payload_obj: dict[str, Any]

    m_sio = re.match(r"^42(\d*)\[(.*)\]$", txt, re.S)
    if m_sio:
        if m_sio.group(1):
            ack_id = int(m_sio.group(1))
        arr = json.loads("[" + m_sio.group(2) + "]")
        if not (isinstance(arr, list) and len(arr) >= 2 and arr[0] == "soac" and isinstance(arr[1], dict)):
            raise ValueError("Socket.IO frame is not a ['soac', {...}] event")
        event_name = str(arr[0])
        payload_obj = dict(arr[1])
    else:
        parsed = json.loads(txt)
        if isinstance(parsed, list) and len(parsed) >= 2 and parsed[0] == "soac" and isinstance(parsed[1], dict):
            payload_obj = dict(parsed[1])
        elif isinstance(parsed, dict) and ("gzip_sdp" in parsed or "ice_id" in parsed or "sdp" in parsed):
            payload_obj = dict(parsed)
        else:
            raise ValueError("JSON payload is not a valid soac signaling object")

    res: dict[str, Any] = {
        "protocol": "uu_soac",
        "event": event_name,
        "ack_id": ack_id,
        "signaling_type": payload_obj.get("type"),
        "ice_id": payload_obj.get("ice_id"),
        "payload": payload_obj,
    }
    gz_b64 = payload_obj.get("gzip_sdp")
    if isinstance(gz_b64, str) and gz_b64:
        gz_bytes = base64.b64decode(gz_b64)
        sdp_plain = gzip.decompress(gz_bytes).decode("utf-8", "replace")
        res["sdp_text"] = sdp_plain
        transport_attrs: list[str] = []
        media_lines: list[str] = []
        ice_ufrag: str | None = None
        fingerprint: str | None = None
        for ln in sdp_plain.splitlines():
            s_ln = ln.strip()
            if s_ln.startswith("m="):
                media_lines.append(s_ln[2:])
            elif s_ln.startswith("a=ice-ufrag:"):
                ice_ufrag = s_ln.split(":", 1)[1]
            elif s_ln.startswith("a=fingerprint:"):
                fingerprint = s_ln.split(":", 1)[1]
            elif s_ln.startswith(("a=x-uuremote-", "a=x-transport-")):
                transport_attrs.append(s_ln[2:])
        res["sdp_summary"] = {
            "ice_ufrag": ice_ufrag,
            "fingerprint": fingerprint,
            "media_lines": media_lines,
            "custom_transport_attrs": transport_attrs,
        }
    return res


def _looks_like_soac_packet(raw: bytes) -> bool:
    if len(raw) < 10:
        return False
    if raw.startswith(b"42") and b'"soac"' in raw[:64]:
        return True
    if raw[:1] in (b"{", b"[") and b'"gzip_sdp"' in raw:
        return True
    return False


def decode_auto(
    raw: bytes,
    *,
    fmt: str = "auto",
    message_name: str = "Message",
    proto_path: Path = DEFAULT_PROTO_PATH,
) -> dict[str, Any]:
    """Auto-detect and decode `uu_term`, `uu_mipc`, `uu_soac`, `uu_niepush`, `uu_kcp`, `uu_quic_dc`, or `gv_pb`."""
    codec = get_gvpb_codec(proto_path)
    if fmt == "term" or (fmt == "auto" and len(raw) >= 16 and raw[:4] == TERM_MAGIC and raw[4] == TERM_VERSION):
        return decode_term_frame(raw)
    if fmt == "mipc" or (fmt == "auto" and len(raw) >= 12 and raw[:4] == MIPC_MAGIC):
        return decode_mipc_frame(raw)
    if fmt == "soac" or (fmt == "auto" and _looks_like_soac_packet(raw)):
        return decode_soac_packet(raw)
    if fmt == "kcp" or (fmt == "auto" and len(raw) >= 28 and raw[:3] == KCP_MAGIC):
        return decode_kcp_packet(raw, codec=codec)
    if fmt == "niepush" or (fmt == "auto" and _looks_like_niepush_packet(raw)):
        return decode_niepush_packet(raw)
    if fmt == "quic_dc" or (fmt == "auto" and _looks_like_quic_dc_stream(raw)):
        return decode_quic_dc_stream(raw, codec=codec)
    if fmt in ("gv_pb", "auto"):
        return codec.decode(raw, message_name=message_name)
    raise ValueError(f"Unknown format: {fmt}")


def build_sample_packets(
    proto_path: Path = DEFAULT_PROTO_PATH,
    *,
    include_phase5: bool = False,
) -> list[tuple[int, int, bytes, str]]:
    """Construct representative L1-accurate wire packets `(src_port, dst_port, payload, label)`."""
    codec = get_gvpb_codec(proto_path)

    # 1. KCP 'Q' PUSH segment carrying libinput mouse JSON + 4B (sid=1, msg_type=1) trailer
    ctrl_json = b'{"type":"mouse_move","x":0.5,"y":0.25}'
    pkt_kcp_push = encode_kcp_segment(ctrl_json, cmd=0x51, version=2, ts=1250, sn=42, una=40, append_dc_trailer=(1, 1))

    # 2. KCP 'V' CM256 RS-FEC parity packet (32B header + 32B parity)
    pkt_kcp_fec = encode_kcp_rsfec_parity(
        bytes(range(32)),
        fec_group_id=7,
        start_kcp_sn=40,
        kcp_sn_bitmask=0b0011_1111,
        original_count=6,
        protected_count=2,
        fec_index=0,
    )

    # 3. KCP 'W' 37B receiver loss feedback packet
    pkt_kcp_fb = encode_kcp_loss_feedback(
        total_expected_pkts=200,
        raw_lost_pkts=6,
        post_fec_lost_pkts=1,
        fec_recovered_pkts=5,
        fec_recv_pkts=24,
        dup_or_resend_pkts=2,
        feedback_seq_or_rtt=18,
    )

    # 4. BINARY_DATA_CHANNEL 16B "TERM" v1 OPEN frame
    pkt_term_open = encode_term_frame(
        0x01,
        {"shell": "zsh", "cols": 120, "rows": 32, "option": "none"},
        session_id=0,
    )

    # 5. TEXT_DATA_CHANNEL gv_pb.Message carrying RpcRequest.terminal_rename_session_req = 29
    pkt_gvpb_rpc = codec.encode(
        {
            "seq": 108,
            "timestamp": 1733600000123,
            "rpc_request": {
                "request_header": {"request_id": 9001},
                "terminal_rename_session_req": {"session_id": 3, "name": "prod-debug"},
            },
        },
        message_name="Message",
    )

    # 6. P2P QUIC DataChannel stream chunk carrying DCEP OPEN + TERM STDIN on sid=4
    dcep_open = encode_quic_dc_frame(encode_dcep_open("BINARY_DATA_CHANNEL"), sid=4, msg_type=2)
    quic_term = encode_quic_dc_frame(encode_term_frame(0x02, "uname -a\n", session_id=1), sid=4, msg_type=1)
    pkt_quic_dc = dcep_open + quic_term

    packets: list[tuple[int, int, bytes, str]] = [
        (51000, 45001, pkt_kcp_push, "kcp_push"),
        (51000, 45001, pkt_kcp_fec, "kcp_rsfec"),
        (45001, 51000, pkt_kcp_fb, "kcp_feedback"),
        (51000, 45002, pkt_term_open, "term_open"),
        (51000, 45003, pkt_gvpb_rpc, "gvpb_rpc_request"),
        (51000, 45004, pkt_quic_dc, "quic_dc_stream"),
    ]
    if include_phase5:
        pkt_mipc = encode_mipc_frame({"cmd": 14, "room_id": "room-demo-01", "state": "connected"})
        # proto_sdkgate.PreRegisterRequest: field 1 product_id="a56_1", field 3 channel="appstore"
        nie_body = b"\x0a\x05a56_1\x1a\x08appstore"
        pkt_niepush = encode_niepush_packet(1, 1, nie_body, sequence=7, code=0)
        sample_sdp = (
            "v=0\r\n"
            "o=- 4501 2 IN IP4 127.0.0.1\r\n"
            "s=-\r\n"
            "a=ice-ufrag:uuremote\r\n"
            "a=fingerprint:sha-256 AA:BB:CC:DD\r\n"
            "a=x-uuremote-quic-version:1\r\n"
            "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
        )
        pkt_soac = encode_soac_packet({"type": "offer", "ice_id": "ice-01"}, sdp_text=sample_sdp)
        packets.extend(
            [
                (51000, 45005, pkt_mipc, "mipc_session_cmd"),
                (51000, 45006, pkt_niepush, "niepush_preregister"),
                (51000, 45007, pkt_soac, "soac_offer_gzip_sdp"),
            ]
        )
    return packets


def write_udp_pcap(out_path: Path, packets: list[tuple[int, int, bytes, str]]) -> None:
    """Write a minimal Ethernet/IPv4/UDP `.pcap` file (`LINKTYPE_ETHERNET = 1`) for Wireshark / `tshark`."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    chunks: list[bytes] = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    eth_hdr = bytes.fromhex("0200000000020200000000010800")

    for idx, (sport, dport, payload, _label) in enumerate(packets):
        udp_len = 8 + len(payload)
        ip_len = 20 + udp_len
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            ip_len,
            idx + 1,
            0x4000,
            64,
            17,  # UDP
            0,
            bytes([10, 0, 0, 1]),
            bytes([10, 0, 0, 2]),
        )
        udp_hdr = struct.pack("!HHHH", sport, dport, udp_len, 0)
        frame = eth_hdr + ip_hdr + udp_hdr + payload
        pkt_hdr = struct.pack("<IIII", 1733600000 + idx, idx * 1000, len(frame), len(frame))
        chunks.append(pkt_hdr + frame)

    out_path.write_bytes(b"".join(chunks))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline wire codec & dissector CLI for UU Remote protocols.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_dec = sub.add_parser("decode", help="Decode a hex string, binary file, or JSONL hex dump.")
    p_dec.add_argument(
        "--format",
        choices=("auto", "gv_pb", "kcp", "term", "quic_dc", "mipc", "niepush", "soac"),
        default="auto",
    )
    p_dec.add_argument("--message", default="Message", help="gv_pb message type (default: Message)")
    src = p_dec.add_mutually_exclusive_group(required=True)
    src.add_argument("--hex", help="Hex-encoded frame bytes")
    src.add_argument("--file", type=Path, help="Path to raw binary frame file")
    src.add_argument("--jsonl", type=Path, help="Path to JSONL file with {'hex': '...'} records")

    p_pcap = sub.add_parser("write-sample-pcap", help="Generate a multi-protocol test PCAP for Wireshark/tshark.")
    p_pcap.add_argument("--out", type=Path, required=True, help="Destination .pcap path")
    p_pcap.add_argument("--include-phase5", action="store_true", help="Include Phase-5 mipc/niepush/soac sample frames")

    args = parser.parse_args(argv)
    if args.cmd == "write-sample-pcap":
        pkts = build_sample_packets(include_phase5=bool(args.include_phase5))
        write_udp_pcap(args.out, pkts)
        print(json.dumps({"wrote_pcap": str(args.out), "packets": len(pkts)}, ensure_ascii=False))
        return 0

    if args.hex is not None:
        clean_hex = re.sub(r"\s+", "", args.hex)
        decoded = decode_auto(bytes.fromhex(clean_hex), fmt=args.format, message_name=args.message)
        print(json.dumps(decoded, ensure_ascii=False, indent=2))
        return 0

    if args.file is not None:
        decoded = decode_auto(args.file.read_bytes(), fmt=args.format, message_name=args.message)
        print(json.dumps(decoded, ensure_ascii=False, indent=2))
        return 0

    results: list[dict[str, Any]] = []
    for raw_line in args.jsonl.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or not line.startswith("{"):
            continue
        rec = json.loads(line)
        if "hex" not in rec or not rec["hex"]:
            continue
        fmt = rec.get("format", args.format)
        mname = rec.get("message", args.message)
        results.append(decode_auto(bytes.fromhex(rec["hex"]), fmt=fmt, message_name=mname))
    print(json.dumps(results, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
