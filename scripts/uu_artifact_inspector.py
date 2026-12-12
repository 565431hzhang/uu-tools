#!/usr/bin/env python3
"""Passive offline local-artifact, Mars xlog, HTTP signature, storage, and PCAP/PCAPNG inspector CLI.

Strictly offline / zero-network inspection toolkit for UU Remote (iOS v4.50.1 & Windows v4.50.0):
  1. `xlog`        : Parse Tencent Mars `.xlog` / `.mmap3` log blocks (`73B` header + `1B` tailer,
                     `magic_start` `0x06..0x0D`, sequence gap audit, Raw Deflate / Zstd decompression,
                     and optional caller-supplied `secp256k1` private key ECDH + 16-round TEA decryption).
  2. `verify-http` : Offline canonical string builder & signature verifier for HAR 1.2 / JSON dumps
                     covering Swift `SignPlugin` (pre-lowercase ASCII key sort), C++/Windows `x-param-sign`
                     (lowercase key sort), and RSA-2048 `RSAResponseSignatureVerifier`.
  3. `storage`     : Offline decoder for iOS Tencent `MMKV` raw files, `AES-128-CBC (Key==IV)` local
                     caches (`anonymous_device_id` / `QuickUnlock` / `AssistVerifyCode`), `CryptoKit.AES.GCM`
                     `MemberPermissionEnvelope` (`AAD`-bound), and Windows config / DPAPI blob headers.
  4. `pcap-extract`: Offline `.pcap` and `.pcapng` packet reader that extracts UDP/TCP payloads and
                     batch-decodes `PCK` KCP/RS-FEC/Feedback, `TERM` v1, `QUIC-DC`, and `gv_pb` frames
                     into JSONL via `uu_wire_codec`.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
from pathlib import Path
import struct
from typing import Any
from urllib.parse import urlsplit
import zlib

from cryptography.hazmat.primitives import hashes, padding as sym_padding, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding as asym_padding, utils as asym_utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import zstandard as zstd

import uu_wire_codec as wc

XLOG_HEADER_LEN = 73  # LogCrypt::GetHeaderLen() == 0x49 (@ 0x1013c773c)
XLOG_TAILER_LEN = 1   # LogCrypt::GetTailerLen() == 0x01 (@ 0x1013c7744)
TEA_DELTA = 0x9E3779B9
TEA_ROUNDS = 16       # LogCrypt::__TeaEncrypt mov w14, #0x10 (@ 0x1013c79d8)

XLOG_MAGIC_SPECS: dict[int, dict[str, Any]] = {
    0x06: {"name": "kMagicSyncZlibStart", "mode": "sync", "compress": "zlib_raw", "header_pubkey": True, "tea": False},
    0x07: {"name": "kMagicAsyncZlibStart", "mode": "async", "compress": "zlib_raw", "header_pubkey": True, "tea": True},
    0x08: {
        "name": "kMagicSyncNoCryptZlibStart",
        "mode": "sync",
        "compress": "zlib_raw",
        "header_pubkey": False,
        "tea": False,
    },
    0x09: {
        "name": "kMagicAsyncNoCryptZlibStart",
        "mode": "async",
        "compress": "zlib_raw",
        "header_pubkey": False,
        "tea": False,
    },
    0x0A: {"name": "kMagicSyncZstdStart", "mode": "sync", "compress": "zstd", "header_pubkey": True, "tea": False},
    0x0B: {
        "name": "kMagicSyncNoCryptZstdStart",
        "mode": "sync",
        "compress": "zstd",
        "header_pubkey": False,
        "tea": False,
    },
    0x0C: {"name": "kMagicAsyncZstdStart", "mode": "async", "compress": "zstd", "header_pubkey": True, "tea": True},
    0x0D: {
        "name": "kMagicAsyncNoCryptZstdStart",
        "mode": "async",
        "compress": "zstd",
        "header_pubkey": False,
        "tea": False,
    },
}

DPAPI_BLOB_PREFIX = bytes.fromhex("01000000d08c9ddf0115d1118c7a00c04fc297eb")
SLOG_MAGIC = b"SLOG\r\n\x1a\n"
ECS5_MAGIC = b"ECS5"


# ============================================================================
# 1. Tencent Mars .xlog / .mmap3 Codec & Offline Decryptor
# ============================================================================


def tea16_encrypt_chunk(plain: bytes, key16: bytes) -> bytes:
    """Encrypt `floor(N/8)` 8-byte blocks with 16-round TEA, leaving trailing `N & 7` bytes plaintext."""
    if len(key16) != 16:
        raise ValueError(f"TEA key must be 16 bytes, got {len(key16)}")
    k0, k1, k2, k3 = struct.unpack("<4I", key16)
    out = bytearray(len(plain))
    aligned = (len(plain) // 8) * 8
    for off in range(0, aligned, 8):
        v0, v1 = struct.unpack_from("<2I", plain, off)
        s = 0
        for _ in range(TEA_ROUNDS):
            s = (s + TEA_DELTA) & 0xFFFFFFFF
            v0 = (v0 + ((((v1 << 4) + k0) ^ (v1 + s) ^ ((v1 >> 5) + k1)) & 0xFFFFFFFF)) & 0xFFFFFFFF
            v1 = (v1 + ((((v0 << 4) + k2) ^ (v0 + s) ^ ((v0 >> 5) + k3)) & 0xFFFFFFFF)) & 0xFFFFFFFF
        struct.pack_into("<2I", out, off, v0, v1)
    if aligned < len(plain):
        out[aligned:] = plain[aligned:]
    return bytes(out)


def tea16_decrypt_chunk(cipher: bytes, key16: bytes) -> bytes:
    """Decrypt `floor(N/8)` 8-byte blocks with 16-round inverse TEA, preserving trailing `N & 7` bytes."""
    if len(key16) != 16:
        raise ValueError(f"TEA key must be 16 bytes, got {len(key16)}")
    k0, k1, k2, k3 = struct.unpack("<4I", key16)
    out = bytearray(len(cipher))
    aligned = (len(cipher) // 8) * 8
    init_sum = (TEA_DELTA * TEA_ROUNDS) & 0xFFFFFFFF
    for off in range(0, aligned, 8):
        v0, v1 = struct.unpack_from("<2I", cipher, off)
        s = init_sum
        for _ in range(TEA_ROUNDS):
            v1 = (v1 - ((((v0 << 4) + k2) ^ (v0 + s) ^ ((v0 >> 5) + k3)) & 0xFFFFFFFF)) & 0xFFFFFFFF
            v0 = (v0 - ((((v1 << 4) + k0) ^ (v1 + s) ^ ((v1 >> 5) + k1)) & 0xFFFFFFFF)) & 0xFFFFFFFF
            s = (s - TEA_DELTA) & 0xFFFFFFFF
        struct.pack_into("<2I", out, off, v0, v1)
    if aligned < len(cipher):
        out[aligned:] = cipher[aligned:]
    return bytes(out)


def derive_xlog_tea_key(priv_scalar_hex: str, client_pubkey_64: bytes) -> bytes:
    """Derive 16-byte TEA key via `secp256k1` ECDH (`uECC_shared_secret` first 16 bytes)."""
    if len(client_pubkey_64) != 64:
        raise ValueError(f"Expected 64-byte uncompressed X||Y secp256k1 pubkey, got {len(client_pubkey_64)}")
    priv_int = int(priv_scalar_hex.strip(), 16)
    priv_key = ec.derive_private_key(priv_int, ec.SECP256K1())
    pub_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), b"\x04" + client_pubkey_64)
    shared_x = priv_key.exchange(ec.ECDH(), pub_key)
    return shared_x[:16]


def encode_xlog_block(
    log_text: str | bytes,
    *,
    magic_start: int = 0x07,
    seq: int = 1,
    begin_hour: int = 12,
    end_hour: int = 12,
    server_pubkey_64_hex: str | None = None,
    ephemeral_priv_hex: str | None = None,
    tea_key_hex: str | None = None,
) -> bytes:
    """Build a synthetic L1-accurate Mars `.xlog` block for round-trip verification."""
    if magic_start not in XLOG_MAGIC_SPECS:
        raise ValueError(f"Unsupported Mars xlog magic_start: 0x{magic_start:02x}")
    spec = XLOG_MAGIC_SPECS[magic_start]
    raw_bytes = log_text.encode("utf-8") if isinstance(log_text, str) else bytes(log_text)

    if spec["compress"] == "zlib_raw":
        comp = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15, memLevel=9)
        compressed = comp.compress(raw_bytes) + comp.flush(zlib.Z_SYNC_FLUSH)
    else:
        cctx = zstd.ZstdCompressor(level=3)
        compressed = cctx.compress(raw_bytes)

    client_pub = b"\x00" * 64
    payload = compressed
    if spec["tea"]:
        if tea_key_hex is not None:
            key16 = bytes.fromhex(tea_key_hex)
        elif server_pubkey_64_hex is not None:
            svr_pub_bytes = bytes.fromhex(server_pubkey_64_hex)
            if ephemeral_priv_hex is not None:
                eph_priv = ec.derive_private_key(int(ephemeral_priv_hex, 16), ec.SECP256K1())
            else:
                eph_priv = ec.generate_private_key(ec.SECP256K1())
            pub_nums = eph_priv.public_key().public_numbers()
            client_pub = pub_nums.x.to_bytes(32, "big") + pub_nums.y.to_bytes(32, "big")
            svr_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), b"\x04" + svr_pub_bytes)
            key16 = eph_priv.exchange(ec.ECDH(), svr_pub)[:16]
        else:
            raise ValueError("Encrypted xlog magic requires server_pubkey_64_hex or tea_key_hex")
        payload = tea16_encrypt_chunk(compressed, key16)

    header = struct.pack("<BHBB I 64s", magic_start, seq, begin_hour, end_hour, len(payload), client_pub)
    return header + payload + b"\x00"


def _decompress_xlog_stream(buf: bytes, mode: str) -> tuple[str | None, str | None]:
    try:
        if mode == "zlib_raw":
            dobj = zlib.decompressobj(-15)
            out = dobj.decompress(buf)
        else:
            dctx = zstd.ZstdDecompressor()
            out = dctx.decompress(buf, max_output_size=16 * 1024 * 1024)
        return out.decode("utf-8", "replace"), None
    except Exception as exc:
        return None, str(exc)


def parse_xlog_bytes(
    raw: bytes,
    *,
    privkey_hex: str | None = None,
    tea_key_hex: str | None = None,
) -> dict[str, Any]:
    """Parse all Mars `.xlog` or `.mmap3` blocks from raw bytes."""
    offset = 0
    blocks: list[dict[str, Any]] = []
    seq_gaps: list[dict[str, int]] = []
    prev_async_seq: int | None = None
    explicit_tea = bytes.fromhex(tea_key_hex) if tea_key_hex else None

    while offset < len(raw):
        # .mmap3 buffers pad unused tail space with 0x00 bytes
        if raw[offset] == 0x00 and all(b == 0 for b in raw[offset : min(len(raw), offset + 64)]):
            if all(b == 0 for b in raw[offset:]):
                break
        if len(raw) - offset < XLOG_HEADER_LEN + XLOG_TAILER_LEN:
            blocks.append({"offset": offset, "error": f"truncated_tail ({len(raw) - offset} bytes)"})
            break

        magic, seq, b_hr, e_hr, plen, cpub = struct.unpack_from("<BHBBI64s", raw, offset)
        if magic not in XLOG_MAGIC_SPECS:
            next_hit = -1
            for scan in range(offset + 1, len(raw) - XLOG_HEADER_LEN):
                if raw[scan] in XLOG_MAGIC_SPECS:
                    cand_len = struct.unpack_from("<I", raw, scan + 5)[0]
                    if scan + XLOG_HEADER_LEN + cand_len < len(raw) and raw[scan + XLOG_HEADER_LEN + cand_len] == 0x00:
                        next_hit = scan
                        break
            blocks.append({"offset": offset, "error": f"invalid_magic_0x{magic:02x}", "resync_offset": next_hit})
            if next_hit == -1:
                break
            offset = next_hit
            continue

        total_block = XLOG_HEADER_LEN + plen + XLOG_TAILER_LEN
        if offset + total_block > len(raw):
            blocks.append({"offset": offset, "magic": f"0x{magic:02x}", "seq": seq, "error": "truncated_payload"})
            break

        spec = XLOG_MAGIC_SPECS[magic]
        payload = raw[offset + XLOG_HEADER_LEN : offset + XLOG_HEADER_LEN + plen]
        tailer = raw[offset + XLOG_HEADER_LEN + plen]

        if spec["mode"] == "async" and seq != 0:
            if prev_async_seq is not None:
                expected_seq = 1 if prev_async_seq == 0xFFFF else prev_async_seq + 1
                if seq != expected_seq:
                    seq_gaps.append({"expected_seq": expected_seq, "actual_seq": seq, "offset": offset})
            prev_async_seq = seq

        blk: dict[str, Any] = {
            "offset": offset,
            "magic": f"0x{magic:02x}",
            "magic_name": spec["name"],
            "mode": spec["mode"],
            "compress": spec["compress"],
            "tea_encrypted": spec["tea"],
            "seq": seq,
            "begin_hour": b_hr,
            "end_hour": e_hr,
            "payload_length": plen,
            "tailer_valid": tailer == 0x00,
        }
        if any(cpub):
            blk["client_pubkey_hex"] = cpub.hex()

        comp_stream: bytes | None = None
        if not spec["tea"]:
            comp_stream = payload
        elif explicit_tea is not None:
            comp_stream = tea16_decrypt_chunk(payload, explicit_tea)
            blk["decrypted_with"] = "tea_key"
        elif privkey_hex is not None and any(cpub):
            derived = derive_xlog_tea_key(privkey_hex, cpub)
            comp_stream = tea16_decrypt_chunk(payload, derived)
            blk["decrypted_with"] = "secp256k1_ecdh"

        if comp_stream is not None:
            text, err = _decompress_xlog_stream(comp_stream, spec["compress"])
            if text is not None:
                blk["decompressed_text"] = text
            else:
                blk["decompress_error"] = err

        blocks.append(blk)
        offset += total_block

    return {
        "format": "mars_xlog",
        "total_bytes": len(raw),
        "block_count": len(blocks),
        "sequence_gaps": seq_gaps,
        "blocks": blocks,
    }


# ============================================================================
# 1B. Windows .slog (SLOG\r\n\x1a\n) Hybrid RSA-3072-OAEP + AES-256-GCM Codec
#     & Kernel 136B .sig (ECDSA-P521-SHA512) Verifier
# ============================================================================


def encode_slog_file(
    records: list[str | bytes],
    *,
    version: int = 1,
    key_id: str = "streamer-log-2026-08",
    rsa_pubkey_pem: str | bytes | None = None,
    session_key_32: bytes = b"\x22" * 32,
    nonce_prefix_4: bytes = b"\xaa\xbb\xcc\xdd",
) -> bytes:
    """Build a synthetic L1-accurate Windows `.slog` (`v1`: `streamer.dll`; `v2`: `GameViewerServer.exe`) file."""
    if version not in (1, 2):
        raise ValueError(f"Unsupported SLOG version: {version}")
    if len(session_key_32) != 32 or len(nonce_prefix_4) != 4:
        raise ValueError("SLOG requires 32-byte session_key and 4-byte nonce_prefix")
    kid_bytes = key_id.encode("utf-8")
    if rsa_pubkey_pem is not None:
        pem_b = rsa_pubkey_pem.encode("utf-8") if isinstance(rsa_pubkey_pem, str) else bytes(rsa_pubkey_pem)
        pub = serialization.load_pem_public_key(pem_b)
        wrapped = pub.encrypt(  # type: ignore[union-attr]
            session_key_32,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    else:
        wrapped = b"\x00" * 384

    hdr_total = 24 + len(kid_bytes) + len(wrapped)
    file_hdr = (
        SLOG_MAGIC
        + struct.pack(">HHHHHH4s", version, 1, hdr_total, len(kid_bytes), len(wrapped), 0, nonce_prefix_4)
        + kid_bytes
        + wrapped
    )
    hdr_sha256 = hashlib.sha256(file_hdr).digest()
    aesgcm = AESGCM(session_key_32)
    chunks: list[bytes] = [file_hdr]
    stream_comp: Any = None

    for seq_no, item in enumerate(records):
        raw_rec = item.encode("utf-8") if isinstance(item, str) else bytes(item)
        if version == 1:
            comp = zlib.compress(raw_rec, level=1)
            if len(comp) < len(raw_rec):
                is_comp = 1
                plain_body = comp
            else:
                is_comp = 0
                plain_body = raw_rec
            rec_hdr = struct.pack(">QBBHII", seq_no, 0, is_comp, 0, len(plain_body), len(raw_rec))
        else:
            # SLOG v2 (GameViewerServer.exe @ 0x140266850 / 0x14026d490):
            # 16B record header (>QII: seq_no, raw_ulen, payload_len), streaming Z_SYNC_FLUSH reset every 1024 records
            if stream_comp is None or (seq_no & 0x3FF) == 0:
                stream_comp = zlib.compressobj(zlib.Z_DEFAULT_COMPRESSION, zlib.DEFLATED, zlib.MAX_WBITS)
            plain_body = stream_comp.compress(raw_rec) + stream_comp.flush(zlib.Z_SYNC_FLUSH)
            rec_hdr = struct.pack(">QII", seq_no, len(raw_rec), len(plain_body))
        nonce12 = nonce_prefix_4 + struct.pack(">Q", seq_no)
        aad = hdr_sha256 + rec_hdr
        ct_and_tag = aesgcm.encrypt(nonce12, plain_body, aad)
        chunks.append(rec_hdr + ct_and_tag)

    return b"".join(chunks)


def parse_slog_bytes(
    raw: bytes,
    *,
    rsa_privkey_pem: str | bytes | None = None,
    session_key_hex: str | None = None,
) -> dict[str, Any]:
    """Parse Windows `.slog` (`v1` 20B rec_hdr or `v2` 16B streaming rec_hdr), decrypting if key is provided."""
    if len(raw) < 24 or raw[:8] != SLOG_MAGIC:
        raise ValueError("Invalid .slog magic (expected b'SLOG\\r\\n\\x1a\\n')")
    ver, suite, hdr_len, kid_len, wrap_len, _res, nonce_prefix = struct.unpack_from(">HHHHHH4s", raw, 8)
    if ver not in (1, 2):
        raise ValueError(f"Unsupported .slog version: {ver}")
    if len(raw) < hdr_len or hdr_len != 24 + kid_len + wrap_len:
        raise ValueError(f"Invalid .slog header lengths: hdr_len={hdr_len}, kid={kid_len}, wrap={wrap_len}")

    key_id = raw[24 : 24 + kid_len].decode("utf-8", "replace")
    wrapped_key = raw[24 + kid_len : hdr_len]
    hdr_sha256 = hashlib.sha256(raw[:hdr_len]).digest()

    session_key: bytes | None = bytes.fromhex(session_key_hex) if session_key_hex else None
    if session_key is None and rsa_privkey_pem is not None:
        pem_b = rsa_privkey_pem.encode("utf-8") if isinstance(rsa_privkey_pem, str) else bytes(rsa_privkey_pem)
        priv = serialization.load_pem_private_key(pem_b, password=None)
        session_key = priv.decrypt(  # type: ignore[union-attr]
            wrapped_key,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    aesgcm = AESGCM(session_key) if session_key is not None else None
    pos = hdr_len
    rec_hdr_size = 20 if ver == 1 else 16
    records: list[dict[str, Any]] = []
    stream_decomp: Any = None

    while pos + rec_hdr_size <= len(raw):
        rec_hdr = raw[pos : pos + rec_hdr_size]
        if ver == 1:
            seq_no, _r0, is_comp, _r1, plen, raw_ulen = struct.unpack_from(">QBBHII", rec_hdr, 0)
        else:
            seq_no, raw_ulen, plen = struct.unpack_from(">QII", rec_hdr, 0)
            is_comp = 1
        if pos + rec_hdr_size + plen + 16 > len(raw):
            records.append({"offset": pos, "seq_no": seq_no, "error": "truncated_record"})
            break
        ct_and_tag = raw[pos + rec_hdr_size : pos + rec_hdr_size + plen + 16]
        rec_info: dict[str, Any] = {
            "offset": pos,
            "seq_no": seq_no,
            "is_compressed": bool(is_comp),
            "payload_length": plen,
            "raw_uncompressed_length": raw_ulen,
        }
        if aesgcm is not None:
            nonce12 = nonce_prefix + struct.pack(">Q", seq_no)
            pt = aesgcm.decrypt(nonce12, ct_and_tag, hdr_sha256 + rec_hdr)
            if ver == 1:
                if is_comp:
                    pt = zlib.decompress(pt)
            else:
                if stream_decomp is None or (seq_no & 0x3FF) == 0:
                    stream_decomp = zlib.decompressobj(zlib.MAX_WBITS)
                pt = stream_decomp.decompress(pt)
            rec_info["plaintext"] = pt.decode("utf-8", "replace")
        records.append(rec_info)
        pos += rec_hdr_size + plen + 16

    return {
        "format": "windows_slog",
        "version": ver,
        "cipher_suite": suite,
        "header_length": hdr_len,
        "key_id": key_id,
        "wrapped_key_length": wrap_len,
        "nonce_prefix_hex": nonce_prefix.hex(),
        "header_sha256": hdr_sha256.hex(),
        "decrypted": aesgcm is not None,
        "record_count": len(records),
        "records": records,
    }


def verify_windows_kernel_sig(exe_bytes: bytes, sig_bytes: bytes, ecs5_blob: bytes) -> dict[str, Any]:
    """Verify 136-byte `.sig` (`u32_le 132 + 66B r + 66B s`) with 140-byte `ECS5` P-521 kernel pubkey."""
    if len(sig_bytes) < 4:
        return {"valid": False, "reason": "sig_too_short"}
    (sig_len,) = struct.unpack_from("<I", sig_bytes, 0)
    if sig_len != len(sig_bytes) - 4 or sig_len != 132:
        return {"valid": False, "reason": f"invalid_sig_len_{sig_len}"}
    if len(ecs5_blob) != 140 or ecs5_blob[:4] != ECS5_MAGIC:
        return {"valid": False, "reason": "invalid_ecs5_pubkey_blob"}
    (_magic, cb_key) = struct.unpack_from("<4sI", ecs5_blob, 0)
    if cb_key != 66:
        return {"valid": False, "reason": f"unexpected_cb_key_{cb_key}"}

    x = int.from_bytes(ecs5_blob[8:74], "big")
    y = int.from_bytes(ecs5_blob[74:140], "big")
    r = int.from_bytes(sig_bytes[4:70], "big")
    s = int.from_bytes(sig_bytes[70:136], "big")
    pub = ec.EllipticCurvePublicNumbers(x, y, ec.SECP521R1()).public_key()
    der_sig = asym_utils.encode_dss_signature(r, s)
    digest512 = hashlib.sha512(exe_bytes).hexdigest()
    try:
        pub.verify(der_sig, exe_bytes, ec.ECDSA(hashes.SHA512()))
        return {"valid": True, "algorithm": "ECDSA-P521-SHA512", "sha512": digest512}
    except Exception:
        return {"valid": False, "reason": "ecdsa_p521_verify_failed", "sha512": digest512}


# ============================================================================
# 2. HTTP Canonical Request Signing & RSA-2048 Response Signature Verifier
# ============================================================================


def build_canonical_request_string(
    method: str,
    url_or_path: str,
    headers: dict[str, str],
    body: str | bytes = "",
    *,
    variant: str = "swift_signplugin",
) -> tuple[str, list[str]]:
    """Reconstruct canonical string for Swift `SignPlugin` (`0x1003f6a1c`) or C++/Windows `x-param-sign`."""
    parsed = urlsplit(url_or_path)
    path = parsed.path or "/"
    query_part = f"?{parsed.query}" if parsed.query else ""
    body_str = body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) else str(body)

    if variant == "swift_signplugin":
        # Exact Swift SignPlugin.prepare rule: case-sensitive hasPrefix("X-Param-"), exclude X-Param-SIGN,
        # sort by raw pre-lowercase ASCII key, then format lower(k)=v!
        selected = [k for k in headers if k.startswith("X-Param-") and k != "X-Param-SIGN"]
        ordered_keys = sorted(selected)
    elif variant == "cpp_lowercase":
        selected = [k for k in headers if k.lower().startswith("x-param-") and k.lower() != "x-param-sign"]
        ordered_keys = sorted(selected, key=lambda item: item.lower())
    else:
        raise ValueError(f"Unknown signing variant: {variant}")

    joined_headers = "&".join(f"{k.lower()}={headers[k]}" for k in ordered_keys)
    canonical = f"{method.upper()}{path}{query_part}{joined_headers}{body_str}"
    return canonical, ordered_keys


def compute_request_hmac_sha256(canonical: str, hmac_key: str | bytes) -> str:
    key_bytes = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else bytes(hmac_key)
    return hmac.new(key_bytes, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_rsa2048_response_signature(
    *,
    pubkey_pem: str | bytes,
    signature_b64: str,
    raw_body: bytes,
    timestamp: str = "",
    nonce: str = "",
    expected_nonce: str | None = None,
) -> dict[str, Any]:
    """Verify `RSAResponseSignatureVerifier` (`0x100038e80`) PKCS#1 v1.5 SHA-256 signature & nonce binding."""
    if expected_nonce is not None and nonce != expected_nonce:
        return {"valid": False, "reason": "nonce_mismatch", "expected_nonce": expected_nonce, "actual_nonce": nonce}
    pem_bytes = pubkey_pem.encode("utf-8") if isinstance(pubkey_pem, str) else bytes(pubkey_pem)
    pub = serialization.load_pem_public_key(pem_bytes)
    sig = base64.b64decode(signature_b64)

    candidates: list[tuple[str, bytes]] = []
    if timestamp or nonce:
        candidates.append(("timestamp_nl_nonce_nl_body", f"{timestamp}\n{nonce}\n".encode() + raw_body))
    if nonce:
        candidates.append(("nonce_nl_body", f"{nonce}\n".encode() + raw_body))
    candidates.append(("raw_body", raw_body))

    for scheme_name, msg in candidates:
        try:
            pub.verify(sig, msg, asym_padding.PKCS1v15(), hashes.SHA256())  # type: ignore[union-attr]
            return {"valid": True, "matched_scheme": scheme_name, "nonce_checked": expected_nonce is not None}
        except Exception:
            continue
    return {"valid": False, "reason": "rsa_signature_invalid"}


def inspect_http_dump(
    doc: dict[str, Any],
    *,
    hmac_key: str | None = None,
    rsa_pubkey_pem: str | None = None,
) -> dict[str, Any]:
    """Audit either a single JSON HTTP exchange or a W3C HAR 1.2 archive."""
    raw_entries = doc["log"]["entries"] if "log" in doc and "entries" in doc["log"] else [doc]
    results: list[dict[str, Any]] = []

    for idx, entry in enumerate(raw_entries):
        req = entry.get("request", entry)
        method = req.get("method", "GET")
        url = req.get("url", req.get("path", "/"))
        hdr_src = req.get("headers", {})
        if isinstance(hdr_src, list):
            headers = {h["name"]: h["value"] for h in hdr_src if "name" in h and "value" in h}
        else:
            headers = dict(hdr_src)

        body = ""
        if "postData" in req and isinstance(req["postData"], dict):
            body = req["postData"].get("text", "")
        elif "body" in req:
            body = req.get("body", "")

        swift_can, swift_order = build_canonical_request_string(
            method, url, headers, body, variant="swift_signplugin"
        )
        cpp_can, cpp_order = build_canonical_request_string(method, url, headers, body, variant="cpp_lowercase")
        obs_sign = headers.get("X-Param-SIGN") or headers.get("x-param-sign")

        item: dict[str, Any] = {
            "index": idx,
            "method": method,
            "url": url,
            "observed_request_sign": obs_sign,
            "swift_signplugin_header_order": swift_order,
            "cpp_lowercase_header_order": cpp_order,
            "sort_order_differs": [k.lower() for k in swift_order] != [k.lower() for k in cpp_order],
            "swift_canonical": swift_can,
            "cpp_canonical": cpp_can,
        }
        if hmac_key is not None:
            s_mac = compute_request_hmac_sha256(swift_can, hmac_key)
            c_mac = compute_request_hmac_sha256(cpp_can, hmac_key)
            item["computed_swift_hmac"] = s_mac
            item["computed_cpp_hmac"] = c_mac
            if obs_sign:
                low_obs = obs_sign.lower()
                item["request_hmac_valid"] = low_obs in (s_mac, c_mac)
                item["matched_variant"] = (
                    "swift_signplugin" if low_obs == s_mac else ("cpp_lowercase" if low_obs == c_mac else None)
                )

        rsp = entry.get("response")
        if isinstance(rsp, dict) and rsa_pubkey_pem is not None:
            rh_src = rsp.get("headers", {})
            rheaders = (
                {h["name"]: h["value"] for h in rh_src if "name" in h and "value" in h}
                if isinstance(rh_src, list)
                else dict(rh_src)
            )
            rheaders_ci = {k.lower(): v for k, v in rheaders.items()}
            rsign = rheaders_ci.get("x-response-sign")
            if rsign:
                rbody_txt = (
                    rsp.get("content", {}).get("text", "")
                    if isinstance(rsp.get("content"), dict)
                    else rsp.get("body", "")
                )
                rbody_bytes = rbody_txt.encode("utf-8") if isinstance(rbody_txt, str) else bytes(rbody_txt)
                req_nonce = headers.get("X-Param-Nonce") or headers.get("x-param-nonce")
                item["response_rsa_verification"] = verify_rsa2048_response_signature(
                    pubkey_pem=rsa_pubkey_pem,
                    signature_b64=rsign,
                    raw_body=rbody_bytes,
                    timestamp=rheaders_ci.get("x-response-timestamp", ""),
                    nonce=rheaders_ci.get("x-response-nonce", req_nonce or ""),
                    expected_nonce=req_nonce,
                )
        results.append(item)

    return {"entry_count": len(results), "entries": results}


# ============================================================================
# 3. Local Storage Decoders: MMKV, AES-128-CBC (Key==IV), AES-GCM, DPAPI
# ============================================================================


def _read_pb_varint(buf: bytes, pos: int, limit: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < limit and shift < 64:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
    raise ValueError("Truncated MMKV varint")


def encode_mmkv_raw(entries: dict[str, bytes | str]) -> bytes:
    """Encode a raw Tencent `MMKV` file (`[uint32_le actual_size] + varint key/value stream`)."""
    stream = bytearray()

    def _put_varint(val: int) -> None:
        while val >= 0x80:
            stream.append((val & 0x7F) | 0x80)
            val >>= 7
        stream.append(val)

    for k, v in entries.items():
        kb = k.encode("utf-8")
        _put_varint(len(kb))
        stream.extend(kb)
        if isinstance(v, str):
            vb_inner = v.encode("utf-8")
            inner = bytearray()
            ln = len(vb_inner)
            while ln >= 0x80:
                inner.append((ln & 0x7F) | 0x80)
                ln >>= 7
            inner.append(ln)
            inner.extend(vb_inner)
            vb = bytes(inner)
        else:
            vb = bytes(v)
        _put_varint(len(vb))
        stream.extend(vb)
    return struct.pack("<I", len(stream)) + bytes(stream)


def parse_mmkv_bytes(raw: bytes) -> dict[str, Any]:
    """Parse an unencrypted Tencent `MMKV` data file (`notes/07` 4 plaintext MMKV namespaces)."""
    if len(raw) < 4:
        raise ValueError(f"MMKV file shorter than 4-byte size header: {len(raw)}")
    (actual_size,) = struct.unpack_from("<I", raw, 0)
    limit = min(len(raw), 4 + actual_size)
    pos = 4
    kv: dict[str, dict[str, Any]] = {}
    record_events = 0

    while pos < limit:
        klen, pos = _read_pb_varint(raw, pos, limit)
        if pos + klen > limit:
            break
        key = raw[pos : pos + klen].decode("utf-8", "replace")
        pos += klen
        vlen, pos = _read_pb_varint(raw, pos, limit)
        if pos + vlen > limit:
            break
        val_raw = raw[pos : pos + vlen]
        pos += vlen
        record_events += 1

        if vlen == 0:
            kv.pop(key, None)
            continue

        entry_val: dict[str, Any] = {"raw_len": vlen, "hex": val_raw.hex()}
        try:
            inner_len, inner_pos = _read_pb_varint(val_raw, 0, len(val_raw))
            if inner_pos + inner_len == len(val_raw):
                entry_val["utf8"] = val_raw[inner_pos:].decode("utf-8")
        except Exception:
            try:
                entry_val["utf8_direct"] = val_raw.decode("utf-8")
            except UnicodeDecodeError:
                pass
        kv[key] = entry_val

    return {
        "format": "tencent_mmkv",
        "file_size": len(raw),
        "declared_actual_size": actual_size,
        "total_write_records": record_events,
        "live_key_count": len(kv),
        "entries": kv,
    }


def derive_ios_cbc_key16(seed: str) -> bytes:
    """Derive 16-byte `nrd_ios_client.AES` key/IV (`Key == IV`) by zero-padding or slicing UTF-8 seed to 16 B."""
    sb = seed.encode("utf-8")
    return (sb + b"0" * 16)[:16] if len(sb) < 16 else sb[:16]


def encrypt_ios_aes_cbc_keyiv(plaintext: str | bytes, key16: bytes) -> str:
    if len(key16) != 16:
        raise ValueError("AES-128-CBC Key==IV requires a 16-byte key")
    raw = plaintext.encode("utf-8") if isinstance(plaintext, str) else bytes(plaintext)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(raw) + padder.finalize()
    enc = Cipher(algorithms.AES(key16), modes.CBC(key16)).encryptor()
    ct = enc.update(padded) + enc.finalize()
    return base64.b64encode(ct).decode("ascii")


def decrypt_ios_aes_cbc_keyiv(ciphertext_b64_or_hex: str, key16: bytes) -> bytes:
    if len(key16) != 16:
        raise ValueError("AES-128-CBC Key==IV requires a 16-byte key")
    s = ciphertext_b64_or_hex.strip()
    is_hex = all(c in "0123456789abcdefABCDEF" for c in s) and len(s) % 32 == 0
    try:
        ct = bytes.fromhex(s) if is_hex else base64.b64decode(s)
    except Exception:
        ct = base64.b64decode(s)
    dec = Cipher(algorithms.AES(key16), modes.CBC(key16)).decryptor()
    padded = dec.update(ct) + dec.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def seal_member_permission_gcm(plaintext: bytes, key_bytes: bytes, user_id: str, nonce12: bytes | None = None) -> bytes:
    """Seal `MemberPermissionEnvelopeCodec` (`CryptoKit.AES.GCM` combined `nonce12 || ct || tag16`)."""
    aad = f"nrd_member_permission_cache|{user_id}".encode()
    iv = nonce12 if nonce12 is not None else b"\x11" * 12
    return iv + AESGCM(key_bytes).encrypt(iv, plaintext, aad)


def open_member_permission_gcm(combined: bytes, key_bytes: bytes, user_id: str) -> bytes:
    """Open `MemberPermissionEnvelopeCodec` (`0x100032524`, `AAD = 'nrd_member_permission_cache|' + userID`)."""
    if len(combined) < 28:
        raise ValueError(f"AES.GCM combined envelope shorter than 28 bytes: {len(combined)}")
    aad = f"nrd_member_permission_cache|{user_id}".encode()
    return AESGCM(key_bytes).decrypt(combined[:12], combined[12:], aad)


def inspect_dpapi_blob(raw: bytes) -> dict[str, Any] | None:
    """Parse Windows `CryptProtectData` DPAPI binary blob header offline (zero OS credential use)."""
    idx = raw.find(DPAPI_BLOB_PREFIX)
    if idx == -1 or len(raw) - idx < 44:
        return None
    buf = raw[idx:]
    (ver,) = struct.unpack_from("<I", buf, 0)
    prov_guid = buf[4:20].hex()
    mk_ver, d1, d2, d3 = struct.unpack_from("<IIHH", buf, 20)
    d4 = buf[32:40].hex()
    mk_guid = f"{d1:08x}-{d2:04x}-{d3:04x}-{d4[:4]}-{d4[4:]}"
    flags, desc_len = struct.unpack_from("<II", buf, 40)
    desc = ""
    pos = 48
    if pos + desc_len <= len(buf):
        desc = buf[pos : pos + desc_len].decode("utf-16-le", "replace").rstrip("\x00")
        pos += desc_len
    alg_cipher = struct.unpack_from("<I", buf, pos)[0] if pos + 4 <= len(buf) else None
    return {
        "dpapi_detected": True,
        "offset": idx,
        "version": ver,
        "provider_guid": prov_guid,
        "masterkey_version": mk_ver,
        "masterkey_guid": mk_guid,
        "flags": f"0x{flags:08x}",
        "description": desc,
        "cipher_alg_id": f"0x{alg_cipher:08x}" if alg_cipher is not None else None,
    }


# ============================================================================
# 4. Offline PCAP & PCAPNG Batch Payload Extractor
# ============================================================================


def _extract_l4_payload(frame: bytes, linktype: int) -> tuple[str, int, int, bytes] | None:
    pos = 0
    ip_ver = 0
    if linktype == 1:  # Ethernet
        if len(frame) < 14:
            return None
        (eth_type,) = struct.unpack_from("!H", frame, 12)
        pos = 14
        if eth_type == 0x8100 and len(frame) >= 18:
            (eth_type,) = struct.unpack_from("!H", frame, 16)
            pos = 18
        if eth_type not in (0x0800, 0x86DD):
            return None
    elif linktype == 0:  # BSD Loopback / Null
        if len(frame) < 4:
            return None
        pos = 4
    elif linktype == 113:  # Linux SLL
        if len(frame) < 16:
            return None
        pos = 16
    elif linktype == 101:  # Raw IP
        pos = 0
    else:
        return None

    if pos >= len(frame):
        return None
    ip_ver = frame[pos] >> 4
    if ip_ver == 4:
        if len(frame) < pos + 20:
            return None
        ihl = (frame[pos] & 0x0F) * 4
        total_len = struct.unpack_from("!H", frame, pos + 2)[0]
        proto = frame[pos + 9]
        ip_end = min(len(frame), pos + total_len) if total_len >= ihl else len(frame)
        l4_off = pos + ihl
    elif ip_ver == 6:
        if len(frame) < pos + 40:
            return None
        plen = struct.unpack_from("!H", frame, pos + 4)[0]
        proto = frame[pos + 6]
        l4_off = pos + 40
        ip_end = min(len(frame), l4_off + plen)
    else:
        return None

    if proto == 17 and l4_off + 8 <= ip_end:  # UDP
        sport, dport, ulen, _csum = struct.unpack_from("!HHHH", frame, l4_off)
        end = min(ip_end, l4_off + ulen) if ulen >= 8 else ip_end
        return "UDP", sport, dport, frame[l4_off + 8 : end]
    if proto == 6 and l4_off + 20 <= ip_end:  # TCP
        sport, dport = struct.unpack_from("!HH", frame, l4_off)
        doff = (frame[l4_off + 12] >> 4) * 4
        if l4_off + doff <= ip_end:
            return "TCP", sport, dport, frame[l4_off + doff : ip_end]
    return None


def _iter_pcap_or_pcapng_packets(raw: bytes) -> list[tuple[int, int, bytes]]:
    """Return list of `(packet_index, linktype, frame_bytes)` from `.pcap` or `.pcapng`."""
    if len(raw) < 24:
        raise ValueError("Capture file smaller than 24 bytes")
    (magic_le,) = struct.unpack_from("<I", raw, 0)

    # PCAPNG Section Header Block (0x0A0D0D0A)
    if magic_le == 0x0A0D0D0A:
        pos = 0
        endian = "<"
        if_linktypes: list[int] = []
        packets: list[tuple[int, int, bytes]] = []
        pkt_idx = 0
        while pos + 12 <= len(raw):
            btype = struct.unpack_from(f"{endian}I", raw, pos)[0]
            if btype == 0x0A0D0D0A:
                if pos + 16 > len(raw):
                    break
                bom = struct.unpack_from("<I", raw, pos + 8)[0]
                endian = "<" if bom == 0x1A2B3C4D else ">"
                if_linktypes = []
            blen = struct.unpack_from(f"{endian}I", raw, pos + 4)[0]
            if blen < 12 or pos + blen > len(raw):
                break
            body = raw[pos + 8 : pos + blen - 4]
            if btype == 0x00000001 and len(body) >= 8:  # IDB
                lt = struct.unpack_from(f"{endian}H", body, 0)[0]
                if_linktypes.append(lt)
            elif btype == 0x00000006 and len(body) >= 20:  # EPB
                if_id, _tsh, _tsl, cap_len, _orig_len = struct.unpack_from(f"{endian}IIIII", body, 0)
                if 20 + cap_len <= len(body):
                    pkt_idx += 1
                    lt = if_linktypes[if_id] if if_id < len(if_linktypes) else 1
                    packets.append((pkt_idx, lt, body[20 : 20 + cap_len]))
            elif btype == 0x00000003 and len(body) >= 4:  # SPB
                pkt_idx += 1
                lt = if_linktypes[0] if if_linktypes else 1
                packets.append((pkt_idx, lt, body[4:]))
            pos += blen
        return packets

    # Classic libpcap
    if magic_le in (0xA1B2C3D4, 0xA1B23C4D):
        endian = "<"
    elif magic_le in (0xD4C3B2A1, 0x4D3CB2A1):
        endian = ">"
    else:
        raise ValueError(f"Unrecognized PCAP/PCAPNG magic: 0x{magic_le:08x}")

    linktype = struct.unpack_from(f"{endian}I", raw, 20)[0]
    pos = 24
    packets = []
    pkt_idx = 0
    while pos + 16 <= len(raw):
        _ts_sec, _ts_sub, incl_len, _orig_len = struct.unpack_from(f"{endian}IIII", raw, pos)
        pos += 16
        if pos + incl_len > len(raw):
            break
        pkt_idx += 1
        packets.append((pkt_idx, linktype, raw[pos : pos + incl_len]))
        pos += incl_len
    return packets


def extract_uu_frames_from_capture(
    raw: bytes,
    *,
    proto_path: Path = wc.DEFAULT_PROTO_PATH,
) -> list[dict[str, Any]]:
    """Scan `.pcap` / `.pcapng` bytes and decode all recognized UU Remote wire frames into JSONL records."""
    codec = wc.get_gvpb_codec(proto_path)
    records: list[dict[str, Any]] = []

    for pkt_idx, linktype, frame in _iter_pcap_or_pcapng_packets(raw):
        l4 = _extract_l4_payload(frame, linktype)
        if l4 is None:
            continue
        l4_proto, sport, dport, payload = l4
        if not payload:
            continue

        decoded: dict[str, Any] | None = None
        try:
            if len(payload) >= 16 and payload[:4] == wc.TERM_MAGIC and payload[4] == wc.TERM_VERSION:
                decoded = wc.decode_term_frame(payload)
            elif len(payload) >= 12 and payload[:4] == wc.MIPC_MAGIC:
                decoded = wc.decode_mipc_frame(payload)
            elif wc._looks_like_soac_packet(payload):
                decoded = wc.decode_soac_packet(payload)
            elif len(payload) >= 28 and payload[:3] == wc.KCP_MAGIC:
                decoded = wc.decode_kcp_packet(payload, codec=codec)
            elif wc._looks_like_niepush_packet(payload):
                decoded = wc.decode_niepush_packet(payload)
            elif wc._looks_like_quic_dc_stream(payload):
                decoded = wc.decode_quic_dc_stream(payload, codec=codec)
            else:
                cand = codec.decode(payload, "Message")
                if cand["fields"] and not cand.get("has_unknown_fields"):
                    decoded = cand
        except Exception:
            decoded = None

        if decoded is not None:
            records.append(
                {
                    "packet_index": pkt_idx,
                    "transport": l4_proto,
                    "src_port": sport,
                    "dst_port": dport,
                    "hex": payload.hex(),
                    "decoded": decoded,
                }
            )
    return records


def write_sample_pcapng(out_path: Path, packets: list[tuple[int, int, bytes, str]]) -> None:
    """Write a minimal PCAPNG (`SHB + IDB + EPB*`) capture file for offline `pcap-extract` testing."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    blocks: list[bytes] = []

    # SHB (28 bytes)
    blocks.append(struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28))
    # IDB (20 bytes, LINKTYPE_ETHERNET = 1)
    blocks.append(struct.pack("<IIHHII", 0x00000001, 20, 1, 0, 65535, 20))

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
            17,
            0,
            bytes([10, 0, 0, 1]),
            bytes([10, 0, 0, 2]),
        )
        udp_hdr = struct.pack("!HHHH", sport, dport, udp_len, 0)
        frame = eth_hdr + ip_hdr + udp_hdr + payload
        pad_len = (4 - (len(frame) % 4)) % 4
        epb_len = 32 + len(frame) + pad_len
        epb = (
            struct.pack("<IIIIIII", 0x00000006, epb_len, 0, 0, idx * 1000, len(frame), len(frame))
            + frame
            + (b"\x00" * pad_len)
            + struct.pack("<I", epb_len)
        )
        blocks.append(epb)

    out_path.write_bytes(b"".join(blocks))


# ============================================================================
# CLI Entrypoint
# ============================================================================


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline UU Remote local-artifact, log, HAR, and PCAPNG inspector.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_xlog = sub.add_parser("xlog", help="Parse and optionally decrypt Mars .xlog / .mmap3 binary logs.")
    p_xlog.add_argument("--file", type=Path, required=True, help="Path to .xlog or .mmap3 file")
    p_xlog.add_argument("--privkey-hex", help="Optional 64-hex-char secp256k1 private scalar for ECDH decryption")
    p_xlog.add_argument("--tea-key-hex", help="Optional 32-hex-char 16-byte TEA session key")

    p_slog = sub.add_parser("slog", help="Parse and optionally decrypt Windows .slog (SLOG) encrypted logs.")
    p_slog.add_argument("--file", type=Path, required=True, help="Path to .slog file")
    p_slog.add_argument("--rsa-privkey-file", type=Path, help="Optional RSA-3072 PEM private key file")
    p_slog.add_argument("--session-key-hex", help="Optional 64-hex-char 32-byte AES-256-GCM session key")

    p_ksig = sub.add_parser("verify-sig", help="Verify Windows 136B .sig kernel allowlist ECDSA-P521-SHA512 envelope.")
    p_ksig.add_argument("--exe", type=Path, required=True, help="Target PE executable")
    p_ksig.add_argument("--sig", type=Path, required=True, help="Detached 136-byte .sig file")
    p_ksig.add_argument("--driver", type=Path, required=True, help="Kernel driver (uuycinput.sys / nevaudio.sys)")

    p_http = sub.add_parser(
        "verify-http",
        help="Audit canonical request HMAC & RSA-2048 response signatures on HAR/JSON.",
    )
    p_http.add_argument("--file", type=Path, required=True, help="Path to HAR 1.2 or JSON request/response dump")
    p_http.add_argument("--hmac-key", help="Optional symmetric HMAC-SHA256 key string")
    p_http.add_argument("--rsa-pubkey-file", type=Path, help="Optional PEM public key file for X-Response-Sign")

    p_store = sub.add_parser("storage", help="Inspect offline MMKV, iOS AES caches, or Windows config/DPAPI blobs.")
    p_store.add_argument("--kind", choices=("mmkv", "aes-cbc-keyiv", "member-gcm", "win-config"), required=True)
    p_store.add_argument("--file", type=Path, help="Input binary/config file")
    p_store.add_argument("--ciphertext", help="Base64 or hex ciphertext for aes-cbc-keyiv / member-gcm")
    p_store.add_argument("--seed", help="UID / deviceID / connectId seed for aes-cbc-keyiv")
    p_store.add_argument("--key-hex", help="Explicit hex key (16B for CBC, 32B for GCM)")
    p_store.add_argument("--user-id", help="User ID for MemberPermissionEnvelope AAD")

    p_pcap = sub.add_parser("pcap-extract", help="Batch-extract and decode UU wire frames from .pcap or .pcapng.")
    p_pcap.add_argument("--file", type=Path, required=True, help="Input .pcap or .pcapng path")
    p_pcap.add_argument("--out-jsonl", type=Path, help="Optional output JSONL path (prints to stdout if omitted)")

    args = parser.parse_args(argv)

    if args.cmd == "xlog":
        res = parse_xlog_bytes(
            args.file.read_bytes(),
            privkey_hex=args.privkey_hex,
            tea_key_hex=args.tea_key_hex,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "slog":
        priv_pem = args.rsa_privkey_file.read_text(encoding="utf-8") if args.rsa_privkey_file else None
        res = parse_slog_bytes(
            args.file.read_bytes(),
            rsa_privkey_pem=priv_pem,
            session_key_hex=args.session_key_hex,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "verify-sig":
        drv_bytes = args.driver.read_bytes()
        idx = drv_bytes.find(b"ECS5\x42\x00\x00\x00")
        if idx == -1 or idx + 140 > len(drv_bytes):
            raise ValueError(f"Could not find 140B ECS5 BCRYPT_ECCKEY_BLOB in {args.driver}")
        res = verify_windows_kernel_sig(args.exe.read_bytes(), args.sig.read_bytes(), drv_bytes[idx : idx + 140])
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("valid") else 2

    if args.cmd == "verify-http":
        doc = json.loads(args.file.read_text(encoding="utf-8"))
        pem = args.rsa_pubkey_file.read_text(encoding="utf-8") if args.rsa_pubkey_file else None
        res = inspect_http_dump(doc, hmac_key=args.hmac_key, rsa_pubkey_pem=pem)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "storage":
        if args.kind == "mmkv":
            if args.file is None:
                raise ValueError("--file is required for --kind mmkv")
            print(json.dumps(parse_mmkv_bytes(args.file.read_bytes()), ensure_ascii=False, indent=2))
            return 0
        if args.kind == "aes-cbc-keyiv":
            if not args.ciphertext:
                raise ValueError("--ciphertext is required for --kind aes-cbc-keyiv")
            key16 = bytes.fromhex(args.key_hex) if args.key_hex else derive_ios_cbc_key16(args.seed or "")
            pt = decrypt_ios_aes_cbc_keyiv(args.ciphertext, key16)
            print(json.dumps({"key_hex": key16.hex(), "plaintext": pt.decode("utf-8", "replace")}, ensure_ascii=False))
            return 0
        if args.kind == "member-gcm":
            if not args.key_hex or not args.user_id:
                raise ValueError("--key-hex and --user-id are required for --kind member-gcm")
            raw_env = args.file.read_bytes() if args.file else base64.b64decode(args.ciphertext or "")
            pt = open_member_permission_gcm(raw_env, bytes.fromhex(args.key_hex), args.user_id)
            print(json.dumps({"user_id": args.user_id, "plaintext": pt.decode("utf-8", "replace")}, ensure_ascii=False))
            return 0
        if args.kind == "win-config":
            if args.file is None:
                raise ValueError("--file is required for --kind win-config")
            raw_cfg = args.file.read_bytes()
            dpapi = inspect_dpapi_blob(raw_cfg)
            out: dict[str, Any] = {"file_size": len(raw_cfg), "dpapi": dpapi}
            if dpapi is None:
                try:
                    out["json"] = json.loads(raw_cfg.decode("utf-8"))
                except Exception:
                    out["text_preview"] = raw_cfg[:512].decode("utf-8", "replace")
            print(json.dumps(out, ensure_ascii=False, indent=2))
            return 0

    if args.cmd == "pcap-extract":
        recs = extract_uu_frames_from_capture(args.file.read_bytes())
        lines = "\n".join(json.dumps(r, ensure_ascii=False) for r in recs)
        if args.out_jsonl is not None:
            args.out_jsonl.parent.mkdir(parents=True, exist_ok=True)
            args.out_jsonl.write_text(lines + ("\n" if lines else ""), encoding="utf-8", newline="\n")
            print(json.dumps({"wrote_jsonl": str(args.out_jsonl), "records": len(recs)}, ensure_ascii=False))
        else:
            if lines:
                print(lines)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
