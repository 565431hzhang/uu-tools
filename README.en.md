# UU Tools — Cross-Platform UU Remote Protocol Dissector, Log Inspector & Client Research Toolkit

[![License: MIT](https://img.shields.io/badge/License-MIT-2563eb)](LICENSE) [![LINUX DO](https://img.shields.io/badge/Community-LINUX%20DO-18181b)](https://linux.do/)

[中文文档](README.md) · [Security Policy](SECURITY.md) · [MIT License](LICENSE) · [LINUX DO Community](https://linux.do/)

**In plain English:** **UU Tools** opens up the "black box" of **UU Remote** (NetEase GameViewer remote desktop, reference baselines: iOS `v4.50.1` Build `213` and Windows `v4.50.0.6652`):

1. **Packet Translator (Wireshark & CLI)**: Decodes UU Remote's 7 proprietary protocols and 249 internal message types so packet captures show readable commands (video/FPS settings, input events, file transfers, remote terminal) instead of raw hex bytes.
2. **Encrypted Log Reader**: Offline Python tool to unpack local encrypted/compressed troubleshooting logs on your own devices (iOS `.xlog` and Windows `.slog`) and verify driver/API signatures.
3. **Client vs. Cloud Boundary Map**: Documents what is checked locally on the app, on the controlled PC, or in the cloud—explaining real-world quirks like why iOS lacks `4:4:4` true color (no `4:4:4` Metal shader exists in the iOS build), why split-tunnel VPNs on iOS cellular trigger error `900006` (missing `IP_BOUND_IF`), and why modifying Windows `.exe` files on disk breaks local pipe signature checks (requiring in-memory Frida hooks for lab testing).
4. **Auto-Alignment Across App Updates**: Matches instruction patterns rather than hardcoded addresses so minor official updates can be re-aligned automatically.

> **Scope & Disclaimer**
> - **No vendor binaries or secrets**: This repository contains **no** official `.ipa` / `.exe` installers, extracted binaries, signing certificates, private/symmetric keys, or modified builds (blocked via [`.gitignore`](.gitignore)).
> - **Offline & authorized lab use only**: All scripts, schemas (`notes/gv_pb.proto`), Wireshark Lua dissectors, and documentation are strictly for offline research, self-owned packet analysis, and authorized lab testing (see [`SECURITY.md`](SECURITY.md)).

---

## Technical Capabilities

1. **7-Protocol Wire Codec & Wireshark Lua Dissector**
   - Zero-`protoc` runtime `DescriptorPool` encoder/decoder CLI ([`scripts/uu_wire_codec.py`](scripts/uu_wire_codec.py)) and Wireshark plugin ([`scripts/uu_remote_dissector.lua`](scripts/uu_remote_dissector.lua)).
   - 249 reconstructed `gv_pb` Protobuf types in [`notes/gv_pb.proto`](notes/gv_pb.proto), cross-calibrated against embedded Windows C++ `FileDescriptorProto` descriptors and iOS Swift `_NameMap` metadata.
   - Covers `gv_pb`, `CONTROL_DATA_CHANNEL` (`"PCK"` KCP + CM256 RS-FEC + feedback), `ngtcp2` P2P QUIC stream framing, 16-byte `"TERM"` terminal frames, Windows 12-byte `"mipc"` Named Pipe IPC, NetEase `NiePush`, and `soac` (`gzip_sdp`) signaling.
2. **Offline Log, Signature & Storage Inspector**
   - [`scripts/uu_artifact_inspector.py`](scripts/uu_artifact_inspector.py) parses Tencent Mars `.xlog` (`secp256k1` ECDH + 16-round TEA + Raw Deflate/Zstd), Windows `.slog` v1/v2 (`RSA-3072-OAEP` + `AES-256-GCM`), kernel driver `.sig` (`ECS5` `ECDSA-P521-SHA512`), HTTP HAR canonical signatures, `MMKV`/DPAPI headers, and `.pcap`/`.pcapng` captures.
3. **Read-Only Frida Observer & Cross-Version Anchor Replay**
   - [`scripts/frida_uu_observer.js`](scripts/frida_uu_observer.js) captures plaintext DataChannel frames and pre-encryption logs as JSONL compatible with `uu_wire_codec.py --jsonl`, with dynamic export table resolution and 8-byte prologue drift checks.
   - [`scripts/uu_update_replay.py`](scripts/uu_update_replay.py) audits new app builds against [`notes/baseline_v450_anchors.json`](notes/baseline_v450_anchors.json) for SHA-256 changes, PE `.pdata` RVA migrations, and `gv_pb` schema drift.
4. **Client/Host Entitlement Trust-Boundary Verification**
   - Documents and reproduces static anchor analysis of the controlled host's `ControllerUserEntitlementState` (`fail_open` behavior) and iOS/Windows client permission gates via masked instruction signatures ([`scripts/uu_gate_replay.py`](scripts/uu_gate_replay.py), [`scripts/patch_ios_gates.py`](scripts/patch_ios_gates.py), [`scripts/prepare_ios_test_ipa.py`](scripts/prepare_ios_test_ipa.py), [`scripts/uu_win_gate_replay.py`](scripts/uu_win_gate_replay.py), [`scripts/patch_win_gates.py`](scripts/patch_win_gates.py)).
   - Further details in [`docs/METHOD.md`](docs/METHOD.md), [`docs/UPDATE-REPLAY.md`](docs/UPDATE-REPLAY.md), and [`notes/`](notes/).

---

## Quick Start

### 1. Install Dependencies (Python 3.11+)

```bash
pip install -e ".[dev]"
# Or runtime-only dependencies:
pip install protobuf cryptography zstandard
```

Optional external tools:
- **Wireshark / `tshark`**: required to load `scripts/uu_remote_dissector.lua` or run Lua dissector tests.
- **Frida (`frida-tools`)**: required only for live runtime observation (`frida_uu_observer.js`).
- **`zsign`**: optional for self-signing lab IPAs prepared under `scratch/` (otherwise sign with AltStore / SideStore / Sideloadly).

### 2. Offline Protocol & Artifact Commands

```bash
# Auto-detect and decode a hex frame
python -B scripts/uu_wire_codec.py decode --hex 5445524d010900000000000000000000

# Generate sample PCAP covering all 7 protocols and inspect with tshark
python -B scripts/uu_wire_codec.py write-sample-pcap --include-phase5 --out scratch/sample_uu_wire.pcap
tshark -r scratch/sample_uu_wire.pcap -X lua_script:scripts/uu_remote_dissector.lua

# Inspect artifact CLI options
python -B scripts/uu_artifact_inspector.py --help
```

### 3. Verify Binary Anchors with User-Supplied Samples

Place your own decrypted (`cryptid=0`) baseline `.ipa` under `samples/`, or extract the Windows NSIS installer with 7-Zip (`7z x samples/uuyc_4.50.0.exe -oscratch/win_extract`; `--win-dir` also accepts your installed UU Remote directory directly and auto-detects `$_38_` / `bin/` layouts). Verify hashes against [`samples/README.md`](samples/README.md):

```bash
python -B scripts/uu_gate_replay.py --ipa samples/UU_4.50.1_decrypted.ipa
python -B scripts/uu_win_gate_replay.py --win-dir scratch/win_extract --emit-frida scratch/win_test/frida_win_gates.js
python -B scripts/uu_update_replay.py audit --baseline notes/baseline_v450_anchors.json

# Windows runtime attachment (requires frida-tools in an elevated prompt so disk Authenticode signatures stay intact for "mipc"):
frida -n GameViewer.exe -l scratch/win_test/frida_win_gates.js
# Also attach to the controlled host process to lift PC -> mobile download throttling:
frida -n GameViewerServer.exe -l scratch/win_test/frida_win_gates.js
```

### 4. Lint & Tests

Portable unit and protocol tests skip sample-dependent checks automatically when `samples/` or `scratch/` binaries are absent:

```bash
ruff check scripts tests
pytest -q
```

Set `UU_REQUIRE_SAMPLES=1` when running full sample integration verification locally.
