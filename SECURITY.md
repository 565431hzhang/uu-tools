# Security Policy & Research Scope

## Intended Use

**uu-tools** is an offline binary analysis, network protocol interoperability, and client/host trust-boundary research toolkit covering **UU Remote** (reference baselines: iOS `v4.50.1` / Windows `v4.50.0`).

All scripts, schemas (`notes/gv_pb.proto`), Wireshark dissectors (`scripts/uu_remote_dissector.lua`), and technical notes are provided strictly for:

- Offline reverse-engineering documentation and binary-anchor verification
- Passive packet capture decoding (`pcap` / `pcapng`) and log/signature format inspection (`.xlog`, `.slog`, `.sig`)
- Client-side vs. controlled-host entitlement trust-boundary analysis on self-owned or explicitly authorized test devices

## Out-of-Scope & Prohibitions

- **No vendor binaries or secrets**: This repository does not include official installers, `.ipa` archives, PE/Mach-O binaries, signing certificates, private keys, or symmetric signing secrets.
- **No unauthorized network testing**: Do not use any scripts or protocol definitions in this repository to probe, automate, or attack third-party production servers or accounts you do not own or lack explicit authorization to test.
- **No redistribution of modified binaries**: Experiment artifacts generated under `scratch/` must remain strictly local for self-owned lab verification and must never be publicly redistributed.

## Reporting Issues

If you discover a bug in the protocol codecs, signature verifiers, binary anchor matchers, or documentation—or have a legal/takedown inquiry—please open an issue or contact the maintainer via GitHub.
