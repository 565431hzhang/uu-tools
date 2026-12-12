/*
 * Dual-Platform Frida Runtime Protocol & Log Observer for UU Remote
 * Supports:
 *   - iOS v4.50.1 (`nrd-ios-client`, arm64):
 *       * ObjC `StreamerManager` DataChannel send selectors (CONTROL / TEXT / BINARY / FILE)
 *       * Exported Mars xlog `___xlogger_Write_impl` pre-compression / pre-TEA plaintext log observer
 *       * CommonCrypto `CCHmac` canonical request string observer
 *   - Windows v4.50.0+ (`streamer.dll` + `GameViewerServer.exe` + `libcrypto-3-x64.dll`, x64):
 *       * Exported `ExchangeControllerInterface` / `ExchangeControlledInterface` with runtime
 *         `lea rax,[rip+disp32]` dynamic C ABI vtable discovery (`resolveLeaRipTableFromExport`)
 *       * Inbound `ControllerCallback` / `ControlledCallback` slots 3..6 (`OnReceive*Data`)
 *       * `streamer.dll` `SLOG v1` `EncryptedLogSink::EncryptRecord` & `GameViewerServer.exe` `SLOG v2`
 *         `EncryptedLogSink::CompressRecord` pre-encryption plaintext log observers
 *       * `GameViewerServer.exe` `IpcServerChannel::send` 12-byte `"mipc"` Named Pipe wire-frame observer
 *       * OpenSSL 3 `HMAC` canonical request string observer
 *       * Cross-version drift guard: supports preloaded `globalThis.UU_FRIDA_PROFILE` (from
 *         `uu_update_replay.py emit-frida-profile --js-out scratch/frida_rva_profile.js`) and 8-byte
 *         function prologue verification (`verifyPrologueOrSkip`) to prevent mid-instruction hooks on updates.
 *
 * Output format:
 *   - Single-line JSONL records with `"hex"` field directly compatible with:
 *       python -B scripts/uu_wire_codec.py decode --jsonl <capture.jsonl>
 *
 * Usage:
 *   frida -U -n "UU远程" -l scripts/frida_uu_observer.js -q > scratch/live_capture.jsonl
 *   python -B scripts/uu_wire_codec.py decode --jsonl scratch/live_capture.jsonl
 */

"use strict";

const MAX_CAPTURE_BYTES = 262144; // 256 KiB cap per frame snapshot to avoid UI stall on large file chunks

const WIN_STREAMER_RVA = {
  controllerTable: 0x12e7e90,
  controlledTable: 0x12e7dd0,
  controllerSendSlots: [
    { slot: 10, channel: "CONTROL_DATA_CHANNEL", name: "Controller::SendControlData", fallbackRva: 0xa2d450 },
    { slot: 11, channel: "TEXT_DATA_CHANNEL", name: "Controller::SendTextData", fallbackRva: 0xa2d4a0 },
    { slot: 12, channel: "BINARY_DATA_CHANNEL", name: "Controller::SendBinaryData", fallbackRva: 0xa2d4f0 },
    { slot: 13, channel: "FILE_DATA_CHANNEL", name: "Controller::SendFileData", fallbackRva: 0xa2d540 },
  ],
  controlledSendSlots: [
    { slot: 8, channel: "CONTROL_DATA_CHANNEL", name: "Controlled::SendControlData", fallbackRva: 0xa2dd70 },
    { slot: 9, channel: "TEXT_DATA_CHANNEL", name: "Controlled::SendTextData", fallbackRva: 0xa2ddc0 },
    { slot: 10, channel: "BINARY_DATA_CHANNEL", name: "Controlled::SendBinaryData", fallbackRva: 0xa2de10 },
    { slot: 11, channel: "FILE_DATA_CHANNEL", name: "Controlled::SendFileData", fallbackRva: 0xa2de60 },
  ],
  slogEncryptRecordRva: 0xd29860,
  slogEncryptRecordPrologueHex: "40555356488d6c24",
  callbackRecvSlots: [
    { slot: 3, channel: "CONTROL_DATA_CHANNEL", name: "Callback::OnReceiveControlData" },
    { slot: 4, channel: "TEXT_DATA_CHANNEL", name: "Callback::OnReceiveTextData" },
    { slot: 5, channel: "FILE_DATA_CHANNEL", name: "Callback::OnReceiveFileData" },
    { slot: 6, channel: "BINARY_DATA_CHANNEL", name: "Callback::OnReceiveBinaryData" },
  ],
};

const WIN_GVS_RVA = {
  ipcServerSendRva: 0xb34610, // IpcServerChannel::send(this, const uint8_t* payload, int32_t len)
  ipcServerSendPrologueHex: "48895c240848896c",
  slogV2CompressRecordRva: 0x266850, // EncryptedLogSink::CompressRecord(this, outVec, const std::string_view* sv)
  slogV2CompressRecordPrologueHex: "48895c240848896c",
};

function getExternalProfile() {
  if (typeof globalThis !== "undefined" && globalThis.UU_FRIDA_PROFILE) {
    return globalThis.UU_FRIDA_PROFILE;
  }
  return null;
}

function verifyPrologueOrSkip(targetPtr, label, expectedHex) {
  if (!expectedHex) {
    return true;
  }
  const raw = safeReadBytes(targetPtr, expectedHex.length / 2);
  if (!raw) {
    // Allow unbacked pointers in lightweight unit-test mocks
    return true;
  }
  const actualHex = bytesToHex(raw).toLowerCase();
  if (actualHex === expectedHex.toLowerCase()) {
    return true;
  }
  emitJsonl({
    kind: "hook_skipped_version_drift",
    hook: label,
    address: targetPtr.toString(),
    expected_prologue: expectedHex.toLowerCase(),
    actual_prologue: actualHex,
    hint: "Run `python -B scripts/uu_update_replay.py emit-frida-profile --js-out scratch/frida_rva_profile.js`",
  });
  return false;
}

function resolveLeaRipTableFromExport(exportPtr, modBase, modEnd) {
  const buf = safeReadBytes(exportPtr, 192);
  if (!buf) {
    return null;
  }
  const u8 = new Uint8Array(buf);
  for (let i = 0; i + 7 <= u8.length; i += 1) {
    if (u8[i] === 0x48 && u8[i + 1] === 0x8d && u8[i + 2] === 0x05) {
      const disp =
        (u8[i + 3] | (u8[i + 4] << 8) | (u8[i + 5] << 16) | (u8[i + 6] << 24)) >> 0;
      const cand = exportPtr.add(i + 7).add(disp);
      if (cand.compare(modBase) >= 0 && cand.compare(modEnd) < 0) {
        return cand;
      }
    }
  }
  return null;
}

function u32LeToHex(val) {
  const u = val >>> 0;
  const b0 = u & 0xff;
  const b1 = (u >>> 8) & 0xff;
  const b2 = (u >>> 16) & 0xff;
  const b3 = (u >>> 24) & 0xff;
  return (
    (b0 < 16 ? "0" : "") + b0.toString(16) +
    (b1 < 16 ? "0" : "") + b1.toString(16) +
    (b2 < 16 ? "0" : "") + b2.toString(16) +
    (b3 < 16 ? "0" : "") + b3.toString(16)
  );
}

const hookedAddresses = new Set();

function emitJsonl(record) {
  const payload = Object.assign(
    {
      ts: new Date().toISOString(),
      platform: Process.platform,
      arch: Process.arch,
    },
    record
  );
  console.log(JSON.stringify(payload));
}

function bytesToHex(arrayBuf) {
  if (!arrayBuf) {
    return "";
  }
  const u8 = new Uint8Array(arrayBuf);
  const parts = new Array(u8.length);
  for (let i = 0; i < u8.length; i += 1) {
    const b = u8[i];
    parts[i] = (b < 16 ? "0" : "") + b.toString(16);
  }
  return parts.join("");
}

function safeReadBytes(ptrVal, byteLen) {
  if (!ptrVal || ptrVal.isNull() || byteLen <= 0) {
    return null;
  }
  const clamped = Math.min(byteLen, MAX_CAPTURE_BYTES);
  try {
    return ptrVal.readByteArray(clamped);
  } catch (_err) {
    return null;
  }
}

function safeReadUtf8(ptrVal, byteLen) {
  if (!ptrVal || ptrVal.isNull()) {
    return "";
  }
  try {
    if (typeof byteLen === "number" && byteLen >= 0) {
      return ptrVal.readUtf8String(Math.min(byteLen, 8192)) || "";
    }
    return ptrVal.readUtf8String(4096) || "";
  } catch (_err) {
    return "";
  }
}

function findGlobalExport(exportName) {
  if (typeof Module !== "undefined") {
    if (typeof Module.findGlobalExportByName === "function") {
      return Module.findGlobalExportByName(exportName);
    }
    if (typeof Module.findExportByName === "function") {
      return Module.findExportByName(null, exportName);
    }
  }
  return null;
}

function attachOnce(targetPtr, label, callbacks) {
  if (!targetPtr || targetPtr.isNull()) {
    return false;
  }
  const key = targetPtr.toString();
  if (hookedAddresses.has(key)) {
    return false;
  }
  hookedAddresses.add(key);
  Interceptor.attach(targetPtr, callbacks);
  emitJsonl({ kind: "hook_attached", hook: label, address: key });
  return true;
}

function guessFormatForChannel(channelName) {
  if (channelName === "BINARY_DATA_CHANNEL") {
    return "auto";
  }
  if (channelName === "TEXT_DATA_CHANNEL") {
    return "auto";
  }
  return "auto";
}

function emitWireFrame(dir, channel, hookName, sessionHandle, dataPtr, rawLen) {
  const buf = safeReadBytes(dataPtr, rawLen);
  if (!buf) {
    return;
  }
  emitJsonl({
    kind: "wire_frame",
    dir: dir,
    channel: channel,
    hook: hookName,
    handle: sessionHandle,
    byte_length: rawLen,
    truncated: rawLen > MAX_CAPTURE_BYTES,
    format: guessFormatForChannel(channel),
    hex: bytesToHex(buf),
  });
}

// ============================================================================
// iOS (`nrd-ios-client` 4.50.1) Read-Only Hooks
// ============================================================================

function installIosHooks() {
  if (typeof ObjC !== "undefined" && ObjC.available && ObjC.classes.StreamerManager) {
    const cls = ObjC.classes.StreamerManager;
    const selectorSpecs = [
      { sel: "- sendControlData:size:toHandle:", channel: "CONTROL_DATA_CHANNEL", mode: "raw_ptr" },
      { sel: "- sendProtoBufControlData:size:toHandle:", channel: "CONTROL_DATA_CHANNEL", mode: "nsdata_or_ptr" },
      { sel: "- sendTextData:size:toHandle:", channel: "TEXT_DATA_CHANNEL", mode: "raw_ptr" },
      { sel: "- sendPbTextData:size:toHandle:", channel: "TEXT_DATA_CHANNEL", mode: "raw_ptr" },
      { sel: "- sendBinaryData:size:toHandle:", channel: "BINARY_DATA_CHANNEL", mode: "raw_ptr" },
      { sel: "- sendBinaryRawData:size:toHandle:", channel: "BINARY_DATA_CHANNEL", mode: "raw_ptr" },
      { sel: "- sendFileData:size:toHandle:", channel: "FILE_DATA_CHANNEL", mode: "raw_ptr" },
    ];

    for (const spec of selectorSpecs) {
      const method = cls[spec.sel];
      if (!method || !method.implementation) {
        continue;
      }
      attachOnce(method.implementation, "StreamerManager[" + spec.sel + "]", {
        onEnter(args) {
          // ObjC ABI: args[0]=self, args[1]=_cmd, args[2]=data, args[3]=size, args[4]=handle
          const dataArg = args[2];
          const len = args[3].toInt32();
          const handle = args[4].toInt32();
          emitWireFrame("tx", spec.channel, "StreamerManager" + spec.sel, handle, dataArg, len);
        },
      });
    }
  }

  // Exported Mars xlog C entrypoint (`___xlogger_Write_impl` @ 0x1013baa38)
  const mainMod = Process.findModuleByName("nrd-ios-client");
  if (mainMod) {
    const xlogWrite =
      mainMod.findExportByName("__xlogger_Write_impl") || mainMod.findExportByName("___xlogger_Write_impl");
    if (xlogWrite) {
      attachOnce(xlogWrite, "nrd-ios-client!__xlogger_Write_impl", {
        onEnter(args) {
          // void __xlogger_Write_impl(const XLoggerInfo* info, const char* log)
          const logText = safeReadUtf8(args[1], 4096);
          if (logText) {
            emitJsonl({ kind: "xlog_plaintext", hook: "__xlogger_Write_impl", message_preview: logText });
          }
        },
      });
    }
  }

  // CommonCrypto CCHmac(alg, key, keyLen, data, dataLen, macOut) — read canonical data ONLY (never key!)
  const ccMod = Process.findModuleByName("libcommonCrypto.dylib");
  const ccHmac = ccMod ? ccMod.findExportByName("CCHmac") : findGlobalExport("CCHmac");
  if (ccHmac) {
    attachOnce(ccHmac, "CommonCrypto!CCHmac", {
      onEnter(args) {
        const alg = args[0].toInt32();
        const keyLen = args[2].toInt32();
        const dataLen = args[4].toInt32();
        const canonical = safeReadUtf8(args[3], dataLen);
        if (canonical && (canonical.indexOf("x-param-") !== -1 || canonical.indexOf("/api/") !== -1)) {
          emitJsonl({
            kind: "http_canonical_sign_input",
            hook: "CommonCrypto!CCHmac",
            alg_id: alg,
            key_length_redacted: keyLen,
            data_length: dataLen,
            canonical_preview: canonical,
          });
        }
      },
    });
  }
}

// ============================================================================
// Windows (`streamer.dll` + `libcrypto-3-x64.dll` 4.50.0) Read-Only Hooks
// ============================================================================

function hookWinCAbiTable(tablePtr, slotSpecs, dir) {
  if (!tablePtr || tablePtr.isNull()) {
    return;
  }
  for (const spec of slotSpecs) {
    let fnPtr = null;
    try {
      fnPtr = tablePtr.add(spec.slot * Process.pointerSize).readPointer();
    } catch (_err) {
      fnPtr = null;
    }
    if (fnPtr && !fnPtr.isNull()) {
      attachOnce(fnPtr, spec.name, {
        onEnter(args) {
          // Windows x64 C ABI verified @ 0x180a2d450: (uint32_t handle /* ecx */, const uint8_t* data /* rdx */, uint32_t size /* r8d */)
          const handle = args[0].toInt32();
          const dataPtr = args[1];
          const size = args[2].toInt32();
          emitWireFrame(dir, spec.channel, spec.name, handle, dataPtr, size);
        },
      });
    }
  }
}

function installWindowsHooks() {
  const extProf = getExternalProfile();
  const stProf = (extProf && extProf.streamer_dll) || {};
  const gvsProf = (extProf && extProf.gameviewer_server_exe) || {};

  const streamer = Process.findModuleByName("streamer.dll");
  if (streamer) {
    const modEnd = streamer.base.add(streamer.size);
    const exchCtrl = streamer.findExportByName("ExchangeControllerInterface");
    if (exchCtrl) {
      attachOnce(exchCtrl, "streamer.dll!ExchangeControllerInterface", {
        onEnter(args) {
          hookWinCAbiTable(args[0], WIN_STREAMER_RVA.callbackRecvSlots, "rx");
        },
        onLeave(retval) {
          hookWinCAbiTable(retval, WIN_STREAMER_RVA.controllerSendSlots, "tx");
        },
      });
    }

    const exchControlled = streamer.findExportByName("ExchangeControlledInterface");
    if (exchControlled) {
      attachOnce(exchControlled, "streamer.dll!ExchangeControlledInterface", {
        onEnter(args) {
          hookWinCAbiTable(args[0], WIN_STREAMER_RVA.callbackRecvSlots, "rx");
        },
        onLeave(retval) {
          hookWinCAbiTable(retval, WIN_STREAMER_RVA.controlledSendSlots, "tx");
        },
      });
    }

    // Late-attach: prefer dynamic `lea rax,[rip+disp32]` scan from exports, then profile/v4.50.0 fallback
    const dynCtrlTbl = exchCtrl ? resolveLeaRipTableFromExport(exchCtrl, streamer.base, modEnd) : null;
    const ctrlTblRva =
      typeof stProf.controllerTable === "number" ? stProf.controllerTable : WIN_STREAMER_RVA.controllerTable;
    const ctrlTbl = dynCtrlTbl || streamer.base.add(ctrlTblRva);
    if (ctrlTbl.compare(modEnd) < 0) {
      hookWinCAbiTable(ctrlTbl, WIN_STREAMER_RVA.controllerSendSlots, "tx");
    }

    const dynControlledTbl = exchControlled
      ? resolveLeaRipTableFromExport(exchControlled, streamer.base, modEnd)
      : null;
    const controlledTblRva =
      typeof stProf.controlledTable === "number" ? stProf.controlledTable : WIN_STREAMER_RVA.controlledTable;
    const controlledTbl = dynControlledTbl || streamer.base.add(controlledTblRva);
    if (controlledTbl.compare(modEnd) < 0) {
      hookWinCAbiTable(controlledTbl, WIN_STREAMER_RVA.controlledSendSlots, "tx");
    }

    // Windows .slog v1 EncryptedLogSink::EncryptRecord: r8 points to std::string_view { ptr, len }
    const slogRva =
      typeof stProf.slogEncryptRecordRva === "number"
        ? stProf.slogEncryptRecordRva
        : WIN_STREAMER_RVA.slogEncryptRecordRva;
    const slogPrologue =
      stProf.slogEncryptRecordPrologueHex !== undefined
        ? stProf.slogEncryptRecordPrologueHex
        : WIN_STREAMER_RVA.slogEncryptRecordPrologueHex;
    const slogEnc = streamer.base.add(slogRva);
    if (
      slogEnc.compare(modEnd) < 0 &&
      verifyPrologueOrSkip(slogEnc, "streamer.dll!EncryptedLogSink::EncryptRecord", slogPrologue)
    ) {
      attachOnce(slogEnc, "streamer.dll!EncryptedLogSink::EncryptRecord", {
        onEnter(args) {
          const svPtr = args[2];
          if (!svPtr || svPtr.isNull()) {
            return;
          }
          try {
            const strPtr = svPtr.readPointer();
            const strLen = svPtr.add(Process.pointerSize).readU32();
            const msg = safeReadUtf8(strPtr, strLen);
            if (msg) {
              emitJsonl({ kind: "slog_plaintext", hook: "EncryptedLogSink::EncryptRecord", message_preview: msg });
            }
          } catch (_err) {
            // Ignore transient read error
          }
        },
      });
    }
  }

  // OpenSSL 3 HMAC(evp_md, key, key_len, data, data_len, md, md_len) — never read key bytes!
  const libcrypto = Process.findModuleByName("libcrypto-3-x64.dll");
  const osslHmac = libcrypto ? libcrypto.findExportByName("HMAC") : null;
    if (osslHmac) {
      attachOnce(osslHmac, "libcrypto-3-x64.dll!HMAC", {
        onEnter(args) {
          const keyLen = args[2].toInt32();
          const dataLen = args[4].toInt32();
          const canonical = safeReadUtf8(args[3], dataLen);
          if (canonical && (canonical.indexOf("x-param-") !== -1 || canonical.indexOf("/api/") !== -1)) {
            emitJsonl({
              kind: "http_canonical_sign_input",
              hook: "libcrypto-3-x64.dll!HMAC",
              key_length_redacted: keyLen,
              data_length: dataLen,
              canonical_preview: canonical,
            });
          }
        },
      });
    }

  // GameViewerServer.exe passive read-only hooks (12B "mipc" Named Pipe TX & SLOG v2 plaintext)
  const gvs = Process.findModuleByName("GameViewerServer.exe");
  if (gvs) {
    const gvsEnd = gvs.base.add(gvs.size);
    const ipcSendRva =
      typeof gvsProf.ipcServerSendRva === "number" ? gvsProf.ipcServerSendRva : WIN_GVS_RVA.ipcServerSendRva;
    const ipcSendPrologue =
      gvsProf.ipcServerSendPrologueHex !== undefined
        ? gvsProf.ipcServerSendPrologueHex
        : WIN_GVS_RVA.ipcServerSendPrologueHex;
    const ipcSend = gvs.base.add(ipcSendRva);
    if (
      ipcSend.compare(gvsEnd) < 0 &&
      verifyPrologueOrSkip(ipcSend, "GameViewerServer.exe!IpcServerChannel::send", ipcSendPrologue)
    ) {
      attachOnce(ipcSend, "GameViewerServer.exe!IpcServerChannel::send", {
        onEnter(args) {
          const payloadPtr = args[1];
          const payloadLen = args[2].toInt32();
          if (payloadLen < 0 || payloadLen + 12 > 0x80000) {
            return;
          }
          const bodyBuf = safeReadBytes(payloadPtr, payloadLen);
          if (!bodyBuf) {
            return;
          }
          const mipcHdrHex = "6d697063" + u32LeToHex(payloadLen + 12) + "00000000";
          emitJsonl({
            kind: "wire_frame",
            dir: "tx",
            channel: "MIPC_NAMED_PIPE",
            hook: "GameViewerServer.exe!IpcServerChannel::send",
            handle: 0,
            byte_length: payloadLen + 12,
            truncated: payloadLen > MAX_CAPTURE_BYTES,
            format: "mipc",
            hex: mipcHdrHex + bytesToHex(bodyBuf),
          });
        },
      });
    }

    const slogV2Rva =
      typeof gvsProf.slogV2CompressRecordRva === "number"
        ? gvsProf.slogV2CompressRecordRva
        : WIN_GVS_RVA.slogV2CompressRecordRva;
    const slogV2Prologue =
      gvsProf.slogV2CompressRecordPrologueHex !== undefined
        ? gvsProf.slogV2CompressRecordPrologueHex
        : WIN_GVS_RVA.slogV2CompressRecordPrologueHex;
    const slogV2 = gvs.base.add(slogV2Rva);
    if (
      slogV2.compare(gvsEnd) < 0 &&
      verifyPrologueOrSkip(slogV2, "GameViewerServer.exe!EncryptedLogSink::CompressRecord", slogV2Prologue)
    ) {
      attachOnce(slogV2, "GameViewerServer.exe!EncryptedLogSink::CompressRecord", {
        onEnter(args) {
          const svPtr = args[2];
          if (!svPtr || svPtr.isNull()) {
            return;
          }
          try {
            const strPtr = svPtr.readPointer();
            const strLen = svPtr.add(Process.pointerSize).readU32();
            const msg = safeReadUtf8(strPtr, strLen);
            if (msg) {
              emitJsonl({
                kind: "slog_plaintext",
                slog_version: 2,
                hook: "GameViewerServer.exe!EncryptedLogSink::CompressRecord",
                message_preview: msg,
              });
            }
          } catch (_err) {
            // Ignore if build RVA differs from v4.50.0
          }
        },
      });
    }
  }
}

function bootstrapObserver() {
  emitJsonl({
    kind: "observer_init",
    mode: "read_only_passive",
    max_capture_bytes: MAX_CAPTURE_BYTES,
  });
  if (Process.platform === "darwin") {
    installIosHooks();
  } else if (Process.platform === "windows") {
    installWindowsHooks();
  }
}

bootstrapObserver();
