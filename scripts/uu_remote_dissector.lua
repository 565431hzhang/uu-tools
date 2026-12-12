-- Wireshark / tshark 7-Protocol Lua Dissector for UU Remote (iOS 4.50.1 & Windows 4.50.0)
-- Covers:
--   1. uu_kcp     : DTLS "PCK"+ver KCP 28B segments (+4B sid/msg_type trailer), 32B CM256 RS-FEC ('V'), 37B Feedback ('W')
--   2. uu_term    : BINARY_DATA_CHANNEL 16B "TERM" v1 remote terminal frames (16 opcodes 0x01..0x10)
--   3. uu_gvpb    : TEXT/FILE/CONTROL DataChannel gv_pb.Message top-level Protobuf wire envelope
--   4. uu_quic_dc : P2P QUIC DataChannel stream framing ([u32_be len(N+4)] + payload + [u16_le sid] + [u16_le type])
--   5. uu_mipc    : Windows 12B "mipc" Local Named Pipe frames (magic + total_len + reserved + JSON cmd=1..43)
--   6. uu_niepush : iOS NGPush 10B Big-Endian NiePushSocketPacket frames (14 commands, PacketCode, queue tag)
--   7. uu_soac    : Socket.IO v4 42["soac", {...}] signaling frames (offer/answer/candidate + Base64 gzip_sdp)
--
-- Usage with tshark:
--   tshark -X lua_script:scripts/uu_remote_dissector.lua -r sample.pcap -V

local p_kcp     = Proto("uu_kcp",     "UU Remote KCP / CM256 RS-FEC Transport")
local p_term    = Proto("uu_term",    "UU Remote Terminal Binary Frame (TERM v1)")
local p_gvpb    = Proto("uu_gvpb",    "UU Remote gv_pb.Message Protobuf Envelope")
local p_quic_dc = Proto("uu_quic_dc", "UU Remote P2P QUIC DataChannel Stream")
local p_mipc    = Proto("uu_mipc",    "UU Remote Windows Local Named Pipe (mipc)")
local p_niepush = Proto("uu_niepush", "UU Remote NGPush NiePush Binary Protocol")
local p_soac    = Proto("uu_soac",    "UU Remote Socket.IO v4 soac Signaling")

-- ============================================================================
-- 1. KCP + CM256 RS-FEC ("PCK" + version) Dissector
-- ============================================================================
local KCP_CMDS = {
    [0x51] = "IKCP_CMD_PUSH ('Q')",
    [0x52] = "IKCP_CMD_ACK ('R')",
    [0x53] = "IKCP_CMD_WASK ('S')",
    [0x54] = "IKCP_CMD_WINS ('T')",
    [0x55] = "IKCP_CMD_PUSH_RESEND ('U')",
    [0x56] = "KCP_EXT_RSFEC_PARITY ('V')",
    [0x57] = "KCP_EXT_LOSS_FEEDBACK ('W')",
    [0x58] = "KCP_EXT_DUP_OR_RECOVERED ('X')",
}

local f_kcp_magic     = ProtoField.string("uu_kcp.magic", "Magic")
local f_kcp_ver       = ProtoField.uint8("uu_kcp.version", "KCP Version", base.DEC)
local f_kcp_conv      = ProtoField.uint32("uu_kcp.conv", "Conversation ID", base.HEX)
local f_kcp_cmd       = ProtoField.uint8("uu_kcp.cmd", "Command", base.HEX, KCP_CMDS)
local f_kcp_frg       = ProtoField.uint8("uu_kcp.frg", "Fragment Remaining", base.DEC)
local f_kcp_wnd       = ProtoField.uint16("uu_kcp.wnd", "Receive Window", base.DEC)
local f_kcp_ts        = ProtoField.uint32("uu_kcp.ts", "Timestamp (ms)", base.DEC)
local f_kcp_sn        = ProtoField.uint32("uu_kcp.sn", "Sequence Number", base.DEC)
local f_kcp_una       = ProtoField.uint32("uu_kcp.una", "Unacknowledged SN", base.DEC)
local f_kcp_len       = ProtoField.uint32("uu_kcp.len", "Segment Length", base.DEC)
local f_kcp_dc_sid    = ProtoField.uint16("uu_kcp.dc_sid", "DataChannel Stream ID", base.DEC)
local f_kcp_dc_mtype  = ProtoField.uint16("uu_kcp.dc_msg_type", "DataChannel Message Type", base.DEC)
local f_kcp_payload   = ProtoField.string("uu_kcp.payload_preview", "Control Payload")

-- RS-FEC ('V' = 0x56) 32-byte header fields
local f_fec_group     = ProtoField.uint32("uu_kcp.fec_group_id", "FEC Group ID", base.DEC)
local f_fec_start_sn  = ProtoField.uint32("uu_kcp.start_kcp_sn", "Start KCP SN", base.DEC)
local f_fec_mask      = ProtoField.uint64("uu_kcp.kcp_sn_bitmask", "KCP SN Bitmask", base.HEX)
local f_fec_bsz       = ProtoField.uint32("uu_kcp.block_size", "FEC Block Size", base.DEC)
local f_fec_k         = ProtoField.uint8("uu_kcp.original_k", "Original Count (k)", base.DEC)
local f_fec_m         = ProtoField.uint8("uu_kcp.protected_m", "Parity Count (m)", base.DEC)
local f_fec_idx       = ProtoField.uint8("uu_kcp.fec_index", "FEC Block Index", base.DEC)

-- Loss Feedback ('W' = 0x57) 37-byte fields
local f_fb_total      = ProtoField.uint32("uu_kcp.fb_total_expected", "Total Expected Packets", base.DEC)
local f_fb_raw_lost   = ProtoField.uint32("uu_kcp.fb_raw_lost", "Raw Lost Packets", base.DEC)
local f_fb_post_lost  = ProtoField.uint32("uu_kcp.fb_post_fec_lost", "Post-FEC Lost Packets", base.DEC)
local f_fb_recov      = ProtoField.uint32("uu_kcp.fb_fec_recovered", "FEC Recovered Packets", base.DEC)
local f_fb_fec_rx     = ProtoField.uint32("uu_kcp.fb_fec_recv", "FEC Parity Received", base.DEC)
local f_fb_dup_rx     = ProtoField.uint32("uu_kcp.fb_dup_recv", "Dup/Resend Received", base.DEC)
local f_fb_seq        = ProtoField.uint32("uu_kcp.fb_seq_or_rtt", "Feedback Seq / RTT", base.DEC)

p_kcp.fields = {
    f_kcp_magic, f_kcp_ver, f_kcp_conv, f_kcp_cmd, f_kcp_frg, f_kcp_wnd,
    f_kcp_ts, f_kcp_sn, f_kcp_una, f_kcp_len, f_kcp_dc_sid, f_kcp_dc_mtype, f_kcp_payload,
    f_fec_group, f_fec_start_sn, f_fec_mask, f_fec_bsz, f_fec_k, f_fec_m, f_fec_idx,
    f_fb_total, f_fb_raw_lost, f_fb_post_lost, f_fb_recov, f_fb_fec_rx, f_fb_dup_rx, f_fb_seq,
}

local function is_pck_header(tvb)
    if tvb:len() < 28 then return false end
    if tvb(0, 3):string() ~= "PCK" then return false end
    local ver = tvb(3, 1):uint()
    local cmd = tvb(8, 1):uint()
    return (ver >= 1 and ver <= 8) and (KCP_CMDS[cmd] ~= nil)
end

function p_kcp.dissector(tvb, pinfo, tree)
    if not is_pck_header(tvb) then return 0 end
    pinfo.cols.protocol = "UU-KCP"

    local cmd = tvb(8, 1):uint()
    local subtree = tree:add(p_kcp, tvb(), "UU Remote KCP/RS-FEC Transport")
    subtree:add(f_kcp_magic, tvb(0, 3))
    subtree:add(f_kcp_ver, tvb(3, 1))
    subtree:add_le(f_kcp_conv, tvb(4, 4))
    subtree:add(f_kcp_cmd, tvb(8, 1))

    if cmd == 0x56 and tvb:len() >= 32 then
        local grp = tvb(9, 4):le_uint()
        local k = tvb(29, 1):uint()
        local m = tvb(30, 1):uint()
        local idx = tvb(31, 1):uint()
        pinfo.cols.info = string.format("CM256 RS-FEC Parity grp=%d (k=%d, m=%d, idx=%d)", grp, k, m, idx)
        subtree:add_le(f_fec_group, tvb(9, 4))
        subtree:add_le(f_fec_start_sn, tvb(13, 4))
        subtree:add_le(f_fec_mask, tvb(17, 8))
        subtree:add_le(f_fec_bsz, tvb(25, 4))
        subtree:add(f_fec_k, tvb(29, 1))
        subtree:add(f_fec_m, tvb(30, 1))
        subtree:add(f_fec_idx, tvb(31, 1))
        return tvb:len()
    end

    if cmd == 0x57 and tvb:len() >= 37 then
        local tot = tvb(9, 4):le_uint()
        local raw_l = tvb(13, 4):le_uint()
        local recov = tvb(21, 4):le_uint()
        pinfo.cols.info = string.format("KCP Loss Feedback total=%d raw_lost=%d fec_recovered=%d", tot, raw_l, recov)
        subtree:add_le(f_fb_total, tvb(9, 4))
        subtree:add_le(f_fb_raw_lost, tvb(13, 4))
        subtree:add_le(f_fb_post_lost, tvb(17, 4))
        subtree:add_le(f_fb_recov, tvb(21, 4))
        subtree:add_le(f_fb_fec_rx, tvb(25, 4))
        subtree:add_le(f_fb_dup_rx, tvb(29, 4))
        subtree:add_le(f_fb_seq, tvb(33, 4))
        return tvb:len()
    end

    local offset = 0
    local seg_idx = 0
    while offset + 28 <= tvb:len() do
        local s_cmd = tvb(offset + 8, 1):uint()
        local frg = tvb(offset + 9, 1):uint()
        local sn = tvb(offset + 16, 4):le_uint()
        local slen = tvb(offset + 24, 4):le_uint()
        local seg_total = 28 + slen
        if offset + seg_total > tvb:len() then break end

        seg_idx = seg_idx + 1
        local st = subtree:add(p_kcp, tvb(offset, seg_total), string.format("KCP Segment #%d (sn=%d, len=%d)", seg_idx, sn, slen))
        st:add(f_kcp_cmd, tvb(offset + 8, 1))
        st:add(f_kcp_frg, tvb(offset + 9, 1))
        st:add_le(f_kcp_wnd, tvb(offset + 10, 2))
        st:add_le(f_kcp_ts, tvb(offset + 12, 4))
        st:add_le(f_kcp_sn, tvb(offset + 16, 4))
        st:add_le(f_kcp_una, tvb(offset + 20, 4))
        st:add_le(f_kcp_len, tvb(offset + 24, 4))

        if (s_cmd == 0x51 or s_cmd == 0x55 or s_cmd == 0x58) and frg == 0 and slen >= 4 then
            local inner_len = slen - 4
            st:add_le(f_kcp_dc_sid, tvb(offset + 28 + inner_len, 2))
            st:add_le(f_kcp_dc_mtype, tvb(offset + 28 + inner_len + 2, 2))
            if inner_len > 0 then
                st:add(f_kcp_payload, tvb(offset + 28, inner_len))
            end
        end
        if seg_idx == 1 then
            pinfo.cols.info = string.format("%s sn=%d len=%d", KCP_CMDS[s_cmd] or "KCP", sn, slen)
        end
        offset = offset + seg_total
    end
    return tvb:len()
end

-- ============================================================================
-- 2. Remote Terminal 16-Byte "TERM" v1 Dissector
-- ============================================================================
local TERM_TYPES = {
    [0x01] = "OPEN",
    [0x02] = "STDIN",
    [0x03] = "RESIZE",
    [0x04] = "CLOSE",
    [0x05] = "STDOUT",
    [0x06] = "EXIT",
    [0x07] = "SIGNAL",
    [0x08] = "ERROR",
    [0x09] = "LIST_SESSIONS_REQ",
    [0x0A] = "LIST_SESSIONS_RESP",
    [0x0B] = "KILL_SESSION_REQ",
    [0x0C] = "KILL_SESSION_RESP",
    [0x0D] = "OPEN_RESP",
    [0x0E] = "UNLOCK_REQ",
    [0x0F] = "UNLOCK_RESP",
    [0x10] = "DETACH",
}

local f_term_magic = ProtoField.string("uu_term.magic", "Magic")
local f_term_ver   = ProtoField.uint8("uu_term.version", "Version", base.DEC)
local f_term_type  = ProtoField.uint8("uu_term.type", "Frame Type", base.HEX, TERM_TYPES)
local f_term_flags = ProtoField.uint16("uu_term.flags", "Flags", base.HEX)
local f_term_sid   = ProtoField.uint32("uu_term.session_id", "Session ID", base.DEC)
local f_term_plen  = ProtoField.uint32("uu_term.payload_length", "Payload Length", base.DEC)
local f_term_body  = ProtoField.string("uu_term.payload", "Payload")

p_term.fields = { f_term_magic, f_term_ver, f_term_type, f_term_flags, f_term_sid, f_term_plen, f_term_body }

local function is_term_header(tvb)
    if tvb:len() < 16 then return false end
    if tvb(0, 4):string() ~= "TERM" then return false end
    local ver = tvb(4, 1):uint()
    local ftype = tvb(5, 1):uint()
    local plen = tvb(12, 4):le_uint()
    return ver == 1 and ftype >= 1 and ftype <= 0x10 and plen <= 0x100000
end

function p_term.dissector(tvb, pinfo, tree)
    if not is_term_header(tvb) then return 0 end
    pinfo.cols.protocol = "UU-TERM"

    local ftype = tvb(5, 1):uint()
    local sid = tvb(8, 4):le_uint()
    local plen = tvb(12, 4):le_uint()
    pinfo.cols.info = string.format("TERM %s (sid=%d, len=%d)", TERM_TYPES[ftype] or "UNKNOWN", sid, plen)

    local st = tree:add(p_term, tvb(), "UU Remote Terminal Binary Frame")
    st:add(f_term_magic, tvb(0, 4))
    st:add(f_term_ver, tvb(4, 1))
    st:add(f_term_type, tvb(5, 1))
    st:add_le(f_term_flags, tvb(6, 2))
    st:add_le(f_term_sid, tvb(8, 4))
    st:add_le(f_term_plen, tvb(12, 4))
    if plen > 0 and 16 + plen <= tvb:len() then
        st:add(f_term_body, tvb(16, plen))
    end
    return tvb:len()
end

-- ============================================================================
-- 3. gv_pb.Message Top-Level Protobuf Wire Envelope Dissector
-- ============================================================================
local GVPB_MSG_BRANCHES = {
    [3] = "simple_action", [4] = "launch_app", [5] = "show_app", [6] = "mumu_operate",
    [7] = "screens", [8] = "capture_change", [9] = "capture_config", [10] = "rom_message",
    [11] = "send_to_rom", [12] = "report_error", [13] = "system_metrics", [14] = "report_qos_stats",
    [15] = "system_state_change", [16] = "query_system_state", [17] = "clipboard_change",
    [18] = "codec_negotiation", [19] = "capture_config_response", [20] = "input_event",
    [21] = "rpc_request", [22] = "rpc_response", [23] = "active_window_change",
    [24] = "launch_cloud_pc_app", [25] = "capture_setting_sync", [26] = "remote_download_path",
    [27] = "port_mapping_frame", [28] = "terminal_session_changed",
}

local f_pb_seq    = ProtoField.uint64("uu_gvpb.seq", "Sequence", base.DEC)
local f_pb_ts     = ProtoField.uint64("uu_gvpb.timestamp", "Timestamp (ms)", base.DEC)
local f_pb_branch = ProtoField.string("uu_gvpb.which", "Oneof Branch")
local f_pb_blen   = ProtoField.uint32("uu_gvpb.branch_len", "Branch Payload Length", base.DEC)

p_gvpb.fields = { f_pb_seq, f_pb_ts, f_pb_branch, f_pb_blen }

local function read_varint(tvb, pos)
    local val = UInt64(0)
    local shift = 0
    while pos < tvb:len() and shift < 64 do
        local b = tvb(pos, 1):uint()
        pos = pos + 1
        val = val + UInt64(b % 128):lshift(shift)
        if b < 128 then return val, pos end
        shift = shift + 7
    end
    return nil, pos
end

function p_gvpb.dissector(tvb, pinfo, tree)
    if tvb:len() < 2 then return 0 end
    pinfo.cols.protocol = "UU-GVPB"
    local st = tree:add(p_gvpb, tvb(), "UU Remote gv_pb.Message")
    local pos = 0
    local seq_str = "?"
    local branch_name = "none"

    while pos < tvb:len() do
        local key, next_pos = read_varint(tvb, pos)
        if not key then break end
        pos = next_pos
        local k_num = key:tonumber()
        local wtype = k_num % 8
        local fnum = math.floor(k_num / 8)

        if wtype == 0 then
            local v, np = read_varint(tvb, pos)
            if not v then break end
            if fnum == 1 then
                st:add(f_pb_seq, tvb(next_pos, np - next_pos), v)
                seq_str = tostring(v)
            elseif fnum == 2 then
                st:add(f_pb_ts, tvb(next_pos, np - next_pos), v)
            end
            pos = np
        elseif wtype == 2 then
            local blen_u64, np = read_varint(tvb, pos)
            if not blen_u64 then break end
            local blen = blen_u64:tonumber()
            pos = np
            if GVPB_MSG_BRANCHES[fnum] then
                branch_name = GVPB_MSG_BRANCHES[fnum]
                st:add(f_pb_branch, tvb(np, math.min(blen, tvb:len() - np)), branch_name)
                st:add(f_pb_blen, tvb(next_pos, np - next_pos), blen)
            end
            pos = pos + blen
        else
            break
        end
    end
    pinfo.cols.info = string.format("gv_pb.Message seq=%s which=%s", seq_str, branch_name)
    return tvb:len()
end

-- ============================================================================
-- 4. P2P QUIC DataChannel Stream Framing Dissector (0x10171c62c / 0x101720628)
-- ============================================================================
local QUIC_DC_TYPES = {
    [1] = "kBinary (1)",
    [2] = "kControl / RFC8832 DCEP (2)",
    [3] = "kText (3)",
}

local f_qdc_flen  = ProtoField.uint32("uu_quic_dc.frame_len", "Frame Length (N + 4)", base.DEC)
local f_qdc_sid   = ProtoField.uint16("uu_quic_dc.sid", "DataChannel Stream ID", base.DEC)
local f_qdc_mtype = ProtoField.uint16("uu_quic_dc.msg_type", "Message Type", base.DEC, QUIC_DC_TYPES)
local f_qdc_dcep  = ProtoField.string("uu_quic_dc.dcep_label", "DCEP Channel Label")

p_quic_dc.fields = { f_qdc_flen, f_qdc_sid, f_qdc_mtype, f_qdc_dcep }

function p_quic_dc.dissector(tvb, pinfo, tree)
    if tvb:len() < 8 then return 0 end
    pinfo.cols.protocol = "UU-QUIC-DC"
    local root = tree:add(p_quic_dc, tvb(), "UU Remote P2P QUIC DataChannel Stream")

    local offset = 0
    local idx = 0
    local summary = {}
    while offset + 8 <= tvb:len() do
        local flen = tvb(offset, 4):uint()
        if flen < 4 or offset + 4 + flen > tvb:len() then break end
        local plen = flen - 4
        local sid = tvb(offset + 4 + plen, 2):le_uint()
        local mtype = tvb(offset + 4 + plen + 2, 2):le_uint()
        idx = idx + 1

        local st = root:add(p_quic_dc, tvb(offset, 4 + flen), string.format("QUIC DC Frame #%d (sid=%d, type=%d, len=%d)", idx, sid, mtype, plen))
        st:add(f_qdc_flen, tvb(offset, 4))
        st:add_le(f_qdc_sid, tvb(offset + 4 + plen, 2))
        st:add_le(f_qdc_mtype, tvb(offset + 4 + plen + 2, 2))

        if mtype == 2 and plen >= 12 and tvb(offset + 4, 1):uint() == 0x03 then
            local lbl_len = tvb(offset + 4 + 8, 2):uint()
            if 12 + lbl_len <= plen then
                local lbl = tvb(offset + 4 + 12, lbl_len):string()
                st:add(f_qdc_dcep, tvb(offset + 4 + 12, lbl_len), lbl)
                table.insert(summary, string.format("DCEP_OPEN(%s,sid=%d)", lbl, sid))
            end
        elseif mtype == 1 and plen >= 16 and is_term_header(tvb(offset + 4, plen):tvb()) then
            p_term.dissector(tvb(offset + 4, plen):tvb(), pinfo, st)
            pinfo.cols.protocol = "UU-QUIC-DC"
            table.insert(summary, string.format("TERM(sid=%d)", sid))
        else
            table.insert(summary, string.format("type=%d(sid=%d,len=%d)", mtype, sid, plen))
        end
        offset = offset + 4 + flen
    end
    pinfo.cols.info = "QUIC-DC " .. table.concat(summary, " + ")
    return tvb:len()
end

-- ============================================================================
-- 5. Windows "mipc" 12-Byte Local Named Pipe Dissector (0x140b33f20 / 0x140b34610)
-- ============================================================================
local f_mipc_magic = ProtoField.string("uu_mipc.magic", "Magic")
local f_mipc_tlen  = ProtoField.uint32("uu_mipc.total_len", "Total Frame Length (12 + N)", base.DEC)
local f_mipc_res   = ProtoField.uint32("uu_mipc.reserved", "Reserved", base.HEX)
local f_mipc_cmd   = ProtoField.int32("uu_mipc.cmd", "IPC Command ID", base.DEC)
local f_mipc_json  = ProtoField.string("uu_mipc.json", "JSON Payload")

p_mipc.fields = { f_mipc_magic, f_mipc_tlen, f_mipc_res, f_mipc_cmd, f_mipc_json }

local function is_mipc_header(tvb)
    if tvb:len() < 12 then return false end
    if tvb(0, 4):string() ~= "mipc" then return false end
    local tlen = tvb(4, 4):le_uint()
    return tlen >= 12 and tlen <= 0x80000 and tvb:len() >= tlen
end

function p_mipc.dissector(tvb, pinfo, tree)
    if not is_mipc_header(tvb) then return 0 end
    pinfo.cols.protocol = "UU-MIPC"
    local tlen = tvb(4, 4):le_uint()
    local plen = tlen - 12
    local st = tree:add(p_mipc, tvb(0, tlen), "UU Remote Windows Local Named Pipe (mipc)")
    st:add(f_mipc_magic, tvb(0, 4))
    st:add_le(f_mipc_tlen, tvb(4, 4))
    st:add_le(f_mipc_res, tvb(8, 4))

    local cmd_str = "?"
    if plen > 0 then
        local jstr = tvb(12, plen):string()
        st:add(f_mipc_json, tvb(12, plen), jstr)
        local cmd_m = string.match(jstr, '"cmd"%s*:%s*(%d+)')
        if cmd_m then
            local cnum = tonumber(cmd_m)
            st:add(f_mipc_cmd, tvb(12, plen), cnum)
            cmd_str = tostring(cnum)
        end
    end
    pinfo.cols.info = string.format("mipc cmd=%s total_len=%d", cmd_str, tlen)
    return tlen
end

-- ============================================================================
-- 6. iOS NGPush NiePushSocketPacket 10-Byte Big-Endian Dissector
-- ============================================================================
local NIEPUSH_CMD_NAMES = {
    ["1.1"]  = "preRegister",
    ["1.2"]  = "register",
    ["2.1"]  = "login",
    ["2.2"]  = "heartbeat",
    ["10.1"] = "notification",
    ["10.3"] = "findOfflineNotification",
    ["10.4"] = "receiveNotification",
    ["10.5"] = "clickNotification",
    ["3.1"]  = "findToken",
    ["3.2"]  = "bindAccount",
    ["3.3"]  = "setFeature",
    ["3.4"]  = "setRefuseTime",
    ["3.5"]  = "setActivityUpdate",
    ["3.6"]  = "setActivityStart",
}

local NIEPUSH_CODES = {
    [0]   = "success",
    [1]   = "failed",
    [400] = "productNotFound",
    [401] = "notLogin",
    [402] = "clientKeyMismatch",
    [403] = "limit",
    [404] = "tokenExpire",
    [999] = "unknown",
}

local f_nie_len  = ProtoField.uint32("uu_niepush.length", "Packet Length (6 + body)", base.DEC)
local f_nie_mcmd = ProtoField.uint8("uu_niepush.main_cmd", "Main CMD", base.DEC)
local f_nie_scmd = ProtoField.uint8("uu_niepush.sub_cmd", "Sub CMD", base.DEC)
local f_nie_name = ProtoField.string("uu_niepush.command", "Command Name")
local f_nie_seq  = ProtoField.uint16("uu_niepush.sequence", "Sequence (1..9999)", base.DEC)
local f_nie_code = ProtoField.uint16("uu_niepush.code", "PacketCode", base.DEC, NIEPUSH_CODES)
local f_nie_tag  = ProtoField.uint32("uu_niepush.tag", "Computed Queue Tag", base.DEC)

p_niepush.fields = { f_nie_len, f_nie_mcmd, f_nie_scmd, f_nie_name, f_nie_seq, f_nie_code, f_nie_tag }

function p_niepush.dissector(tvb, pinfo, tree)
    if tvb:len() < 10 then return 0 end
    local plen = tvb(0, 4):uint()
    if plen < 6 or tvb:len() < 4 + plen then return 0 end
    local mcmd = tvb(4, 1):uint()
    local scmd = tvb(5, 1):uint()
    local seq  = tvb(6, 2):uint()
    local code = tvb(8, 2):uint()
    local cname = NIEPUSH_CMD_NAMES[string.format("%d.%d", mcmd, scmd)] or string.format("cmd_%d_%d", mcmd, scmd)
    local tag = (mcmd * 100 + scmd) * 10000 + seq

    pinfo.cols.protocol = "UU-NIEPUSH"
    pinfo.cols.info = string.format("NiePush %s (%d,%d) seq=%d code=%d", cname, mcmd, scmd, seq, code)

    local st = tree:add(p_niepush, tvb(0, 4 + plen), "UU Remote NGPush NiePush Packet")
    st:add(f_nie_len, tvb(0, 4))
    st:add(f_nie_mcmd, tvb(4, 1))
    st:add(f_nie_scmd, tvb(5, 1))
    st:add(f_nie_name, tvb(4, 2), cname)
    st:add(f_nie_seq, tvb(6, 2))
    st:add(f_nie_code, tvb(8, 2))
    st:add(f_nie_tag, tvb(4, 4), tag)
    return 4 + plen
end

-- ============================================================================
-- 7. Socket.IO v4 "soac" Signaling Dissector (gzip_sdp)
-- ============================================================================
local f_soac_event = ProtoField.string("uu_soac.event", "Socket.IO Event")
local f_soac_type  = ProtoField.string("uu_soac.type", "Signaling Type")
local f_soac_ice   = ProtoField.string("uu_soac.ice_id", "ICE Session ID")
local f_soac_gzlen = ProtoField.uint32("uu_soac.gzip_sdp_b64_len", "Base64 gzip_sdp Length", base.DEC)

p_soac.fields = { f_soac_event, f_soac_type, f_soac_ice, f_soac_gzlen }

function p_soac.dissector(tvb, pinfo, tree)
    if tvb:len() < 10 then return 0 end
    local raw_s = tvb():string()
    if string.sub(raw_s, 1, 2) ~= "42" or not string.find(raw_s, '"soac"', 1, true) then
        return 0
    end
    pinfo.cols.protocol = "UU-SOAC"
    local stype = string.match(raw_s, '"type"%s*:%s*"([^"]+)"') or "unknown"
    local ice_id = string.match(raw_s, '"ice_id"%s*:%s*"([^"]+)"') or ""
    local gz_b64 = string.match(raw_s, '"gzip_sdp"%s*:%s*"([^"]+)"') or ""

    local st = tree:add(p_soac, tvb(), "UU Remote Socket.IO v4 soac Signaling")
    st:add(f_soac_event, tvb(0, 2), "soac")
    st:add(f_soac_type, tvb(), stype)
    if #ice_id > 0 then st:add(f_soac_ice, tvb(), ice_id) end
    st:add(f_soac_gzlen, tvb(), #gz_b64)
    pinfo.cols.info = string.format("soac type=%s ice_id=%s gzip_sdp_b64=%dB", stype, ice_id, #gz_b64)
    return tvb:len()
end

local udp_table = DissectorTable.get("udp.port")
udp_table:add(45001, p_kcp)
udp_table:add(45002, p_term)
udp_table:add(45003, p_gvpb)
udp_table:add(45004, p_quic_dc)
udp_table:add(45005, p_mipc)
udp_table:add(45006, p_niepush)
udp_table:add(45007, p_soac)

p_kcp:register_heuristic("udp", function(tvb, pinfo, tree)
    if is_pck_header(tvb) then p_kcp.dissector(tvb, pinfo, tree); return true end
    return false
end)

p_term:register_heuristic("udp", function(tvb, pinfo, tree)
    if is_term_header(tvb) then p_term.dissector(tvb, pinfo, tree); return true end
    return false
end)

p_mipc:register_heuristic("udp", function(tvb, pinfo, tree)
    if is_mipc_header(tvb) then p_mipc.dissector(tvb, pinfo, tree); return true end
    return false
end)
