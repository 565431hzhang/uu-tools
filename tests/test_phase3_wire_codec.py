"""Deterministic unit and tshark integration tests for scripts/uu_wire_codec.py & uu_remote_dissector.lua."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import struct
import subprocess

import pytest

import uu_wire_codec as wc

ROOT = Path(__file__).resolve().parents[1]
LUA_SCRIPT = ROOT / "scripts" / "uu_remote_dissector.lua"
MAIN_BIN = ROOT / "scratch" / "ipa_extract" / "Payload" / "nrd-ios-client.app" / "nrd-ios-client"
def _find_tshark() -> str | None:
    hit = shutil.which("tshark")
    if hit:
        return hit
    for cand in (
        Path(r"C:\Program Files\Wireshark\tshark.exe"),
        Path.home() / "Tools" / "bin" / "tshark.CMD",
        Path.home() / "Tools" / "Wireshark" / "tshark.exe",
    ):
        if cand.is_file():
            return str(cand)
    return None


def test_gvpb_dynamic_descriptor_roundtrip_all_complex_constructs() -> None:
    codec = wc.get_gvpb_codec()

    # 1. Nested map<string, string> + nested enum inside MumuOperate -> MumuSetting
    msg_dict = {
        "seq": 4096,
        "timestamp": 1733600055000,
        "mumu_operate": {
            "setting": {
                "list_vm_index": [0, 2],
                "type": "kMumuSettingGlobal",
                "set_or_get": True,
                "map_key_value": {"renderer_mode": "vulkan", "fps_limit": "144"},
            }
        },
    }
    raw = codec.encode(msg_dict, "Message")
    dec = wc.decode_auto(raw)
    assert dec["protocol"] == "gv_pb"
    assert dec["fields"]["seq"] == "4096"
    setting = dec["fields"]["mumu_operate"]["setting"]
    assert setting["list_vm_index"] == [0, 2]
    assert setting["type"] == "kMumuSettingGlobal"
    assert setting["map_key_value"] == {"renderer_mode": "vulkan", "fps_limit": "144"}

    # 2. RpcResponse non-contiguous tag 26 (terminal_rename_session_resp) & PortMappingFrame
    rsp_raw = codec.encode(
        {
            "seq": 7,
            "rpc_response": {
                "response_header": {"request_id": 88},
                "terminal_rename_session_resp": {"session_id": 5, "code": 0, "message": "ok"},
            },
        },
        "Message",
    )
    rsp_dec = codec.decode(rsp_raw, "Message")
    assert rsp_dec["fields"]["rpc_response"]["terminal_rename_session_resp"]["session_id"] == 5

    pm_raw = codec.encode(
        {
            "seq": 8,
            "port_mapping_frame": {
                "session_id": 101,
                "rule_id": 2,
                "stream_id": 9,
                "type": "SYN_ACK",
            },
        },
        "Message",
    )
    pm_dec = codec.decode(pm_raw, "Message")
    assert pm_dec["fields"]["port_mapping_frame"]["type"] == "SYN_ACK"


def test_kcp_compound_segments_rsfec_and_feedback_roundtrip() -> None:
    codec = wc.get_gvpb_codec()

    # Compound packet: ACK ('R') + PUSH ('Q') carrying gv_pb.InputEvent
    ack_seg = wc.encode_kcp_segment(b"", cmd=0x52, ts=100, sn=11, una=12, append_dc_trailer=None)
    touch_bytes = codec.encode(
        {
            "touch_event": {
                "event_type": "TOUCH_POINT_MOVE",
                "touch_points": [{"id": 1, "x": 0.25, "y": 0.75, "pressure": 1.0}],
            }
        },
        "InputEvent",
    )
    push_seg = wc.encode_kcp_segment(touch_bytes, cmd=0x51, ts=105, sn=12, una=11, append_dc_trailer=(3, 1))
    compound = ack_seg + push_seg

    dec_kcp = wc.decode_auto(compound)
    assert dec_kcp["protocol"] == "uu_kcp"
    assert dec_kcp["segment_count"] == 2
    assert dec_kcp["segments"][0]["cmd_name"] == "IKCP_CMD_ACK"
    seg1 = dec_kcp["segments"][1]
    assert seg1["cmd_name"] == "IKCP_CMD_PUSH"
    assert seg1["dc_trailer"] == {"sid": 3, "msg_type": 1, "msg_type_name": "kBinary"}
    assert seg1["payload"]["kind"] == "gv_pb.InputEvent"
    assert seg1["payload"]["fields"]["touch_event"]["event_type"] == "TOUCH_POINT_MOVE"

    # RS-FEC 'V' 32B header
    fec_pkt = wc.encode_kcp_rsfec_parity(
        b"\xaa" * 40,
        fec_group_id=19,
        start_kcp_sn=100,
        kcp_sn_bitmask=0b10101,
        original_count=4,
        protected_count=2,
        fec_index=1,
    )
    dec_fec = wc.decode_auto(fec_pkt)
    assert dec_fec["protocol"] == "uu_kcp_rsfec"
    assert dec_fec["protected_kcp_sns"] == [100, 102, 104]
    assert (dec_fec["original_count_k"], dec_fec["protected_count_m"], dec_fec["fec_index"]) == (4, 2, 1)

    # Loss feedback 'W' 37B packet
    fb_pkt = wc.encode_kcp_loss_feedback(
        total_expected_pkts=100,
        raw_lost_pkts=10,
        post_fec_lost_pkts=2,
        fec_recovered_pkts=8,
        fec_recv_pkts=15,
        dup_or_resend_pkts=1,
        feedback_seq_or_rtt=44,
    )
    assert len(fb_pkt) == 37
    dec_fb = wc.decode_auto(fb_pkt)
    assert dec_fb["protocol"] == "uu_kcp_feedback"
    assert dec_fb["raw_loss_pct"] == 10.0
    assert dec_fb["post_fec_loss_pct"] == 2.0


def test_term_v1_codec_bounds_and_cli_jsonl(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    open_frame = wc.encode_term_frame(0x01, {"shell": "bash", "cols": 80, "rows": 24}, session_id=7, flags=2)
    dec_open = wc.decode_auto(open_frame)
    assert dec_open["protocol"] == "uu_term"
    assert dec_open["type_name"] == "OPEN"
    assert dec_open["session_id"] == 7
    assert dec_open["payload_json"]["cols"] == 80

    with pytest.raises(ValueError, match="exceeds 1 MiB cap"):
        wc.encode_term_frame(0x02, b"A" * (wc.TERM_MAX_PAYLOAD + 1))

    jsonl_path = tmp_path / "frames.jsonl"
    stdin_frame = wc.encode_term_frame(0x02, "ls -la\n", session_id=7)
    jsonl_path.write_text(
        json.dumps({"hex": open_frame.hex()}) + "\n" + json.dumps({"hex": stdin_frame.hex()}) + "\n",
        encoding="utf-8",
    )
    rc = wc.main(["decode", "--jsonl", str(jsonl_path)])
    assert rc == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert len(cli_out) == 2
    assert cli_out[0]["type_name"] == "OPEN"
    assert cli_out[1]["payload_text"] == "ls -la\n"


def test_wireshark_lua_dissector_with_tshark(tmp_path: Path) -> None:
    tshark = _find_tshark()
    if tshark is None:
        pytest.skip("tshark not installed on host")

    pcap_path = tmp_path / "sample_uu.pcap"
    assert wc.main(["write-sample-pcap", "--out", str(pcap_path)]) == 0
    assert pcap_path.is_file()

    proc = subprocess.run(
        [tshark, "-X", f"lua_script:{LUA_SCRIPT}", "-r", str(pcap_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert proc.returncode == 0, f"tshark failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "Lua: Error" not in proc.stderr
    assert "UU-KCP" in proc.stdout
    assert "CM256 RS-FEC Parity grp=7 (k=6, m=2, idx=0)" in proc.stdout
    assert "KCP Loss Feedback total=200 raw_lost=6 fec_recovered=5" in proc.stdout
    assert "UU-TERM" in proc.stdout
    assert "TERM OPEN (sid=0" in proc.stdout
    assert "UU-GVPB" in proc.stdout
    assert "gv_pb.Message seq=108 which=rpc_request" in proc.stdout
    assert "UU-QUIC-DC" in proc.stdout
    assert "DCEP_OPEN(BINARY_DATA_CHANNEL,sid=4) + TERM(sid=4)" in proc.stdout


def test_quic_datachannel_stream_codec_and_wi011_binary_anchors() -> None:
    dcep_frame = wc.encode_quic_dc_frame(wc.encode_dcep_open("CONTROL_DATA_CHANNEL"), sid=1, msg_type=2)
    term_inner = wc.encode_term_frame(0x02, "pwd\n", session_id=9)
    bin_frame = wc.encode_quic_dc_frame(term_inner, sid=4, msg_type=1)
    txt_frame = wc.encode_quic_dc_frame('{"ping":1}', sid=2, msg_type=3)

    dec = wc.decode_auto(dcep_frame + bin_frame + txt_frame)
    assert dec["protocol"] == "uu_quic_dc"
    assert dec["frame_count"] == 3
    assert dec["frames"][0]["dcep"]["label"] == "CONTROL_DATA_CHANNEL"
    assert dec["frames"][1]["inner"]["protocol"] == "uu_term"
    assert dec["frames"][1]["inner"]["payload_text"] == "pwd\n"
    assert dec["frames"][2]["payload_json"] == {"ping": 1}

    if not MAIN_BIN.is_file():
        pytest.skip("Extracted Mach-O binary not present in scratch/ipa_extract")
    data = MAIN_BIN.read_bytes()
    for fo, expected in [
        (0x241ED32, b"1.10.0\x00"),
        (0x240432E, b"OpenSSL 1.1.1w+quic"),
        (0x23B02BB, b"p2p/base/quic_transport.cc\x00"),
        (0x21BF46F, b"x-uuremote-quic\x00"),
        (0x21BF47F, b"x-transport-quic\x00"),
        (0x23B0F0A, b"TLS_AES_256_GCM_SHA384\x00"),
        (0x23975ED, b"src/decoder/video/decrypt_config.cpp\x00"),
        (0x214DF28, b"MTLB"),
    ]:
        assert data[fo : fo + len(expected)] == expected
    assert struct.unpack_from("<Q", data, 0x214DF20)[0] == 0x1C28
    # MetalRendererOutput::configureForFrame:outputMode:videoTrack: @ 0x10152d120 rejects outputMode == 1 (HDR) with 2
    assert struct.unpack_from("<4I", data, 0x152D120) == (0x7100047F, 0x54000061, 0x52800040, 0xD65F03C0)


def test_wi012_signplugin_xlog_assistance_and_abilitys_anchors() -> None:
    if not MAIN_BIN.is_file():
        pytest.skip("Extracted Mach-O binary not present in scratch/ipa_extract")
    data = MAIN_BIN.read_bytes()
    for fo, expected in [
        (0x22C83E0, b"X-Param-client-id\x00"),
        (0x22C8400, b"X-Param-System-ID\x00"),
        (0x22C8420, b"X-Param-device-id\x00"),
        (0x238E7F7, b"MARS_PATH: release/2024-t2.1\x00"),
        (0x238E814, b"MARS_REVISION: 38eea3ee\x00"),
        (0x23963FD, b"streamer-log-2026-08\x00"),
        (0x233F540, b"/api/v1/tool/fp/token/of/log/archive\x00"),
        (0x233F9F0, b"/api/v1/room/join/share/by_code\x00"),
        (0x233EF60, b"/api/v2/room/share/control_mode\x00"),
        (0x233EF30, b"/api/v2/room/join/share/by_confirmation\x00"),
        (0x233EF00, b"/api/v2/room/share/cancel_remote_assist\x00"),
    ]:
        assert data[fo : fo + len(expected)] == expected

    # Mars xlog LogCrypt::GetHeaderLen() == 73 (0x49), GetTailerLen() == 1, 16-round TEA (mov w14, #0x10)
    assert struct.unpack_from("<4I", data, 0x13C773C) == (0x52800920, 0xD65F03C0, 0x52800020, 0xD65F03C0)
    assert struct.unpack_from("<I", data, 0x13C79D8)[0] == 0x5280020E

    # Embedded cross-platform abilitys JSON @ 0x102314930 (10,950 B, 62 distinct features across 4 host platforms)
    ability_raw = data[0x2314930 : 0x2314930 + 11000].split(b"\x00", 1)[0]
    assert len(ability_raw) == 10950
    platforms = json.loads(ability_raw.decode("utf-8"))
    by_plat = {entry["platform"]: entry["abilitys"] for entry in platforms}
    assert {k: len(v) for k, v in by_plat.items()} == {1: 59, 2: 2, 4: 37, 51: 36}
    distinct_features = {item["feature"] for items in by_plat.values() for item in items}
    assert len(distinct_features) == 62
    assert "port_mapping" in distinct_features
