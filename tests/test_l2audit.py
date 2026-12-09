import os
import socket
import struct

import pytest

from l2audit import _pcap as pcap
from l2audit import cli

FIXTURE = os.path.join(os.path.dirname(__file__), "data", "switchport.pcap")
SW = bytes.fromhex("001a2b3c4d01")


def frames():
    return list(pcap.read_file(FIXTURE))


# -- the recorded switch port -------------------------------------------------------------------------------------

def test_fixture_decodes_every_protocol():
    rows = cli.collect(frames())
    assert sorted({r["protocol"] for r in rows}) == ["cdp", "dtp", "eigrp", "hsrp", "lacp", "lldp", "ospf", "pagp", "rip", "stp",
                                                        "vrrp", "vtp"]
    by = {r["protocol"]: r for r in rows}
    assert by["cdp"]["platform"] == "cisco WS-C2960X-48FPD-L" and by["cdp"]["management_ip"] == ["10.77.0.2"]
    assert by["cdp"]["native_vlan"] == 1 and by["cdp"]["voice_vlan"] == 110 and "15.2(2)E6" in by["cdp"]["software"]
    assert by["lldp"]["voice_vlan"] == 110 and by["lldp"]["native_vlan"] == 1 and by["lldp"]["system_name"] == "SW-ACCESS-01"
    assert by["dtp"]["status"] == "access/desirable" and by["dtp"]["encapsulation"] == "802.1Q"
    assert by["vtp"]["domain"] == "LAB" and by["vtp"]["revision"] == 42
    assert by["hsrp"]["password"] == "cisco" and by["hsrp"]["virtual_ip"] == "10.77.0.1" and by["hsrp"]["state"] == "active"
    assert {r.get("mode") for r in rows if r["protocol"] == "stp"} == {None, "PVST+"}


def test_fixture_findings():
    checks = [f.check for f in cli.findings(cli.collect(frames()), "eth0")]
    assert sorted(set(checks)) == ["l2-cdp-disclosure", "l2-dtp-negotiable", "l2-eigrp-no-auth", "l2-hsrp-weak-auth",
                                   "l2-lacp-offered", "l2-lldp-disclosure", "l2-ospf-no-auth", "l2-pagp-offered", "l2-rip-no-auth", "l2-stp-default-priority",
                                   "l2-voice-vlan", "l2-vrrp-weak-auth", "l2-vtp-advertisements"]
    assert checks.count("l2-stp-default-priority") == 1          # one root, seen as STP and PVST+


def test_cli_reads_pcap(tmp_path, capsys):
    out = tmp_path / "r.json"
    assert cli.main(["--pcap", FIXTURE, "-q", "-o", str(out)]) == 0
    assert b"l2-dtp-negotiable" in out.read_bytes()


# -- single frames ------------------------------------------------------------------------------------------------

def snap(pid, payload, dst=bytes.fromhex("01000ccccccc")):
    llc = b"\xaa\xaa\x03\x00\x00\x0c" + struct.pack(">H", pid) + payload
    return dst + SW + struct.pack(">H", len(llc)) + llc


def tlv(t, v):
    return struct.pack(">HH", t, len(v) + 4) + v


def ip(src, proto, payload, dport=None):
    if dport:
        payload = struct.pack(">HHHH", dport, dport, 8 + len(payload), 0) + payload
        proto = 17
    h = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 1, proto, 0, socket.inet_aton(src), socket.inet_aton("224.0.0.2"))
    return bytes.fromhex("01005e000002") + SW + b"\x08\x00" + h + payload


def one(fr):
    return cli.findings(cli.collect([(0.0, fr)]), "eth0")


def test_dtp_forced_access_is_low():
    f = one(snap(0x2004, b"\x01" + tlv(2, b"\x02")))
    assert [(x.check, x.severity) for x in f] == [("l2-dtp-enabled", "low")]


def test_dtp_trunk_already():
    f = one(snap(0x2004, b"\x01" + tlv(2, b"\x81")))
    assert f[0].check == "l2-dtp-negotiable" and "IS a trunk" in f[0].detail


def test_hsrp_md5_is_fine_and_v2_text_is_not():
    v1md5 = struct.pack(">8B", 0, 0, 16, 3, 10, 100, 1, 0) + b"\x00" * 8 + socket.inet_aton("10.0.0.1") + b"\x04\x1c" + b"\x00" * 26
    assert one(ip("10.0.0.2", 17, v1md5, 1985)) == []
    state = bytes([2, 0, 16, 4]) + struct.pack(">H", 5) + b"\x00" * 6 + struct.pack(">III", 150, 3000, 10000) + socket.inet_aton("10.0.0.1") + b"\x00" * 12
    v2 = bytes([1, 40]) + state + bytes([3, 8]) + b"secret\x00\x00"
    f = one(ip("10.0.0.2", 17, v2, 2029))
    assert f[0].check == "l2-hsrp-weak-auth" and f[0].evidence["password"] == "secret" and f[0].evidence["priority"] == 150


def test_ospf_plain_and_md5():
    def pkt(autype, auth):
        return struct.pack(">BBH", 2, 1, 44) + socket.inet_aton("1.1.1.1") + socket.inet_aton("0.0.0.0") + struct.pack(">HH", 0, autype) + auth + b"\x00" * 20
    f = one(ip("10.0.0.9", 89, pkt(1, b"ospfpass")))
    assert f[0].evidence["password"] == "ospfpass" and f[0].evidence["router_id"] == "1.1.1.1"
    assert one(ip("10.0.0.9", 89, pkt(2, b"\x00\x00\x01\x10\x00\x00\x00\x01"))) == []


def test_rip_md5_and_v1():
    md5 = b"\x02\x02\x00\x00" + struct.pack(">HH", 0xFFFF, 3) + b"\x00" * 16 + b"\x00" * 20
    assert one(ip("10.0.0.9", 17, md5, 520)) == []
    v1 = b"\x02\x01\x00\x00" + b"\x00" * 20
    assert one(ip("10.0.0.9", 17, v1, 520))[0].check == "l2-rip-no-auth"


def test_eigrp_with_auth_tlv():
    hdr = struct.pack(">BBHIIIHH", 2, 5, 0, 0, 0, 0, 0, 10)
    assert one(ip("10.0.0.9", 88, hdr + tlv(2, struct.pack(">H", 2) + b"\x00" * 20))) == []


def test_vrrp_v3_and_stp_priority():
    v3 = bytes([0x31, 7, 100, 1, 0, 100, 0, 0]) + socket.inet_aton("10.0.0.1")
    f = one(ip("10.0.0.3", 112, v3))
    assert f[0].check == "l2-vrrp-weak-auth" and "no authentication" in f[0].evidence["auth"]
    bid = struct.pack(">H", 4096 + 1) + SW
    b = struct.pack(">HBBB", 0, 0, 0, 0) + bid + struct.pack(">I", 0) + bid + struct.pack(">H", 0x8001) + b"\x00" * 8
    llc = b"\x42\x42\x03" + b
    stp = bytes.fromhex("0180c2000000") + SW + struct.pack(">H", len(llc)) + llc
    assert one(stp) == []                                            # root pinned at 4096


def test_tagged_frames():
    fr = bytes.fromhex("ffffffffffff") + SW + b"\x81\x00\x00\x64" + b"\x08\x06" + b"\x00" * 28
    f = one(fr)
    assert f[0].check == "l2-tagged-frames" and f[0].evidence["vlans"] == [100]


def test_unrelated_traffic_ignored():
    assert cli.classify(bytes.fromhex("ffffffffffff") + SW + b"\x08\x06" + b"\x00" * 28) is None
    assert cli.collect([(0.0, b"\x00" * 10)]) == []


# -- capture files ------------------------------------------------------------------------------------------------

def test_write_and_reread(tmp_path):
    p = tmp_path / "x.pcap"
    assert pcap.write_file(str(p), frames()) == 13
    assert [f for _, f in pcap.read_file(str(p))] == [f for _, f in frames()]


def test_pcapng_and_linux_cooked(tmp_path):
    fr = frames()[0][1]                                              # CDP: 802.3 + LLC
    sll = struct.pack(">HHH", 0, 1, 6) + SW + b"\x00\x00" + struct.pack(">H", 4) + fr[14:]

    def block(t, body):
        body += b"\x00" * ((4 - len(body) % 4) % 4)
        return struct.pack("<II", t, len(body) + 12) + body + struct.pack("<I", len(body) + 12)
    data = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack("<HHI", pcap.LINK_SLL, 0, 0)) \
        + block(6, struct.pack("<IIIII", 0, 0, 1000000, len(sll), len(sll)) + sll)
    p = tmp_path / "x.pcapng"
    p.write_bytes(data)
    got = list(pcap.read_file(str(p)))
    assert len(got) == 1 and got[0][0] == 1.0
    assert cli.decode(got[0][1])[0] == "cdp"


def test_not_a_capture(tmp_path):
    p = tmp_path / "x.txt"
    p.write_bytes(b"hello world, this is not a capture file")
    with pytest.raises(ValueError):
        list(pcap.read_file(str(p)))


def test_live_capture_needs_linux(monkeypatch):
    monkeypatch.delattr(pcap.socket, "AF_PACKET", raising=False)
    with pytest.raises(pcap.CaptureError):
        pcap.capture("eth0", 1)


# -- link aggregation ---------------------------------------------------------------------------------------------

def lacpdu(state, partner=b"\x00" * 6):
    actor = struct.pack(">BBH", 1, 20, 32768) + SW + struct.pack(">HHHB", 7, 32768, 3, state) + b"\x00" * 3
    part = struct.pack(">BBH", 2, 20, 32768) + partner + struct.pack(">HHHB", 7, 32768, 9, 0x3D) + b"\x00" * 3
    body = b"\x01\x01" + actor + part + struct.pack(">BBH", 3, 16, 0x8000) + b"\x00" * 12 + b"\x00\x00" + b"\x00" * 50
    return bytes.fromhex("0180c2000002") + SW + struct.pack(">H", 0x8809) + body


def test_lacp_active_and_passive():
    proto, key, d = cli.decode(lacpdu(0x45))
    assert proto == "lacp" and key == "00:1a:2b:3c:4d:01" and d["mode"] == "active" and d["actor_key"] == 7
    assert d["actor_state"] == ["active", "aggregatable", "defaulted"] and d["partnered"] is False
    f = cli.findings(cli.collect([(0, lacpdu(0x45))]), "eth0")
    assert [(x.check, x.severity) for x in f] == [("l2-lacp-offered", "medium")] and "no partner yet" in f[0].detail
    proto, key, d = cli.decode(lacpdu(0x3C, partner=bytes.fromhex("aabbccddeeff")))
    assert d["mode"] == "passive" and d["partnered"] is True and d["partner_system"] == "aa:bb:cc:dd:ee:ff"
    assert cli.findings(cli.collect([(0, lacpdu(0x3C))]), "eth0")[0].severity == "low"


def test_marker_pdu_ignored():
    fr = bytes.fromhex("0180c2000002") + SW + struct.pack(">H", 0x8809) + b"\x02\x01" + b"\x00" * 40
    assert cli.decode(fr) is None


def test_pagp_auto():
    body = struct.pack(">BB", 1, 0x02) + SW + b"\x00" * 34 + struct.pack(">HH", 0, 1) + tlv(2, b"Gi0/5")
    proto, key, d = cli.decode(snap(0x0104, body))
    assert proto == "pagp" and d["mode"] == "auto" and d["port"] == "Gi0/5"
    f = cli.findings(cli.collect([(0, snap(0x0104, body))]), "eth0")
    assert [(x.check, x.severity) for x in f] == [("l2-pagp-offered", "low")]
