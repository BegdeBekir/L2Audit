"""L2Audit — what the switch port and the segment give away, by listening only.

Switches and routers announce themselves on every access port: CDP / LLDP (model, software, management IP, native and
voice VLAN), DTP (whether the port would become a trunk — VLAN hopping), VTP, spanning tree (who is root, with which
priority), first-hop redundancy (HSRP / VRRP / GLBP and their passwords) and routing protocols (OSPF / EIGRP / RIP
without authentication). L2Audit captures for a while — or reads a pcap — decodes these frames and reports the
attacks each one opens. It never sends a frame."""
from __future__ import annotations

import asyncio
import ipaddress
import struct

from . import __version__
from . import _core as core
from . import _pcap as pcap

CISCO_OUI = b"\x00\x00\x0c"
DTP_ADMIN = {1: "on", 2: "off", 3: "desirable", 4: "auto"}
LACP_STATE = [(0x01, "active"), (0x02, "short-timeout"), (0x04, "aggregatable"), (0x08, "in-sync"), (0x10, "collecting"),
              (0x20, "distributing"), (0x40, "defaulted"), (0x80, "expired")]
HSRP_STATES = {0: "initial", 1: "learn", 2: "listen", 4: "speak", 8: "standby", 16: "active"}


def mac(b: bytes) -> str:
    return ":".join("%02x" % x for x in b)


def ip4(b: bytes) -> str:
    return str(ipaddress.IPv4Address(b))


def u16(b: bytes, o: int) -> int:
    return struct.unpack_from(">H", b, o)[0]


def u32(b: bytes, o: int) -> int:
    return struct.unpack_from(">I", b, o)[0]


def text(b: bytes) -> str:
    return b.split(b"\x00")[0].decode("utf-8", "replace").strip()


# --------------------------------------------------------------------------- framing

def classify(fr: bytes):
    """-> (kind, info) for the frames L2Audit decodes, else None. kind: snap / stp / ether / ip."""
    if len(fr) < 14:
        return None
    off, vlans = 12, []
    t = u16(fr, off)
    while t in (0x8100, 0x88A8) and off + 6 <= len(fr):
        vlans.append(u16(fr, off + 2) & 0x0FFF)
        off += 4
        t = u16(fr, off)
    off += 2
    base = {"dst": mac(fr[:6]), "src": mac(fr[6:12]), "vlans": vlans}
    if t <= 1500:
        p = fr[off:off + t]
        if len(p) >= 8 and p[0] == 0xAA and p[1] == 0xAA:
            return "snap", dict(base, oui=p[3:6], pid=u16(p, 6), data=p[8:])
        if len(p) >= 3 and p[0] == 0x42 and p[1] == 0x42:
            return "stp", dict(base, data=p[3:])
        return None
    if t in (0x88CC, 0x888E, 0x8809):
        return "ether", dict(base, type=t, data=fr[off:])
    if t == 0x0800 and len(fr) >= off + 20:
        h = fr[off:]
        ihl = (h[0] & 0x0F) * 4
        proto = h[9]
        info = dict(base, proto=proto, ip_src=ip4(h[12:16]), ip_dst=ip4(h[16:20]), data=h[ihl:])
        if proto in (88, 89, 112):
            return "ip", info
        if proto == 17 and len(h) >= ihl + 8:
            sport, dport = u16(h, ihl), u16(h, ihl + 2)
            if dport in (1985, 2029, 3222, 520):
                return "ip", dict(info, sport=sport, dport=dport, data=h[ihl + 8:])
        return None
    if vlans:
        return "tagged", base
    return None


# --------------------------------------------------------------------------- protocol decoders

def tlvs16(data: bytes, off: int, inclusive: bool = True):
    while off + 4 <= len(data):
        t, ln = u16(data, off), u16(data, off + 2)
        body_len = ln - 4 if inclusive else ln
        if body_len < 0:
            break
        yield t, data[off + 4:off + 4 + body_len]
        off += 4 + body_len


def cdp(data: bytes) -> dict:
    out = {"version": data[0] if data else 0}
    for t, v in tlvs16(data, 4):
        if t == 0x0001:
            out["device_id"] = text(v)
        elif t in (0x0002, 0x0016) and len(v) >= 4:
            addrs, o = [], 4
            for _ in range(u32(v, 0)):
                if o + 2 > len(v):
                    break
                plen = v[o + 1]
                proto = v[o + 2:o + 2 + plen]
                alen = u16(v, o + 2 + plen)
                a = v[o + 4 + plen:o + 4 + plen + alen]
                if proto == b"\xcc" and alen == 4:
                    addrs.append(ip4(a))
                o += 4 + plen + alen
            out["management_ip" if t == 0x0016 else "addresses"] = addrs
        elif t == 0x0003:
            out["port"] = text(v)
        elif t == 0x0005:
            out["software"] = " ".join(text(v).split())[:200]
        elif t == 0x0006:
            out["platform"] = text(v)
        elif t == 0x0009:
            out["vtp_domain"] = text(v)
        elif t == 0x000A and len(v) >= 2:
            out["native_vlan"] = u16(v, 0)
        elif t == 0x000E and len(v) >= 3:
            out["voice_vlan"] = u16(v, 1)
    return out


def dtp(data: bytes) -> dict:
    out = {}
    for t, v in tlvs16(data, 1):
        if t == 1:
            out["domain"] = text(v)
        elif t == 2 and v:
            out["status"] = "%s/%s" % ("trunk" if v[0] & 0x80 else "access", DTP_ADMIN.get(v[0] & 0x07, "?"))
            out["admin"] = DTP_ADMIN.get(v[0] & 0x07, "?")
            out["trunking"] = bool(v[0] & 0x80)
        elif t == 3 and v:
            out["encapsulation"] = {0xA5: "802.1Q", 0xA0: "802.1Q", 0x45: "ISL", 0x40: "ISL", 0x05: "negotiate"}.get(v[0], "0x%02x" % v[0])
        elif t == 4 and len(v) >= 6:
            out["neighbor"] = mac(v[:6])
    return out


def vtp(data: bytes) -> dict:
    if len(data) < 4:
        return {}
    out = {"version": data[0], "code": {1: "summary", 2: "subset", 3: "request", 4: "join"}.get(data[1], data[1])}
    if data[1] in (1, 2) and len(data) >= 40:
        out["domain"] = text(data[4:4 + min(data[3], 32)])
        out["revision"] = u32(data, 36)
        if data[1] == 1 and len(data) >= 44:
            out["updater"] = ip4(data[40:44])
    return out


def bpdu(data: bytes) -> dict:
    if len(data) < 35 or u16(data, 0) != 0:
        return {}
    ver, typ = data[2], data[3]
    out = {"version": {0: "STP", 2: "RSTP", 3: "MSTP"}.get(ver, str(ver)), "type": {0: "config", 2: "RST", 0x80: "TCN"}.get(typ, typ)}
    if typ == 0x80:
        return out
    root = u16(data, 5)
    out.update(root_priority=root & 0xF000, root_vlan=root & 0x0FFF, root_mac=mac(data[7:13]), root_cost=u32(data, 13),
               bridge_priority=u16(data, 17) & 0xF000, bridge_mac=mac(data[19:25]), port_id="0x%04x" % u16(data, 25),
               topology_change=bool(data[4] & 0x01))
    return out


def lldp(data: bytes) -> dict:
    out, off = {}, 0
    while off + 2 <= len(data):
        h = u16(data, off)
        t, ln = h >> 9, h & 0x1FF
        v = data[off + 2:off + 2 + ln]
        off += 2 + ln
        if t == 0:
            break
        if t == 1 and v:
            out["chassis"] = mac(v[1:7]) if v[0] == 4 and len(v) >= 7 else text(v[1:])
        elif t == 2 and v:
            out["port"] = mac(v[1:7]) if v[0] == 3 and len(v) >= 7 else text(v[1:])
        elif t == 4:
            out["port_description"] = text(v)
        elif t == 5:
            out["system_name"] = text(v)
        elif t == 6:
            out["software"] = " ".join(text(v).split())[:200]
        elif t == 8 and len(v) >= 2:
            alen, sub = v[0], v[1]
            if sub == 1 and alen == 5:
                out.setdefault("management_ip", []).append(ip4(v[2:6]))
        elif t == 127 and len(v) >= 4:
            oui, sub = v[:3], v[3]
            if oui == b"\x00\x80\xc2" and sub == 1 and len(v) >= 6:
                out["native_vlan"] = u16(v, 4)
            elif oui == b"\x00\x12\xbb" and sub == 2 and len(v) >= 8:
                app = v[4]
                pol = int.from_bytes(v[5:8], "big")
                if app in (1, 2) and not pol & 0x800000:          # voice / voice signalling, policy known
                    out["voice_vlan"] = (pol >> 9) & 0x0FFF
    return out


def lacp(data: bytes) -> dict:
    """IEEE 802.3ad / 802.1AX LACPDU (slow protocols subtype 1): actor and partner system, key, port and state."""
    if len(data) < 2 or data[0] != 1:
        return {}
    out = {"version": data[1]}
    off = 2
    while off + 2 <= len(data):
        t, ln = data[off], data[off + 1]
        if t == 0 or ln < 2:
            break
        v = data[off + 2:off + ln]
        if t in (1, 2) and len(v) >= 15:
            who = "actor" if t == 1 else "partner"
            state = v[14]
            out[who + "_system"] = mac(v[2:8])
            out[who + "_priority"] = u16(v, 0)
            out[who + "_key"] = u16(v, 8)
            out[who + "_port"] = u16(v, 12)
            out[who + "_state"] = [n for bit, n in LACP_STATE if state & bit]
        off += ln
    out["mode"] = "active" if "active" in out.get("actor_state", []) else "passive"
    out["partnered"] = out.get("partner_system", "00:00:00:00:00:00") != "00:00:00:00:00:00" and \
        "defaulted" not in out.get("actor_state", [])
    return out


def pagp(data: bytes) -> dict:
    """Cisco PAgP (SNAP pid 0x0104): version, auto / desirable mode, device id, port name from the TLVs."""
    if len(data) < 8 or data[0] != 1:
        return {}
    flags = data[1]
    out = {"version": 1, "mode": "auto" if flags & 0x02 else "desirable", "device_id": mac(data[2:8])}
    off = 46                                                       # 2 + local (20) + partner (20) + counts (4)
    if len(data) >= off:
        for t, v in tlvs16(data, off):
            if t == 1:
                out["device_name"] = text(v)
            elif t == 2:
                out["port"] = text(v)
    return out


def hsrp(data: bytes, port: int) -> dict:
    if port == 1985 and len(data) >= 20 and data[0] == 0:
        out = {"version": 1, "state": HSRP_STATES.get(data[2], data[2]), "priority": data[5], "group": data[6],
               "virtual_ip": ip4(data[16:20])}
        if len(data) > 20 and data[20] == 4:
            out["auth"] = "md5"
        else:
            pw = text(data[8:16])
            out["auth"] = "plain text" if pw else "none"
            out["password"] = pw
        return out
    if port == 2029:
        out, off = {"version": 2, "auth": "none"}, 0
        while off + 2 <= len(data):
            t, ln = data[off], data[off + 1]
            v = data[off + 2:off + 2 + ln]
            if t == 1 and len(v) >= 40:
                out.update(state=HSRP_STATES.get(v[2], v[2]), group=u16(v, 4), priority=u32(v, 12),
                           virtual_ip=ip4(v[24:28]) if v[3] == 4 else str(ipaddress.IPv6Address(v[24:40])))
            elif t == 3:
                out["auth"], out["password"] = "plain text", text(v)
            elif t == 4:
                out["auth"] = "md5"
            off += 2 + ln
        return out if "state" in out else {}
    return {}


def glbp(data: bytes) -> dict:
    if len(data) < 12 or data[0] != 1:
        return {}
    out, off = {"group": u16(data, 2), "auth": "none"}, 12
    while off + 2 <= len(data):
        t, ln = data[off], data[off + 1]
        if ln < 2:
            break
        v = data[off + 2:off + ln]
        if t == 1 and len(v) >= 26:
            out["virtual_ip"] = ip4(v[22:26]) if v[21] == 4 else ""
            out["priority"] = v[5] if len(v) > 5 else None
        elif t == 3 and v:
            out["auth"] = {1: "plain text", 2: "md5", 3: "md5 key chain"}.get(v[0], "type %d" % v[0])
            if v[0] == 1:
                out["password"] = text(v[2:2 + v[1]]) if len(v) > 2 else ""
        off += ln
    return out


def vrrp(data: bytes) -> dict:
    if len(data) < 8:
        return {}
    ver = data[0] >> 4
    out = {"version": ver, "vrid": data[1], "priority": data[2]}
    n = data[3]
    if ver == 2:
        out["auth"] = {0: "none", 1: "plain text", 2: "ip ah"}.get(data[4], str(data[4]))
        out["virtual_ip"] = ", ".join(ip4(data[8 + 4 * i:12 + 4 * i]) for i in range(n) if len(data) >= 12 + 4 * i)
        if data[4] == 1 and len(data) >= 16 + 4 * n:
            out["password"] = text(data[8 + 4 * n:16 + 4 * n])
    elif ver == 3:
        out["auth"] = "none (VRRPv3 has no authentication)"
        out["virtual_ip"] = ", ".join(ip4(data[8 + 4 * i:12 + 4 * i]) for i in range(n) if len(data) >= 12 + 4 * i)
    return out


def ospf(data: bytes) -> dict:
    if len(data) < 24 or data[0] != 2:
        return {}
    at = u16(data, 14)
    out = {"type": {1: "hello", 2: "db description", 3: "ls request", 4: "ls update", 5: "ls ack"}.get(data[1], data[1]),
           "router_id": ip4(data[4:8]), "area": ip4(data[8:12]), "auth": {0: "none", 1: "plain text", 2: "md5"}.get(at, str(at))}
    if at == 1:
        out["password"] = text(data[16:24])
    return out


def eigrp(data: bytes) -> dict:
    if len(data) < 20 or data[0] != 2:
        return {}
    out = {"opcode": {1: "update", 3: "query", 4: "reply", 5: "hello"}.get(data[1], data[1]), "as": u16(data, 18), "auth": "none"}
    for t, v in tlvs16(data, 20):
        if t == 0x0002:
            out["auth"] = {2: "md5", 3: "sha256"}.get(u16(v, 0) if len(v) >= 2 else 0, "present")
    return out


def rip(data: bytes) -> dict:
    if len(data) < 4 or data[1] not in (1, 2):
        return {}
    out = {"version": data[1], "command": {1: "request", 2: "response"}.get(data[0], data[0]), "auth": "none"}
    if data[1] == 2 and len(data) >= 24 and u16(data, 4) == 0xFFFF:
        at = u16(data, 6)
        out["auth"] = {2: "plain text", 3: "md5"}.get(at, str(at))
        if at == 2:
            out["password"] = text(data[8:24])
    routes = (len(data) - 4) // 20 - (0 if out["auth"] == "none" else 1)
    out["routes"] = max(routes, 0)
    return out


def decode(fr: bytes):
    """-> (protocol, key, fields) or None."""
    c = classify(fr)
    if not c:
        return None
    kind, i = c
    vl = {"vlan": i["vlans"][0]} if i["vlans"] else {}
    if kind == "snap" and i["oui"] == CISCO_OUI:
        pid = i["pid"]
        if pid == 0x2000:
            d = cdp(i["data"])
            return "cdp", d.get("device_id", i["src"]), dict(d, source=i["src"], **vl)
        if pid == 0x2004:
            return "dtp", i["src"], dict(dtp(i["data"]), source=i["src"], **vl)
        if pid == 0x0104:
            d = pagp(i["data"])
            return ("pagp", d.get("device_id", i["src"]), dict(d, source=i["src"], **vl)) if d else None
        if pid == 0x2003:
            d = vtp(i["data"])
            return "vtp", d.get("domain", i["src"]), dict(d, source=i["src"], **vl)
        if pid == 0x010B:
            d = bpdu(i["data"])
            return ("stp", "pvst %s vlan %s" % (d.get("root_mac"), d.get("root_vlan")), dict(d, mode="PVST+", source=i["src"], **vl)) if d else None
        return None
    if kind == "stp":
        d = bpdu(i["data"])
        return ("stp", "%s vlan %s" % (d.get("root_mac"), d.get("root_vlan")), dict(d, source=i["src"], **vl)) if d else None
    if kind == "ether":
        if i["type"] == 0x88CC:
            d = lldp(i["data"])
            return "lldp", d.get("system_name") or d.get("chassis") or i["src"], dict(d, source=i["src"], **vl)
        if i["type"] == 0x8809:
            d = lacp(i["data"])
            return ("lacp", d.get("actor_system", i["src"]), dict(d, source=i["src"], **vl)) if d else None
        return "eapol", i["src"], dict(source=i["src"], **vl)
    if kind == "tagged":
        return "dot1q", str(i["vlans"][0]), {"source": i["src"], "vlan": i["vlans"][0]}
    if kind == "ip":
        src = {"source": i["ip_src"], **vl}
        if i["proto"] == 112:
            d = vrrp(i["data"])
            return ("vrrp", "%s vrid %s" % (i["ip_src"], d.get("vrid")), dict(d, **src)) if d else None
        if i["proto"] == 89:
            d = ospf(i["data"])
            return ("ospf", i["ip_src"], dict(d, **src)) if d else None
        if i["proto"] == 88:
            d = eigrp(i["data"])
            return ("eigrp", i["ip_src"], dict(d, **src)) if d else None
        dport = i.get("dport")
        if dport in (1985, 2029):
            d = hsrp(i["data"], dport)
            return ("hsrp", "%s group %s" % (i["ip_src"], d.get("group")), dict(d, **src)) if d else None
        if dport == 3222:
            d = glbp(i["data"])
            return ("glbp", "%s group %s" % (i["ip_src"], d.get("group")), dict(d, **src)) if d else None
        if dport == 520:
            d = rip(i["data"])
            return ("rip", i["ip_src"], dict(d, **src)) if d else None
    return None


# --------------------------------------------------------------------------- analysis

def collect(frames) -> list[dict]:
    seen: dict = {}
    for ts, fr in frames:
        try:
            d = decode(fr)
        except (struct.error, IndexError, ValueError):
            continue
        if not d:
            continue
        proto, key, fields = d
        r = seen.get((proto, key))
        if r is None:
            r = seen[(proto, key)] = {"protocol": proto, "key": key, "count": 0, "first": ts, **fields}
        else:
            for k, v in fields.items():
                r.setdefault(k, v)
        r["count"] += 1
        r["last"] = ts
    return sorted(seen.values(), key=lambda r: (r["protocol"], str(r["key"])))


def summary(r: dict) -> str:
    p = r["protocol"]
    pick = {"cdp": ("platform", "port", "management_ip", "native_vlan", "voice_vlan", "vtp_domain"),
            "lldp": ("system_name", "port", "management_ip", "native_vlan", "voice_vlan"),
            "dtp": ("status", "domain", "encapsulation"), "vtp": ("version", "domain", "revision", "updater"),
            "stp": ("version", "mode", "root_priority", "root_mac", "root_cost"),
            "hsrp": ("version", "group", "state", "priority", "virtual_ip", "auth"),
            "vrrp": ("version", "vrid", "priority", "virtual_ip", "auth"), "glbp": ("group", "virtual_ip", "auth"),
            "ospf": ("router_id", "area", "auth"), "eigrp": ("as", "auth"), "rip": ("version", "routes", "auth"),
            "lacp": ("mode", "actor_system", "actor_key", "actor_port", "partner_system"),
            "pagp": ("mode", "device_name", "port", "device_id"),
            "eapol": (), "dot1q": ("vlan",)}.get(p, ())
    parts = []
    for k in pick:
        v = r.get(k)
        if v not in (None, "", []):
            parts.append("%s=%s" % (k, ", ".join(map(str, v)) if isinstance(v, list) else v))
    return " ".join(parts)


def findings(rows: list, iface: str) -> list[core.Finding]:
    out = []
    by = {}
    for r in rows:
        by.setdefault(r["protocol"], []).append(r)
    where = iface or "capture"

    def add(proto, check, title, sev, detail, ev, fix, host=None):
        out.append(core.Finding(host or where, None, check, title, sev, detail, ev, fix))

    for r in by.get("dtp", []):
        if r.get("trunking") or r.get("admin") in ("on", "desirable", "auto"):
            add("dtp", "l2-dtp-negotiable", "Switch port negotiates trunking (DTP %s)" % r.get("status"), "high",
                "The switch sends DTP from %s with status %s%s. A host that answers with DTP 'desirable' turns the port into an "
                "802.1Q trunk and reaches every VLAN on it (switch-spoofing VLAN hopping)." % (
                    r["source"], r.get("status"), " — the port already IS a trunk" if r.get("trunking") else ""),
                {"source": r["source"], "status": r.get("status"), "domain": r.get("domain", "")},
                "Set 'switchport mode access' and 'switchport nonegotiate' on every access port.")
        else:
            add("dtp", "l2-dtp-enabled", "Switch port still speaks DTP (%s)" % r.get("status"), "low",
                "DTP frames arrive from %s with status %s: the port is forced to access, but DTP is still on." % (r["source"], r.get("status")),
                {"source": r["source"], "status": r.get("status")}, "Add 'switchport nonegotiate' to access ports.")
    for r in by.get("vtp", []):
        if r.get("version") in (1, 2) and r.get("domain"):
            add("vtp", "l2-vtp-advertisements", "VTP v%s advertisements for domain %s" % (r["version"], r["domain"]), "medium",
                "VTP summaries for domain '%s' (revision %s, last updater %s) reach this port. A switch added with a higher "
                "revision — or a crafted VTP update if the domain has no password — rewrites or deletes the VLAN database "
                "of every switch in the domain." % (r["domain"], r.get("revision"), r.get("updater", "?")),
                {"domain": r["domain"], "revision": r.get("revision"), "updater": r.get("updater", "")},
                "Use VTP version 3 with a primary server and a password, or VTP transparent / off; never send VTP to access ports.")
    for proto, name in (("cdp", "CDP"), ("lldp", "LLDP")):
        for r in by.get(proto, []):
            info = {k: r[k] for k in ("device_id", "system_name", "platform", "software", "port", "management_ip", "native_vlan")
                    if r.get(k) not in (None, "", [])}
            add(proto, "l2-%s-disclosure" % proto, "%s announces %s to the access port" % (name, r.get("device_id") or r.get("system_name") or r["source"]),
                "low", "The neighbour discloses %s. This hands out the switch model and software version (for version-based "
                "exploits), its management address and the VLAN layout." % ", ".join("%s %s" % kv for kv in info.items()),
                info, "Disable %s on access ports ('no cdp enable' / 'no lldp transmit'), keep it on uplinks and phones only."
                % name)
            if r.get("voice_vlan") is not None:
                add(proto, "l2-voice-vlan", "%s advertises voice VLAN %s" % (name, r["voice_vlan"]), "medium",
                    "The switch tells any device on this port to use VLAN %s for voice. A laptop that answers like an IP phone "
                    "(%s) gets tagged access to the voice VLAN and the phones and call servers on it." % (
                        r["voice_vlan"], "CDP" if proto == "cdp" else "LLDP-MED"),
                    {"voice_vlan": r["voice_vlan"], "source": r["source"]},
                    "Authenticate phones (802.1X / MAB with a voice domain), and filter the voice VLAN to the call servers.")
    roots = {}
    for r in by.get("stp", []):
        if r.get("root_mac"):
            roots.setdefault((r["root_mac"], r.get("root_priority")), []).append(r)
    for (root, prio), rs in roots.items():
        if prio is not None and prio >= 32768:
            add("stp", "l2-stp-default-priority", "Spanning-tree root %s uses the default priority %d" % (root, prio), "medium",
                "BPDUs (%s) reach this port and the root bridge has priority %d, the default. Any bridge announcing a lower "
                "priority becomes root and draws the traffic of the segment through itself — unless BPDU Guard shuts this "
                "port first, which a listener cannot see." % (", ".join(sorted({x.get("mode") or x.get("version") for x in rs})), prio),
                {"root": root, "priority": prio, "vlans": sorted({x.get("root_vlan") for x in rs})},
                "Pin the root (spanning-tree vlan X root primary / priority 4096 on the core) and enable BPDU Guard and "
                "Root Guard on access ports.")
    for proto, name in (("hsrp", "HSRP"), ("vrrp", "VRRP"), ("glbp", "GLBP")):
        for r in by.get(proto, []):
            auth = r.get("auth", "")
            if auth.startswith("md5") or auth.startswith("ip ah") or auth.startswith("sha"):
                continue
            pw = r.get("password")
            add(proto, "l2-%s-weak-auth" % proto, "%s group %s (%s) %s" % (
                name, r.get("group", r.get("vrid")), r.get("virtual_ip", ""), "plain-text password '%s'" % pw if pw else "without authentication"),
                "high", "%s from %s for virtual gateway %s uses %s. Any host on the segment can announce a higher priority, "
                "take over the virtual IP and see the traffic of every host using that gateway." % (
                    name, r["source"], r.get("virtual_ip", "?"), "a plain-text password visible on the wire" if pw else auth or "no authentication"),
                {"source": r["source"], "virtual_ip": r.get("virtual_ip", ""), "auth": auth, "priority": r.get("priority"),
                 **({"password": pw} if pw else {})},
                "Configure MD5 / key-chain authentication (HSRP / GLBP) or IP AH where VRRP supports it, and filter the "
                "protocol on access ports.", host=r["source"])
    for proto, name, port_hint in (("ospf", "OSPF", "OSPF hellos"), ("eigrp", "EIGRP", "EIGRP packets"), ("rip", "RIP", "RIP updates")):
        for r in by.get(proto, []):
            auth = r.get("auth", "none")
            if auth not in ("none", "plain text"):
                continue
            pw = r.get("password")
            add(proto, "l2-%s-no-auth" % proto, "%s from %s %s" % (name, r["source"], "with plain-text password '%s'" % pw if pw else "without authentication"),
                "high", "%s arrive on this segment from %s with %s. A host speaking %s can form an adjacency and inject routes "
                "(a default route through itself, or black holes)." % (
                    port_hint, r["source"], "a plain-text password" if pw else "no authentication", name),
                {k: r[k] for k in ("source", "auth", "area", "router_id", "as", "version", "password") if r.get(k) not in (None, "")},
                "Enable cryptographic authentication (OSPF / EIGRP / RIPv2 MD5 or SHA), and make user-facing interfaces "
                "passive so no routing protocol is spoken to hosts.", host=r["source"])
    for r in by.get("lacp", []):
        add("lacp", "l2-lacp-offered", "Switch port offers link aggregation (LACP %s, key %s)" % (r.get("mode"), r.get("actor_key")),
            "medium" if r.get("mode") == "active" else "low",
            "%s sends LACPDUs (%s mode, system %s, key %s, port %s%s). The port is a member of a port-channel / LAG — normally "
            "a server, hypervisor or switch uplink, and usually a trunk. A host that answers with LACP joins the bundle and "
            "receives the traffic the switch hashes onto this link, often for several VLANs; a bundle left without a partner "
            "here also points at a cabling or patching mistake." % (
                r["source"], r.get("mode"), r.get("actor_system"), r.get("actor_key"), r.get("actor_port"),
                "; partner %s" % r["partner_system"] if r.get("partnered") else "; no partner yet"),
            {k: r.get(k) for k in ("source", "mode", "actor_system", "actor_key", "actor_port", "actor_state", "partner_system")},
            "Use port-channels only on infrastructure ports; on access ports remove 'channel-group', and enable "
            "'lacp suspend-individual' / port security where a LAG must face a host.")
    for r in by.get("pagp", []):
        add("pagp", "l2-pagp-offered", "Switch port negotiates EtherChannel (PAgP %s)" % r.get("mode"),
            "medium" if r.get("mode") == "desirable" else "low",
            "%s sends PAgP (%s mode%s%s). The port will form an EtherChannel with any device that answers, joining a bundle that "
            "is normally reserved for switches and servers and usually carries a trunk." % (
                r["source"], r.get("mode"), ", device %s" % r["device_name"] if r.get("device_name") else "",
                ", port %s" % r["port"] if r.get("port") else ""),
            {k: r.get(k) for k in ("source", "mode", "device_id", "device_name", "port")},
            "Remove 'channel-group ... mode auto/desirable' from access ports; use LACP with fixed configuration on uplinks only.")
    tagged = by.get("dot1q", [])
    if tagged:
        add("dot1q", "l2-tagged-frames", "802.1Q-tagged frames reach this port (VLANs %s)" % ", ".join(sorted({str(r["vlan"]) for r in tagged})),
            "medium", "Frames tagged for other VLANs arrive here: the port is a trunk or carries tagged traffic, so the host can "
            "talk to those VLANs by tagging its own frames.", {"vlans": sorted({r["vlan"] for r in tagged})},
            "Make user-facing ports access ports in a single VLAN; allow only the needed VLANs on trunks.")
    return out


# --------------------------------------------------------------------------- run

def gather(args) -> tuple[list, str]:
    if args.pcap:
        frames = [f for f in pcap.read_file(args.pcap) if classify(f[1])]
        return frames, args.pcap
    iface = args.interface or pcap.default_interface()
    core.info("l2audit: listening on %s for %ds (nothing is sent)" % (iface or "?", args.duration), args.quiet)
    return pcap.capture(iface, args.duration, keep=lambda fr: classify(fr) is not None), iface


async def run(args) -> int:
    report = core.Report("l2audit", __version__, targets=1)
    try:
        frames, where = await asyncio.to_thread(gather, args)
    except pcap.CaptureError as e:
        raise core.TargetError(str(e))
    except (OSError, ValueError) as e:
        raise core.TargetError("cannot read %s: %s" % (args.pcap, e))
    if args.write:
        n = pcap.write_file(args.write, frames)
        core.info("l2audit: %d frame(s) written to %s" % (n, args.write), args.quiet)
    rows = collect(frames)
    report.findings = findings(rows, where)
    for r in rows:
        r["summary"] = summary(r)
        r.pop("first", None)
        r.pop("last", None)
    if not rows:
        core.info("l2audit: no switch or routing protocol frames seen in %s" % where, args.quiet)
    report.results = rows
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("protocol", "PROTOCOL"), ("source", "SOURCE"), ("vlan", "VLAN"), ("count", "FRAMES"), ("summary", "DETAIL")]


def parser():
    p = core.base_parser("l2audit", "Listen on a switch port (or read a pcap) and report what CDP, LLDP, DTP, VTP, spanning tree, "
                         "HSRP / VRRP / GLBP and OSPF / EIGRP / RIP give away: VLAN hopping, gateway and route takeover, "
                         "root-bridge takeover, device disclosure. Sends nothing.", __version__,
                         epilog="examples:\n  sudo l2audit -i eth0 --duration 120\n  l2audit --pcap port.pcapng -o l2.json\n"
                                "  sudo l2audit -i eth0 --write port.pcap")
    g = p.add_argument_group("capture")
    g.add_argument("-i", "--interface", default="", help="interface to listen on (Linux; default: the first one that is up)")
    g.add_argument("--duration", type=int, default=90, metavar="SECONDS",
                   help="how long to listen (default %(default)s: CDP every 60 s, DTP / LLDP every 30 s)")
    g.add_argument("--pcap", help="read frames from a pcap / pcapng file instead of listening")
    g.add_argument("--write", metavar="FILE", help="also save the decoded frames to a pcap file")
    p.set_defaults(no_targets_ok=True)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
