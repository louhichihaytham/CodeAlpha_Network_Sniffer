from scapy.all import ARP, ICMP, IP, TCP, UDP, Ether, Raw
from scapy.layers.dns import DNS
from scapy.layers.inet6 import IPv6

from .config import HTTP_METHODS, ICMP_TYPES, WELL_KNOWN


def service(port):
    if port is None:
        return ""
    return WELL_KNOWN.get(port, "")


# --------------------------------------------------------------------------- #
# Packet parsing
# --------------------------------------------------------------------------- #
def tls_sni(data):
    """Return the SNI hostname from a TLS ClientHello, or None."""
    try:
        if data[0] != 0x16 or data[5] != 0x01:
            return None
        pos = 43                                   # record(5)+hs(4)+ver(2)+random(32)
        pos += 1 + data[pos]                       # session id
        pos += 2 + int.from_bytes(data[pos:pos + 2], "big")   # cipher suites
        pos += 1 + data[pos]                       # compression
        end = pos + 2 + int.from_bytes(data[pos:pos + 2], "big")
        pos += 2
        while pos + 4 <= end:
            ext = int.from_bytes(data[pos:pos + 2], "big")
            length = int.from_bytes(data[pos + 2:pos + 4], "big")
            if ext == 0:                           # server_name
                nlen = int.from_bytes(data[pos + 7:pos + 9], "big")
                return data[pos + 9:pos + 9 + nlen].decode("ascii", "replace")
            pos += 4 + length
    except Exception:
        pass
    return None


def hexdump(data, limit=256):
    lines = []
    data = data[:limit]
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:04x}  {hx:<47}  {asc}")
    return "\n".join(lines)


def parse(pkt, pid):
    rec = dict(id=pid, ts=float(pkt.time), size=len(pkt), proto="Other",
               src="", dst="", sport=None, dport=None, flags="", ttl=None,
               info="", domain="", payload="", src_mac="", dst_mac="")

    if pkt.haslayer(Ether):
        rec["src_mac"], rec["dst_mac"] = pkt[Ether].src, pkt[Ether].dst

    if pkt.haslayer(ARP):
        a = pkt[ARP]
        rec.update(proto="ARP", src=a.psrc, dst=a.pdst)
        rec["info"] = (f"Who has {a.pdst}? Tell {a.psrc}" if a.op == 1
                       else f"{a.psrc} is at {a.hwsrc}")
        rec["src_mac"] = a.hwsrc
        return rec

    ip = pkt[IP] if pkt.haslayer(IP) else pkt[IPv6] if pkt.haslayer(IPv6) else None
    if ip is None:
        rec["info"] = pkt.summary()[:120]
        return rec

    rec["src"], rec["dst"] = ip.src, ip.dst
    rec["ttl"] = ip.ttl if isinstance(ip, IP) else ip.hlim
    raw = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""

    if pkt.haslayer(TCP):
        t = pkt[TCP]
        rec.update(proto="TCP", sport=t.sport, dport=t.dport, flags=str(t.flags))
        rec["info"] = f"{t.sport} → {t.dport} [{rec['flags']}] seq={t.seq} len={len(raw)}"
        if raw.startswith(HTTP_METHODS):
            first = raw.split(b"\r\n", 1)[0].decode("latin-1")[:100]
            host = ""
            for line in raw.split(b"\r\n")[1:12]:
                if line.lower().startswith(b"host:"):
                    host = line[5:].strip().decode("latin-1")
            rec.update(proto="HTTP", domain=host, info=f"{first}  host={host}")
        else:
            sni = tls_sni(raw) if raw else None
            if sni:
                rec.update(proto="TLS", domain=sni, info=f"ClientHello  sni={sni}")
            elif raw[:1] == b"\x17" and raw[1:2] == b"\x03":
                rec["proto"] = "TLS"
    elif pkt.haslayer(UDP):
        u = pkt[UDP]
        rec.update(proto="UDP", sport=u.sport, dport=u.dport)
        rec["info"] = f"{u.sport} → {u.dport} len={u.len}"
        if pkt.haslayer(DNS):
            d = pkt[DNS]
            rec["proto"] = "DNS"
            qd = d.qd[0] if isinstance(d.qd, list) and d.qd else d.qd   # scapy >=2.6 returns a list
            if qd:
                try:
                    q = qd.qname.decode(errors="replace").rstrip(".")
                    rec["domain"] = q
                    kind = "Response" if d.qr else "Query"
                    rec["info"] = f"{kind}  {q}"
                except Exception:
                    pass
    elif pkt.haslayer(ICMP):
        i = pkt[ICMP]
        rec.update(proto="ICMP")
        rec["info"] = f"{ICMP_TYPES.get(i.type, 'type ' + str(i.type))} (code {i.code})"
    elif pkt.haslayer(IPv6) and getattr(pkt[IPv6], "nh", 0) == 58:
        rec.update(proto="ICMPv6", info="ICMPv6")

    if raw:
        rec["payload"] = "".join(chr(b) if 32 <= b < 127 else "." for b in raw[:120])
    return rec
