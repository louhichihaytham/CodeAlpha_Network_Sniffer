from scapy.all import ARP, DNS, DNSQR, IP, TCP, UDP, Ether, Raw

from packet_monitor.parser import hexdump, parse, tls_sni


def test_dns_query_is_decoded():
    pkt = (Ether() / IP(src="10.0.0.2", dst="8.8.8.8") / UDP(sport=5555, dport=53)
           / DNS(rd=1, qd=DNSQR(qname="example.com")))
    r = parse(pkt, 1)
    assert r["proto"] == "DNS"
    assert r["domain"] == "example.com"
    assert r["dport"] == 53


def test_http_request_extracts_host():
    payload = b"GET /index.html HTTP/1.1\r\nHost: foo.test\r\n\r\n"
    pkt = Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / TCP(sport=4000, dport=80, flags="PA") / Raw(payload)
    r = parse(pkt, 2)
    assert r["proto"] == "HTTP"
    assert r["domain"] == "foo.test"


def test_tcp_flags_and_ports():
    pkt = Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / TCP(sport=1234, dport=22, flags="S")
    r = parse(pkt, 3)
    assert (r["proto"], r["flags"], r["sport"], r["dport"]) == ("TCP", "S", 1234, 22)


def test_arp_request_summary():
    r = parse(Ether() / ARP(op=1, psrc="10.0.0.1", pdst="10.0.0.2"), 4)
    assert r["proto"] == "ARP"
    assert "Who has 10.0.0.2" in r["info"]


def _client_hello(name: bytes) -> bytes:
    sni = b"\x00" + len(name).to_bytes(2, "big") + name
    sni_list = len(sni).to_bytes(2, "big") + sni
    ext = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x00"          
            + b"\x00\x02\x13\x01" + b"\x01\x00"             
            + len(ext).to_bytes(2, "big") + ext)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def test_tls_sni_parsing():
    assert tls_sni(_client_hello(b"secure.example.org")) == "secure.example.org"
    assert tls_sni(b"not tls at all") is None


def test_hexdump_format():
    out = hexdump(b"ABC")
    assert out.startswith("0000  41 42 43")
    assert out.endswith("ABC")
