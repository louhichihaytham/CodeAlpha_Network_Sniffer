from scapy.all import ARP, IP, TCP, Ether

from packet_monitor.config import SCAN_PORTS
from packet_monitor.monitor import Monitor


def syn(src, dport):
    return Ether() / IP(src=src, dst="10.0.0.1") / TCP(sport=1000, dport=dport, flags="S")


def titles(mon):
    return [a["title"] for a in mon.snapshot()["alerts"]]


def test_counters_and_ring():
    mon = Monitor()
    for p in range(5):
        mon.handle(syn("10.0.0.9", 80 + p))
    snap = mon.snapshot()
    assert snap["total_pkts"] == 5
    assert snap["protocols"] == {"TCP": 5}
    assert [p["id"] for p in mon.packets_since(3)] == [4, 5]


def test_port_scan_alert():
    mon = Monitor()
    for p in range(1, SCAN_PORTS + 5):
        mon.handle(syn("10.0.0.9", p))
    assert "Port scan detected" in titles(mon)


def test_few_ports_do_not_alert():
    mon = Monitor()
    for p in range(1, 5):
        mon.handle(syn("10.0.0.9", p))
    assert titles(mon) == []


def test_arp_spoof_alert():
    mon = Monitor()
    mon.handle(Ether() / ARP(op=2, psrc="10.0.0.1", hwsrc="aa:aa:aa:aa:aa:aa"))
    mon.handle(Ether() / ARP(op=2, psrc="10.0.0.1", hwsrc="bb:bb:bb:bb:bb:bb"))
    assert "Possible ARP spoofing" in titles(mon)


def test_pause_and_clear():
    mon = Monitor()
    mon.paused = True
    mon.handle(syn("10.0.0.9", 80))
    assert mon.snapshot()["total_pkts"] == 0
    mon.paused = False
    mon.handle(syn("10.0.0.9", 80))
    mon.clear()
    assert mon.snapshot()["total_pkts"] == 0
