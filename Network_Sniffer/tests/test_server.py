from scapy.all import IP, TCP, Ether

from packet_monitor.monitor import Monitor
from packet_monitor.server import create_app


def make_client():
    mon = Monitor()
    mon.handle(Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / TCP(sport=1, dport=443, flags="S"))
    return create_app(mon, "eth0", "tcp").test_client()


def test_dashboard_page_and_assets():
    c = make_client()
    page = c.get("/")
    assert page.status_code == 200 and b"eth0" in page.data
    assert c.get("/static/app.js").status_code == 200
    assert c.get("/static/style.css").status_code == 200


def test_api_endpoints():
    c = make_client()
    assert c.get("/api/stats").json["total_pkts"] == 1
    assert len(c.get("/api/packets?since=0").json) == 1
    assert "0000" in c.get("/api/packet/1").json["hex"]
    assert c.get("/api/packet/999").status_code == 404
    assert c.get("/api/export.csv").data.startswith(b"id,time,proto")
