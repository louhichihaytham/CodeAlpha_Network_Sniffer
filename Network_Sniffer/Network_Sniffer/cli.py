import argparse

from scapy.all import AsyncSniffer, conf

from .monitor import Monitor
from .server import create_app


def main():
    ap = argparse.ArgumentParser(description="Packet sniffer with a live web dashboard")
    ap.add_argument("-i", "--iface", default=conf.iface and str(conf.iface) or "eth0",
                    help="interface to capture on (default: %(default)s)")
    ap.add_argument("-f", "--filter", default="",
                    help='BPF capture filter, e.g. "tcp port 443" or "not port 22"')
    ap.add_argument("--host", default="127.0.0.1",
                    help="dashboard bind address (default 127.0.0.1; use 0.0.0.0 to expose on the LAN)")
    ap.add_argument("-p", "--port", type=int, default=8080, help="dashboard port")
    ap.add_argument("-w", "--pcap", help="also write every packet to this .pcap file")
    args = ap.parse_args()

    mon = Monitor(args.pcap)
    sniffer = AsyncSniffer(iface=args.iface, prn=mon.handle, store=False,
                           filter=args.filter or None)
    try:
        sniffer.start()
    except (PermissionError, OSError) as e:
        raise SystemExit(f"[!] Cannot start capture on '{args.iface}': {e}\n"
                         f"    Run as root/Administrator and check the interface name.")

    print(f"[+] Capturing on {args.iface}  (filter: {args.filter or 'none'})")
    if args.pcap:
        print(f"[+] Saving packets to {args.pcap}")
    print(f"[+] Dashboard: http://{args.host}:{args.port}   (CTRL+C to stop)")

    app = create_app(mon, args.iface, args.filter)
    try:
        app.run(host=args.host, port=args.port, threaded=True, debug=False)
    finally:
        try:
            sniffer.stop()
        except Exception:
            pass
        print("\n[+] Stopped")
