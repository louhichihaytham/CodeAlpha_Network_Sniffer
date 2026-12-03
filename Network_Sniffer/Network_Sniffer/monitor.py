import threading
import time
from collections import Counter, defaultdict, deque

from scapy.all import PcapWriter

from .config import (ALERT_COOLDOWN, RING_SIZE, SCAN_PORTS, SCAN_WINDOW,
                     SYN_FLOOD_PPS, TIMELINE_SECONDS)
from .parser import hexdump, parse, service


class Monitor:
    def __init__(self, pcap_path=None):
        self.lock = threading.Lock()
        self.ring = deque(maxlen=RING_SIZE)
        self.hexes = {}                       # id -> hexdump, trimmed with the ring
        self.next_id = 1
        self.started = time.time()
        self.reset_stats()
        self.pcap = PcapWriter(pcap_path, append=True, sync=True) if pcap_path else None
        self.paused = False

    def reset_stats(self):
        self.total_pkts = 0
        self.total_bytes = 0
        self.proto = Counter()
        self.src_bytes = Counter()
        self.dst_bytes = Counter()
        self.ports = Counter()
        self.convs = defaultdict(lambda: [0, 0])
        self.domains = {}                     # domain -> [count, last_ts]
        self.buckets = defaultdict(lambda: [0, 0])
        self.syn_buckets = Counter()
        self.alerts = deque(maxlen=200)
        self.scan = defaultdict(deque)
        self.arp_table = {}
        self.cooldown = {}

    # -- alerts ---------------------------------------------------------- #
    def alert(self, key, level, title, detail, now):
        if now - self.cooldown.get(key, 0) < ALERT_COOLDOWN:
            return
        self.cooldown[key] = now
        self.alerts.appendleft(dict(ts=now, level=level, title=title, detail=detail))

    def detect(self, r, now):
        if r["proto"] == "ARP" and r["info"].endswith(r["src_mac"]) and "is at" in r["info"]:
            old = self.arp_table.get(r["src"])
            if old and old != r["src_mac"]:
                self.alert(("arp", r["src"]), "high", "Possible ARP spoofing",
                           f"{r['src']} changed from {old} to {r['src_mac']}", now)
            self.arp_table[r["src"]] = r["src_mac"]

        if r["dport"] is not None and (r["flags"] == "S" or r["proto"] == "UDP"):
            q = self.scan[r["src"]]
            q.append((now, r["dport"]))
            while q and now - q[0][0] > SCAN_WINDOW:
                q.popleft()
            ports = {p for _, p in q}
            if len(ports) >= SCAN_PORTS:
                self.alert(("scan", r["src"]), "high", "Port scan detected",
                           f"{r['src']} probed {len(ports)} ports in {SCAN_WINDOW}s "
                           f"(last target {r['dst']})", now)
            if len(self.scan) > 5000:
                self.scan.clear()

        if r["flags"] == "S":
            self.syn_buckets[int(now)] += 1
            if self.syn_buckets[int(now)] == SYN_FLOOD_PPS:
                self.alert(("syn",), "high", "SYN flood suspected",
                           f"{SYN_FLOOD_PPS}+ SYN packets in one second (latest to {r['dst']})", now)
            for k in [k for k in self.syn_buckets if k < int(now) - 5]:
                del self.syn_buckets[k]

        if r["proto"] == "DNS" and len(r["domain"]) > 60:
            self.alert(("dns", r["src"]), "medium", "Unusually long DNS name",
                       f"{r['src']} queried {r['domain'][:80]}…  (possible tunnelling)", now)

    # -- ingest ---------------------------------------------------------- #
    def handle(self, pkt):
        if self.paused:
            return
        with self.lock:
            r = parse(pkt, self.next_id)
            self.next_id += 1
            now = r["ts"]

            if len(self.ring) == self.ring.maxlen:
                self.hexes.pop(self.ring[0]["id"], None)
            self.ring.append(r)
            self.hexes[r["id"]] = hexdump(bytes(pkt))

            self.total_pkts += 1
            self.total_bytes += r["size"]
            self.proto[r["proto"]] += 1
            b = self.buckets[int(now)]
            b[0] += 1
            b[1] += r["size"]
            for k in [k for k in self.buckets if k < int(now) - TIMELINE_SECONDS - 5]:
                del self.buckets[k]

            if r["src"]:
                self.src_bytes[r["src"]] += r["size"]
                self.dst_bytes[r["dst"]] += r["size"]
                c = self.convs[(r["src"], r["dst"])]
                c[0] += 1
                c[1] += r["size"]
            if r["dport"] is not None:
                self.ports[(r["proto"] if r["proto"] in ("UDP", "DNS") else "TCP", r["dport"])] += 1
            if r["domain"]:
                d = self.domains.setdefault(r["domain"], [0, now])
                d[0] += 1
                d[1] = now

            self.detect(r, now)

            if len(self.convs) > 5000:        # keep memory bounded
                top = sorted(self.convs.items(), key=lambda kv: -kv[1][1])[:2000]
                self.convs = defaultdict(lambda: [0, 0], top)
            if len(self.domains) > 3000:
                keep = sorted(self.domains.items(), key=lambda kv: -kv[1][1])[:1500]
                self.domains = dict(keep)

            if self.pcap:
                self.pcap.write(pkt)

    # -- views ----------------------------------------------------------- #
    def snapshot(self):
        with self.lock:
            now = int(time.time())
            timeline = []
            for s in range(now - TIMELINE_SECONDS, now):
                p, by = self.buckets.get(s, (0, 0))
                timeline.append([s, p, by])
            last = timeline[-1] if timeline else [0, 0, 0]
            hosts = set(self.src_bytes) | set(self.dst_bytes)

            def top(counter, n=8):
                return [[k, v] for k, v in counter.most_common(n)]

            recent_domains = sorted(self.domains.items(), key=lambda kv: -kv[1][1])[:12]
            return dict(
                uptime=int(time.time() - self.started),
                paused=self.paused,
                total_pkts=self.total_pkts,
                total_bytes=self.total_bytes,
                pps=last[1], bps=last[2] * 8,
                hosts=len(hosts),
                timeline=timeline,
                protocols=dict(self.proto),
                top_src=top(self.src_bytes),
                top_dst=top(self.dst_bytes),
                ports=[[p, n, service(n), c] for (p, n), c in self.ports.most_common(8)],
                convs=[[a, b, v[0], v[1]] for (a, b), v in
                       sorted(self.convs.items(), key=lambda kv: -kv[1][1])[:8]],
                domains=[[d, v[0]] for d, v in recent_domains],
                alerts=list(self.alerts)[:40],
            )

    def packets_since(self, since, limit=500):
        with self.lock:
            out = []
            for r in reversed(self.ring):
                if r["id"] <= since:
                    break
                out.append(r)
                if len(out) >= limit:
                    break
            return out[::-1]

    def clear(self):
        with self.lock:
            self.ring.clear()
            self.hexes.clear()
            self.reset_stats()
