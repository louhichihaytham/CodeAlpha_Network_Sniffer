import csv
import io
import logging
import time

from flask import Flask, Response, jsonify, render_template, request


def create_app(mon, iface, bpf):
    app = Flask(__name__)
    logging.getLogger("werkzeug").setLevel(logging.ERROR)

    @app.route("/")
    def index():
        return render_template("index.html", iface=iface, bpf=bpf or "none")

    @app.route("/api/stats")
    def stats():
        return jsonify(mon.snapshot())

    @app.route("/api/packets")
    def packets():
        since = request.args.get("since", 0, type=int)
        return jsonify(mon.packets_since(since))

    @app.route("/api/packet/<int:pid>")
    def packet(pid):
        with mon.lock:
            r = next((x for x in mon.ring if x["id"] == pid), None)
            if not r:
                return jsonify(error="Packet is no longer in the buffer"), 404
            return jsonify(dict(r, hex=mon.hexes.get(pid, "")))

    @app.route("/api/pause", methods=["POST"])
    def pause():
        mon.paused = not mon.paused
        return jsonify(paused=mon.paused)

    @app.route("/api/clear", methods=["POST"])
    def clear():
        mon.clear()
        return jsonify(ok=True)

    @app.route("/api/export.csv")
    def export():
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "time", "proto", "src", "sport", "dst", "dport",
                    "size", "flags", "ttl", "info"])
        with mon.lock:
            for r in mon.ring:
                w.writerow([r["id"], time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"])),
                            r["proto"], r["src"], r["sport"], r["dst"], r["dport"],
                            r["size"], r["flags"], r["ttl"], r["info"]])
        return Response(buf.getvalue(), mimetype="text/csv", headers={
            "Content-Disposition": "attachment; filename=packets.csv"})

    return app
