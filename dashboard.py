"""
dashboard.py - Extension 1: Visual Topology Dashboard (Zero external frameworks)
Run: python dashboard.py --config config_local.json --port 8080
Then open http://127.0.0.1:8080 in Chrome/Edge.
"""

import argparse
import json
import socket
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import protocol as proto

NODE_COORDS = {
    "R1": (90, 145),
    "R2": (240, 65),
    "R3": (240, 225),
    "R4": (410, 65),
    "R5": (450, 200),
    "R6": (620, 95),
    "R7": (635, 255),
    "R8": (760, 175),
}

HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>CSC-332 P6 — Mini Internet Dashboard</title>
<style>
  body { font-family: Segoe UI, Arial, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }
  header { background: #1e293b; padding: 14px 22px; display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #334155; }
  h1 { margin: 0; font-size: 18px; color: #38bdf8; }
  .badge { background: #0284c7; padding: 4px 10px; border-radius: 12px; font-size: 12px; font-weight: 600; }
  .grid { display: grid; grid-template-columns: 2fr 1fr; gap: 16px; padding: 16px; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px; }
  svg { width: 100%; height: 320px; background: #0b1220; border-radius: 8px; }
  .link { stroke: #64748b; stroke-width: 3; cursor: pointer; }
  .link.down { stroke: #ef4444; stroke-dasharray: 7,5; stroke-width: 3; }
  .link.highlight { stroke: #22c55e; stroke-width: 5; }
  .node-a { fill: #2563eb; stroke: #93c5fd; stroke-width: 2.5; cursor: pointer; }
  .node-b { fill: #0d9488; stroke: #5eead4; stroke-width: 2.5; cursor: pointer; }
  .node-off { fill: #475569; stroke: #94a3b8; stroke-width: 2; }
  label { font-size: 12px; color: #94a3b8; display: block; margin-top: 8px; }
  input, select, button { padding: 7px 10px; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 13px; }
  button { background: #0284c7; border: none; cursor: pointer; font-weight: 600; margin-top: 10px; }
  button:hover { background: #0369a1; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
  th, td { border-bottom: 1px solid #334155; padding: 6px; text-align: left; }
  th { color: #38bdf8; }
  #packetResult { margin-top: 10px; padding: 8px; border-radius: 6px; background: #0b1220; font-family: Consolas, monospace; font-size: 12px; min-height: 36px; }
  .tables-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; padding: 0 16px 20px; }
</style>
</head>
<body>
<header>
  <h1>P6 Routing & Forwarding Simulator — "Mini Internet" (Group 1)</h1>
  <span id="modeBadge" class="badge">Loading...</span>
</header>

<div class="grid">
  <div class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
      <strong>Logical Topology (Click any link to toggle UP / DOWN)</strong>
      <span style="font-size:12px;color:#94a3b8;">Blue = Host A (R1–R4) | Teal = Host B (R5–R8) | Green = Last Path</span>
    </div>
    <svg id="topoSvg" viewBox="0 0 840 320"></svg>
  </div>

  <div class="card">
    <strong>Traffic & Forwarding Tester</strong>
    <label>Source Router</label>
    <select id="srcRouter">
      <option>R1</option><option>R2</option><option>R3</option><option>R4</option>
      <option>R5</option><option>R6</option><option>R7</option><option>R8</option>
    </select>
    <label>Destination IP (Try 10.10.8.5 vs 10.10.8.130 for LPM!)</label>
    <input id="destIp" value="10.10.8.5" style="width:92%"/>
    <label>TTL (Try 2 for TTL Expiry)</label>
    <input id="ttlVal" type="number" value="16" min="1" max="32" style="width:70px"/>
    <label><input id="corruptChk" type="checkbox"/> Corrupt Checksum (Test ERR_BAD_CHECKSUM)</label>
    <div>
      <button onclick="sendPacket()">Send DATA Packet</button>
    </div>
    <div id="packetResult">Ready.</div>
  </div>
</div>

<div class="tables-grid" id="tablesGrid"></div>

<script>
let lastPath = [];

async function fetchState() {
  const res = await fetch('/api/state');
  const data = await res.json();
  render(data);
}

function render(data) {
  const routers = data.routers;
  const firstOnline = Object.values(routers).find(r => r.online);
  document.getElementById('modeBadge').textContent = firstOnline
    ? `Mode: ${firstOnline.mode.toUpperCase()} | Poisoned Reverse: ${firstOnline.poisoned_reverse}`
    : 'Routers Offline (Start launcher.py)';

  const svg = document.getElementById('topoSvg');
  let html = '';

  const pathPairs = new Set();
  for (let i = 0; i < lastPath.length - 1; i++) {
    pathPairs.add(lastPath[i] + '-' + lastPath[i+1]);
    pathPairs.add(lastPath[i+1] + '-' + lastPath[i]);
  }

  for (const lk of data.links) {
    const [x1, y1] = data.coords[lk.u];
    const [x2, y2] = data.coords[lk.v];
    let cls = 'link';
    if (!lk.up) cls += ' down';
    else if (pathPairs.has(lk.u + '-' + lk.v)) cls += ' highlight';
    const mx = (x1 + x2) / 2;
    const my = (y1 + y2) / 2 - 6;
    html += `<line class="${cls}" x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" onclick="toggleLink('${lk.u}','${lk.v}', ${lk.up})"/>`;
    html += `<text x="${mx}" y="${my}" fill="${lk.up ? '#f8fafc' : '#f87171'}" font-size="13" font-weight="bold" text-anchor="middle">${lk.cost}${lk.up ? '' : ' (DOWN)'}</text>`;
  }

  for (const [rid, info] of Object.entries(routers)) {
    const [x, y] = data.coords[rid];
    const cls = !info.online ? 'node-off' : (info.group === 'hostA' ? 'node-a' : 'node-b');
    html += `<circle class="${cls}" cx="${x}" cy="${y}" r="22"/>`;
    html += `<text x="${x}" y="${y+5}" fill="#ffffff" font-size="14" font-weight="bold" text-anchor="middle">${rid}</text>`;
  }
  svg.innerHTML = html;

  const grid = document.getElementById('tablesGrid');
  let tHtml = '';
  for (const [rid, info] of Object.entries(routers)) {
    tHtml += `<div class="card"><strong>${rid}</strong> <span style="font-size:11px;color:#94a3b8;">${info.online ? 'Ctrl:' + info.stats.control_msgs_sent + ' | Retries:' + info.stats.retransmissions : 'OFFLINE'}</span>`;
    if (info.online) {
      tHtml += `<table><tr><th>Prefix</th><th>Next</th><th>Cost</th></tr>`;
      for (const [p, e] of Object.entries(info.routing_table).sort()) {
        tHtml += `<tr><td>${p}</td><td>${e.next_hop}</td><td>${e.cost}</td></tr>`;
      }
      tHtml += `</table>`;
    }
    tHtml += `</div>`;
  }
  grid.innerHTML = tHtml;
}

async function toggleLink(u, v, isUp) {
  await fetch('/api/link', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({u, v, state: isUp ? 'down' : 'up'})
  });
  setTimeout(fetchState, 250);
}

async function sendPacket() {
  const payload = {
    src: document.getElementById('srcRouter').value,
    dest: document.getElementById('destIp').value.trim(),
    ttl: parseInt(document.getElementById('ttlVal').value, 10),
    corrupt: document.getElementById('corruptChk').checked
  };
  const res = await fetch('/api/send', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload)
  });
  const data = await res.json();
  lastPath = data.path || [];
  document.getElementById('packetResult').textContent = data.summary;
  fetchState();
}

fetchState();
setInterval(fetchState, 1500);
</script>
</body>
</html>
"""


class DashboardApp:
    def __init__(self, config_path: str):
        self.cfg = proto.load_config(config_path)
        sec = self.cfg.get("security", {})
        self.hmac_enabled = bool(sec.get("hmac_enabled", True))
        self.hmac_secret = str(sec.get("hmac_secret", ""))
        self.ctrl_host = self.cfg["controller"]["host"]

    def get_state(self) -> dict:
        routers_out = {}
        for rid, rcfg in self.cfg["routers"].items():
            st = proto.tcp_query_router(
                rcfg["host"], int(rcfg["tcp_port"]),
                {"type": proto.MSG_STATUS_REQ}, self.hmac_secret, self.hmac_enabled, timeout=0.6
            )
            if st:
                routers_out[rid] = {
                    "online": True,
                    "group": rcfg.get("group", "hostA"),
                    "mode": st["mode"],
                    "poisoned_reverse": st["poisoned_reverse"],
                    "neighbors": st["neighbors"],
                    "routing_table": st["routing_table"],
                    "stats": st["stats"],
                }
            else:
                routers_out[rid] = {"online": False, "group": rcfg.get("group", "hostA"), "neighbors": {}, "routing_table": {}, "stats": {}}

        links_out = []
        for lk in self.cfg["links"]:
            u, v = lk["u"], lk["v"]
            u_up = routers_out.get(u, {}).get("neighbors", {}).get(v, {}).get("up", True)
            v_up = routers_out.get(v, {}).get("neighbors", {}).get(u, {}).get("up", True)
            links_out.append({"u": u, "v": v, "cost": lk["cost"], "up": bool(u_up and v_up)})

        return {"routers": routers_out, "links": links_out, "coords": NODE_COORDS}

    def toggle_link(self, u: str, v: str, state: str):
        msg = proto.make_link_event(u, v, state)
        raw = proto.encode_msg(msg, self.hmac_secret, self.hmac_enabled)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for rid in (u, v):
                r = self.cfg["routers"][rid]
                s.sendto(raw, (r["host"], int(r["udp_port"])))

    def send_test_packet(self, src: str, dest: str, ttl: int, corrupt: bool) -> dict:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("0.0.0.0", 0))
            port = s.getsockname()[1]
            s.settimeout(2.5)
            pid = str(uuid.uuid4())[:8]
            pkt = proto.make_data(
                source=self.cfg["routers"][src]["prefixes"][0].split("/")[0],
                destination=dest,
                payload="dashboard-test",
                packet_id=pid,
                ttl=ttl,
                reply_to=(self.ctrl_host, port),
            )
            if corrupt:
                pkt["checksum"] = "bad00000"
            r = self.cfg["routers"][src]
            t0 = time.perf_counter()
            s.sendto(proto.encode_msg(pkt, self.hmac_secret, self.hmac_enabled), (r["host"], int(r["udp_port"])))
            try:
                raw, _ = s.recvfrom(65535)
                ms = (time.perf_counter() - t0) * 1000.0
                resp, _ = proto.safe_decode_msg(raw)
                if resp["type"] == proto.MSG_DELIVERED:
                    return {
                        "path": resp["path"],
                        "summary": f"DELIVERED to {resp['delivered_by']} (LPM {resp['matched_prefix']}) | Path: {' -> '.join(resp['path'])} | {ms:.2f} ms",
                    }
                return {
                    "path": resp.get("path", []),
                    "summary": f"ERROR {resp['error_code']} at {resp['reporting_router']} ({resp.get('detail')}) | Path: {' -> '.join(resp.get('path', []))}",
                }
            except socket.timeout:
                return {"path": [], "summary": "TIMEOUT waiting for reply."}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="config_local.json")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()

    app = DashboardApp(args.config)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *a):
            pass

        def _json(self, obj, code=200):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/api/state":
                self._json(app.get_state())
            else:
                body = HTML_PAGE.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            if self.path == "/api/link":
                app.toggle_link(body["u"], body["v"], body["state"])
                self._json({"ok": True})
            elif self.path == "/api/send":
                res = app.send_test_packet(body["src"], body["dest"], int(body["ttl"]), bool(body["corrupt"]))
                self._json(res)
            else:
                self._json({"error": "not found"}, 404)

    srv = ThreadingHTTPServer(("0.0.0.0", args.port), Handler)
    print(f"[DASHBOARD] Open http://127.0.0.1:{args.port} in your browser. Press Ctrl+C to stop.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[DASHBOARD] Stopped.")


if __name__ == "__main__":
    main()