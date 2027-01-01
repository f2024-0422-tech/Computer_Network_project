"""
router.py - Independent Software Router Process (UDP Links + TCP Management)
Supports:
  - Link-State (LSA Flooding + Dijkstra)
  - Distance-Vector (Bellman-Ford + Poisoned Reverse / Count-to-Infinity mode)
  - CIDR Longest-Prefix Match, TTL decrement, SHA-256 Checksum, ICMP-like ERRORs
  - UDP Reliability (ACK + Retransmission), HMAC-SHA256, Rate Limiting
"""

import argparse
import heapq
import logging
import os
import random
import signal
import socket
import threading
import time
from collections import deque

import protocol as proto


def compute_dijkstra(root: str, lsdb: dict, infinity: int = 16) -> dict:
    """
    Pure Dijkstra shortest-path algorithm over LSDB.
    Only treats a link (u, v) as UP if u lists v AND (v not yet seen OR v lists u).
    Returns routing_table: {prefix: {"next_hop": str, "cost": int, "dest_router": str}}
    """
    dist = {root: 0}
    first_hop = {root: "LOCAL"}
    pq = [(0, root)]

    while pq:
        cost_u, u = heapq.heappop(pq)
        if cost_u > dist.get(u, infinity):
            continue
        u_entry = lsdb.get(u)
        if not u_entry:
            continue
        for v, link_cost in u_entry.get("neighbors", {}).items():
            if v in lsdb and u not in lsdb[v].get("neighbors", {}):
                continue
            new_cost = cost_u + int(link_cost)
            if new_cost < dist.get(v, infinity):
                dist[v] = new_cost
                first_hop[v] = v if u == root else first_hop[u]
                heapq.heappush(pq, (new_cost, v))

    table = {}
    for router_id, d in dist.items():
        if d >= infinity:
            continue
        for prefix in lsdb.get(router_id, {}).get("prefixes", []):
            if prefix not in table or d < table[prefix]["cost"]:
                table[prefix] = {
                    "next_hop": first_hop[router_id],
                    "cost": d,
                    "dest_router": router_id,
                }
    return table


def compute_bellman_ford(own_prefixes: list, active_neighbors: dict, nbr_vectors: dict, infinity: int = 16) -> dict:
    """
    Pure Bellman-Ford distance-vector table calculation.
    active_neighbors: {nbr_id: link_cost} for UP links only.
    nbr_vectors: {nbr_id: {prefix: advertised_cost}}.
    """
    table = {}
    for p in own_prefixes:
        table[p] = {"next_hop": "LOCAL", "cost": 0}

    all_prefixes = set(own_prefixes)
    for nbr_id in active_neighbors:
        all_prefixes.update(nbr_vectors.get(nbr_id, {}).keys())

    for prefix in all_prefixes:
        if prefix in own_prefixes:
            continue
        best_cost = infinity
        best_hop = None
        for nbr_id, link_cost in active_neighbors.items():
            adv_cost = nbr_vectors.get(nbr_id, {}).get(prefix, infinity)
            total = min(infinity, int(link_cost) + int(adv_cost))
            if total < best_cost or (total == best_cost and best_hop is not None and nbr_id < best_hop):
                best_cost = total
                best_hop = nbr_id
        if best_cost < infinity and best_hop is not None:
            table[prefix] = {"next_hop": best_hop, "cost": best_cost}
    return table


class RouterProcess:
    def __init__(self, router_id: str, config: dict, mode: str = "ls", poisoned_reverse: bool = True, drop_rate: float = 0.0):
        self.router_id = router_id
        self.config = config
        self.mode = mode.lower()
        self.poisoned_reverse = poisoned_reverse
        self.drop_rate = max(0.0, min(1.0, float(drop_rate)))

        self.router_cfg = config["routers"][router_id]
        self.host = self.router_cfg["host"]
        self.udp_port = int(self.router_cfg["udp_port"])
        self.tcp_port = int(self.router_cfg["tcp_port"])
        self.prefixes = list(self.router_cfg["prefixes"])

        sec = config.get("security", {})
        self.hmac_enabled = bool(sec.get("hmac_enabled", True))
        self.hmac_secret = str(sec.get("hmac_secret", ""))
        self.max_packet_bytes = int(sec.get("max_packet_bytes", 8192))
        self.rate_limit = int(sec.get("rate_limit_per_sec", 500))

        timers = config.get("timers", {})
        self.hello_interval = float(timers.get("hello_interval", 2.0))
        self.lsa_interval = float(timers.get("lsa_interval", 6.0))
        self.dv_interval = float(timers.get("dv_interval", 1.5))
        self.ack_timeout = float(timers.get("ack_timeout", 0.35))
        self.max_retries = int(timers.get("max_retries", 3))
        self.infinity = int(timers.get("infinity", 16))

        ctrl = config.get("controller", {})
        self.controller_addr = (ctrl.get("host", "127.0.0.1"), int(ctrl.get("udp_port", 10099)))

        self.neighbors = {}
        for link in config["links"]:
            u, v, cost = link["u"], link["v"], int(link["cost"])
            if u == router_id:
                nbr = v
            elif v == router_id:
                nbr = u
            else:
                continue
            ncfg = config["routers"][nbr]
            self.neighbors[nbr] = {
                "host": ncfg["host"],
                "udp_port": int(ncfg["udp_port"]),
                "cost": cost,
                "up": True,
                "last_hello": time.time(),
            }

        self.lock = threading.RLock()
        self.running = True
        self.seq = 0
        self.lsa_seq = 0
        self.dv_seq = 0

        self.lsdb = {
            self.router_id: {
                "sequence": 0,
                "neighbors": self._active_neighbor_costs(),
                "prefixes": list(self.prefixes),
            }
        }
        self.nbr_vectors = {}
        self.routing_table = {p: {"next_hop": "LOCAL", "cost": 0} for p in self.prefixes}
        self.last_table_change_ts = time.time()

        self.pending_acks = {}
        self.rate_buckets = {}
        self.recent_events = deque(maxlen=25)
        self.stats = self._fresh_stats()

        os.makedirs("logs", exist_ok=True)
        self.logger = logging.getLogger(f"router.{router_id}")
        self.logger.setLevel(logging.INFO)
        self.logger.handlers.clear()
        fh = logging.FileHandler(f"logs/{router_id}.log", mode="w", encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        self.logger.addHandler(fh)

        self.udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.udp_sock.bind(("0.0.0.0", self.udp_port))
        self.udp_sock.settimeout(0.5)

        self.tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp_sock.bind(("0.0.0.0", self.tcp_port))
        self.tcp_sock.listen(16)
        self.tcp_sock.settimeout(0.5)

    def _fresh_stats(self) -> dict:
        return {
            "control_msgs_sent": 0,
            "control_bytes_sent": 0,
            "retransmissions": 0,
            "data_forwarded": 0,
            "data_delivered": 0,
            "errors_sent": 0,
            "dropped_invalid": 0,
            "dropped_rate_limit": 0,
        }

    def _log_event(self, text: str):
        ts_str = time.strftime("%H:%M:%S")
        self.recent_events.append(f"[{ts_str}] {text}")
        self.logger.info(text)

    def _active_neighbor_costs(self) -> dict:
        return {nbr: info["cost"] for nbr, info in self.neighbors.items() if info["up"]}

    def _send_udp(self, addr: tuple, msg: dict, is_control: bool = False, track_ack_id: str = None):
        raw = proto.encode_msg(msg, self.hmac_secret, self.hmac_enabled)
        try:
            self.udp_sock.sendto(raw, addr)
        except OSError:
            pass
        if is_control:
            with self.lock:
                self.stats["control_msgs_sent"] += 1
                self.stats["control_bytes_sent"] += len(raw)
        if track_ack_id:
            with self.lock:
                self.pending_acks[track_ack_id] = {
                    "addr": addr,
                    "raw": raw,
                    "retries": 0,
                    "next_send": time.time() + self.ack_timeout,
                }

    def _rate_ok(self, ip: str) -> bool:
        now = time.time()
        q = self.rate_buckets.setdefault(ip, deque())
        while q and now - q[0] > 1.0:
            q.popleft()
        if len(q) >= self.rate_limit:
            return False
        q.append(now)
        return True

    def _update_routing_table(self, new_table: dict, reason: str):
        old_snap = {k: (v["next_hop"], v["cost"]) for k, v in self.routing_table.items()}
        new_snap = {k: (v["next_hop"], v["cost"]) for k, v in new_table.items()}
        self.routing_table = new_table
        if old_snap != new_snap:
            self.last_table_change_ts = time.time()
            self._log_event(f"Routing table updated ({reason}); entries={len(new_table)}")
            return True
        return False

    def originate_lsa(self):
        with self.lock:
            self.lsa_seq += 1
            active_nbrs = self._active_neighbor_costs()
            self.lsdb[self.router_id] = {
                "sequence": self.lsa_seq,
                "neighbors": active_nbrs,
                "prefixes": list(self.prefixes),
            }
            new_table = compute_dijkstra(self.router_id, self.lsdb, self.infinity)
            self._update_routing_table(new_table, "own LSA")
            seq = self.lsa_seq
            targets = [(nbr, (info["host"], info["udp_port"])) for nbr, info in self.neighbors.items() if info["up"]]

        for nbr, addr in targets:
            msg_id = f"LSA-{self.router_id}-{seq}-{nbr}"
            lsa = proto.make_lsa(self.router_id, self.router_id, seq, 0, active_nbrs, self.prefixes, msg_id)
            self._send_udp(addr, lsa, is_control=True, track_ack_id=msg_id)

    def handle_lsa(self, msg: dict, addr: tuple):
        sender = msg.get("sender")
        origin = msg.get("origin_router")
        seq = int(msg.get("sequence", 0))
        age = int(msg.get("age", 0))
        msg_id = msg.get("msg_id")

        if msg_id:
            self._send_udp(addr, proto.make_ack(self.router_id, msg_id), is_control=False)

        with self.lock:
            if sender in self.neighbors and not self.neighbors[sender]["up"]:
                return
            current = self.lsdb.get(origin)
            if current and seq <= current["sequence"]:
                return
            self.lsdb[origin] = {
                "sequence": seq,
                "neighbors": dict(msg.get("neighbors", {})),
                "prefixes": list(msg.get("prefixes", [])),
            }
            new_table = compute_dijkstra(self.router_id, self.lsdb, self.infinity)
            self._update_routing_table(new_table, f"LSA from {origin} seq={seq}")
            targets = [
                (nbr, (info["host"], info["udp_port"]))
                for nbr, info in self.neighbors.items()
                if info["up"] and nbr != sender
            ]

        for nbr, t_addr in targets:
            fwd_id = f"LSA-{origin}-{seq}-{self.router_id}->{nbr}"
            fwd = proto.make_lsa(
                origin, self.router_id, seq, age + 1,
                msg.get("neighbors", {}), msg.get("prefixes", []), fwd_id
            )
            self._send_udp(t_addr, fwd, is_control=True, track_ack_id=fwd_id)

    def broadcast_dv(self):
        with self.lock:
            self.dv_seq += 1
            seq = self.dv_seq
            table_copy = dict(self.routing_table)
            targets = [(nbr, (info["host"], info["udp_port"])) for nbr, info in self.neighbors.items() if info["up"]]

        for nbr, addr in targets:
            vec = {}
            for prefix, entry in table_copy.items():
                if self.poisoned_reverse and entry["next_hop"] == nbr:
                    vec[prefix] = self.infinity
                else:
                    vec[prefix] = entry["cost"]
            msg_id = f"DV-{self.router_id}-{seq}-{nbr}"
            dv_msg = proto.make_dv_update(self.router_id, seq, vec, msg_id)
            self._send_udp(addr, dv_msg, is_control=True, track_ack_id=msg_id)

    def handle_dv(self, msg: dict, addr: tuple):
        sender = msg.get("sender")
        msg_id = msg.get("msg_id")
        if msg_id:
            self._send_udp(addr, proto.make_ack(self.router_id, msg_id), is_control=False)

        with self.lock:
            if sender not in self.neighbors or not self.neighbors[sender]["up"]:
                return
            self.nbr_vectors[sender] = {k: int(v) for k, v in msg.get("vector", {}).items()}
            new_table = compute_bellman_ford(
                self.prefixes, self._active_neighbor_costs(), self.nbr_vectors, self.infinity
            )
            changed = self._update_routing_table(new_table, f"DV from {sender}")

        if changed:
            self.broadcast_dv()

    def handle_link_event(self, msg: dict):
        endpoints = msg.get("endpoints", [])
        state = str(msg.get("state", "")).lower()
        if len(endpoints) != 2 or self.router_id not in endpoints:
            return
        other = endpoints[1] if endpoints[0] == self.router_id else endpoints[0]
        new_up = state == "up"

        with self.lock:
            if other not in self.neighbors:
                return
            if self.neighbors[other]["up"] == new_up:
                return
            self.neighbors[other]["up"] = new_up
            if not new_up:
                self.nbr_vectors.pop(other, None)
            self._log_event(f"LINK_EVENT: link {self.router_id}-{other} set to {state.upper()}")

            if self.mode == "dv":
                new_table = compute_bellman_ford(
                    self.prefixes, self._active_neighbor_costs(), self.nbr_vectors, self.infinity
                )
                self._update_routing_table(new_table, f"link {other} {state}")

        if self.mode == "ls":
            self.originate_lsa()
        else:
            self.broadcast_dv()

    def _report_error(self, code: str, pkt: dict, detail: str):
        with self.lock:
            self.stats["errors_sent"] += 1
        self._log_event(f"{code} pkt={pkt.get('packet_id')} ({detail})")
        err = proto.make_error(code, self.router_id, pkt.get("packet_id", ""), detail)
        err["path"] = pkt.get("path", [])
        reply_to = pkt.get("reply_to")
        target = (reply_to[0], int(reply_to[1])) if reply_to else self.controller_addr
        self._send_udp(target, err, is_control=False)

    def handle_data(self, pkt: dict):
        if not proto.verify_checksum(pkt):
            self._report_error(proto.ERR_BAD_CHECKSUM, pkt, "Checksum verification failed")
            return

        pkt["path"] = list(pkt.get("path", [])) + [self.router_id]
        dest_ip = str(pkt.get("destination", ""))

        with self.lock:
            matched_prefix, route = proto.longest_prefix_match(dest_ip, self.routing_table, self.infinity)

        if route is None:
            self._report_error(proto.ERR_UNREACHABLE, pkt, f"No route for {dest_ip}")
            return

        if route["next_hop"] == "LOCAL":
            with self.lock:
                self.stats["data_delivered"] += 1
            self._log_event(f"DELIVERED pkt={pkt.get('packet_id')} to {dest_ip} via {matched_prefix} path={pkt['path']}")
            delivered = {
                "type": proto.MSG_DELIVERED,
                "packet_id": pkt.get("packet_id"),
                "destination": dest_ip,
                "matched_prefix": matched_prefix,
                "delivered_by": self.router_id,
                "ttl_remaining": pkt.get("ttl"),
                "path": pkt["path"],
                "payload": pkt.get("payload", ""),
                "timestamp": time.time(),
            }
            reply_to = pkt.get("reply_to")
            target = (reply_to[0], int(reply_to[1])) if reply_to else self.controller_addr
            self._send_udp(target, delivered, is_control=False)
            return

        new_ttl = int(pkt.get("ttl", 0)) - 1
        if new_ttl <= 0:
            self._report_error(proto.ERR_TTL_EXPIRED, pkt, f"TTL expired at {self.router_id}")
            return

        pkt["ttl"] = new_ttl
        pkt["checksum"] = proto.compute_checksum(pkt)

        next_hop = route["next_hop"]
        with self.lock:
            nbr_info = self.neighbors.get(next_hop)
            if not nbr_info or not nbr_info["up"]:
                self._report_error(proto.ERR_UNREACHABLE, pkt, f"Next hop {next_hop} is DOWN")
                return
            next_addr = (nbr_info["host"], nbr_info["udp_port"])
            self.stats["data_forwarded"] += 1

        self._log_event(f"FORWARD pkt={pkt.get('packet_id')} -> {next_hop} (LPM={matched_prefix}, TTL={new_ttl})")
        self._send_udp(next_addr, pkt, is_control=False)

    def _udp_loop(self):
        while self.running:
            try:
                raw, addr = self.udp_sock.recvfrom(65535)
            except socket.timeout:
                continue
            except (ConnectionResetError, OSError):
                continue

            if not self._rate_ok(addr[0]):
                with self.lock:
                    self.stats["dropped_rate_limit"] += 1
                continue

            msg, err = proto.safe_decode_msg(raw, self.max_packet_bytes)
            if err:
                with self.lock:
                    self.stats["dropped_invalid"] += 1
                self._log_event(f"Dropped invalid UDP packet from {addr}: {err}")
                continue

            if not proto.verify_hmac(msg, self.hmac_secret, self.hmac_enabled):
                with self.lock:
                    self.stats["dropped_invalid"] += 1
                self._log_event(f"Dropped UDP packet with bad HMAC from {addr}")
                continue

            mtype = msg["type"]

            if self.drop_rate > 0 and mtype in (proto.MSG_LSA, proto.MSG_DV_UPDATE):
                if random.random() < self.drop_rate:
                    self._log_event(f"Simulated UDP drop of {mtype} ({msg.get('msg_id')})")
                    continue

            if mtype == proto.MSG_ACK:
                with self.lock:
                    self.pending_acks.pop(msg.get("ack_msg_id"), None)
            elif mtype == proto.MSG_HELLO:
                rid = msg.get("router_id")
                with self.lock:
                    if rid in self.neighbors:
                        self.neighbors[rid]["last_hello"] = time.time()
            elif mtype == proto.MSG_LSA and self.mode == "ls":
                self.handle_lsa(msg, addr)
            elif mtype == proto.MSG_DV_UPDATE and self.mode == "dv":
                self.handle_dv(msg, addr)
            elif mtype == proto.MSG_LINK_EVENT:
                self.handle_link_event(msg)
            elif mtype == proto.MSG_DATA:
                self.handle_data(msg)

    def _tcp_loop(self):
        while self.running:
            try:
                conn, addr = self.tcp_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                continue
            threading.Thread(target=self._handle_tcp_client, args=(conn, addr), daemon=True).start()

    def _handle_tcp_client(self, conn: socket.socket, addr: tuple):
        try:
            conn.settimeout(2.0)
            buf = bytearray()
            while len(buf) < self.max_packet_bytes:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
                if b"\n" in buf:
                    break
            line = bytes(buf).split(b"\n", 1)[0]
            msg, err = proto.safe_decode_msg(line, self.max_packet_bytes)
            if err or not proto.verify_hmac(msg, self.hmac_secret, self.hmac_enabled):
                with self.lock:
                    self.stats["dropped_invalid"] += 1
                return

            mtype = msg["type"]
            if mtype == proto.MSG_RESET_STATS:
                with self.lock:
                    self.stats = self._fresh_stats()
                resp = {"type": proto.MSG_STATUS_RESP, "router_id": self.router_id, "ok": True}
            else:
                with self.lock:
                    resp = {
                        "type": proto.MSG_STATUS_RESP,
                        "router_id": self.router_id,
                        "mode": self.mode,
                        "poisoned_reverse": self.poisoned_reverse,
                        "prefixes": list(self.prefixes),
                        "neighbors": {
                            k: {"cost": v["cost"], "up": v["up"]}
                            for k, v in self.neighbors.items()
                        },
                        "routing_table": dict(self.routing_table),
                        "stats": dict(self.stats),
                        "last_table_change_ts": self.last_table_change_ts,
                        "recent_events": list(self.recent_events),
                    }
            conn.sendall(proto.encode_msg(resp, self.hmac_secret, self.hmac_enabled) + b"\n")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _timer_loop(self):
        last_hello = 0.0
        last_route = 0.0
        while self.running:
            now = time.time()

            to_retry = []
            with self.lock:
                for mid in list(self.pending_acks.keys()):
                    entry = self.pending_acks[mid]
                    if now >= entry["next_send"]:
                        if entry["retries"] >= self.max_retries:
                            del self.pending_acks[mid]
                        else:
                            entry["retries"] += 1
                            entry["next_send"] = now + self.ack_timeout
                            to_retry.append((mid, entry["addr"], entry["raw"]))
                            self.stats["retransmissions"] += 1
                            self.stats["control_msgs_sent"] += 1
                            self.stats["control_bytes_sent"] += len(entry["raw"])
            for mid, addr, raw in to_retry:
                try:
                    self.udp_sock.sendto(raw, addr)
                    self._log_event(f"UDP RETRY {mid} -> {addr}")
                except OSError:
                    pass

            if now - last_hello >= self.hello_interval:
                last_hello = now
                self.seq += 1
                hello = proto.make_hello(self.router_id, self.seq)
                with self.lock:
                    targets = [(info["host"], info["udp_port"]) for info in self.neighbors.values() if info["up"]]
                for addr in targets:
                    self._send_udp(addr, hello, is_control=False)

            interval = self.lsa_interval if self.mode == "ls" else self.dv_interval
            if now - last_route >= interval:
                last_route = now
                if self.mode == "ls":
                    self.originate_lsa()
                else:
                    self.broadcast_dv()

            time.sleep(0.1)

    def start(self):
        self._log_event(
            f"Started {self.router_id} | mode={self.mode.upper()} | poisoned_reverse={self.poisoned_reverse} | "
            f"UDP={self.udp_port} TCP={self.tcp_port}"
        )
        print(f"[{self.router_id}] Online ({self.mode.upper()}, PR={self.poisoned_reverse}) UDP:{self.udp_port} TCP:{self.tcp_port}")

        threads = [
            threading.Thread(target=self._udp_loop, daemon=True),
            threading.Thread(target=self._tcp_loop, daemon=True),
            threading.Thread(target=self._timer_loop, daemon=True),
        ]
        for t in threads:
            t.start()

        try:
            while self.running:
                time.sleep(0.3)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def stop(self):
        self.running = False
        for s in (self.udp_sock, self.tcp_sock):
            try:
                s.close()
            except OSError:
                pass


def main():
    parser = argparse.ArgumentParser(description="CSC-332 P6 Software Router")
    parser.add_argument("--id", required=True, help="Router ID (e.g. R1)")
    parser.add_argument("--config", default="config_local.json", help="Path to JSON config")
    parser.add_argument("--mode", choices=["ls", "dv"], default="ls", help="Routing algorithm")
    parser.add_argument("--no-poisoned-reverse", action="store_true", help="Disable poisoned reverse (Count-to-Infinity demo)")
    parser.add_argument("--drop-rate", type=float, default=0.0, help="Simulated UDP control drop probability (0.0-1.0)")
    args = parser.parse_args()

    cfg = proto.load_config(args.config)
    router = RouterProcess(
        router_id=args.id,
        config=cfg,
        mode=args.mode,
        poisoned_reverse=not args.no_poisoned_reverse,
        drop_rate=args.drop_rate,
    )

    def _sig_handler(signum, frame):
        router.running = False

    signal.signal(signal.SIGINT, _sig_handler)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _sig_handler)

    router.start()


if __name__ == "__main__":
    main()