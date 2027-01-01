"""
controller.py - Interactive Test Controller & Traffic Generator (Host C)
Run: python controller.py --config config_local.json
"""

import argparse
import socket
import time
import uuid

import protocol as proto


class Controller:
    def __init__(self, config_path: str):
        self.cfg = proto.load_config(config_path)
        sec = self.cfg.get("security", {})
        self.hmac_enabled = bool(sec.get("hmac_enabled", True))
        self.hmac_secret = str(sec.get("hmac_secret", ""))
        self.ctrl_host = self.cfg["controller"]["host"]

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", 0))
        self.listen_port = self.sock.getsockname()[1]
        self.sock.settimeout(2.5)

    def _router_udp(self, rid: str) -> tuple:
        r = self.cfg["routers"][rid]
        return (r["host"], int(r["udp_port"]))

    def send_link_event(self, u: str, v: str, state: str):
        msg = proto.make_link_event(u, v, state)
        raw = proto.encode_msg(msg, self.hmac_secret, self.hmac_enabled)
        for rid in (u, v):
            self.sock.sendto(raw, self._router_udp(rid))
        print(f"[EVENT] Link {u}-{v} -> {state.upper()}")

    def send_packet(self, src_router: str, dest_ip: str, ttl: int = 16, payload: str = "hello", corrupt: bool = False):
        pid = str(uuid.uuid4())[:8]
        pkt = proto.make_data(
            source=self.cfg["routers"][src_router]["prefixes"][0].split("/")[0],
            destination=dest_ip,
            payload=payload,
            packet_id=pid,
            ttl=ttl,
            reply_to=(self.ctrl_host, self.listen_port),
        )
        if corrupt:
            pkt["checksum"] = "deadbeef"
        raw = proto.encode_msg(pkt, self.hmac_secret, self.hmac_enabled)
        t0 = time.perf_counter()
        self.sock.sendto(raw, self._router_udp(src_router))

        try:
            data, _ = self.sock.recvfrom(65535)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            resp, err = proto.safe_decode_msg(data)
            if err:
                print(f"[ERR] Unreadable response: {err}")
                return None
            if resp["type"] == proto.MSG_DELIVERED:
                print(
                    f"[DELIVERED] pkt={pid} -> {resp['delivered_by']} (LPM={resp['matched_prefix']}) | "
                    f"Path: {' -> '.join(resp['path'])} | TTL left={resp['ttl_remaining']} | {elapsed_ms:.2f} ms"
                )
            elif resp["type"] == proto.MSG_ERROR:
                print(
                    f"[ERROR] {resp['error_code']} at {resp['reporting_router']} | "
                    f"Path: {' -> '.join(resp.get('path', []))} | {resp.get('detail')} | {elapsed_ms:.2f} ms"
                )
            return resp
        except socket.timeout:
            print(f"[TIMEOUT] No response for pkt={pid}")
            return None

    def traceroute(self, src_router: str, dest_ip: str, max_hops: int = 10):
        print(f"[TRACEROUTE] {src_router} -> {dest_ip}")
        for ttl in range(1, max_hops + 1):
            resp = self.send_packet(src_router, dest_ip, ttl=ttl, payload=f"trace-{ttl}")
            if not resp or resp.get("type") == proto.MSG_DELIVERED:
                break
            if resp.get("error_code") == proto.ERR_UNREACHABLE:
                break

    def test_security_robustness(self, target_router: str):
        addr = self._router_udp(target_router)
        print(f"[SECURITY TEST] Sending malformed, oversized, and bad-HMAC packets to {target_router}...")
        self.sock.sendto(b"\xff\xfeNOT_JSON{{{", addr)
        self.sock.sendto(b"A" * 10000, addr)
        forged = proto.make_link_event("R1", "R2", "down")
        forged["hmac"] = "0" * 64
        self.sock.sendto(proto.encode_msg(forged, "", False), addr)
        time.sleep(0.3)
        r = self.cfg["routers"][target_router]
        st = proto.tcp_query_router(r["host"], int(r["tcp_port"]), {"type": proto.MSG_STATUS_REQ}, self.hmac_secret, self.hmac_enabled)
        if st:
            print(f"[SECURITY OK] {target_router} stayed alive! dropped_invalid={st['stats']['dropped_invalid']}")
        else:
            print(f"[SECURITY FAIL] Could not reach {target_router}")

    def show_tables(self, target=None):
        routers = [target] if target else list(self.cfg["routers"].keys())
        for rid in routers:
            r = self.cfg["routers"][rid]
            st = proto.tcp_query_router(r["host"], int(r["tcp_port"]), {"type": proto.MSG_STATUS_REQ}, self.hmac_secret, self.hmac_enabled)
            if not st:
                print(f"--- {rid}: OFFLINE ---")
                continue
            print(f"--- {rid} ({st['mode'].upper()}, PR={st['poisoned_reverse']}) | ctrl_msgs={st['stats']['control_msgs_sent']} retries={st['stats']['retransmissions']} ---")
            for prefix, entry in sorted(st["routing_table"].items()):
                print(f"  {prefix:<16} -> next_hop={entry['next_hop']:<6} cost={entry['cost']}")

    def repl(self):
        print(
            "\nCommands:\n"
            "  tables [R1]                 - Show routing tables via TCP\n"
            "  send <R1> <dest_ip> [ttl]   - Forward DATA packet\n"
            "  corrupt <R1> <dest_ip>      - Send packet with bad checksum\n"
            "  trace <R1> <dest_ip>        - Traceroute using increasing TTL\n"
            "  down <Ru> <Rv>              - Fail link Ru-Rv\n"
            "  up <Ru> <Rv>                - Recover link Ru-Rv\n"
            "  security <R1>               - Test malformed, oversized & forged HMAC\n"
            "  quit                        - Exit\n"
        )
        while True:
            try:
                line = input("mini-net> ").strip()
            except (KeyboardInterrupt, EOFError):
                break
            if not line:
                continue
            parts = line.split()
            cmd = parts[0].lower()
            try:
                if cmd == "quit":
                    break
                elif cmd == "tables":
                    self.show_tables(parts[1] if len(parts) > 1 else None)
                elif cmd == "send" and len(parts) >= 3:
                    ttl = int(parts[3]) if len(parts) >= 4 else 16
                    self.send_packet(parts[1], parts[2], ttl=ttl)
                elif cmd == "corrupt" and len(parts) >= 3:
                    self.send_packet(parts[1], parts[2], corrupt=True)
                elif cmd == "trace" and len(parts) >= 3:
                    self.traceroute(parts[1], parts[2])
                elif cmd in ("down", "up") and len(parts) == 3:
                    self.send_link_event(parts[1], parts[2], cmd)
                elif cmd == "security" and len(parts) == 2:
                    self.test_security_robustness(parts[1])
                else:
                    print("Invalid syntax. Examples: tables | send R1 10.10.8.130 | down R5 R6 | trace R1 10.10.8.5")
            except Exception as e:
                print(f"[ERR] {e}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="config_local.json")
    args = parser.parse_args()
    Controller(args.config).repl()


if __name__ == "__main__":
    main()