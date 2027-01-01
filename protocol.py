"""
protocol.py - Custom Application-Layer Protocol for P6 "Mini Internet"
CSC-332 Group 1 (Section B): Azeen Isha (F2024-0422) & Khadija (F2024-0582)
"""

import hashlib
import hmac
import ipaddress
import json
import socket
import time

# Core proposal message types
MSG_HELLO = "HELLO"
MSG_LSA = "LSA"
MSG_DV_UPDATE = "DV_UPDATE"
MSG_DATA = "DATA"
MSG_LINK_EVENT = "LINK_EVENT"
MSG_ERROR = "ERROR"

# Reliability and management message types
MSG_ACK = "ACK"
MSG_DELIVERED = "DELIVERED"
MSG_STATUS_REQ = "STATUS_REQ"
MSG_STATUS_RESP = "STATUS_RESP"
MSG_RESET_STATS = "RESET_STATS"

# Standardized error codes
ERR_TTL_EXPIRED = "ERR_TTL_EXPIRED"
ERR_BAD_CHECKSUM = "ERR_BAD_CHECKSUM"
ERR_UNREACHABLE = "ERR_UNREACHABLE"
ERR_INVALID_HMAC = "ERR_INVALID_HMAC"
ERR_MALFORMED = "ERR_MALFORMED"
ERR_OVERSIZED = "ERR_OVERSIZED"
ERR_RATE_LIMIT = "ERR_RATE_LIMIT"

PROTOCOL_VERSION = 1


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def compute_checksum(packet: dict) -> str:
    """8-hex-char SHA-256 checksum over DATA packet fields."""
    canonical = (
        f"{packet.get('packet_id', '')}|"
        f"{packet.get('source', '')}|"
        f"{packet.get('destination', '')}|"
        f"{packet.get('ttl', '')}|"
        f"{packet.get('payload', '')}"
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:8]


def verify_checksum(packet: dict) -> bool:
    return str(packet.get("checksum", "")) == compute_checksum(packet)


def compute_hmac(msg: dict, secret: str) -> str:
    """Compute HMAC-SHA256 over all fields except 'hmac'."""
    body = {k: v for k, v in msg.items() if k != "hmac"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


def sign_msg(msg: dict, secret: str, enabled: bool = True) -> dict:
    out = dict(msg)
    out.setdefault("version", PROTOCOL_VERSION)
    if enabled and secret:
        out["hmac"] = compute_hmac(out, secret)
    return out


def verify_hmac(msg: dict, secret: str, enabled: bool = True) -> bool:
    if not enabled or not secret:
        return True
    provided = msg.get("hmac")
    if not isinstance(provided, str):
        return False
    expected = compute_hmac(msg, secret)
    return hmac.compare_digest(provided, expected)


def encode_msg(msg: dict, secret: str = "", hmac_enabled: bool = False) -> bytes:
    signed = sign_msg(msg, secret, enabled=hmac_enabled)
    return json.dumps(signed, separators=(",", ":")).encode("utf-8")


def safe_decode_msg(raw: bytes, max_bytes: int = 8192):
    """Safely decode raw bytes without crashing on malformed or oversized input."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) == 0:
        return None, ERR_MALFORMED
    if len(raw) > max_bytes:
        return None, ERR_OVERSIZED
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, ERR_MALFORMED
    if not isinstance(obj, dict) or not isinstance(obj.get("type"), str):
        return None, ERR_MALFORMED
    return obj, None


def make_hello(router_id: str, sequence: int) -> dict:
    return {
        "version": PROTOCOL_VERSION,
        "type": MSG_HELLO,
        "router_id": router_id,
        "sequence": sequence,
        "timestamp": time.time(),
    }


def make_lsa(origin_router: str, sender: str, sequence: int, age: int, neighbors: dict, prefixes: list, msg_id: str) -> dict:
    return {
        "version": PROTOCOL_VERSION,
        "type": MSG_LSA,
        "msg_id": msg_id,
        "origin_router": origin_router,
        "sender": sender,
        "sequence": sequence,
        "age": age,
        "neighbors": neighbors,
        "prefixes": prefixes,
        "timestamp": time.time(),
    }


def make_dv_update(sender: str, sequence: int, vector: dict, msg_id: str) -> dict:
    return {
        "version": PROTOCOL_VERSION,
        "type": MSG_DV_UPDATE,
        "msg_id": msg_id,
        "sender": sender,
        "sequence": sequence,
        "vector": vector,
        "timestamp": time.time(),
    }


def make_ack(sender: str, ack_msg_id: str) -> dict:
    return {
        "version": PROTOCOL_VERSION,
        "type": MSG_ACK,
        "sender": sender,
        "ack_msg_id": ack_msg_id,
        "timestamp": time.time(),
    }


def make_data(source: str, destination: str, payload: str, packet_id: str, ttl: int = 16, reply_to=None) -> dict:
    pkt = {
        "version": PROTOCOL_VERSION,
        "type": MSG_DATA,
        "packet_id": packet_id,
        "source": source,
        "destination": destination,
        "ttl": int(ttl),
        "payload": payload,
        "path": [],
        "timestamp": time.time(),
    }
    if reply_to:
        pkt["reply_to"] = list(reply_to)
    pkt["checksum"] = compute_checksum(pkt)
    return pkt


def make_link_event(u: str, v: str, state: str) -> dict:
    return {
        "version": PROTOCOL_VERSION,
        "type": MSG_LINK_EVENT,
        "endpoints": [u, v],
        "state": state.lower(),
        "timestamp": time.time(),
    }


def make_error(error_code: str, reporting_router: str, packet_id: str = "", detail: str = "") -> dict:
    return {
        "version": PROTOCOL_VERSION,
        "type": MSG_ERROR,
        "error_code": error_code,
        "reporting_router": reporting_router,
        "packet_id": packet_id,
        "detail": detail,
        "timestamp": time.time(),
    }


def longest_prefix_match(dest_ip: str, routing_table: dict, infinity: int = 16):
    """Return (matched_prefix, route_entry) using CIDR Longest-Prefix Match."""
    try:
        ip_obj = ipaddress.ip_address(dest_ip)
    except ValueError:
        return None, None

    best_prefix = None
    best_entry = None
    best_len = -1

    for prefix, entry in routing_table.items():
        cost = entry.get("cost", infinity)
        if cost >= infinity:
            continue
        try:
            net = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            continue
        if ip_obj in net:
            plen = net.prefixlen
            if plen > best_len or (plen == best_len and cost < best_entry["cost"]):
                best_len = plen
                best_prefix = prefix
                best_entry = entry

    return best_prefix, best_entry


def tcp_query_router(host: str, tcp_port: int, req_msg: dict, secret: str, hmac_enabled: bool, timeout: float = 1.5):
    """Send one newline-delimited JSON request over TCP (creates real TCP handshake/teardown)."""
    raw = encode_msg(req_msg, secret, hmac_enabled) + b"\n"
    with socket.create_connection((host, tcp_port), timeout=timeout) as sock:
        sock.sendall(raw)
        buf = bytearray()
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
            if b"\n" in buf:
                break
    line = bytes(buf).split(b"\n", 1)[0]
    msg, err = safe_decode_msg(line, max_bytes=65536)
    if err or not verify_hmac(msg, secret, hmac_enabled):
        return None
    return msg