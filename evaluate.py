"""
evaluate.py - Extension 2 & Requirement R6 Automated Benchmark + Plot Generator
Run: python evaluate.py --runs 3
Outputs raw CSVs and PNG plots inside ./experiments/
"""

import argparse
import csv
import json
import os
import socket
import statistics
import subprocess
import sys
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

import protocol as proto


def start_network(cfg_path: str, mode: str, poisoned_reverse: bool = True, drop_rate: float = 0.0):
    cfg = proto.load_config(cfg_path)
    procs = []
    for rid in cfg["routers"]:
        cmd = [
            sys.executable, "router.py",
            "--id", rid,
            "--config", cfg_path,
            "--mode", mode,
            "--drop-rate", str(drop_rate),
        ]
        if not poisoned_reverse:
            cmd.append("--no-poisoned-reverse")
        procs.append(subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    time.sleep(0.7)
    return cfg, procs


def stop_network(procs: list):
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(timeout=2)
        except subprocess.TimeoutExpired:
            p.kill()


def poll_all(cfg: dict) -> dict:
    sec = cfg.get("security", {})
    out = {}
    for rid, rcfg in cfg["routers"].items():
        st = proto.tcp_query_router(
            rcfg["host"], int(rcfg["tcp_port"]),
            {"type": proto.MSG_STATUS_REQ}, sec["hmac_secret"], sec["hmac_enabled"], timeout=1.0
        )
        if st:
            out[rid] = st
    return out


def reset_all_stats(cfg: dict):
    sec = cfg.get("security", {})
    for rid, rcfg in cfg["routers"].items():
        proto.tcp_query_router(
            rcfg["host"], int(rcfg["tcp_port"]),
            {"type": proto.MSG_RESET_STATS}, sec["hmac_secret"], sec["hmac_enabled"], timeout=1.0
        )


def wait_stable(cfg: dict, quiet_sec: float = 1.8, max_wait: float = 18.0):
    deadline = time.time() + max_wait
    last_snap = None
    stable_since = None
    while time.time() < deadline:
        states = poll_all(cfg)
        if len(states) == len(cfg["routers"]):
            snap = {
                rid: sorted((p, e["next_hop"], e["cost"]) for p, e in st["routing_table"].items())
                for rid, st in states.items()
            }
            if snap == last_snap:
                if stable_since is None:
                    stable_since = time.time()
                if time.time() - stable_since >= quiet_sec:
                    return states
            else:
                last_snap = snap
                stable_since = None
        time.sleep(0.2)
    return poll_all(cfg)


def send_link_event(cfg: dict, u: str, v: str, state: str):
    sec = cfg.get("security", {})
    raw = proto.encode_msg(proto.make_link_event(u, v, state), sec["hmac_secret"], sec["hmac_enabled"])
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for rid in (u, v):
            r = cfg["routers"][rid]
            s.sendto(raw, (r["host"], int(r["udp_port"])))


def measure_event(cfg: dict, events: list, quiet_sec: float = 2.0, max_wait: float = 20.0):
    reset_all_stats(cfg)
    t_event = time.time()
    for u, v, st in events:
        send_link_event(cfg, u, v, st)
    states = wait_stable(cfg, quiet_sec=quiet_sec, max_wait=max_wait)
    latest_change = max(st["last_table_change_ts"] for st in states.values())
    conv_s = max(0.01, latest_change - t_event)
    total_msgs = sum(st["stats"]["control_msgs_sent"] for st in states.values())
    total_bytes = sum(st["stats"]["control_bytes_sent"] for st in states.values())
    return conv_s, total_msgs, total_bytes


def generate_scaled_config(n_routers: int, out_path: str):
    routers = {}
    base_udp = 12000 + n_routers * 100
    base_tcp = 15000 + n_routers * 100
    for i in range(1, n_routers + 1):
        rid = f"R{i}"
        routers[rid] = {
            "host": "127.0.0.1",
            "udp_port": base_udp + i,
            "tcp_port": base_tcp + i,
            "group": "hostA" if i <= n_routers // 2 else "hostB",
            "prefixes": [f"10.20.{i}.0/24"],
        }
    links = []
    for i in range(1, n_routers):
        links.append({"u": f"R{i}", "v": f"R{i+1}", "cost": (i % 4) + 1})
    for i in range(1, n_routers - 1, 2):
        links.append({"u": f"R{i}", "v": f"R{i+2}", "cost": ((i + 2) % 5) + 1})
    links.append({"u": "R1", "v": f"R{n_routers}", "cost": 6})

    cfg = {
        "security": {"hmac_enabled": True, "hmac_secret": "scale-test-key", "max_packet_bytes": 8192, "rate_limit_per_sec": 800},
        "controller": {"host": "127.0.0.1", "udp_port": 10099},
        "timers": {"hello_interval": 3.0, "lsa_interval": 8.0, "dv_interval": 1.2, "ack_timeout": 0.35, "max_retries": 3, "infinity": 16},
        "routers": routers,
        "links": links,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)


def make_plots(main_rows: list, scale_rows: list):
    scenarios = ["LS_link_fail", "DV_PR_link_fail", "LS_link_recover", "DV_PR_link_recover", "DV_PR_isolate_R8", "DV_NoPR_CTI_isolate_R8"]
    labels = ["LS\nFail", "DV(PR)\nFail", "LS\nRecover", "DV(PR)\nRecover", "DV(PR)\nIsolate R8", "DV(No-PR)\nCount-to-Inf"]

    conv_means, conv_stds, msg_means, msg_stds = [], [], [], []
    for sc in scenarios:
        vals_c = [r["convergence_s"] for r in main_rows if r["scenario"] == sc]
        vals_m = [r["control_msgs"] for r in main_rows if r["scenario"] == sc]
        conv_means.append(statistics.mean(vals_c))
        conv_stds.append(statistics.stdev(vals_c) if len(vals_c) > 1 else 0.0)
        msg_means.append(statistics.mean(vals_m))
        msg_stds.append(statistics.stdev(vals_m) if len(vals_m) > 1 else 0.0)

    plt.figure(figsize=(9, 4.8))
    colors = ["#2563eb", "#0d9488", "#2563eb", "#0d9488", "#0d9488", "#ef4444"]
    plt.bar(labels, conv_means, yerr=conv_stds, capsize=5, color=colors)
    plt.ylabel("Convergence Time (seconds)")
    plt.title("Convergence Time: Link-State vs Distance-Vector (Mean +/- SD, 3 Runs)")
    plt.grid(axis="y", linestyle="--", alpha=0.4)
    plt.tight_layout()
    plt.savefig("experiments/convergence_comparison.png", dpi=180)
    plt.close()

    plt.figure(figsize=(9, 4.8))
    plt.bar(labels, msg_means, yerr=msg_stds, capsize=5, color=colors)
    plt.ylabel("Total Control Messages Sent")
    plt.title("Routing Control Overhead: Link-State vs Distance-Vector (Mean +/- SD)")
    plt.grid(axis="y", linestyle="--", alpha=0.4)
    plt.tight_layout()
    plt.savefig("experiments/overhead_comparison.png", dpi=180)
    plt.close()

    sizes = sorted(set(r["routers"] for r in scale_rows))
    ls_msgs = [statistics.mean(r["control_msgs"] for r in scale_rows if r["mode"] == "ls" and r["routers"] == n) for n in sizes]
    dv_msgs = [statistics.mean(r["control_msgs"] for r in scale_rows if r["mode"] == "dv" and r["routers"] == n) for n in sizes]
    ls_conv = [statistics.mean(r["convergence_s"] for r in scale_rows if r["mode"] == "ls" and r["routers"] == n) for n in sizes]
    dv_conv = [statistics.mean(r["convergence_s"] for r in scale_rows if r["mode"] == "dv" and r["routers"] == n) for n in sizes]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 4.3))
    ax1.plot(sizes, ls_conv, marker="o", label="Link-State (Dijkstra)", color="#2563eb", linewidth=2)
    ax1.plot(sizes, dv_conv, marker="s", label="Distance-Vector (Bellman-Ford)", color="#0d9488", linewidth=2)
    ax1.set_xlabel("Number of Routers")
    ax1.set_ylabel("Reconvergence Time (s)")
    ax1.set_title("Scalability: Convergence Time")
    ax1.grid(True, linestyle="--", alpha=0.4)
    ax1.legend()

    ax2.plot(sizes, ls_msgs, marker="o", label="Link-State (Dijkstra)", color="#2563eb", linewidth=2)
    ax2.plot(sizes, dv_msgs, marker="s", label="Distance-Vector (Bellman-Ford)", color="#0d9488", linewidth=2)
    ax2.set_xlabel("Number of Routers")
    ax2.set_ylabel("Control Messages Sent")
    ax2.set_title("Scalability: Control Overhead")
    ax2.grid(True, linestyle="--", alpha=0.4)
    ax2.legend()

    plt.tight_layout()
    plt.savefig("experiments/scalability_trend.png", dpi=180)
    plt.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()

    os.makedirs("experiments", exist_ok=True)
    main_rows = []
    scale_rows = []

    print(f"[EVAL] Running {args.runs} repeated trials on 8-router topology...")
    for run in range(1, args.runs + 1):
        cfg, procs = start_network("config_local.json", "ls", True)
        try:
            wait_stable(cfg)
            c, m, b = measure_event(cfg, [("R5", "R6", "down")])
            main_rows.append({"run": run, "scenario": "LS_link_fail", "convergence_s": round(c, 3), "control_msgs": m, "control_bytes": b})
            print(f"  Run {run} LS_link_fail: {c:.3f}s | {m} msgs | {b} B")

            c, m, b = measure_event(cfg, [("R5", "R6", "up")])
            main_rows.append({"run": run, "scenario": "LS_link_recover", "convergence_s": round(c, 3), "control_msgs": m, "control_bytes": b})
            print(f"  Run {run} LS_link_recover: {c:.3f}s | {m} msgs | {b} B")
        finally:
            stop_network(procs)

        cfg, procs = start_network("config_local.json", "dv", True)
        try:
            wait_stable(cfg)
            c, m, b = measure_event(cfg, [("R5", "R6", "down")])
            main_rows.append({"run": run, "scenario": "DV_PR_link_fail", "convergence_s": round(c, 3), "control_msgs": m, "control_bytes": b})
            print(f"  Run {run} DV_PR_link_fail: {c:.3f}s | {m} msgs | {b} B")

            c, m, b = measure_event(cfg, [("R5", "R6", "up")])
            main_rows.append({"run": run, "scenario": "DV_PR_link_recover", "convergence_s": round(c, 3), "control_msgs": m, "control_bytes": b})
            print(f"  Run {run} DV_PR_link_recover: {c:.3f}s | {m} msgs | {b} B")

            c, m, b = measure_event(cfg, [("R6", "R8", "down"), ("R7", "R8", "down")])
            main_rows.append({"run": run, "scenario": "DV_PR_isolate_R8", "convergence_s": round(c, 3), "control_msgs": m, "control_bytes": b})
            print(f"  Run {run} DV_PR_isolate_R8: {c:.3f}s | {m} msgs | {b} B")
        finally:
            stop_network(procs)

        cfg, procs = start_network("config_local.json", "dv", False)
        try:
            wait_stable(cfg)
            c, m, b = measure_event(cfg, [("R6", "R8", "down"), ("R7", "R8", "down")], quiet_sec=2.2, max_wait=25.0)
            main_rows.append({"run": run, "scenario": "DV_NoPR_CTI_isolate_R8", "convergence_s": round(c, 3), "control_msgs": m, "control_bytes": b})
            print(f"  Run {run} DV_NoPR_CTI_isolate_R8: {c:.3f}s | {m} msgs | {b} B")
        finally:
            stop_network(procs)

    print("\n[EVAL] Running scalability tests (8, 12, 16 routers)...")
    for n in (8, 12, 16):
        cfg_file = f"experiments/tmp_scale_{n}.json"
        generate_scaled_config(n, cfg_file)
        for mode in ("ls", "dv"):
            for run in range(1, args.runs + 1):
                cfg, procs = start_network(cfg_file, mode, True)
                try:
                    wait_stable(cfg, quiet_sec=1.5, max_wait=15.0)
                    c, m, b = measure_event(cfg, [("R2", "R3", "down")], quiet_sec=1.5, max_wait=15.0)
                    scale_rows.append({"routers": n, "mode": mode, "run": run, "convergence_s": round(c, 3), "control_msgs": m, "control_bytes": b})
                    print(f"  N={n} {mode.upper()} run {run}: {c:.3f}s | {m} msgs")
                finally:
                    stop_network(procs)

    with open("experiments/ls_vs_dv_results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["run", "scenario", "convergence_s", "control_msgs", "control_bytes"])
        w.writeheader()
        w.writerows(main_rows)

    with open("experiments/scalability_results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["routers", "mode", "run", "convergence_s", "control_msgs", "control_bytes"])
        w.writeheader()
        w.writerows(scale_rows)

    make_plots(main_rows, scale_rows)
    print("\n[DONE] Saved CSVs and PNG plots in ./experiments/")


if __name__ == "__main__":
    main()