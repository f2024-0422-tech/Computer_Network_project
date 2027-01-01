"""
launcher.py - Launch all routers locally or one host group (hostA / hostB) across subnets.
Examples:
  python launcher.py --config config_local.json --mode ls
  python launcher.py --config config_local.json --mode dv --no-poisoned-reverse
  python launcher.py --config config_multisubnet.json --group hostA --mode ls
  python launcher.py --config config_multisubnet.json --group hostB --mode ls
"""

import argparse
import subprocess
import sys
import time

import protocol as proto


def main():
    parser = argparse.ArgumentParser(description="Launch P6 Mini Internet router processes")
    parser.add_argument("--config", default="config_local.json")
    parser.add_argument("--mode", choices=["ls", "dv"], default="ls")
    parser.add_argument("--group", default="all", help="all, hostA, or hostB")
    parser.add_argument("--no-poisoned-reverse", action="store_true")
    parser.add_argument("--drop-rate", type=float, default=0.0)
    args = parser.parse_args()

    cfg = proto.load_config(args.config)
    procs = []

    for rid, rcfg in cfg["routers"].items():
        if args.group != "all" and rcfg.get("group") != args.group:
            continue
        cmd = [
            sys.executable, "router.py",
            "--id", rid,
            "--config", args.config,
            "--mode", args.mode,
            "--drop-rate", str(args.drop_rate),
        ]
        if args.no_poisoned_reverse:
            cmd.append("--no-poisoned-reverse")
        procs.append((rid, subprocess.Popen(cmd)))
        time.sleep(0.08)

    print(f"\n[LAUNCHER] Started {len(procs)} router(s) in {args.mode.upper()} mode (group={args.group}). Press Ctrl+C to stop all.")
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n[LAUNCHER] Stopping all routers...")
    finally:
        for _, p in procs:
            p.terminate()
        for _, p in procs:
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
        print("[LAUNCHER] All routers stopped.")


if __name__ == "__main__":
    main()