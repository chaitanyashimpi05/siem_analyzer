"""
Attack simulator CLI.

  python -m simulator                         live demo: all scenarios into logs/
  python -m simulator --start-monitor         ...and start the SIEM's file monitor first
  python -m simulator -s web-attack -s recon  only some scenarios
  python -m simulator --instant --out samples regenerate the bundled sample logs
  python -m simulator --list                  show scenarios
"""

import argparse
import os
import sys

from simulator.scenarios import SCENARIOS, EXPECTED_ALERTS, Simulator, run

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def start_monitor(api: str, user: str, password: str) -> bool:
    import requests
    try:
        res = requests.post(f"{api}/api/auth/login", json={"username": user, "password": password}, timeout=5)
        res.raise_for_status()
        token = res.json()["access_token"]
        res = requests.post(f"{api}/api/monitor/start",
                            headers={"Authorization": f"Bearer {token}"}, timeout=5)
        res.raise_for_status()
        print(f"Monitor active: {res.json().get('active')}")
        return True
    except Exception as exc:
        print(f"Could not start the monitor via {api}: {exc}", file=sys.stderr)
        return False


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m simulator",
                                     description="Write realistic attack logs for the SIEM to detect.")
    parser.add_argument("-s", "--scenario", action="append", choices=sorted(SCENARIOS),
                        help="scenario to run (repeatable; default: all)")
    parser.add_argument("--out", default=os.path.join(ROOT, "logs"),
                        help="output directory (default: logs/, which the monitor watches)")
    parser.add_argument("--instant", action="store_true",
                        help="write everything at once on a virtual clock instead of in real time")
    parser.add_argument("--speed", type=float, default=1.0, help="live mode speed multiplier (e.g. 3)")
    parser.add_argument("--no-noise", action="store_true", help="skip benign background traffic")
    parser.add_argument("--seed", type=int, default=None, help="random seed for reproducible output")
    parser.add_argument("--fresh", action="store_true",
                        help="delete auth.log, access.log and syslog in the output directory first")
    parser.add_argument("--start-monitor", action="store_true",
                        help="log in to the API and start the real-time monitor before writing")
    parser.add_argument("--api", default=os.getenv("SIEM_API", "http://127.0.0.1:8000"))
    parser.add_argument("--user", default=os.getenv("SIEM_USER", "admin"))
    parser.add_argument("--password", default=os.getenv("SIEM_PASSWORD", "admin123"))
    parser.add_argument("--list", action="store_true", help="list scenarios and exit")
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):   # Windows consoles may not be UTF-8
            stream.reconfigure(errors="replace")

    if args.list:
        for name, fn in SCENARIOS.items():
            print(f"{name:<18} {fn.__doc__.strip().splitlines()[0]}")
            print(f"{'':<18} expected alerts: {', '.join(sorted(EXPECTED_ALERTS[name]))}")
        return 0

    names = args.scenario or list(SCENARIOS)
    out = os.path.abspath(args.out)

    if args.fresh:
        for fname in ("auth.log", "access.log", "syslog"):
            path = os.path.join(out, fname)
            if os.path.isfile(path):
                os.remove(path)

    if args.start_monitor and not args.instant:
        if not start_monitor(args.api, args.user, args.password):
            return 1

    sim = Simulator(out_dir=out, live=not args.instant, speed=args.speed, seed=args.seed,
                    echo=not args.instant)
    print(f"Writing {'instantly' if args.instant else 'live'} to {out}: {', '.join(names)}")
    try:
        run(sim, names, noise=not args.no_noise)
    except KeyboardInterrupt:
        print("\nStopped.")
    print(f"\nDone: {sim.lines_written} log lines written.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
