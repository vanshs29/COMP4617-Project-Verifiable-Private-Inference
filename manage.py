#!/usr/bin/env python3
"""Manage the zkml prototype's processes: the fixed Data Holder / Model
Owner / Querier trio, plus any number of extra, independent Querier
processes launched on their own ports (e.g. for the equivocation demo's
two-verifier setup) -- start/stop/restart/status/logs for all of them, in
the right order, with health checks, so running the demo doesn't require
remembering port numbers or how to find/kill the right pids by hand.

Usage:
    python3 manage.py start   [service ...]   # default: dh, mo, v, in order
    python3 manage.py stop    [service ...]   # default: dh, mo, v
    python3 manage.py restart [service ...]   # default: dh, mo, v
    python3 manage.py status
    python3 manage.py urls
    python3 manage.py logs <service> [-f]

    python3 manage.py launch-querier --port 8104 [--dh-url URL] [--mo-url URL] [--id NAME]
    python3 manage.py forget <port>

Services/targets: dh (Data Holder), mo (Model Owner), v (Querier) -- or
their full names (data_holder / model_owner / querier) -- or, once
launched, any extra querier addressed by its bare port number (e.g. 8104).
The fixed trio can also be addressed by port (8101 / 8102 / 8103).
"""
import argparse
import json
import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))
RUN_DIR = os.path.join(ROOT, ".run")
QUERIERS_FILE = os.path.join(RUN_DIR, "queriers.json")

SERVICES = {
    "dh": {"name": "Data Holder", "script": "data_holder/app.py", "port": 8101},
    "mo": {"name": "Model Owner", "script": "model_owner/app.py", "port": 8102},
    "v": {"name": "Querier", "script": "querier/app.py", "port": 8103},
}
ALIASES = {
    "data_holder": "dh", "dataholder": "dh",
    "model_owner": "mo", "modelowner": "mo",
    "querier": "v", "verifier": "v",
}
# Each later service may fetch something from an earlier one at its own
# startup (the Querier pins the Model Owner's vk and the Data Holder's
# pubkey) -- this order must be respected on start.
START_ORDER = ["dh", "mo", "v"]


# ---------------------------------------------------------------------------
# Extra-querier registry: tracks launch config (port -> verifier id, dh/mo
# urls) so an extra querier can be managed later by its port alone, without
# re-specifying where it talks to. Pid/log tracking for these reuses the
# same _pid_file/_log_file mechanism as the fixed trio, keyed by "q<port>".
# ---------------------------------------------------------------------------

def _load_queriers() -> dict:
    if not os.path.exists(QUERIERS_FILE):
        return {}
    try:
        with open(QUERIERS_FILE) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return {}


def _save_queriers(registry: dict):
    os.makedirs(RUN_DIR, exist_ok=True)
    with open(QUERIERS_FILE, "w") as f:
        json.dump(registry, f, indent=2, sort_keys=True)


def _fixed_ports() -> dict:
    return {svc["port"]: key for key, svc in SERVICES.items()}


def _resolve(token: str) -> str:
    """A target is either a fixed service name/alias, or a port number --
    either a fixed service's port, or a tracked extra querier's port."""
    low = token.lower()
    if low in SERVICES:
        return low
    if low in ALIASES:
        return ALIASES[low]
    if token.isdigit():
        port = int(token)
        fixed = _fixed_ports()
        if port in fixed:
            return fixed[port]
        if str(port) in _load_queriers():
            return f"q{port}"
        raise SystemExit(
            f"No known service and no tracked extra querier on port {port}. "
            f"Launch one first with: python3 manage.py launch-querier --port {port}"
        )
    raise SystemExit(f"Unknown service '{token}'. Use dh/mo/v, a full name, or a port number.")


def _describe(key: str) -> dict:
    """{'label', 'script', 'port', 'env'} for a fixed service or a
    dynamically-launched extra querier (key 'q<port>')."""
    if key in SERVICES:
        svc = SERVICES[key]
        env = {"ZKML_V_PORT": str(svc["port"])} if key == "v" else {}
        return {"label": svc["name"], "script": svc["script"], "port": svc["port"], "env": env}
    if key.startswith("q") and key[1:].isdigit():
        port = int(key[1:])
        entry = _load_queriers().get(str(port))
        if entry is None:
            raise SystemExit(f"No tracked extra querier on port {port}.")
        env = {
            "ZKML_V_PORT": str(port),
            "ZKML_VERIFIER_ID": entry["verifier_id"],
            "ZKML_DH_URL": entry["dh_url"],
            "ZKML_MO_URL": entry["mo_url"],
        }
        return {"label": f"Querier '{entry['verifier_id']}'", "script": SERVICES["v"]["script"], "port": port, "env": env}
    raise SystemExit(f"Unknown target '{key}'.")


def _pid_file(key: str) -> str:
    return os.path.join(RUN_DIR, f"{key}.pid")


def _log_file(key: str) -> str:
    return os.path.join(RUN_DIR, f"{key}.log")


def _read_pid(key: str):
    path = _pid_file(key)
    if not os.path.exists(path):
        return None
    try:
        pid = int(open(path).read().strip())
    except ValueError:
        os.remove(path)
        return None
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        os.remove(path)
        return None
    except PermissionError:
        return pid
    return pid


def _health_port(port: int, timeout: float = 2.0):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=timeout) as resp:
            return json.loads(resp.read())
    except (urllib.error.URLError, OSError, ValueError):
        return None


def _wait_healthy_port(port: int, timeout: float):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        health = _health_port(port)
        if health is not None:
            return health
        time.sleep(0.5)
    return None


def _stop_pid(pid: int, timeout: float = 10.0):
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.3)
    # A browser tab with an open SSE connection makes uvicorn wait
    # indefinitely for a graceful shutdown -- force it after the grace period.
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def start_one(key: str) -> bool:
    desc = _describe(key)
    existing = _read_pid(key)
    if existing and _health_port(desc["port"]):
        print(f"[{key}] already running (pid {existing}) at http://127.0.0.1:{desc['port']}")
        return True
    if existing:
        print(f"[{key}] stale pid file found (not responding) -- clearing it first.")
        _stop_pid(existing)
        os.remove(_pid_file(key))

    os.makedirs(RUN_DIR, exist_ok=True)
    script = os.path.join(ROOT, desc["script"])
    log_path = _log_file(key)
    print(f"[{key}] starting {desc['label']} (port {desc['port']})...")
    env = dict(os.environ)
    env.update(desc["env"])
    with open(log_path, "ab") as logf:
        proc = subprocess.Popen(
            [sys.executable, script],
            cwd=ROOT,
            stdout=logf,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            env=env,
        )
    with open(_pid_file(key), "w") as f:
        f.write(str(proc.pid))

    health = _wait_healthy_port(desc["port"], timeout=120.0)
    if health is None:
        print(f"[{key}] FAILED to become healthy within the timeout -- check {log_path}")
        return False
    print(f"[{key}] healthy: {health}")
    return True


def stop_one(key: str):
    pid = _read_pid(key)
    if not pid:
        print(f"[{key}] not running.")
        return
    desc = _describe(key)
    print(f"[{key}] stopping {desc['label']} (pid {pid})...")
    _stop_pid(pid)
    path = _pid_file(key)
    if os.path.exists(path):
        os.remove(path)
    print(f"[{key}] stopped.")
    if key == "dh":
        _warn_dh_dependents()


def _warn_dh_dependents():
    """The Data Holder's signing keypair is only ever kept in memory, so
    stopping it alone invalidates every Querier's pinned copy of its
    pubkey -- including any extra queriers launched against it."""
    stale = []
    if _read_pid("v"):
        stale.append("v")
    for port_str in _load_queriers():
        if _read_pid(f"q{port_str}"):
            stale.append(port_str)
    if stale:
        targets = " ".join(stale)
        print(
            "[dh] NOTE: the Data Holder's signing keypair is only ever kept "
            "in memory. Every Querier process pinned its old pubkey at its "
            "own startup, so these will fail every signature check until "
            f"restarted too -- run: python3 manage.py restart {targets}"
        )


def _ordered(keys) -> list:
    """Fixed trio always in dh -> mo -> v order first (startup-dependency
    order), regardless of how the user listed them; any extra queriers
    (q<port> keys) after, sorted by port for determinism."""
    keys = set(keys)
    return [k for k in START_ORDER if k in keys] + sorted((k for k in keys if k not in START_ORDER))


def print_urls(keys=None):
    for key in (keys if keys is not None else START_ORDER):
        desc = _describe(key)
        print(f"  {desc['label']:<20} http://127.0.0.1:{desc['port']}")


def cmd_start(keys):
    ordered = _ordered(keys)
    ok = True
    for key in ordered:
        ok = start_one(key) and ok
    if not ok:
        print("\nOne or more services failed to start -- see messages above.")
        sys.exit(1)
    print("\nUp and ready:")
    print_urls(ordered)


def cmd_stop(keys):
    # Reverse order; not load-bearing, just tidy (tear down dependents
    # before the thing they depend on, where there's an obvious direction).
    for key in reversed(_ordered(keys)):
        stop_one(key)


def cmd_restart(keys):
    cmd_stop(keys)
    time.sleep(1)
    cmd_start(keys)


def _status_row(key: str, desc: dict):
    pid = _read_pid(key)
    health = _health_port(desc["port"]) if pid else None
    if pid and health:
        status, detail = "up", ", ".join(f"{k}={v}" for k, v in health.items() if k != "status")
    elif pid:
        status, detail = "starting/unresponsive", f"process alive (pid {pid}), /health not answering yet"
    else:
        status, detail = "down", ""
    print(f"{desc['label']:<24}{status:<24}{pid or '-':<8}{desc['port']:<6}{detail}")


def cmd_status():
    print(f"{'service':<24}{'status':<24}{'pid':<8}{'port':<6}detail")
    for key in START_ORDER:
        _status_row(key, _describe(key))

    extras = _load_queriers()
    if extras:
        print("\nExtra queriers:")
        print(f"{'service':<24}{'status':<24}{'pid':<8}{'port':<6}detail")
        for port_str in sorted(extras, key=int):
            key = f"q{port_str}"
            desc = _describe(key)
            _status_row(key, desc)
            entry = extras[port_str]
            print(f"  -> dh_url={entry['dh_url']}  mo_url={entry['mo_url']}")


def cmd_logs(key, follow):
    log_path = _log_file(key)
    if not os.path.exists(log_path):
        print(f"No log file yet for '{key}' -- has it been started with this tool?")
        return
    cmd = ["tail", "-n", "40", "-f", log_path] if follow else ["tail", "-n", "80", log_path]
    subprocess.run(cmd)


def cmd_launch_querier(port: int, dh_url: str, mo_url: str, verifier_id: str | None):
    fixed = _fixed_ports()
    if port in fixed:
        raise SystemExit(f"Port {port} is already reserved for the fixed '{fixed[port]}' service.")
    verifier_id = verifier_id or f"querier-{port}"

    registry = _load_queriers()
    registry[str(port)] = {"verifier_id": verifier_id, "dh_url": dh_url, "mo_url": mo_url}
    _save_queriers(registry)

    ok = start_one(f"q{port}")
    if not ok:
        sys.exit(1)
    print(f"\nLaunched extra querier '{verifier_id}' at http://127.0.0.1:{port}")
    print(f"  talking to Data Holder={dh_url}  Model Owner={mo_url}")
    print(f"Manage it by port from now on: python3 manage.py {{stop|restart|status|logs}} {port}")


def cmd_forget(port: int):
    key = f"q{port}"
    if _read_pid(key):
        raise SystemExit(f"Port {port} is still running -- stop it first: python3 manage.py stop {port}")
    registry = _load_queriers()
    if str(port) not in registry:
        print(f"No tracked extra querier on port {port}.")
        return
    del registry[str(port)]
    _save_queriers(registry)
    for path in (_pid_file(key), _log_file(key)):
        if os.path.exists(path):
            os.remove(path)
    print(f"Forgot extra querier on port {port}.")


def main():
    parser = argparse.ArgumentParser(description="Manage the zkml prototype's processes.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    for name, help_text in [
        ("start", "Start one or more targets (default: dh, mo, v, in order)."),
        ("stop", "Stop one or more targets (default: dh, mo, v)."),
        ("restart", "Restart one or more targets (default: dh, mo, v)."),
    ]:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("targets", nargs="*", help="dh, mo, v, a full name, or a port number (default: dh, mo, v)")

    sub.add_parser("status", help="Show up/down + health for the fixed trio and any tracked extra queriers.")
    sub.add_parser("urls", help="Print the fixed trio's URLs.")

    logs_p = sub.add_parser("logs", help="Tail a target's log file.")
    logs_p.add_argument("target")
    logs_p.add_argument("-f", "--follow", action="store_true", help="Keep following (like tail -f).")

    launch_p = sub.add_parser(
        "launch-querier",
        help="Launch an extra, independent Querier process on its own port (e.g. for the equivocation demo).",
    )
    launch_p.add_argument("--port", type=int, required=True)
    launch_p.add_argument("--dh-url", default=f"http://127.0.0.1:{SERVICES['dh']['port']}")
    launch_p.add_argument("--mo-url", default=f"http://127.0.0.1:{SERVICES['mo']['port']}")
    launch_p.add_argument("--id", dest="verifier_id", default=None, help="Defaults to 'querier-<port>'.")

    forget_p = sub.add_parser("forget", help="Stop tracking a (stopped) extra querier by port.")
    forget_p.add_argument("port", type=int)

    args = parser.parse_args()

    if args.cmd in ("start", "stop", "restart"):
        keys = [_resolve(t) for t in args.targets] if args.targets else list(START_ORDER)
        {"start": cmd_start, "stop": cmd_stop, "restart": cmd_restart}[args.cmd](keys)
    elif args.cmd == "status":
        cmd_status()
    elif args.cmd == "urls":
        print_urls()
    elif args.cmd == "logs":
        cmd_logs(_resolve(args.target), args.follow)
    elif args.cmd == "launch-querier":
        cmd_launch_querier(args.port, args.dh_url, args.mo_url, args.verifier_id)
    elif args.cmd == "forget":
        cmd_forget(args.port)


if __name__ == "__main__":
    main()
