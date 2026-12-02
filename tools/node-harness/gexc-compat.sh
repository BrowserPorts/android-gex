#!/usr/bin/env python3
"""gexc-compatible shim around tools/node-harness/run.sh.

Allows `GEXC=tools/node-harness/gexc-compat.sh sh tests/android/run.sh ...`
to drive the Node + JSPI + host GPU harness directly on both macOS
(metalgldrv) and Linux (Mesa).
"""
import os
import subprocess
import sys


def main() -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    run_sh = os.path.join(here, "run.sh")

    args = sys.argv[1:]
    if args and args[0] == "run":
        args = args[1:]

    uid = None
    while args:
        if args[0] == "--uid" and len(args) >= 2:
            uid = args[1]
            args = args[2:]
        elif args[0] == "--mem64":
            args = args[1:]
        else:
            break

    if not args:
        sys.stderr.write("usage: gexc-compat.sh [run] [--uid N] [--mem64] <prog> [args...]\n")
        return 2

    prog = os.path.abspath(args[0])
    rest = args[1:]

    cmd = ["sh", run_sh, "--file", f"{prog}={prog}", "--argv0", prog]
    for a in rest:
        if a.startswith("/") and os.path.isfile(a):
            cmd.extend(["--file", f"{a}={a}"])
    cmd.append(prog)
    cmd.extend(rest)

    env = os.environ.copy()
    if uid is not None:
        env["GEX_UID"] = uid

    timeout_s = env.get("GEX_TEST_TIMEOUT")
    if timeout_s:
        try:
            proc = subprocess.run(cmd, env=env, timeout=float(timeout_s))
            return proc.returncode
        except subprocess.TimeoutExpired:
            return 124

    proc = subprocess.run(cmd, env=env)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
