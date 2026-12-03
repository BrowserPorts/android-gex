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
    argv0 = None
    sysroot = None
    bootconfig = None
    cwd = None
    binds = []
    bind_dirs = []
    envs = []
    while args:
        if args[0] == "--uid" and len(args) >= 2:
            uid = args[1]
            args = args[2:]
        elif args[0] == "--argv0" and len(args) >= 2:
            argv0 = args[1]
            args = args[2:]
        elif args[0] == "--sysroot" and len(args) >= 2:
            sysroot = os.path.abspath(args[1])
            args = args[2:]
        elif args[0] == "--bootconfig" and len(args) >= 2:
            bootconfig = os.path.abspath(args[1])
            args = args[2:]
        elif args[0] == "--cwd" and len(args) >= 2:
            cwd = args[1]
            args = args[2:]
        elif args[0] == "--bind" and len(args) >= 2:
            spec = args[1]
            if "=" in spec:
                host_p, guest_p = spec.split("=", 1)
                abs_host = os.path.abspath(host_p)
                if os.path.isdir(abs_host):
                    bind_dirs.append((guest_p, abs_host))
                else:
                    binds.append((guest_p, abs_host))
            args = args[2:]
        elif args[0] == "--env" and len(args) >= 2:
            envs.append(args[1])
            args = args[2:]
        elif args[0] in ("--mem64", "--selinuxfs"):
            args = args[1:]
        else:
            break

    if not args:
        sys.stderr.write("usage: gexc-compat.sh [run] [--uid N] [--mem64] [--sysroot DIR] [--bootconfig FILE] [--bind H=G] [--env K=V] [--argv0 S] <prog> [args...]\n")
        return 2

    prog = os.path.abspath(args[0])
    rest = args[1:]

    cmd = ["sh", run_sh]
    if sysroot:
        cmd.extend(["--sysroot", sysroot])
    if bootconfig:
        cmd.extend(["--bootconfig", bootconfig])
    bound_guests = set()
    for guest_p, host_p in binds:
        cmd.extend(["--file", f"{guest_p}={host_p}"])
        bound_guests.add(guest_p)
    for guest_p, host_p in bind_dirs:
        cmd.extend(["--bind-dir", f"{guest_p}={host_p}"])
        bound_guests.add(guest_p)
    guest_argv0 = argv0 if argv0 is not None else prog
    if not sysroot or not prog.startswith(sysroot + "/"):
        if guest_argv0 not in bound_guests:
            cmd.extend(["--file", f"{guest_argv0}={prog}"])
    cmd.extend(["--argv0", guest_argv0])
    if cwd:
        cmd.extend(["--cwd", cwd])
    for e in envs:
        cmd.extend(["--env", e])
    if not sysroot:
        for a in rest:
            if a.startswith("/") and os.path.isfile(a):
                cmd.extend(["--file", f"{a}={a}"])
    cmd.append(prog)
    cmd.extend(rest)

    env = os.environ.copy()
    if uid is not None:
        env["GEX_UID"] = uid
    if sysroot and "GEX_NULL_GUARD" not in env:
        env["GEX_NULL_GUARD"] = "1"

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
