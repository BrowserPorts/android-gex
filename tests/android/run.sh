#!/bin/sh
# Run the Android programs under gexc and check what each prints and how it
# exits. Builds them first when bin/ is missing; GEXC picks the runner.
# With program names, only those run (low/<name> for the one linked at the
# linker's default base, as Android's static executables are); without,
# all of them at both bases.
#
# AOSP's own tests of the binder driver run too, where aosp/build.sh has
# built them: aosp/<name> names one.
#
# GEXC=native runs them as they are, which an arm64 Linux host can: the
# reference they are written against. What they write to stderr goes to
# bin/, or to the temporary directory when bin/ cannot be written.
set -u

HERE=$(CDPATH='' cd -- "$(dirname "$0")" && pwd)
ROOT=$(CDPATH='' cd -- "$HERE/../.." && pwd)
GEXC=${GEXC:-$ROOT/target/release/gexc}
[ -d "$HERE/bin/low" ] || "$HERE/build.sh" || exit 1
ERR=$HERE/bin
[ -w "$ERR" ] || ERR=${TMPDIR:-/tmp}
mkdir -p "$ERR/low"

fail=0

# check <program> <its last line> <its exit status> [root|mem64]
# With "root", gexc runs it as uid 0; run as it is, it says for itself
# when it lacks the right (exit 77). With "mem64", in a 64-bit memory, as
# Android's processes run (an address space past what a lowered 32-bit
# memory can give).
check() {
    # Not built: it carries a test input tests/fixtures.sh makes (build.sh).
    if [ ! -x "$HERE/bin/$1" ]; then
        echo "SKIP $1: not built (it needs GEX_TEST_FIXTURES at build time)"
        return
    fi
    if [ "$GEXC" = native ]; then
        out=$("$HERE/bin/$1" 2>"$ERR/$1.err")
    elif [ "${4:-}" = root ]; then
        out=$("$GEXC" run --uid 0 "$HERE/bin/$1" 2>"$ERR/$1.err")
    elif [ "${4:-}" = mem64 ]; then
        out=$("$GEXC" run --mem64 "$HERE/bin/$1" 2>"$ERR/$1.err")
    else
        out=$("$GEXC" run "$HERE/bin/$1" 2>"$ERR/$1.err")
    fi
    status=$?
    last=$(printf '%s\n' "$out" | tail -1)
    if [ "$status" -eq "$3" ] && [ "$last" = "$2" ]; then
        echo "PASS $1"
    elif [ "$status" -eq 77 ]; then
        # What it needs is not there (a device the host does not have).
        echo "SKIP $1: $last"
    else
        echo "FAIL $1: exit $status, last line '$last' (wanted exit $3, '$2'); stderr in $ERR/$1.err"
        fail=1
    fi
}

# withmodem <program>: the program with the emulator's devices and, when
# GEX_MODEM names oracle/modem.sh's output, its modem simulator behind the
# port named "modem".
withmodem() {
    if [ -z "${GEX_MODEM:-}" ] || [ "$GEXC" = native ]; then
        GEX_EMULATOR_HOST=1 check "$1" "${1##*/} ok" 0 root
        return
    fi
    sockdir=$(mktemp -d /tmp/gexmodem.XXXXXX)
    GEX_MODEM_ARTIFACTS="$GEX_MODEM/artifacts" GEX_MODEM_STATE="$sockdir" \
        "$GEX_MODEM/gex-modem" "$sockdir/s" 2>"$ERR/$1.modem.err" &
    mpid=$!
    i=0
    until [ -S "$sockdir/s" ] || [ $i -ge 100 ]; do
        sleep 0.1
        i=$((i + 1))
    done
    GEX_EMULATOR_HOST=1 GEX_EMULATOR_MODEM="$sockdir/s" check "$1" "${1##*/} ok" 0 root
    kill "$mpid" 2>/dev/null
    wait "$mpid" 2>/dev/null
    rm -rf "$sockdir"
}

# hostfwd <program>: fwdecho, with this script as the host connecting to it.
hostfwd() {
    port=18555
    out="$ERR/$1.out"
    : >"$out"
    if [ "$GEXC" = native ]; then
        "$HERE/bin/$1" "$port" >"$out" 2>"$ERR/$1.err" &
    else
        GEX_HOST_FORWARD=$port "$GEXC" run "$HERE/bin/$1" "$port" >"$out" 2>"$ERR/$1.err" &
    fi
    pid=$!
    i=0
    until grep -q listening "$out" || [ $i -ge 600 ]; do
        sleep 0.1
        i=$((i + 1))
    done
    got=$(python3 -I -c '
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=30)
s.sendall(b"hello, guest")
s.shutdown(socket.SHUT_WR)
d = b""
while True:
    b = s.recv(4096)
    if not b:
        break
    d += b
print(d.decode())
' "$port" 2>>"$ERR/$1.err")
    wait "$pid"
    status=$?
    last=$(tail -1 "$out")
    if [ "$status" -eq 0 ] && [ "$last" = "fwdecho ok 12" ] && [ "$got" = "HELLO, GUEST" ]; then
        echo "PASS $1"
    else
        echo "FAIL $1: exit $status, last line '$last', the host got '$got'; stderr in $ERR/$1.err"
        fail=1
    fi
}
# run <program>, or low/<program> for the one linked at the default base
# gtest <name>: one of AOSP's tests (aosp/build.sh), with binderhost as
# the context manager a device would have. It passes when it exits 0 and
# says its tests passed; the ones it skips for what a driver lacks are its
# own to skip.
gtest() {
    if [ ! -x "$HERE/bin/aosp/$1" ]; then
        echo "SKIP aosp/$1: not built (aosp/build.sh)"
        return
    fi
    mkdir -p "$ERR/aosp"
    if [ "$GEXC" = native ]; then
        out=$("$HERE/bin/binderhost" "$HERE/bin/aosp/$1" 2>"$ERR/aosp/$1.err")
    else
        out=$("$GEXC" run "$HERE/bin/binderhost" "$HERE/bin/aosp/$1" 2>"$ERR/aosp/$1.err")
    fi
    status=$?
    passed=$(printf '%s\n' "$out" | grep '^\[  PASSED  \]')
    if [ "$status" -eq 0 ] && [ -n "$passed" ]; then
        echo "PASS aosp/$1: ${passed#\[  PASSED  \] }"
    elif [ "$status" -eq 77 ]; then
        echo "SKIP aosp/$1: $(printf '%s\n' "$out" | tail -1)"
    else
        echo "FAIL aosp/$1: exit $status; output in $ERR/aosp/$1.out, stderr in $ERR/aosp/$1.err"
        printf '%s\n' "$out" >"$ERR/aosp/$1.out"
        fail=1
    fi
}

run() {
    case ${1#low/} in
    hello) check "$1" "hello ok" 0 ;;
    tagged) check "$1" "tagged ok" 0 ;;
    tbi) check "$1" "tbi ok" 0 ;;
    thread) check "$1" "thread ok" 0 ;;
    simd) check "$1" "simd ok" 0 ;;
    exclusive) check "$1" "exclusive ok" 0 ;;
    casp) check "$1" "casp ok" 0 ;;
    prctl) check "$1" "prctl ok" 0 ;;
    crc) check "$1" "crc ok" 0 ;;
    crypto) check "$1" "crypto ok" 0 ;;
    block) check "$1" "block ok" 0 ;;
    procfd) check "$1" "procfd ok" 0 ;;
    mremap) check "$1" "mremap ok" 0 ;;
    kconfig) check "$1" "kconfig ok" 0 ;;
    ownfiles) check "$1" "ownfiles ok" 0 ;;
    posixacl) check "$1" "posixacl ok" 0 root ;;
    fileattr) check "$1" "fileattr ok" 0 root ;;
    verity) check "$1" "verity ok" 0 root ;;
    bindershm) check "$1" "bindershm ok" 0 ;;
    mainstack) check "$1" "mainstack ok" 0 ;;
    sigqueue) check "$1" "sigqueue ok" 0 ;;
    futex) check "$1" "futex ok" 0 ;;
    pipesz) check "$1" "pipesz ok" 0 ;;
    auxv) check "$1" "auxv ok" 0 ;;
    protect) check "$1" "protect ok" 0 ;;
    sigframe) check "$1" "sigframe ok" 0 ;;
    execfault) check "$1" "execfault ok" 0 ;;
    efault) check "$1" "efault ok" 0 ;;
    pdeath) check "$1" "pdeath ok" 0 ;;
    signalfd) check "$1" "signalfd ok" 0 ;;
    mknod) check "$1" "mknod ok" 0 root ;;
    binder) check "$1" "binder ok" 0 ;;
    binderwork) check "$1" "binderwork ok" 0 ;;
    binderexit) check "$1" "binderexit ok" 0 ;;
    binderfreeze) check "$1" "binderfreeze ok" 0 ;;
    binderfs) check "$1" "binderfs ok" 0 root ;;
    # The virtio-gpu device exists only where gexc is asked for it
    # (`GEX_VIRTIO_GPU=WxH`). Without the Linux transcript to compare
    # against, the program says "drm done" once every check in it passed.
    drm) GEX_VIRTIO_GPU=1280x720 check "$1" "drm done" 0 root ;;
    bindersg) check "$1" "bindersg ok" 0 ;;
    binderctx) check "$1" "binderctx ok" 0 ;;
    selinuxfs) check "$1" "selinuxfs ok" 0 root ;;
    procattr) check "$1" "procattr ok" 0 root ;;
    filelabel) check "$1" "filelabel ok" 0 root ;;
    kmsg) check "$1" "kmsg ok" 0 root ;;
    sharedfutex) check "$1" "sharedfutex ok" 0 ;;
    propfutex) check "$1" "propfutex ok" 0 ;;
    nflog) check "$1" "nflog ok" 0 root ;;
    rss) check "$1" "rss ok" 0 ;;
    seccomp) check "$1" "seccomp ok" 0 ;;
    procstatus) check "$1" "procstatus ok" 0 ;;
    mmaphint) check "$1" "mmaphint ok" 0 mem64 ;;
    ptimer) check "$1" "ptimer ok" 0 ;;
    memfdseal) check "$1" "memfdseal ok" 0 ;;
    faultretry) check "$1" "faultretry ok" 0 ;;
    regionfault) check "$1" "regionfault ok" 0 ;;
    dualview) check "$1" "dualview ok" 0 ;;
    mapfill) check "$1" "mapfill ok" 0 ;;
    mountns) check "$1" "mountns ok" 0 root ;;
    uevent) check "$1" "uevent ok" 0 root ;;
    rlimit) check "$1" "rlimit ok" 0 root ;;
    sysdev) check "$1" "sysdev ok" 0 root ;;
    dirlink) check "$1" "dirlink ok" 0 root ;;
    loopdev) check "$1" "loopdev ok" 0 root ;;
    ext4mount) check "$1" "ext4mount ok" 0 root ;;
    mounts) check "$1" "mounts ok" 0 root ;;
    dmctl) check "$1" "dmctl ok" 0 root ;;
    owners) check "$1" "owners ok" 0 root ;;
    statdev) check "$1" "statdev ok" 0 root ;;
    ptyhup) check "$1" "ptyhup ok" 0 ;;
    rndbits) check "$1" "rndbits ok" 0 root ;;
    oomadj) check "$1" "oomadj ok" 0 root ;;
    ctlsock) check "$1" "ctlsock ok" 0 root ;;
    # The emulator's services over vsock are the kernel's only when asked.
    vsock) GEX_EMULATOR_HOST=1 check "$1" "vsock ok" 0 ;;
    # So are its consoles.
    hvc) GEX_EMULATOR_HOST=1 check "$1" "hvc ok" 0 root ;;
    # Its modem port, with the modem simulator modem.sh builds when
    # GEX_MODEM names its directory (else the test skips).
    vport) withmodem "$1" ;;
    # The command line from the process's memory, as renamed.
    cmdline) check "$1" "cmdline ok" 0 ;;
    # Two processes of a fork family, each its own code at one address.
    siblingcode) check "$1" "siblingcode ok" 0 ;;
    # The zygote's app data isolation, start to end.
    appdata2) check "$1" "appdata2 ok" 0 root ;;
    # Propagation into a bind of a subdirectory, as /data_mirror has it.
    subpeer) check "$1" "subpeer ok" 0 root ;;
    # Another process's maps and environ, to whom may ptrace it.
    procpeer) check "$1" "procpeer ok" 0 root ;;
    oompeer) check "$1" "oompeer ok" 0 root ;;
    inetopts) check "$1" "inetopts ok" 0 ;;
    # A TUN device, as Android's Thread network service makes one.
    tun) check "$1" "tun ok" 0 root ;;
    # Code a thread runs while another writes its page again and flushes it.
    jitrace) check "$1" "jitrace ok" 0 ;;
    # Multicast memberships, on lo and a TUN device of its own.
    mcast) check "$1" "mcast ok" 0 root ;;
    # AF_KEY sockets, made and closed as Android's network stack does.
    pfkey) check "$1" "pfkey ok" 0 root ;;
    # The zygote's isolation of an app's data: a tmpfs over each data
    # directory in a namespace of its own, and user/0 made again in it.
    appdata) check "$1" "appdata ok" 0 root ;;
    # umount2's and mount's checks, in Linux's order.
    umount) check "$1" "umount ok" 0 root ;;
    # The hardware random number generator's device and attributes.
    hwrng) check "$1" "hwrng ok" 0 root ;;
    # Links made and deleted over NETLINK_ROUTE: dummy and xfrm.
    newlink) check "$1" "newlink ok" 0 root ;;
    # DMA-BUF heaps: the emulator's system heaps, as minigbm allocates.
    dmaheap) GEX_EMULATOR_HOST=1 check "$1" "dmaheap ok" 0 root ;;
    goldfishpipe) GEX_EMULATOR_HOST=1 check "$1" "goldfishpipe ok" 0 root ;;
    goldfishas) GEX_EMULATOR_HOST=1 check "$1" "goldfishas ok" 0 root ;;
    goldfishsync) GEX_EMULATOR_HOST=1 check "$1" "goldfishsync ok" 0 root ;;
    # What a file's access mode allows a mapping of it.
    mmapacc) check "$1" "mmapacc ok" 0 ;;
    # access and faccessat2: the ids, the bits, and root's capabilities.
    access) check "$1" "access ok" 0 root ;;
    # Routes in numbered tables, as netd makes and flushes them.
    routes) check "$1" "routes ok" 0 root ;;
    # A guest's listener reached from the host: natively by connecting to
    # it, under gex through the host's forward of a port (GEX_HOST_FORWARD).
    fwdecho) hostfwd "$1" ;;
    fpops) check "$1" "fpops ok" 0 ;;
    simdops) check "$1" "simdops ok" 0 ;;
    fdstress) check "$1" "fdstress ok" 0 ;;
    limits) check "$1" "limits ok" 0 ;;
    cpufreq) check "$1" "cpufreq ok" 0 ;;
    bindernode) check "$1" "bindernode ok" 0 ;;
    sched) check "$1" "sched ok" 0 root ;;
    psi) check "$1" "psi ok" 0 root ;;
    ctty) check "$1" "ctty ok" 0 ;;
    apexns) check "$1" "apexns ok" 0 root ;;
    settod) check "$1" "settod ok" 0 root ;;
    seqpacket) check "$1" "seqpacket ok" 0 ;;
    uffd) check "$1" "uffd ok" 0 root ;;
    bpfsysctl) check "$1" "bpfsysctl ok" 0 root ;;
    bpfmap) check "$1" "bpfmap ok" 0 root ;;
    bpfbatch) check "$1" "bpfbatch ok" 0 root ;;
    genl) check "$1" "genl ok" 0 ;;
    sockdiag) check "$1" "sockdiag ok" 0 root ;;
    tracefs) check "$1" "tracefs ok" 0 root ;;
    dontneed) check "$1" "dontneed ok" 0 ;;
    tc) check "$1" "tc ok" 0 root ;;
    prockmsg) check "$1" "prockmsg ok" 0 root ;;
    freezer) check "$1" "freezer ok" 0 root ;;
    jobctl) check "$1" "jobctl ok" 0 ;;
    threadname) check "$1" "threadname ok" 0 ;;
    ipforward) check "$1" "ipforward ok" 0 root ;;
    btf) check "$1" "btf ok" 0 root ;;
    bpfprog) check "$1" "bpfprog ok" 0 root ;;
    bpfmaps2) check "$1" "bpfmaps2 ok" 0 root ;;
    ringbuf) check "$1" "ringbuf ok" 0 root ;;
    bpffreeze) check "$1" "bpffreeze ok" 0 root ;;
    bpfinfo) check "$1" "bpfinfo ok" 0 root ;;
    cgroup2) check "$1" "cgroup2 ok" 0 root ;;
    cgroupbpf) check "$1" "cgroupbpf ok" 0 root ;;
    bpfrun) check "$1" "bpfrun ok" 0 root ;;
    sockhook) check "$1" "sockhook ok" 0 root ;;
    cgroup1) check "$1" "cgroup1 ok" 0 root ;;
    sockopt) check "$1" "sockopt ok" 0 root ;;
    ipv6) check "$1" "ipv6 ok" 0 ;;
    abortmsg)
        # What gexc says of the crash is the test: natively the message is
        # a crash dumper's to find.
        if [ "$GEXC" = native ]; then
            echo "SKIP abortmsg: gexc's own line"
        else
            "$GEXC" run "$HERE/bin/abortmsg" >/dev/null 2>"$ERR/abortmsg.err"
            if grep -q "crashed: SIGABRT.*abort message: the reason it gave" "$ERR/abortmsg.err"; then
                echo "PASS abortmsg"
            else
                echo "FAIL abortmsg: gexc did not say the abort message; stderr in $ERR/abortmsg.err"
                fail=1
            fi
        fi
        ;;
    waits)
        check "$1" "waits ok" 0
        # And with its time slowed, where its clocks and waits still agree.
        [ "$GEXC" = native ] || GEX_TIME_SCALE=4 check "$1" "waits ok" 0
        ;;
    aosp/*) gtest "${1#aosp/}" ;;
    *)
        echo "FAIL $1: no such program"
        fail=1
        ;;
    esac
}

if [ "$#" -gt 0 ]; then
    for p in "$@"; do
        run "$p"
    done
else
    all="hello tagged tbi thread simd exclusive casp prctl crc crypto block procfd mremap mainstack sigqueue futex pipesz auxv protect sigframe execfault efault pdeath signalfd mknod binder binderwork binderfreeze binderfs bindersg binderctx selinuxfs procattr filelabel kmsg sharedfutex mountns uevent rlimit sysdev dirlink loopdev ext4mount mounts dmctl owners statdev waits ptyhup rndbits oomadj ctlsock abortmsg psi ctty apexns settod seqpacket uffd bpfsysctl bpfmap btf bpfprog bpfmaps2 ringbuf bpfinfo cgroup2 cgroupbpf bpfrun sockhook cgroup1 sockopt ipv6 bpffreeze propfutex nflog rss seccomp procstatus mmaphint ptimer memfdseal faultretry dualview mapfill vsock fwdecho fpops simdops binderexit fdstress limits cpufreq bindernode sched hvc tun jitrace mcast pfkey appdata umount hwrng newlink dmaheap mmapacc access routes goldfishpipe goldfishas goldfishsync bpfbatch genl sockdiag tracefs dontneed tc prockmsg freezer jobctl threadname ipforward regionfault drm kconfig ownfiles posixacl fileattr verity bindershm vport cmdline siblingcode appdata2 subpeer procpeer oompeer inetopts"
    for p in $all; do
        run "$p"
    done
    for p in $all; do
        run "low/$p"
    done
    run aosp/binderDriverInterfaceTest
fi
exit $fail
