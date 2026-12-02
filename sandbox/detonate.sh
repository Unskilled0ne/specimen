#!/bin/sh
# Usage: detonate <native|script|qemu-ARCH> <seconds>
# The sample is mounted read-only at /in/sample. Output on stdout is framed so the
# host can separate the syscall trace from whatever the sample prints.
mode="$1"; seconds="${2:-30}"
work=/tmp/run
mkdir -p "$work"
if ! cp /in/sample "$work/sample" 2>/tmp/cp.err; then
  echo "===SPECIMEN-EXIT=== 3"
  echo "===SPECIMEN-ERROR==="
  cat /tmp/cp.err
  exit 3
fi
chmod 0755 "$work/sample"
cd "$work" || exit 1

case "$mode" in
  native)
    timeout -s KILL "$seconds" strace -f -tt -s 256 -o /tmp/trace.log ./sample >/tmp/prog.out 2>&1 ;;
  script)
    timeout -s KILL "$seconds" strace -f -tt -s 256 -o /tmp/trace.log /bin/sh ./sample >/tmp/prog.out 2>&1 ;;
  qemu-*)
    # qemu-user's -strace logs the guest's syscalls but prints socket addresses and
    # prctl names as pointers. The emulator passes those calls straight to the host,
    # so a host-side strace of just those syscalls recovers the decoded values.
    timeout -s KILL "$seconds" strace -f -tt -s 256 -e trace=connect,sendto,bind,listen,prctl \
      -o /tmp/host.log "$mode" -strace ./sample >/tmp/prog.out 2>/tmp/trace.log ;;
  *)
    echo "unknown mode $mode" >&2; exit 2 ;;
esac
status=$?

echo "===SPECIMEN-EXIT=== $status"
echo "===SPECIMEN-TRACE==="
head -c 8388608 /tmp/trace.log 2>/dev/null
echo
echo "===SPECIMEN-HOSTTRACE==="
head -c 1048576 /tmp/host.log 2>/dev/null
echo
echo "===SPECIMEN-OUTPUT==="
head -c 65536 /tmp/prog.out 2>/dev/null
