#!/bin/bash
# Reconstruct event order / segment ownership / missing sequence numbers with
# two independent engines: native GDB and qemu-user's gdbstub driven by GDB.
# Every transcript stays far below the 64 KiB review limit.
#
#   argv absent (control)  -> no gap
#   argv 1  -> gap at seq 0 (start)
#   argv 2  -> gap at seq 3 (middle)
#   argv 3  -> gap at seq 6 (end)
set -u

ELF="${1:?usage: run_all.sh <path-to-diagnostic-12.elf>}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/runs"
mkdir -p "$OUT"
rm -f "$OUT"/*.log
cd "$HERE"

declare -a CASES=("ctrl:" "start:1" "middle:2" "end:3")
PORT=1234

for entry in "${CASES[@]}"; do
    name="${entry%%:*}"; arg="${entry#*:}"

    # Engine 1: native gdb
    {
        echo "### case=$name arg='$arg' engine=native-gdb"
        gdb -q -batch -x trace_native.gdb --args "$ELF" $arg 2>&1 \
            | grep -E '^(VALUES|EVENTS|  #)'
        echo "STDOUT(program): $("$ELF" $arg)"
    } > "$OUT/${name}.gdb.log"

    # Engine 2: qemu-user gdbstub + gdb
    {
        echo "### case=$name arg='$arg' engine=qemu-user+gdbstub"
        qemu-x86_64 -g "$PORT" "$ELF" $arg >/dev/null 2>&1 &
        qpid=$!
        gdb -q -batch \
            -ex "set pagination off" \
            -ex "file $ELF" \
            -ex "target remote localhost:$PORT" \
            -x trace_remote.gdb \
            -ex "quit" 2>&1 | grep -E '^(VALUES|EVENTS|  #)'
        wait "$qpid" 2>/dev/null
        echo "STDOUT(program): $(qemu-x86_64 "$ELF" $arg)"
    } > "$OUT/${name}.qemu.log"

    echo "captured $name (gdb + qemu)"
done

echo
echo "=== size check (limit 65536 bytes per transcript) ==="
for f in "$OUT"/*.log; do
    sz=$(wc -c < "$f")
    printf '%-40s %6d bytes  %s\n' "$f" "$sz" \
        "$([ "$sz" -le 65536 ] && echo OK || echo TOO-BIG)"
done
