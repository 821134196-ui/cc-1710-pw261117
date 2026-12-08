#!/usr/bin/env python3
"""Verify the reconstructed event traces produced by run_all.sh.

Parses runs/<case>.<engine>.log and asserts:
  * 7 checkpoint events per run; VALUES lists 9 payloads in 100..999
  * DATA events carry the payload VALUES[seq], flag 0
  * GAP events carry no payload ("-"), flag 0xffffffff
  * DATA sequence set is exactly {0..6} minus the one missing number
  * segment id: 0 before the gap, 1 after it; control case entirely seg 0
  * program stdout events=N equals the number of DATA events
  * native-gdb and qemu fingerprints (kind, seq, seg) match per case
Run: python3 -I verify.py
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
RUNS = os.path.join(HERE, "runs")
MISSING = {"ctrl": None, "start": 0, "middle": 3, "end": 6}
EVENT_RE = re.compile(
    r"#\d+ (DATA|GAP)\s+seq=(\d+) seg=(\d+) flag=(\d+) val=(\d+|-)")

failures = []
fingerprints = {}


def check(cond, msg):
    if not cond:
        failures.append(msg)


def parse(path):
    values, events, stdout_n = None, [], None
    for line in open(path):
        if line.startswith("VALUES "):
            values = list(map(int, line.split()[1:]))
        elif line.startswith("STDOUT(program):"):
            m = re.search(r"events=(\d+)", line)
            stdout_n = int(m.group(1))
        else:
            m = EVENT_RE.search(line)
            if m:
                kind, seq, seg, flag, val = m.groups()
                events.append((kind, int(seq), int(seg), int(flag),
                               None if val == "-" else int(val)))
    return values, events, stdout_n


for case, missing in MISSING.items():
    for engine in ("gdb", "qemu"):
        path = os.path.join(RUNS, f"{case}.{engine}.log")
        check(os.path.exists(path), f"{case}/{engine}: log missing")
        if not os.path.exists(path):
            continue
        values, events, stdout_n = parse(path)
        tag = f"{case}/{engine}"

        check(values is not None and len(values) == 9, f"{tag}: VALUES[9]")
        check(values and all(100 <= v <= 999 for v in values),
              f"{tag}: payloads outside 100..999")
        check(len(events) == 7, f"{tag}: expected 7 checkpoint events, "
                                f"got {len(events)}")
        check(stdout_n is not None, f"{tag}: no stdout line")

        data = [e for e in events if e[0] == "DATA"]
        gaps = [e for e in events if e[0] == "GAP"]
        data_seqs = {e[1] for e in data}

        if missing is None:
            check(not gaps, f"{tag}: control case must have no GAP")
            check(data_seqs == set(range(7)), f"{tag}: control seqs")
            check(all(e[2] == 0 for e in data), f"{tag}: control all seg 0")
        else:
            check(len(gaps) == 1, f"{tag}: expected exactly one GAP")
            gap = gaps[0]
            check(gap[1] == missing,
                  f"{tag}: GAP seq {gap[1]} != expected {missing}")
            check(gap[3] == 0xFFFFFFFF, f"{tag}: GAP flag must be -1")
            check(gap[4] is None, f"{tag}: GAP must carry no payload")
            check(gap[2] == 0, f"{tag}: GAP recorded in seg 0")
            check(data_seqs == set(range(7)) - {missing},
                  f"{tag}: DATA seq set mismatch")
            for kind, seq, seg, flag, val in data:
                expect_seg = 0 if seq < missing else 1
                check(seg == expect_seg,
                      f"{tag}: seq {seq} in seg {seg}, want {expect_seg}")
                check(flag == 0, f"{tag}: DATA flag must be 0")
                check(val == values[seq],
                      f"{tag}: seq {seq} payload {val} != VALUES[{seq}]")

        check(stdout_n == len(data),
              f"{tag}: stdout events={stdout_n} != DATA count {len(data)}")

        # Structural fingerprint, independent of random payloads.
        fingerprints[(case, engine)] = tuple((k, s, g) for k, s, g, *_ in events)

    if (case, "gdb") in fingerprints and (case, "qemu") in fingerprints:
        check(fingerprints[(case, "gdb")] == fingerprints[(case, "qemu")],
              f"{case}: gdb/qemu event order or segments differ")

print("case             missing_seq  data_events  segments_observed")
for case, missing in MISSING.items():
    ev = fingerprints.get((case, "gdb"), ())
    segs = sorted({g for _, _, g in ev})
    n_data = sum(1 for k, _, _ in ev if k == "DATA")
    print(f"{case:<16} {str(missing):<11} {n_data:<12} {segs}")

if failures:
    print("\nFAIL:")
    for f in failures:
        print("  -", f)
    sys.exit(1)
print("\nALL CHECKS PASSED (native-gdb and qemu-user agree)")
