# Core tracer (Python). Arms a checkpoint breakpoint that never actually stops:
# stop() decodes the global `state` at each hit, prints one event line, and
# returns False so execution continues to completion.
# Usable for a native `run` or a remote `continue` (qemu-user gdbstub).
import gdb

STATE_ADDR = 0x4A5B20
VALUES_ADDR = 0x4A5B60
N_VALUES = 9


def read_u32(addr):
    return int(gdb.parse_and_eval("*(unsigned int*)0x%x" % addr)) & 0xFFFFFFFF


class CheckpointBP(gdb.Breakpoint):
    def __init__(self):
        super().__init__("checkpoint")
        self.silent = True
        self.events = []

    def stop(self):
        kind = read_u32(STATE_ADDR + 0x4)
        seq = read_u32(STATE_ADDR + 0x8)
        seg = read_u32(STATE_ADDR + 0xC)
        flag = read_u32(STATE_ADDR + 0x10)
        val = read_u32(STATE_ADDR + 0x18)
        label = "DATA" if kind == 1 else "GAP " if kind == 2 else "kind%d" % kind
        if not self.events:
            values = [read_u32(VALUES_ADDR + 4 * i) for i in range(N_VALUES)]
            print("VALUES " + " ".join(str(v) for v in values))
        self.events.append((label, seq, seg, flag, val))
        field = "-" if label.strip() == "GAP" else str(val)
        print("  #%d %s seq=%d seg=%d flag=%d val=%s"
              % (len(self.events) - 1, label, seq, seg, flag, field))
        return False  # auto-continue: observe every checkpoint, never halt


gdb.execute("set pagination off")
gdb.execute("set confirm off")
tracer = CheckpointBP()
