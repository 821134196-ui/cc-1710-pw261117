# Remote wrapper: tracer armed before `target remote` in the gdb command line;
# resume the already-stopped qemu-user process.
source tracer_core.py
continue
python print("EVENTS", len(tracer.events))
