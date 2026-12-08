# Native wrapper: arm tracer, then launch the inferior.
source tracer_core.py
run
python print("EVENTS", len(tracer.events))
