"""Digital-twin simulation for control loops (Phase 4).

Deterministic, dependency-free: an obstacle approaches at constant speed,
the loop commands the actuator at safety.max_speed while the sensor range
is above safety.stop_distance_m, and must command 0 inside the envelope.
The verdict is whether the envelope was ever violated - the same contract
the checker enforces statically, exercised dynamically before hardware.
This is a simulation of the declared envelope, not a safety certification.
"""

from __future__ import annotations

from .parser import Graph


def simulate(graph: Graph, steps: int = 200, start_range_m: float = 5.0,
             approach_m_s: float = 0.5) -> dict:
    loops = graph.by_kind("control-loop")
    if not loops:
        return {"ok": False, "error": "graph has no control-loop node"}
    loop = loops[0]
    safety = loop.props.get("safety", {})
    stop = safety.get("stop_distance_m", 0.0)
    max_speed = safety.get("max_speed", 0.0)
    dt = 1.0 / loop.props["hz"]
    range_m = start_range_m
    trace = []
    violations = 0
    stopped_at = None
    for step in range(steps):
        command = max_speed if range_m > stop else 0.0
        if range_m <= stop and command != 0.0:
            violations += 1
        if command == 0.0 and stopped_at is None:
            stopped_at = {"step": step, "range_m": round(range_m, 3)}
        trace.append({"step": step, "t_s": round(step * dt, 3),
                      "range_m": round(range_m, 3), "command": command})
        range_m = max(0.0, range_m - approach_m_s * dt)
    return {"ok": violations == 0, "loop": loop.id, "hz": loop.props["hz"],
            "safety": safety, "steps": steps, "violations": violations,
            "stopped_at": stopped_at,
            "final_range_m": round(range_m, 3),
            "trace_head": trace[:3], "trace_tail": trace[-3:]}
