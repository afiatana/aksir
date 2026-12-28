"""Digital-twin simulation for control loops (Phase 4).

Deterministic, dependency-free: an obstacle approaches at constant speed,
the loop commands the actuator at safety.max_speed while the sensor range
is above safety.stop_distance_m, and must command 0 inside the envelope.
The verdict is whether the envelope was ever violated - the same contract
the checker enforces statically, exercised dynamically before hardware.
This is a simulation of the declared envelope, not a safety certification.
"""

from __future__ import annotations

import math

from .checker import check
from .parser import Graph


def simulate(graph: Graph, steps: int = 200, start_range_m: float = 5.0,
             approach_m_s: float = 0.5, missing_at: int | None = None) -> dict:
    loops = sorted(graph.by_kind("control-loop"), key=lambda n: n.id)
    if not loops:
        return {"ok": False, "error": "graph has no control-loop node"}
    if (type(steps) is not int or steps < 1 or steps * len(loops) > 1_000_000
            or any(not math.isfinite(v) or v < 0 for v in (start_range_m, approach_m_s))
            or (missing_at is not None and not 0 <= missing_at < steps)):
        return {"ok": False, "error": "invalid simulation bounds or missing sensor step"}
    errors = check(graph)
    if errors:
        return {"ok": False, "error": "graph rejected", "diagnostics": errors}
    results = []
    for loop in loops:
        sensor = graph.nodes["sensor." + loop.props["reads"]]
        limits = sensor.props["limit"].get(sensor.props["signal"])
        results.append(_simulate_loop(loop, limits, steps, start_range_m, approach_m_s, missing_at))
    return {**results[0], "loops": results, "ok": all(r["ok"] for r in results),
            "violations": sum(r["violations"] for r in results)}


def _simulate_loop(loop, limits, steps, start_range_m, approach_m_s, missing_at):
    safety = loop.props["safety"]
    stop = safety["stop_distance_m"]
    dt = 1.0 / loop.props["hz"]
    head, tail = [], []
    violations = faults = 0
    stopped_at = None
    latched = False
    for step in range(steps):
        distance = max(0.0, start_range_m - step * dt * approach_m_s)
        fault = step == missing_at or bool(limits and not limits["min"] <= distance <= limits["max"])
        faults += int(fault)
        # Sensor faults latch a stop until a new simulation is started.
        latched = latched or fault
        command = 0.0 if latched or distance <= stop else safety["max_speed"]
        if (distance <= stop or fault) and command != 0.0:
            violations += 1
        if command == 0.0 and stopped_at is None:
            stopped_at = {"step": step, "range_m": round(distance, 3),
                          "reason": "sensor_fault" if fault else "envelope"}
        if step < 3 or step >= steps - 3:
            entry = {"step": step, "t_s": round(step * dt, 3),
                     "range_m": None if fault else round(distance, 3), "command": command}
            if step < 3:
                head.append(entry)
            if step >= steps - 3:
                tail.append(entry)
    return {"ok": violations == 0, "loop": loop.id, "hz": loop.props["hz"],
            "safety": safety, "steps": steps, "violations": violations,
            "fault_stops": int(latched), "fault_samples": faults, "stopped_at": stopped_at,
            "final_range_m": round(max(0.0, start_range_m - steps * dt * approach_m_s), 3),
            "trace_head": head, "trace_tail": tail}
