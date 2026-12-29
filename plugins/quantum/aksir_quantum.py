"""Small ideal circuit simulator and OpenQASM 3 exporter. No hardware I/O."""

from __future__ import annotations

import argparse
from array import array
import json
from pathlib import Path
import sys


MAX_INPUT = 64 * 1024
MAX_QUBITS = 12
MAX_GATES = 120
ARITY = {"H": 1, "X": 1, "Z": 1, "CX": 2}


def _validate(circuit: dict) -> tuple[int, list]:
    if not isinstance(circuit, dict) or circuit.keys() != {"qubits", "gates"}:
        raise ValueError("expected a JSON object with exactly qubits and gates")
    qubits, gates = circuit["qubits"], circuit["gates"]
    if type(qubits) is not int or not 1 <= qubits <= MAX_QUBITS:
        raise ValueError(f"qubits must be an integer from 1 to {MAX_QUBITS}")
    if not isinstance(gates, list) or len(gates) > MAX_GATES:
        raise ValueError(f"gates must be an array of at most {MAX_GATES} gates")
    for i, gate in enumerate(gates):
        if (not isinstance(gate, list) or not gate or type(gate[0]) is not str
                or gate[0] not in ARITY):
            raise ValueError(f"gates[{i}] must start with H, X, Z or CX")
        name, *indices = gate
        if len(indices) != ARITY[name]:
            raise ValueError(f"gates[{i}] requires {ARITY[name]} qubit index(es)")
        if any(type(q) is not int or not 0 <= q < qubits for q in indices):
            raise ValueError(f"gates[{i}] requires integer indices in [0, {qubits})")
        if name == "CX" and indices[0] == indices[1]:
            raise ValueError(f"gates[{i}] control and target must differ")
    return qubits, gates


def simulate(circuit: dict) -> dict:
    """Return nonzero final probabilities, with qubit zero on the right."""
    qubits, gates = _validate(circuit)
    # Each amplitude is a signed numerator divided by sqrt(denominator).
    # The sum of squares doubles with each H. At 120 gates no numerator
    # can exceed 2**60 in magnitude, so a signed 64-bit slot suffices.
    state = array("q", [0]) * (1 << qubits)
    state[0] = 1
    denominator = 1
    for gate in gates:
        name = gate[0]
        target = 1 << gate[-1]
        control = 1 << gate[1] if name == "CX" else 0
        if name == "H":
            denominator *= 2
        # Visit each pair differing in the target bit exactly once.
        for zero in range(len(state)):
            if zero & target or (control and not zero & control):
                continue
            one = zero | target
            if name == "H":
                a, b = state[zero], state[one]
                state[zero], state[one] = a + b, a - b
            elif name == "Z":
                state[one] = -state[one]
            else:  # X, or CX with its control set
                state[zero], state[one] = state[one], state[zero]
    probabilities = {
        f"{i:0{qubits}b}": value * value / denominator
        for i, value in enumerate(state) if value
    }
    return {"ok": True, "qubits": qubits, "gates": len(gates),
            "state_bytes": state.itemsize * len(state), "bit_order": "q0_rightmost",
            "probabilities": probabilities}


def to_qasm(circuit: dict) -> str:
    """Emit a fixed OpenQASM 3 subset with a final register measurement."""
    qubits, gates = _validate(circuit)
    lines = ["OPENQASM 3.0;", 'include "stdgates.inc";',
             f"qubit[{qubits}] q;", f"bit[{qubits}] c;"]
    for name, *indices in gates:
        operands = ", ".join(f"q[{index}]" for index in indices)
        lines.append(f"{name.lower()} {operands};")
    lines.append("c = measure q;")
    return "\n".join(lines) + "\n"


def _unique(pairs: list) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def _read(path: Path) -> dict:
    if not path.is_file():
        raise ValueError("expected a regular circuit file")
    with path.open("rb") as stream:
        data = stream.read(MAX_INPUT + 1)
    if len(data) > MAX_INPUT:
        raise ValueError("circuit exceeds 64 KiB")
    return json.loads(data.decode("utf-8"), object_pairs_hook=_unique)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="aksir-quantum", allow_abbrev=False,
                                     description="Simulate an ideal H/X/Z/CX circuit locally.")
    parser.add_argument("file", type=Path, help="UTF-8 JSON circuit")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--json", action="store_true", help="report probabilities as JSON")
    mode.add_argument("--qasm", action="store_true", help="emit OpenQASM 3 to stdout")
    args = parser.parse_args(argv)
    try:
        circuit = _read(args.file)
        if args.qasm:
            print(to_qasm(circuit), end="")
            return 0
        result = simulate(circuit)
    except (OSError, ValueError, RecursionError) as exc:
        message = exc.strerror if isinstance(exc, OSError) else str(exc)
        if args.json:
            print(json.dumps({"ok": False, "error": message}))
        else:
            print(f"quantum: {message}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result))
    else:
        print(f"{result['qubits']} qubits, {result['gates']} gates, "
              f"{result['state_bytes']} state bytes (q0 rightmost)")
        for bits, probability in result["probabilities"].items():
            print(f"{bits}  {probability}")
    return 0


def cli():
    return main(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(cli())
