"""Reference circuits, resource limits and OpenQASM export."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class QuantumTests(unittest.TestCase):
    def test_cli_bell_pair(self):
        result = subprocess.run([sys.executable, "-B", "-m", "aksir", "quantum",
                                 "examples/bell.json", "--json"],
                                cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["ok"])
        self.assertEqual(report["probabilities"], {"00": 0.5, "11": 0.5})
        self.assertEqual(report["state_bytes"], 32)
        self.assertEqual(report["gates"], 2)

    def test_phase_is_preserved_until_interference(self):
        from aksir.quantum import simulate
        for gates, expected in [
            ([], {"0": 1}),
            ([["H", 0]], {"0": 0.5, "1": 0.5}),
            ([["H", 0], ["H", 0]], {"0": 1}),
            ([["H", 0], ["Z", 0], ["H", 0]], {"1": 1}),
        ]:
            with self.subTest(gates=gates):
                self.assertEqual(simulate({"qubits": 1, "gates": gates})["probabilities"], expected)

    def test_control_and_target_are_ordered_and_zero_is_rightmost(self):
        from aksir.quantum import simulate
        for gates, expected in [
            ([["X", 0], ["CX", 2, 0]], {"001": 1}),
            ([["X", 2], ["CX", 2, 0]], {"101": 1}),
            ([["H", 1], ["CX", 1, 2], ["CX", 1, 0]], {"000": 0.5, "111": 0.5}),
        ]:
            with self.subTest(gates=gates):
                self.assertEqual(simulate({"qubits": 3, "gates": gates})["probabilities"], expected)

    def test_largest_circuit_stays_normalized(self):
        from aksir.quantum import simulate
        report = simulate({"qubits": 12, "gates": [["H", 11]] * 120})
        self.assertEqual(report["state_bytes"], 32768)
        self.assertEqual(report["probabilities"], {"000000000000": 1})
        uniform = simulate({"qubits": 12, "gates": [["H", i] for i in range(12)]})
        self.assertEqual(len(uniform["probabilities"]), 4096)
        self.assertEqual(set(uniform["probabilities"].values()), {1 / 4096})

    def test_invalid_schema_arity_indices_and_limits_rejected_on_both_paths(self):
        from aksir.quantum import simulate, to_qasm
        bad = [None, [], {}, {"qubits": 1}, {"qubits": 1, "gates": [], "extra": None}]
        bad.extend({"qubits": q, "gates": []} for q in (False, 0, 2.0, 13, "2", None))
        bad.extend({"qubits": 2, "gates": g} for g in (
            None, "H", [[]], ["X"], [[{}, 0]], [["T", 0]], [["X", 0, 1]], [["X", -1]],
            [["Z", False]], [["H", 1.0]], [["CX", 1]], [["CX", 1, 1]], [["CX", 1, 2]],
            [["H", 1]] * 121, [["H", 0], ["x; reset", 1]], [["Z", "1"]]))
        for obj in bad:
            for run in (simulate, to_qasm):
                with self.subTest(run=run.__name__, circuit=obj), self.assertRaises(ValueError):
                    run(obj)

    def test_qasm_emits_measurement_and_preserves_control_order(self):
        from aksir.quantum import to_qasm
        program = to_qasm({"qubits": 2, "gates": [["X", 0], ["H", 1], ["CX", 1, 0], ["Z", 1]]})
        self.assertEqual(program.splitlines(), [
            "OPENQASM 3.0;", 'include "stdgates.inc";', "qubit[2] q;", "bit[2] c;",
            "x q[0];", "h q[1];", "cx q[1], q[0];", "z q[1];", "c = measure q;",
        ])

    def test_bad_files_produce_json_errors_and_never_partial_qasm(self):
        from aksir.quantum import main
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "circuit.json"
            for raw in (None, b"{", b"\xff", b'{"qubits":1,"qubits":2,"gates":[]}',
                        b'{"qubits":1,"gates":[]}' + b" " * 65536,
                        b'{"qubits":1,"gates":[["H",0],["CX",0,0]]}', b"[" * 4096):
                if raw is not None:
                    path.write_bytes(raw)
                for mode in ("--json", "--qasm"):
                    out, err = io.StringIO(), io.StringIO()
                    with redirect_stdout(out), redirect_stderr(err):
                        code = main([str(path), mode])
                    self.assertEqual(code, 2)
                    if mode == "--json":
                        self.assertFalse(json.loads(out.getvalue())["ok"])
                    else:
                        self.assertEqual(out.getvalue(), "")
                        self.assertTrue(err.getvalue())
