import pathlib
import unittest

from aksir.checker import check
from aksir.parser import parse
from aksir.patch import serialize
from aksir.simulate import simulate

EXAMPLES = pathlib.Path(__file__).parent.parent / "examples"


def robot(src=None):
    return parse(src or (EXAMPLES / "robot.aks").read_text(encoding="utf-8"))


class RoboticsTest(unittest.TestCase):
    def test_robot_graph_valid_and_round_trips(self):
        graph = robot()
        self.assertEqual(check(graph), [])
        self.assertEqual(parse(serialize(graph)).hash, graph.hash)

    def test_unbounded_actuator_rejected(self):
        src = (EXAMPLES / "robot.aks").read_text(encoding="utf-8")
        graph = robot(src.replace(" limit { speed: -1..1 }", ""))
        self.assertIn("AKS-SAFE-001", [d["code"] for d in check(graph)])

    def test_missing_safety_envelope_rejected(self):
        src = (EXAMPLES / "robot.aks").read_text(encoding="utf-8")
        graph = robot(src.replace(
            " safety { stop_distance_m: 0.5, max_speed: 0.8 }", ""))
        self.assertIn("AKS-SAFE-002", [d["code"] for d in check(graph)])

    def test_max_speed_above_actuator_limit_rejected(self):
        src = (EXAMPLES / "robot.aks").read_text(encoding="utf-8")
        graph = robot(src.replace("max_speed: 0.8", "max_speed: 1.5"))
        self.assertIn("AKS-SAFE-003", [d["code"] for d in check(graph)])

    def test_loop_cpu_over_period_rejected(self):
        src = (EXAMPLES / "robot.aks").read_text(encoding="utf-8")
        graph = robot(src.replace("20hz", "200hz"))
        self.assertIn("AKS-BUDGET-002", [d["code"] for d in check(graph)])

    def test_simulation_respects_envelope(self):
        result = simulate(robot())
        self.assertTrue(result["ok"])
        self.assertEqual(result["violations"], 0)
        self.assertIsNotNone(result["stopped_at"])
        self.assertLessEqual(result["stopped_at"]["range_m"], 0.5)


if __name__ == "__main__":
    unittest.main()
