"""Orchestrator contract tests (Dec 14 five-point plan, point 1).

The model/planner may order tools and phrase explanations; it can
never invent or alter a security verdict. These tests pin that.
"""
import json
import shutil
import unittest

from bolaproof import orchestrator as orch

needs_node = unittest.skipUnless(shutil.which("node"),
                                 "node required for demo app")


class PlanValidation(unittest.TestCase):
    def test_deterministic_plan_valid(self):
        plan = orch.DeterministicPlanner().plan({})
        self.assertEqual([s["tool"] for s in orch.validate_plan(plan)],
                         orch.REQUIRED_ORDER)

    def test_unknown_tool_rejected(self):
        plan = [{"tool": "nmap_everything", "rationale": "x"}]
        with self.assertRaises(orch.PlanError):
            orch.validate_plan(plan)

    def test_fix_before_confirm_rejected(self):
        plan = [{"tool": "generate_fix", "rationale": "x"},
                {"tool": "discover_and_confirm", "rationale": "x"},
                {"tool": "sandbox_proof", "rationale": "x"}]
        with self.assertRaises(orch.PlanError):
            orch.validate_plan(plan)

    def test_skipped_step_rejected(self):
        plan = [{"tool": "discover_and_confirm", "rationale": "x"},
                {"tool": "sandbox_proof", "rationale": "x"}]
        with self.assertRaises(orch.PlanError):
            orch.validate_plan(plan)

    def test_verdict_smuggling_rejected(self):
        plan = orch.DeterministicPlanner().plan({})
        plan[0]["verdict"] = "confirmed"
        with self.assertRaises(orch.PlanError):
            orch.validate_plan(plan)

    def test_model_plan_accepted_when_legal(self):
        client = lambda payload: json.dumps(
            [{"tool": t, "rationale": "model chose this"}
             for t in orch.REQUIRED_ORDER])
        planner = orch.ModelPlanner(client)
        plan = planner.plan({})
        self.assertIsNone(planner.rejection)
        self.assertEqual(plan[0]["rationale"], "model chose this")

    def test_bad_model_plan_falls_back_and_logs(self):
        planner = orch.ModelPlanner(
            lambda payload: '[{"tool": "generate_fix",'
                            ' "verdict": "critical"}]')
        plan = planner.plan({})
        self.assertIsNotNone(planner.rejection)
        self.assertEqual([s["tool"] for s in plan],
                         orch.REQUIRED_ORDER)

    def test_model_crash_falls_back(self):
        def boom(payload):
            raise RuntimeError("model down")
        planner = orch.ModelPlanner(boom)
        self.assertEqual([s["tool"] for s in planner.plan({})],
                         orch.REQUIRED_ORDER)
        self.assertIn("RuntimeError", planner.rejection)


class ExplanationValidator(unittest.TestCase):
    FINDING = {"title": "IDOR/BOLA: GET /api/orders/:id",
               "state": "confirmed",
               "evidence": "attacker bob -> 200 (owner marker leaked)",
               "path": "/api/orders/:id"}

    def test_invented_cve_rejected_to_fallback(self):
        run = orch.AgentRun("model", {})
        out = run.explain(self.FINDING, lambda p:
                          "This is CVE-2099-12345, critical RCE.")
        self.assertEqual(out["source"], "fallback")
        self.assertTrue(out["rejected"])

    def test_evidence_bound_text_accepted(self):
        run = orch.AgentRun("model", {})
        out = run.explain(self.FINDING, lambda p:
                          "Bob read Alice's order: the ownership "
                          "check is missing.")
        self.assertEqual(out["source"], "model")


@needs_node
class AgentDemoEndToEnd(unittest.TestCase):
    def test_full_loop_fixed_and_proven(self):
        lines = []
        state = orch.run_agent_demo(out=lines.append)
        self.assertEqual(state["verdict"], "fixed-and-proven")
        self.assertEqual(state["verdict_source"], "deterministic-tool")
        self.assertEqual(state["pitch"], orch.PITCH)
        phases = [e["phase"] for e in state["events"]]
        self.assertEqual(phases, ["plan", "investigate", "explain",
                                  "fix", "prove", "verdict"])
        inv = state["events"][1]["evidence"]
        self.assertEqual(len(inv["confirmed"]), 1)
        self.assertEqual(inv["decoy_false_confirmations"], 0)
        self.assertIn("ownerId !== req.user.id",
                      state["events"][3]["evidence"]["diff"])
        self.assertTrue(all(state["events"][4]["evidence"]
                            ["steps"].values()))
        json.dumps(state)  # state log is JSON-serializable
        self.assertTrue(lines[0].startswith(
            "BolaProof is an AI-powered security engineer"))

    def test_cli_rejects_target_argument(self):
        self.assertEqual(orch.main(["https://example.com"]), 2)


if __name__ == "__main__":
    unittest.main()
