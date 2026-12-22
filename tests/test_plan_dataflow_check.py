import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from plan_dataflow_check import check_plan  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


def step(sid, inputs=(), outputs=(), **kw):
    base = {"id": sid, "inputs": list(inputs), "outputs": list(outputs)}
    base.update(kw)
    return base


def field(name, classification=None, **kw):
    base = {"name": name}
    if classification is not None:
        base["classification"] = classification
    base.update(kw)
    return base


class TestDataflowCheck(unittest.TestCase):
    def test_clean_plan(self):
        plan = {"steps": [step("a", [field("x", "internal", source="user")],
                               [field("y", "internal")])]}
        verdict, blockers, warnings = check_plan(plan)
        self.assertEqual(verdict, "CLEAN")
        self.assertEqual(blockers + warnings, [])

    def test_secret_external_is_blocker_even_gated(self):
        plan = {"steps": [step("send", [field("token", "secret")],
                               destination="external", human_gate=True,
                               transforms=["hash"])]}
        verdict, blockers, _ = check_plan(plan)
        self.assertEqual(verdict, "LEAKY")
        self.assertTrue(any("secrets never leave" in b for b in blockers))

    def test_pii_external_without_gate_is_blocker(self):
        plan = {"steps": [step("send", [field("email", "pii")],
                               destination="webhook")]}
        verdict, blockers, _ = check_plan(plan)
        self.assertEqual(verdict, "LEAKY")
        self.assertTrue(any("no human gate" in b for b in blockers))

    def test_pii_external_gated_without_transform_warns(self):
        plan = {"steps": [step("send", [field("email", "pii")],
                               destination="external", human_gate=True)]}
        verdict, blockers, warnings = check_plan(plan)
        self.assertEqual(verdict, "REVIEW")
        self.assertEqual(blockers, [])
        self.assertTrue(any("no redact/hash/tokenize" in w
                            for w in warnings))

    def test_pii_external_gated_and_redacted_is_clean(self):
        plan = {"steps": [step("send", [field("email", "pii")],
                               destination="external", human_gate=True,
                               transforms=["redact"])]}
        self.assertEqual(check_plan(plan)[0], "CLEAN")

    def test_internal_external_is_fine(self):
        plan = {"steps": [step("send", [field("summary", "internal")],
                               destination="external")]}
        self.assertEqual(check_plan(plan)[0], "CLEAN")

    def test_silent_downgrade_is_blocker(self):
        plan = {"steps": [step("s", [field("email", "pii")],
                               [field("report", "public")])]}
        verdict, blockers, _ = check_plan(plan)
        self.assertEqual(verdict, "LEAKY")
        self.assertTrue(any("silent downgrade" in b for b in blockers))

    def test_declared_transform_allows_downgrade(self):
        plan = {"steps": [step("s", [field("email", "pii")],
                               [field("report", "public")],
                               transforms=["aggregate"])]}
        self.assertEqual(check_plan(plan)[0], "CLEAN")

    def test_logging_pii_is_blocker(self):
        plan = {"steps": [step("s", [field("email", "pii")],
                               logs_payload=True)]}
        verdict, blockers, _ = check_plan(plan)
        self.assertEqual(verdict, "LEAKY")
        self.assertTrue(any("written to logs" in b for b in blockers))

    def test_unknown_source_step_is_blocker(self):
        plan = {"steps": [step("b", [field("x", "internal", source="a")])]}
        verdict, blockers, _ = check_plan(plan)
        self.assertEqual(verdict, "LEAKY")
        self.assertTrue(any("does not run before it" in b for b in blockers))

    def test_source_not_producing_field_warns(self):
        plan = {"steps": [
            step("a", outputs=[field("y", "internal")]),
            step("b", [field("x", "internal", source="a")])]}
        verdict, _, warnings = check_plan(plan)
        self.assertEqual(verdict, "REVIEW")
        self.assertTrue(any("never produces it" in w for w in warnings))

    def test_unclassified_input_warns_and_blocks_externally(self):
        internal = {"steps": [step("s", [field("notes")])]}
        self.assertEqual(check_plan(internal)[0], "REVIEW")
        external = {"steps": [step("s", [field("notes")],
                                   destination="external")]}
        self.assertEqual(check_plan(external)[0], "LEAKY")

    def test_long_retention_warns(self):
        plan = {"steps": [step("s", [field("email", "pii",
                                           retention_days=365)])]}
        verdict, _, warnings = check_plan(plan)
        self.assertEqual(verdict, "REVIEW")
        self.assertTrue(any("retained 365 days" in w for w in warnings))
        relaxed = check_plan(plan, max_retention_days=400)
        self.assertEqual(relaxed[0], "CLEAN")

    def test_cli_examples_and_exit_codes(self):
        clean = subprocess.run(
            [sys.executable, os.path.join(ROOT, "plan_dataflow_check.py"),
             os.path.join(ROOT, "examples", "clean-plan.json"), "--json"],
            capture_output=True, text=True)
        self.assertEqual(clean.returncode, 0)
        self.assertEqual(json.loads(clean.stdout)["verdict"], "CLEAN")

        leaky = subprocess.run(
            [sys.executable, os.path.join(ROOT, "plan_dataflow_check.py"),
             os.path.join(ROOT, "examples", "leaky-plan.json")],
            capture_output=True, text=True)
        self.assertEqual(leaky.returncode, 2)
        self.assertIn("LEAKY", leaky.stdout)

        missing = subprocess.run(
            [sys.executable, os.path.join(ROOT, "plan_dataflow_check.py"),
             os.path.join(ROOT, "examples", "nope.json")],
            capture_output=True, text=True)
        self.assertEqual(missing.returncode, 3)


if __name__ == "__main__":
    unittest.main()
