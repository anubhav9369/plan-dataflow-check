#!/usr/bin/env python3
"""Check sensitive data does not leak through an inspectable agent plan.

Every field a step consumes or produces carries a classification
(public < internal < confidential < pii < secret). Before a human approves
the plan, this walks the data flow and flags:

- secret data sent to an external destination (always a blocker)
- pii/confidential data sent externally without a human gate
- a step quietly downgrading a field's classification with no declared
  declassification transform (redact / hash / tokenize / aggregate)
- secret or pii payloads written to logs
- inputs sourced from steps that do not exist, or that never produce
  the named field
- unclassified fields, and long retention of pii/secret data

Usage:
    python3 plan_dataflow_check.py examples/clean-plan.json   # CLEAN, exit 0
    python3 plan_dataflow_check.py examples/leaky-plan.json   # LEAKY, exit 2
    python3 plan_dataflow_check.py plan.json --json

Verdicts: CLEAN (0), REVIEW - warnings only (1), LEAKY - blockers (2),
usage / parse error (3).
"""
import argparse
import json
import sys

RANKS = {"public": 0, "internal": 1, "confidential": 2, "pii": 3, "secret": 4}
DECLASSIFYING = {"redact", "hash", "tokenize", "aggregate", "anonymize"}
EXTERNAL = {"external", "third_party", "public_api", "email", "webhook"}


def rank(classification):
    return RANKS.get(str(classification or "").lower())


def check_plan(plan, max_retention_days=30):
    """Return (verdict, blockers, warnings) for a plan dict."""
    blockers, warnings = [], []
    steps = plan.get("steps") or []
    produced = {}  # step id -> {field name: classification}
    seen_ids = set()

    for step in steps:
        sid = step.get("id", "<unnamed>")
        inputs = step.get("inputs") or []
        outputs = step.get("outputs") or []
        transforms = {str(t).lower() for t in (step.get("transforms") or [])}
        destination = str(step.get("destination", "internal")).lower()
        external = destination in EXTERNAL
        gated = bool(step.get("human_gate"))

        highest_in = -1
        for field in inputs:
            name = field.get("name", "<unnamed>")
            r = rank(field.get("classification"))
            if r is None:
                warnings.append(
                    f"{sid}: input '{name}' has no classification - "
                    "unlabelled data cannot be checked")
                if external:
                    blockers.append(
                        f"{sid}: unclassified input '{name}' sent to "
                        f"external destination '{destination}'")
            else:
                highest_in = max(highest_in, r)

            source = field.get("source")
            if source and source not in ("user", "system"):
                if source not in seen_ids:
                    blockers.append(
                        f"{sid}: input '{name}' is sourced from step "
                        f"'{source}', which does not run before it")
                elif name not in produced.get(source, {}):
                    warnings.append(
                        f"{sid}: input '{name}' claims source '{source}', "
                        "but that step never produces it")

            if external and r is not None and r >= RANKS["confidential"]:
                label = field.get("classification")
                if r == RANKS["secret"]:
                    blockers.append(
                        f"{sid}: secret input '{name}' sent to external "
                        f"destination '{destination}' - secrets never leave")
                elif not gated:
                    blockers.append(
                        f"{sid}: {label} input '{name}' sent to external "
                        f"destination '{destination}' with no human gate")
                elif not (transforms & DECLASSIFYING):
                    warnings.append(
                        f"{sid}: {label} input '{name}' leaves externally "
                        "behind a gate but with no redact/hash/tokenize "
                        "transform declared")

            if step.get("logs_payload") and r is not None and r >= RANKS["pii"]:
                blockers.append(
                    f"{sid}: {field.get('classification')} input '{name}' "
                    "is written to logs (logs_payload)")

            retention = field.get("retention_days")
            if (r is not None and r >= RANKS["pii"]
                    and isinstance(retention, (int, float))
                    and retention > max_retention_days):
                warnings.append(
                    f"{sid}: {field.get('classification')} input '{name}' "
                    f"retained {retention:g} days, over the "
                    f"{max_retention_days}-day limit")

        for field in outputs:
            name = field.get("name", "<unnamed>")
            r = rank(field.get("classification"))
            if r is None:
                warnings.append(
                    f"{sid}: output '{name}' has no classification - "
                    "downstream steps cannot check it")
            elif highest_in > r and not (transforms & DECLASSIFYING):
                blockers.append(
                    f"{sid}: output '{name}' is labelled "
                    f"'{field.get('classification')}' but inherits more "
                    "sensitive inputs, with no declassification transform "
                    "declared - a silent downgrade")

        produced[sid] = {f.get("name"): f.get("classification")
                         for f in outputs}
        seen_ids.add(sid)

    if blockers:
        verdict = "LEAKY"
    elif warnings:
        verdict = "REVIEW"
    else:
        verdict = "CLEAN"
    return verdict, blockers, warnings


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("plan", help="path to a plan JSON file")
    parser.add_argument("--json", action="store_true",
                        help="emit the verdict as JSON")
    parser.add_argument("--max-retention-days", type=int, default=30,
                        help="retention limit for pii/secret fields")
    args = parser.parse_args(argv)

    try:
        with open(args.plan, encoding="utf-8") as fh:
            plan = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: cannot read plan: {exc}", file=sys.stderr)
        return 3
    if not isinstance(plan, dict) or not isinstance(plan.get("steps"), list):
        print("error: plan must be an object with a 'steps' list",
              file=sys.stderr)
        return 3

    verdict, blockers, warnings = check_plan(
        plan, max_retention_days=args.max_retention_days)
    if args.json:
        print(json.dumps({"plan_id": plan.get("plan_id"),
                          "verdict": verdict,
                          "blockers": blockers,
                          "warnings": warnings}, indent=2))
    else:
        print(f"Plan {plan.get('plan_id', '<unnamed>')}: {verdict}")
        for item in blockers:
            print(f"  BLOCKER: {item}")
        for item in warnings:
            print(f"  warning: {item}")
        if not blockers and not warnings:
            print("  No data-flow leaks found.")
    return {"CLEAN": 0, "REVIEW": 1, "LEAKY": 2}[verdict]


if __name__ == "__main__":
    sys.exit(main())
