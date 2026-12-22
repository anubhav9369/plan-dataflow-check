# plan-dataflow-check

Check sensitive data does not leak through an inspectable agent plan.

An agent plan can look safe step by step and still pipe a customer's email —
or an API token — out to a third party. Every field a step consumes or
produces carries a classification
(`public < internal < confidential < pii < secret`), and before a human
approves the plan this walks the data flow:

- secret data sent to an external destination is always a blocker
- pii/confidential data leaving externally needs a human gate, and ideally
  a declared `redact`/`hash`/`tokenize` transform
- a step may not quietly downgrade a field's classification — outputs inherit
  the most sensitive input unless a declassification transform is declared
- secret/pii payloads must not be written to logs
- inputs must be sourced from steps that actually run earlier and actually
  produce that field
- unclassified fields and over-long pii/secret retention are flagged

## Usage

```bash
python3 plan_dataflow_check.py examples/clean-plan.json   # CLEAN, exit 0
python3 plan_dataflow_check.py examples/leaky-plan.json   # LEAKY, exit 2
python3 plan_dataflow_check.py examples/clean-plan.json --json
python3 plan_dataflow_check.py plan.json --max-retention-days 90
```

Verdicts: `CLEAN` (0), `REVIEW` — warnings only (1), `LEAKY` — blockers (2),
so it can gate an approval step in CI or in an agent runtime.

## Plan format

```json
{
  "plan_id": "support-summary",
  "steps": [
    {"id": "fetch-ticket", "action": "crm.get_ticket",
     "destination": "internal",
     "inputs": [{"name": "ticket_id", "classification": "internal",
                 "source": "user"}],
     "outputs": [{"name": "customer_email", "classification": "pii"}]},
    {"id": "post-summary", "action": "slack.post",
     "destination": "external", "human_gate": true,
     "transforms": ["redact"],
     "inputs": [{"name": "customer_email", "classification": "pii",
                 "source": "fetch-ticket", "retention_days": 7}],
     "outputs": []}
  ]
}
```

Part of a series of small checks for trustworthy, human-approved agent plans:
inspectable steps, explicit side effects, and a human gate before anything
irreversible runs.

## Tests

```bash
python3 -m unittest discover -s tests -v
```
