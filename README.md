# n8n Reliability Check

[![Tests](https://github.com/marcelobregoli/n8n-reliability-check/actions/workflows/tests.yml/badge.svg)](https://github.com/marcelobregoli/n8n-reliability-check/actions/workflows/tests.yml)

A free, offline-first static checker for exported n8n workflow JSON. It flags possible hardcoded secrets, unauthenticated webhooks, unbounded retry configuration, error-continuation paths, broken connections, duplicate node names, disconnected nodes and missing visible error-trigger handling.

## Use

```bash
python3 check.py workflow.json
python3 check.py workflow.json --json
python3 check.py workflow.json --markdown reliability-report.md
python3 -m unittest discover -s tests -v
```

The checker reads only the selected local JSON file. It makes no network requests, does not execute the workflow, and does not upload workflow content. Remove credentials and sensitive values before sharing an export with anyone.

## Limits

This is a heuristic static review, not an n8n runtime monitor, security scanner, penetration test, reliability certification or guarantee that a workflow is safe. n8n node behavior and export schemas change across versions. Findings require human verification. Absence of findings is not proof of reliability.

## Why it exists

It is the free diagnostic entry point for a proposed Workflow Reliability Sprint: review existing automations for duplicate execution, silent failure, retry behavior, secret exposure and missing observability. The commercial service remains subject to separate legal, contracting and payment readiness.
