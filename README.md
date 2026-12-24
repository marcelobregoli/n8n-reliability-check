# n8n Reliability Check

[![Tests](https://github.com/marcelobregoli/n8n-reliability-check/actions/workflows/tests.yml/badge.svg)](https://github.com/marcelobregoli/n8n-reliability-check/actions/workflows/tests.yml)

A free, offline-first static checker for exported n8n workflow JSON. It flags possible hardcoded secrets, unauthenticated webhooks, unbounded retries, retries on side-effect-like nodes without detectable idempotency keys, HTTP Request nodes without an explicit timeout, error-continuation paths, broken connections, duplicate node names, disconnected nodes and missing visible error-trigger handling.

An `http-timeout-implicit` finding means an HTTP Request node has no explicit `parameters.options.timeout` value. n8n runtime defaults vary by node version; the checker does not infer the effective timeout or whether it is wrong for a particular upstream service. Set an explicit bounded value when the workflow needs a predictable latency budget. This does not cover timeouts inside other node types or external services.

A retry warning is a static heuristic, not proof of duplicate delivery. A high finding means a retry-enabled node resembles a common external side effect and no idempotency-key field was detected, or the configured key uses an obvious time/random expression (`$now`, `$today`, `Date.now()`, `new Date()`, `Math.random()`, `randomUUID()`) that can change on retry. A medium finding means a key field exists but its stability and destination-side enforcement cannot be verified. A non-volatile expression is not proof of uniqueness or provider enforcement. Email Send/SMTP nodes are treated as side-effect-like: a provider may accept a message before a timeout or lost response, so retrying can send it twice. A visible key is not proof that an email provider enforces deduplication. HTTP Request GET/HEAD nodes are excluded. Custom nodes, indirect effects and provider-specific semantics may be missed.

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