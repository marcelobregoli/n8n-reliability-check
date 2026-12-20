# n8n Reliability Check — demo-workflow.json

**Nodes:** 3

## Summary

- Critical: 1
- High: 2
- Medium: 0
- Low: 0
- Info: 1

## Findings

### CRITICAL — hardcoded-api-key

**Node:** Create order

Possible secret embedded in workflow parameters; inspect and rotate if real.

### HIGH — error-continuation

**Node:** Create order

Node is configured to continue after an error; verify a connected failure path and alerting.

### HIGH — webhook-no-auth

**Node:** Public intake

Webhook appears to have no node-level authentication; verify upstream access controls.

### INFO — no-error-trigger

**Node:** (workflow)

No Error Trigger node in this export; confirm failures are handled by another workflow or external monitor.

## Limitations

Static heuristic only. Does not execute workflows, inspect runtime state, prove exploitability, or certify reliability. Review findings against the actual n8n version and deployment.