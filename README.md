# Zero Trust Edge Mesh

Zero Trust Edge Mesh is a security-first service networking project. It includes a lightweight Go control service, OPA policy rules, and Envoy edge configuration to model identity-aware traffic enforcement.

## Current scope
- Policy evaluation for service-to-service calls
- Envoy edge routing with external authorization hooks
- Base observability endpoints for traffic and policy checks

## Tech stack
- Go, Envoy, OPA/Rego, mTLS patterns, Prometheus-compatible metrics

## Repository layout
- docs/: threat model and architecture notes
- src/controlplane/: Go API for policy checks
- infra/envoy/: proxy configuration
- infra/opa/: authorization policies
- tests/: policy and integration tests
- scripts/: local smoke tests

## Quick start
1. Start control plane service from src/controlplane.
2. Load policy files from infra/opa.
3. Run smoke script to validate allow/deny behavior.

## Roadmap
1. Add signed identity assertions between services.
2. Add policy bundles and versioned rollout.
3. Add request tracing across proxy and policy engine.
4. Add chaos scenarios for partial network failures.
