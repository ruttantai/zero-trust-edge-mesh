# Zero Trust Edge Mesh

Zero Trust Edge Mesh is a DevOps and security project that explores identity-aware service networking. The system enforces policy at the edge and provides visibility into service-to-service traffic.

I built this concept to show practical infrastructure and security engineering, not only application code.

## Focus
- DevOps, network architecture, and security controls

## Stack
- Go, Envoy, OPA, mTLS, Prometheus, Grafana

## What I want this repo to demonstrate
- Policy-driven access control in distributed systems
- Secure defaults with measurable operational behavior
- Infrastructure patterns that can scale across services

## Starter structure
- docs/: Threat model, architecture, and rollout strategy
- src/: Control plane and supporting services
- tests/: Policy, integration, and resilience tests
- infra/: Proxy config, certificates, and deployment manifests
- scripts/: Environment bootstrapping and validation scripts

## First build plan
1. Set up identity and certificate workflow.
2. Implement OPA-based authorization rules.
3. Wire telemetry for traffic and policy decisions.
4. Add failure testing and recovery playbooks.
