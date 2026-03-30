#!/usr/bin/env bash
set -euo pipefail

echo "Health check"
curl -s http://localhost:8081/health

echo "Allowed request"
curl -s -X POST http://localhost:8081/authorize \
  -H "Content-Type: application/json" \
  -d '{"source":"api-gateway","target":"billing","action":"write"}'

echo "Denied request"
curl -i -X POST http://localhost:8081/authorize \
  -H "Content-Type: application/json" \
  -d '{"source":"unknown-client","target":"billing","action":"write"}'
