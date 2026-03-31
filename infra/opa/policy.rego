package edge.authz

import data.services.allowed_paths
import future.keywords.contains
import future.keywords.if
import future.keywords.in

# Default deny all access
default allow := false

# Metrics endpoint is always allowed
allow if {
  input.path == "/metrics"
}

# Health check endpoint is always allowed
allow if {
  input.path == "/health"
}

# API Gateway can access all endpoints
allow if {
  input.source == "api-gateway"
  input.method in ["GET", "POST", "PUT", "DELETE"]
}

# Incident Service can read data from specific paths
allow if {
  input.source == "incident-service"
  input.action == "read"
  input.path in ["/incidents", "/metrics", "/status"]
}

# Incident Service can create incidents
allow if {
  input.source == "incident-service"
  input.action == "write"
  input.path == "/incidents"
}

# Billing Service read-only access to billing endpoints
allow if {
  input.source == "billing-service"
  input.action == "read"
  input.path in ["/billing", "/invoices"]
}

# Admin operations require explicit admin role
allow if {
  input.source == "admin-console"
  input.role == "admin"
  input.action == "admin"
}

# Deny any request without proper source identification
deny if {
  not input.source
}

# Deny requests with invalid methods
deny if {
  input.method not in ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
}

# Audit log for denied requests
audit_info contains {
  "source": input.source,
  "target": input.target,
  "action": input.action,
  "path": input.path,
  "timestamp": input.timestamp,
  "decision": "denied"
} if not allow
