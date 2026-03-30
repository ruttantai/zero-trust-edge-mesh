package edge.authz

default allow := false

allow if {
  input.source == "api-gateway"
}

allow if {
  input.source == "incident-service"
  input.action == "read"
}
