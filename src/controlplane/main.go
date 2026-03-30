package main

import (
    "encoding/json"
    "net/http"
)

type AuthRequest struct {
    Source string `json:"source"`
    Target string `json:"target"`
    Action string `json:"action"`
}

type AuthResponse struct {
    Allow  bool   `json:"allow"`
    Reason string `json:"reason"`
}

func authorize(w http.ResponseWriter, r *http.Request) {
    defer r.Body.Close()

    var req AuthRequest
    _ = json.NewDecoder(r.Body).Decode(&req)

    allow := req.Source == "api-gateway" || (req.Source == "incident-service" && req.Action == "read")

    resp := AuthResponse{Allow: allow, Reason: "policy evaluated in controlplane"}
    if !allow {
        w.WriteHeader(http.StatusForbidden)
    }
    _ = json.NewEncoder(w).Encode(resp)
}

func health(w http.ResponseWriter, _ *http.Request) {
    w.WriteHeader(http.StatusOK)
    _, _ = w.Write([]byte("ok"))
}

func main() {
    http.HandleFunc("/authorize", authorize)
    http.HandleFunc("/health", health)
    _ = http.ListenAndServe(":8081", nil)
}
