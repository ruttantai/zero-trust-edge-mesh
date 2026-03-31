package main

import (
	"encoding/json"
	"log"
	"net/http"
	"sync/atomic"
	"time"
)

type AuthRequest struct {
	Source    string `json:"source"`
	Target    string `json:"target"`
	Action    string `json:"action"`
	Path      string `json:"path"`
	Method    string `json:"method"`
	Timestamp string `json:"timestamp"`
}

type AuthResponse struct {
	Allow  bool   `json:"allow"`
	Reason string `json:"reason"`
}

type MetricsData struct {
	TotalRequests    int64  `json:"total_requests"`
	AllowedRequests  int64  `json:"allowed_requests"`
	DeniedRequests   int64  `json:"denied_requests"`
	UploadSinceStart int    `json:"uptime_seconds"`
	Timestamp        string `json:"timestamp"`
}

var (
	totalRequests   int64
	allowedRequests int64
	deniedRequests  int64
	startTime       = time.Now()
)

// Policy rules for zero-trust model
func evaluatePolicy(req AuthRequest) (bool, string) {
	// Always allow health and metrics
	if req.Path == "/health" || req.Path == "/metrics" {
		return true, "public endpoint"
	}

	// API Gateway can access all endpoints
	if req.Source == "api-gateway" {
		return true, "api-gateway authorized"
	}

	// Incident Service read-only on specific paths
	if req.Source == "incident-service" && req.Action == "read" {
		if req.Path == "/incidents" || req.Path == "/metrics" || req.Path == "/status" {
			return true, "incident-service read access granted"
		}
	}

	// Incident Service can write to incidents
	if req.Source == "incident-service" && req.Action == "write" && req.Path == "/incidents" {
		return true, "incident-service write access granted"
	}

	// Billing Service read-only
	if req.Source == "billing-service" && req.Action == "read" {
		if req.Path == "/billing" || req.Path == "/invoices" {
			return true, "billing-service read access granted"
		}
	}

	// Default deny
	return false, "policy evaluation failed"
}

func authorize(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	w.Header().Set("Content-Type", "application/json")

	atomic.AddInt64(&totalRequests, 1)

	var req AuthRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error": "invalid request"}`, http.StatusBadRequest)
		return
	}

	// If no timestamp provided, use current time
	if req.Timestamp == "" {
		req.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}

	allow, reason := evaluatePolicy(req)

	resp := AuthResponse{
		Allow:  allow,
		Reason: reason,
	}

	if allow {
		atomic.AddInt64(&allowedRequests, 1)
	} else {
		atomic.AddInt64(&deniedRequests, 1)
		w.WriteHeader(http.StatusForbidden)
	}

	json.NewEncoder(w).Encode(resp)
}

func health(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{"status": "ok", "version": "0.1.0"})
}

func metrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	uptime := int(time.Since(startTime).Seconds())
	data := MetricsData{
		TotalRequests:    atomic.LoadInt64(&totalRequests),
		AllowedRequests:  atomic.LoadInt64(&allowedRequests),
		DeniedRequests:   atomic.LoadInt64(&deniedRequests),
		UploadSinceStart: uptime,
		Timestamp:        time.Now().UTC().Format(time.RFC3339),
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(data)
}

func statusHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":   "running",
		"version":  "0.1.0",
		"uptime":   time.Since(startTime).Seconds(),
		"policies": "opa-enabled",
	})
}

func main() {
	http.HandleFunc("/authorize", authorize)
	http.HandleFunc("/health", health)
	http.HandleFunc("/metrics", metrics)
	http.HandleFunc("/status", statusHandler)

	log.Println("Zero Trust Control Plane starting on :8081")
	log.Println("Endpoints:")
	log.Println("  POST /authorize  - Policy evaluation")
	log.Println("  GET  /health     - Health check")
	log.Println("  GET  /metrics    - Prometheus metrics")
	log.Println("  GET  /status     - Service status")

	if err := http.ListenAndServe(":8081", nil); err != nil {
		log.Fatalf("Server error: %v", err)
	}
}
