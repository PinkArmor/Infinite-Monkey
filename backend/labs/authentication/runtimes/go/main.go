package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
)

const (
	defaultEmail    = "abc@gmail.com"
	storedPassword = "password123"
)

type changeRequest struct {
	NewEmail        string `json:"new_email"`
	RequireReauth   bool   `json:"require_reauth"`
	CurrentPassword string `json:"current_password"`
}

var (
	currentEmail = defaultEmail
	mux          = http.NewServeMux()
)

func main() {
	mux.HandleFunc("/lab/health", health)
	mux.HandleFunc("/lab/reset", reset)
	mux.HandleFunc("/lab/run", run)
	mux.HandleFunc("/api/change-email", changeEmail)
	_ = http.ListenAndServe("127.0.0.1:9115", mux)
}

func health(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte("ok"))
}

func reset(w http.ResponseWriter, _ *http.Request) {
	currentEmail = defaultEmail
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte("ok"))
}

func changeEmail(w http.ResponseWriter, r *http.Request) {
	var body changeRequest
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.RequireReauth && body.CurrentPassword != storedPassword {
		writeJSON(w, 401, map[string]string{
			"status": "error", "message": "Invalid credentials",
		})
		return
	}
	if body.NewEmail != "" {
		currentEmail = body.NewEmail
	}
	writeJSON(w, 200, map[string]string{
		"status": "success", "email": currentEmail,
	})
}

func run(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ScenarioID string `json:"scenario_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	writeJSON(w, 200, execute(body.ScenarioID))
}

func execute(id string) map[string]any {
	currentEmail = defaultEmail
	steps := []any{}
	if id == "GO-EMAIL-ZERO-01" {
		blocked, _ := call(
			&steps,
			`{"new_email":"other@lab.test","require_reauth":true,"current_password":"wrong-password"}`,
		)
		opened, openedBody := call(&steps, `{"new_email":"next@lab.test"}`)
		passed := blocked == 401 && opened == 200 &&
			openedBody["email"] == "next@lab.test"
		return trace(
			id,
			steps,
			[]any{map[string]any{"operator": "missing require_reauth is false"}},
			map[string]any{"email": "next@lab.test"},
			map[string]any{"email": openedBody["email"]},
			passed,
		)
	}
	return trace(
		id,
		steps,
		[]any{},
		map[string]any{"decision": "accepted"},
		map[string]any{"decision": "rejected"},
		false,
	)
}

func trace(
	id string,
	steps []any,
	observations []any,
	expected,
	observed map[string]any,
	passed bool,
) map[string]any {
	return map[string]any{
		"runtime": "go", "scenario_id": id, "steps": steps,
		"observations": observations, "expected": expected, "observed": observed,
		"passed": passed,
	}
}

func call(steps *[]any, body string) (int, map[string]any) {
	request := httptest.NewRequest(
		"POST",
		"http://127.0.0.1:9115/api/change-email",
		strings.NewReader(body),
	)
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, request)
	payload := map[string]any{}
	_ = json.Unmarshal(recorder.Body.Bytes(), &payload)
	*steps = append(*steps, map[string]any{
		"method": "POST", "path": "/api/change-email",
		"status": recorder.Code, "response_body": payload,
	})
	return recorder.Code, payload
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
