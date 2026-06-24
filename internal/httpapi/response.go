package httpapi

import (
	"encoding/json"
	"net/http"

	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/httperr"
)

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, err error) {
	appErr := httperr.From(err)
	writeJSON(w, appErr.Status, map[string]any{"error": appErr})
}
