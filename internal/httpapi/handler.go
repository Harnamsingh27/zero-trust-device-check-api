package httpapi

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/httperr"
	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/service"
	"github.com/google/uuid"
)

type Handler struct {
	service *service.Service
	logger  *slog.Logger
}

func NewHandler(service *service.Service, logger *slog.Logger) *Handler {
	return &Handler{service: service, logger: logger}
}

func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /devices/register", h.registerDevice)
	mux.HandleFunc("GET /devices/{id}", h.getDevice)
	mux.HandleFunc("POST /auth/challenge", h.createChallenge)
	mux.HandleFunc("POST /auth/verify", h.verifyChallenge)
	mux.HandleFunc("GET /audit/events", h.listAuditEvents)
	mux.HandleFunc("DELETE /devices/{id}", h.deleteDevice)
	return h.logging(h.recover(mux))
}

type registerDeviceRequest struct {
	Name         string `json:"name"`
	Owner        string `json:"owner"`
	PublicKeyPEM string `json:"public_key_pem"`
}

type challengeRequest struct {
	DeviceID string `json:"device_id"`
}

type verifyRequest struct {
	ChallengeID string `json:"challenge_id"`
	Signature   string `json:"signature"`
}

func (h *Handler) registerDevice(w http.ResponseWriter, r *http.Request) {
	var req registerDeviceRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	device, err := h.service.RegisterDevice(r.Context(), req.Name, req.Owner, req.PublicKeyPEM)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, device)
}

func (h *Handler) getDevice(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathUUID(w, r, "id")
	if !ok {
		return
	}
	device, err := h.service.GetDevice(r.Context(), id)
	if err != nil {
		writeError(w, err)
		return
	}
	device.PublicKeyPEM = ""
	writeJSON(w, http.StatusOK, device)
}

func (h *Handler) createChallenge(w http.ResponseWriter, r *http.Request) {
	var req challengeRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	deviceID, err := uuid.Parse(req.DeviceID)
	if err != nil {
		writeError(w, httperr.ErrBadRequest)
		return
	}
	challenge, err := h.service.CreateChallenge(r.Context(), deviceID)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, challenge)
}

func (h *Handler) verifyChallenge(w http.ResponseWriter, r *http.Request) {
	var req verifyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	challengeID, err := uuid.Parse(req.ChallengeID)
	if err != nil || strings.TrimSpace(req.Signature) == "" {
		writeError(w, httperr.ErrBadRequest)
		return
	}
	if err := h.service.VerifyChallenge(r.Context(), challengeID, req.Signature); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"authorized": true})
}

func (h *Handler) listAuditEvents(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			writeError(w, httperr.ErrBadRequest)
			return
		}
		limit = parsed
	}
	events, err := h.service.ListAuditEvents(r.Context(), limit)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (h *Handler) deleteDevice(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathUUID(w, r, "id")
	if !ok {
		return
	}
	if err := h.service.DeleteDevice(r.Context(), id); err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	defer r.Body.Close()
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeError(w, httperr.ErrBadRequest)
		return false
	}
	return true
}

func parsePathUUID(w http.ResponseWriter, r *http.Request, name string) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue(name))
	if err != nil {
		writeError(w, httperr.ErrBadRequest)
		return uuid.Nil, false
	}
	return id, true
}
