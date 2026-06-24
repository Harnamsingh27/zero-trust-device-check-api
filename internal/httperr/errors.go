package httperr

import (
	"errors"
	"net/http"
)

type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Status  int    `json:"-"`
}

func (e *Error) Error() string {
	return e.Message
}

func New(status int, code, message string) *Error {
	return &Error{Status: status, Code: code, Message: message}
}

var (
	ErrBadRequest        = New(http.StatusBadRequest, "bad_request", "request is invalid")
	ErrNotFound          = New(http.StatusNotFound, "not_found", "resource was not found")
	ErrInvalidPublicKey  = New(http.StatusBadRequest, "invalid_public_key", "public key must be a PEM-encoded Ed25519 public key")
	ErrInvalidSignature  = New(http.StatusUnauthorized, "invalid_signature", "challenge signature could not be verified")
	ErrChallengeExpired  = New(http.StatusUnauthorized, "challenge_expired", "challenge has expired")
	ErrChallengeConsumed = New(http.StatusConflict, "challenge_consumed", "challenge has already been used")
	ErrDatabase          = New(http.StatusInternalServerError, "database_error", "database operation failed")
)

func From(err error) *Error {
	var appErr *Error
	if errors.As(err, &appErr) {
		return appErr
	}
	return New(http.StatusInternalServerError, "internal_error", "internal server error")
}
