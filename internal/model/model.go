package model

import (
	"time"

	"github.com/google/uuid"
)

type Device struct {
	ID           uuid.UUID `json:"id"`
	Name         string    `json:"name"`
	Owner        string    `json:"owner"`
	PublicKeyPEM string    `json:"public_key_pem,omitempty"`
	Trusted      bool      `json:"trusted"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type Challenge struct {
	ID        uuid.UUID `json:"id"`
	DeviceID  uuid.UUID `json:"device_id"`
	Challenge string    `json:"challenge"`
	ExpiresAt time.Time `json:"expires_at"`
}

type AuditEvent struct {
	ID        uuid.UUID  `json:"id"`
	DeviceID  *uuid.UUID `json:"device_id,omitempty"`
	EventType string     `json:"event_type"`
	Outcome   string     `json:"outcome"`
	Message   string     `json:"message"`
	CreatedAt time.Time  `json:"created_at"`
}
