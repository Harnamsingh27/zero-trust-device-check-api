package repository

import (
	"context"

	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/model"
	"github.com/google/uuid"
)

type Store interface {
	CreateDevice(ctx context.Context, name, owner, publicKeyPEM string) (model.Device, error)
	GetDevice(ctx context.Context, id uuid.UUID) (model.Device, error)
	DeleteDevice(ctx context.Context, id uuid.UUID) error
	CreateChallenge(ctx context.Context, deviceID uuid.UUID, challenge string, expiresAt string) (model.Challenge, error)
	GetChallenge(ctx context.Context, challengeID uuid.UUID) (model.Challenge, error)
	MarkChallengeUsedAndTrustDevice(ctx context.Context, challengeID uuid.UUID, deviceID uuid.UUID) error
	CreateAuditEvent(ctx context.Context, deviceID *uuid.UUID, eventType, outcome, message string) error
	ListAuditEvents(ctx context.Context, limit int) ([]model.AuditEvent, error)
}
