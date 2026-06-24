package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/httperr"
	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/model"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Postgres struct {
	pool *pgxpool.Pool
}

func NewPostgres(pool *pgxpool.Pool) *Postgres {
	return &Postgres{pool: pool}
}

func (p *Postgres) CreateDevice(ctx context.Context, name, owner, publicKeyPEM string) (model.Device, error) {
	var device model.Device
	err := p.pool.QueryRow(ctx, `
		INSERT INTO devices (name, owner, public_key_pem)
		VALUES ($1, $2, $3)
		RETURNING id, name, owner, public_key_pem, trusted, created_at, updated_at
	`, name, owner, publicKeyPEM).Scan(&device.ID, &device.Name, &device.Owner, &device.PublicKeyPEM, &device.Trusted, &device.CreatedAt, &device.UpdatedAt)
	if err != nil {
		return model.Device{}, fmt.Errorf("%w: %v", httperr.ErrDatabase, err)
	}
	return device, nil
}

func (p *Postgres) GetDevice(ctx context.Context, id uuid.UUID) (model.Device, error) {
	var device model.Device
	err := p.pool.QueryRow(ctx, `
		SELECT id, name, owner, public_key_pem, trusted, created_at, updated_at
		FROM devices
		WHERE id=$1 AND deleted_at IS NULL
	`, id).Scan(&device.ID, &device.Name, &device.Owner, &device.PublicKeyPEM, &device.Trusted, &device.CreatedAt, &device.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return model.Device{}, httperr.ErrNotFound
	}
	if err != nil {
		return model.Device{}, fmt.Errorf("%w: %v", httperr.ErrDatabase, err)
	}
	return device, nil
}

func (p *Postgres) DeleteDevice(ctx context.Context, id uuid.UUID) error {
	tag, err := p.pool.Exec(ctx, `
		UPDATE devices
		SET deleted_at=now(), updated_at=now(), trusted=false
		WHERE id=$1 AND deleted_at IS NULL
	`, id)
	if err != nil {
		return fmt.Errorf("%w: %v", httperr.ErrDatabase, err)
	}
	if tag.RowsAffected() == 0 {
		return httperr.ErrNotFound
	}
	return nil
}

func (p *Postgres) CreateChallenge(ctx context.Context, deviceID uuid.UUID, challenge string, expiresAt string) (model.Challenge, error) {
	parsedExpiresAt, err := time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil {
		return model.Challenge{}, fmt.Errorf("%w: invalid challenge expiration", httperr.ErrBadRequest)
	}
	var c model.Challenge
	err = p.pool.QueryRow(ctx, `
		INSERT INTO challenges (device_id, challenge, expires_at)
		VALUES ($1, $2, $3)
		RETURNING id, device_id, challenge, expires_at
	`, deviceID, challenge, parsedExpiresAt).Scan(&c.ID, &c.DeviceID, &c.Challenge, &c.ExpiresAt)
	if err != nil {
		return model.Challenge{}, fmt.Errorf("%w: %v", httperr.ErrDatabase, err)
	}
	return c, nil
}

func (p *Postgres) GetChallenge(ctx context.Context, challengeID uuid.UUID) (model.Challenge, error) {
	var c model.Challenge
	err := p.pool.QueryRow(ctx, `
		SELECT id, device_id, challenge, expires_at
		FROM challenges
		WHERE id=$1
	`, challengeID).Scan(&c.ID, &c.DeviceID, &c.Challenge, &c.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return model.Challenge{}, httperr.ErrNotFound
	}
	if err != nil {
		return model.Challenge{}, fmt.Errorf("%w: %v", httperr.ErrDatabase, err)
	}
	return c, nil
}

func (p *Postgres) MarkChallengeUsedAndTrustDevice(ctx context.Context, challengeID uuid.UUID, deviceID uuid.UUID) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: %v", httperr.ErrDatabase, err)
	}
	defer tx.Rollback(ctx)

	tag, err := tx.Exec(ctx, `
		UPDATE challenges
		SET used_at=now()
		WHERE id=$1 AND device_id=$2 AND used_at IS NULL
	`, challengeID, deviceID)
	if err != nil {
		return fmt.Errorf("%w: %v", httperr.ErrDatabase, err)
	}
	if tag.RowsAffected() == 0 {
		return httperr.ErrChallengeConsumed
	}

	if _, err := tx.Exec(ctx, `UPDATE devices SET trusted=true, updated_at=now() WHERE id=$1 AND deleted_at IS NULL`, deviceID); err != nil {
		return fmt.Errorf("%w: %v", httperr.ErrDatabase, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: %v", httperr.ErrDatabase, err)
	}
	return nil
}

func (p *Postgres) CreateAuditEvent(ctx context.Context, deviceID *uuid.UUID, eventType, outcome, message string) error {
	_, err := p.pool.Exec(ctx, `
		INSERT INTO audit_events (device_id, event_type, outcome, message)
		VALUES ($1, $2, $3, $4)
	`, deviceID, eventType, outcome, message)
	if err != nil {
		return fmt.Errorf("%w: %v", httperr.ErrDatabase, err)
	}
	return nil
}

func (p *Postgres) ListAuditEvents(ctx context.Context, limit int) ([]model.AuditEvent, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id, device_id, event_type, outcome, message, created_at
		FROM audit_events
		ORDER BY created_at DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", httperr.ErrDatabase, err)
	}
	defer rows.Close()

	events := make([]model.AuditEvent, 0)
	for rows.Next() {
		var event model.AuditEvent
		err := rows.Scan(&event.ID, &event.DeviceID, &event.EventType, &event.Outcome, &event.Message, &event.CreatedAt)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", httperr.ErrDatabase, err)
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: %v", httperr.ErrDatabase, err)
	}
	return events, nil
}
