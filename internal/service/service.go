package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"time"

	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/httperr"
	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/model"
	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/repository"
	"github.com/google/uuid"
)

type Service struct {
	store        repository.Store
	challengeTTL time.Duration
	now          func() time.Time
}

func New(store repository.Store, challengeTTL time.Duration) *Service {
	return &Service{store: store, challengeTTL: challengeTTL, now: time.Now}
}

func (s *Service) RegisterDevice(ctx context.Context, name, owner, publicKeyPEM string) (model.Device, error) {
	name = strings.TrimSpace(name)
	owner = strings.TrimSpace(owner)
	publicKeyPEM = strings.TrimSpace(publicKeyPEM)
	if name == "" || owner == "" || publicKeyPEM == "" {
		return model.Device{}, httperr.ErrBadRequest
	}
	if _, err := parseEd25519PublicKey(publicKeyPEM); err != nil {
		_ = s.store.CreateAuditEvent(ctx, nil, "device.register", "failure", "invalid public key")
		return model.Device{}, httperr.ErrInvalidPublicKey
	}
	device, err := s.store.CreateDevice(ctx, name, owner, publicKeyPEM)
	if err != nil {
		return model.Device{}, err
	}
	_ = s.store.CreateAuditEvent(ctx, &device.ID, "device.register", "success", "device registered")
	return device, nil
}

func (s *Service) GetDevice(ctx context.Context, id uuid.UUID) (model.Device, error) {
	return s.store.GetDevice(ctx, id)
}

func (s *Service) DeleteDevice(ctx context.Context, id uuid.UUID) error {
	err := s.store.DeleteDevice(ctx, id)
	if err != nil {
		return err
	}
	_ = s.store.CreateAuditEvent(ctx, &id, "device.delete", "success", "device deleted")
	return nil
}

func (s *Service) CreateChallenge(ctx context.Context, deviceID uuid.UUID) (model.Challenge, error) {
	if _, err := s.store.GetDevice(ctx, deviceID); err != nil {
		return model.Challenge{}, err
	}
	challengeBytes := make([]byte, 32)
	if _, err := rand.Read(challengeBytes); err != nil {
		return model.Challenge{}, err
	}
	challengeValue := base64.RawURLEncoding.EncodeToString(challengeBytes)
	expiresAt := s.now().Add(s.challengeTTL).UTC()
	challenge, err := s.store.CreateChallenge(ctx, deviceID, challengeValue, expiresAt.Format(time.RFC3339Nano))
	if err != nil {
		return model.Challenge{}, err
	}
	_ = s.store.CreateAuditEvent(ctx, &deviceID, "auth.challenge", "success", "challenge issued")
	return challenge, nil
}

func (s *Service) VerifyChallenge(ctx context.Context, challengeID uuid.UUID, signatureB64 string) error {
	challenge, err := s.store.GetChallenge(ctx, challengeID)
	if err != nil {
		return err
	}
	if !s.now().Before(challenge.ExpiresAt) {
		_ = s.store.CreateAuditEvent(ctx, &challenge.DeviceID, "auth.verify", "failure", "challenge expired")
		return httperr.ErrChallengeExpired
	}
	device, err := s.store.GetDevice(ctx, challenge.DeviceID)
	if err != nil {
		return err
	}
	publicKey, err := parseEd25519PublicKey(device.PublicKeyPEM)
	if err != nil {
		return httperr.ErrInvalidPublicKey
	}
	signature, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		_ = s.store.CreateAuditEvent(ctx, &device.ID, "auth.verify", "failure", "signature was not base64")
		return httperr.ErrInvalidSignature
	}
	if subtle.ConstantTimeEq(int32(len(signature)), int32(ed25519.SignatureSize)) != 1 || !ed25519.Verify(publicKey, []byte(challenge.Challenge), signature) {
		_ = s.store.CreateAuditEvent(ctx, &device.ID, "auth.verify", "failure", "signature verification failed")
		return httperr.ErrInvalidSignature
	}
	if err := s.store.MarkChallengeUsedAndTrustDevice(ctx, challenge.ID, device.ID); err != nil {
		return err
	}
	_ = s.store.CreateAuditEvent(ctx, &device.ID, "auth.verify", "success", "device trusted")
	return nil
}

func (s *Service) ListAuditEvents(ctx context.Context, limit int) ([]model.AuditEvent, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	return s.store.ListAuditEvents(ctx, limit)
}

func parseEd25519PublicKey(publicKeyPEM string) (ed25519.PublicKey, error) {
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, httperr.ErrInvalidPublicKey
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, httperr.ErrInvalidPublicKey
	}
	publicKey, ok := key.(ed25519.PublicKey)
	if !ok || len(publicKey) != ed25519.PublicKeySize {
		return nil, httperr.ErrInvalidPublicKey
	}
	return publicKey, nil
}
