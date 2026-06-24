package httpapi_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/database"
	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/httpapi"
	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/httperr"
	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/model"
	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/repository"
	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/service"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestAPIIntegration(t *testing.T) {
	server := newTestServer(t, 2*time.Minute)
	publicKeyPEM, privateKey := generateRuntimeTestKey(t)

	var deviceID string
	var challengeID string
	var challengeValue string

	t.Run("device registration", func(t *testing.T) {
		resp := server.request(t, http.MethodPost, "/devices/register", map[string]string{
			"name":           "macbook-pro",
			"owner":          "harnam@example.com",
			"public_key_pem": publicKeyPEM,
		})
		require.Equal(t, http.StatusCreated, resp.Code)
		var device model.Device
		decodeBody(t, resp, &device)
		require.NotEqual(t, uuid.Nil, device.ID)
		require.False(t, device.Trusted)
		deviceID = device.ID.String()
	})

	t.Run("get registered device hides public key", func(t *testing.T) {
		resp := server.request(t, http.MethodGet, "/devices/"+deviceID, nil)
		require.Equal(t, http.StatusOK, resp.Code)
		var device model.Device
		decodeBody(t, resp, &device)
		require.Equal(t, deviceID, device.ID.String())
		require.Empty(t, device.PublicKeyPEM)
	})

	t.Run("invalid public key", func(t *testing.T) {
		resp := server.request(t, http.MethodPost, "/devices/register", map[string]string{
			"name":           "bad-device",
			"owner":          "harnam@example.com",
			"public_key_pem": "not a pem public key",
		})
		require.Equal(t, http.StatusBadRequest, resp.Code)
		require.Contains(t, resp.Body.String(), "invalid_public_key")
	})

	t.Run("request validation rejects unknown field", func(t *testing.T) {
		resp := server.request(t, http.MethodPost, "/auth/challenge", map[string]string{
			"device_id": deviceID,
			"extra":     "not allowed",
		})
		require.Equal(t, http.StatusBadRequest, resp.Code)
	})

	t.Run("challenge generation", func(t *testing.T) {
		resp := server.request(t, http.MethodPost, "/auth/challenge", map[string]string{"device_id": deviceID})
		require.Equal(t, http.StatusCreated, resp.Code)
		var challenge model.Challenge
		decodeBody(t, resp, &challenge)
		require.Equal(t, deviceID, challenge.DeviceID.String())
		require.NotEmpty(t, challenge.Challenge)
		require.True(t, challenge.ExpiresAt.After(time.Now()))
		challengeID = challenge.ID.String()
		challengeValue = challenge.Challenge
	})

	t.Run("failed verification", func(t *testing.T) {
		resp := server.request(t, http.MethodPost, "/auth/verify", map[string]string{
			"challenge_id": challengeID,
			"signature":    base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, ed25519.SignatureSize)),
		})
		require.Equal(t, http.StatusUnauthorized, resp.Code)
		require.Contains(t, resp.Body.String(), "invalid_signature")
	})

	t.Run("successful verification", func(t *testing.T) {
		signature := ed25519.Sign(privateKey, []byte(challengeValue))
		resp := server.request(t, http.MethodPost, "/auth/verify", map[string]string{
			"challenge_id": challengeID,
			"signature":    base64.StdEncoding.EncodeToString(signature),
		})
		require.Equal(t, http.StatusOK, resp.Code)
		require.Contains(t, resp.Body.String(), "true")
	})

	t.Run("authorized device is trusted", func(t *testing.T) {
		resp := server.request(t, http.MethodGet, "/devices/"+deviceID, nil)
		require.Equal(t, http.StatusOK, resp.Code)
		var device model.Device
		decodeBody(t, resp, &device)
		require.True(t, device.Trusted)
	})

	t.Run("challenge replay is prevented", func(t *testing.T) {
		signature := ed25519.Sign(privateKey, []byte(challengeValue))
		resp := server.request(t, http.MethodPost, "/auth/verify", map[string]string{
			"challenge_id": challengeID,
			"signature":    base64.StdEncoding.EncodeToString(signature),
		})
		require.Equal(t, http.StatusConflict, resp.Code)
		require.Contains(t, resp.Body.String(), "challenge_consumed")
	})

	t.Run("audit event creation", func(t *testing.T) {
		resp := server.request(t, http.MethodGet, "/audit/events?limit=20", nil)
		require.Equal(t, http.StatusOK, resp.Code)
		var body struct {
			Events []model.AuditEvent `json:"events"`
		}
		decodeBody(t, resp, &body)
		require.GreaterOrEqual(t, len(body.Events), 4)
		require.Contains(t, eventTypes(body.Events), "auth.verify:success")
		require.Contains(t, eventTypes(body.Events), "auth.verify:failure")
	})

	t.Run("delete device", func(t *testing.T) {
		resp := server.request(t, http.MethodDelete, "/devices/"+deviceID, nil)
		require.Equal(t, http.StatusNoContent, resp.Code)

		resp = server.request(t, http.MethodGet, "/devices/"+deviceID, nil)
		require.Equal(t, http.StatusNotFound, resp.Code)
	})

	t.Run("challenge for deleted device is not found", func(t *testing.T) {
		resp := server.request(t, http.MethodPost, "/auth/challenge", map[string]string{"device_id": deviceID})
		require.Equal(t, http.StatusNotFound, resp.Code)
	})
}

func TestExpiredChallengeIntegration(t *testing.T) {
	server := newTestServer(t, -time.Second)
	publicKeyPEM, privateKey := generateRuntimeTestKey(t)
	deviceID, challengeID, challengeValue := registerAndChallenge(t, server, publicKeyPEM)

	signature := ed25519.Sign(privateKey, []byte(challengeValue))
	resp := server.request(t, http.MethodPost, "/auth/verify", map[string]string{
		"challenge_id": challengeID,
		"signature":    base64.StdEncoding.EncodeToString(signature),
	})
	require.Equal(t, http.StatusUnauthorized, resp.Code)
	require.Contains(t, resp.Body.String(), "challenge_expired")
	require.NotEmpty(t, deviceID)
}

func TestDatabaseFailurePath(t *testing.T) {
	handler := httpapi.NewHandler(service.New(failingStore{}, time.Minute), slog.New(slog.NewTextHandler(os.Stdout, nil)))
	publicKeyPEM, _ := generateRuntimeTestKey(t)

	body := encodeJSON(t, map[string]string{
		"name":           "db-down",
		"owner":          "harnam@example.com",
		"public_key_pem": publicKeyPEM,
	})
	req := httptest.NewRequest(http.MethodPost, "/devices/register", body)
	rec := httptest.NewRecorder()

	handler.Routes().ServeHTTP(rec, req)
	require.Equal(t, http.StatusInternalServerError, rec.Code)
	require.Contains(t, rec.Body.String(), "database_error")
}

type testServer struct {
	handler http.Handler
}

func newTestServer(t *testing.T, ttl time.Duration) testServer {
	t.Helper()
	ctx := context.Background()
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		databaseURL = "postgres://devicecheck:devicecheck@localhost:5432/devicecheck?sslmode=disable"
	}

	adminPool, err := database.Open(ctx, databaseURL)
	if err != nil {
		t.Skipf("PostgreSQL is not available for integration tests: %v", err)
	}
	defer adminPool.Close()

	schema := "test_" + strings.ReplaceAll(uuid.NewString(), "-", "_")
	_, err = adminPool.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize())
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = adminPool.Exec(context.Background(), `DROP SCHEMA IF EXISTS `+pgx.Identifier{schema}.Sanitize()+` CASCADE`)
	})

	cfg, err := pgxpool.ParseConfig(databaseURL)
	require.NoError(t, err)
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `SET search_path TO `+pgx.Identifier{schema}.Sanitize())
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	require.NoError(t, pool.Ping(ctx))
	require.NoError(t, database.Migrate(ctx, pool))

	repo := repository.NewPostgres(pool)
	svc := service.New(repo, ttl)
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelError}))
	return testServer{handler: httpapi.NewHandler(svc, logger).Routes()}
}

func (s testServer) request(t *testing.T, method, target string, body any) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, encodeJSON(t, body))
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)
	return rec
}

func registerAndChallenge(t *testing.T, server testServer, publicKeyPEM string) (string, string, string) {
	t.Helper()
	resp := server.request(t, http.MethodPost, "/devices/register", map[string]string{
		"name":           "short-ttl-device",
		"owner":          "harnam@example.com",
		"public_key_pem": publicKeyPEM,
	})
	require.Equal(t, http.StatusCreated, resp.Code)
	var device model.Device
	decodeBody(t, resp, &device)

	resp = server.request(t, http.MethodPost, "/auth/challenge", map[string]string{"device_id": device.ID.String()})
	require.Equal(t, http.StatusCreated, resp.Code)
	var challenge model.Challenge
	decodeBody(t, resp, &challenge)
	return device.ID.String(), challenge.ID.String(), challenge.Challenge
}

func generateRuntimeTestKey(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	require.NoError(t, err)
	block := &pem.Block{Type: "PUBLIC KEY", Bytes: der}
	return string(pem.EncodeToMemory(block)), privateKey
}

func encodeJSON(t *testing.T, body any) *bytes.Reader {
	t.Helper()
	if body == nil {
		return bytes.NewReader(nil)
	}
	data, err := json.Marshal(body)
	require.NoError(t, err)
	return bytes.NewReader(data)
}

func decodeBody(t *testing.T, resp *httptest.ResponseRecorder, target any) {
	t.Helper()
	require.NoError(t, json.NewDecoder(resp.Body).Decode(target))
}

func eventTypes(events []model.AuditEvent) []string {
	values := make([]string, 0, len(events))
	for _, event := range events {
		values = append(values, fmt.Sprintf("%s:%s", event.EventType, event.Outcome))
	}
	return values
}

type failingStore struct{}

func (failingStore) CreateDevice(context.Context, string, string, string) (model.Device, error) {
	return model.Device{}, fmt.Errorf("%w: synthetic outage", httperr.ErrDatabase)
}
func (failingStore) GetDevice(context.Context, uuid.UUID) (model.Device, error) {
	return model.Device{}, fmt.Errorf("%w: synthetic outage", httperr.ErrDatabase)
}
func (failingStore) DeleteDevice(context.Context, uuid.UUID) error {
	return fmt.Errorf("%w: synthetic outage", httperr.ErrDatabase)
}
func (failingStore) CreateChallenge(context.Context, uuid.UUID, string, string) (model.Challenge, error) {
	return model.Challenge{}, fmt.Errorf("%w: synthetic outage", httperr.ErrDatabase)
}
func (failingStore) GetChallenge(context.Context, uuid.UUID) (model.Challenge, error) {
	return model.Challenge{}, fmt.Errorf("%w: synthetic outage", httperr.ErrDatabase)
}
func (failingStore) MarkChallengeUsedAndTrustDevice(context.Context, uuid.UUID, uuid.UUID) error {
	return fmt.Errorf("%w: synthetic outage", httperr.ErrDatabase)
}
func (failingStore) CreateAuditEvent(context.Context, *uuid.UUID, string, string, string) error {
	return nil
}
func (failingStore) ListAuditEvents(context.Context, int) ([]model.AuditEvent, error) {
	return nil, fmt.Errorf("%w: synthetic outage", httperr.ErrDatabase)
}
