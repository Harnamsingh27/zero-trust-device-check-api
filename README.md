# Zero Trust Device Check API

Production-style Go REST API for a zero-trust device authorization flow. The service registers devices, stores only public keys, issues short-lived signed challenges, verifies device signatures, marks trusted devices as authorized, and records audit events.

This project matches the portfolio bullet:

> Created a Go REST API with 6 endpoints for device registration, public-key storage, signed challenges, authorization, and audit logs.

## Stack

- Go 1.22
- PostgreSQL 16
- Docker and Docker Compose
- `net/http` router from the Go standard library
- `pgx` PostgreSQL driver
- Structured JSON logging with `log/slog`

## Zero-Trust Flow

```text
Device owner
  |
  | POST /devices/register
  | name, owner, public_key_pem
  v
API stores public key only
  |
  | POST /auth/challenge
  v
API creates secure random challenge with short TTL
  |
  | device signs challenge using private key outside the API
  v
POST /auth/verify
  |
  | API verifies signature with stored public key
  v
Trusted device authorized
  |
  v
Audit event written
```

The API never accepts, stores, logs, or ships private keys. Tests generate temporary Ed25519 key pairs at runtime only.

## Endpoints

Exactly 6 REST endpoints are implemented:

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/devices/register` | Register a device and store its public key |
| `GET` | `/devices/{id}` | Fetch device metadata |
| `POST` | `/auth/challenge` | Issue a short-lived challenge |
| `POST` | `/auth/verify` | Verify signed challenge and authorize device |
| `GET` | `/audit/events` | List recent audit events |
| `DELETE` | `/devices/{id}` | Soft-delete a device |

## Local Setup

Install Go 1.22 and Docker Desktop, then run:

```bash
docker compose up --build
```

The API listens on `http://localhost:8080`.

## API Examples

Create an Ed25519 public key file for local manual testing. Keep the private key outside the project and do not commit it.

Register a device:

```bash
curl -sS -X POST http://localhost:8080/devices/register \
  -H "Content-Type: application/json" \
  -d "$(jq -n --arg key "$(cat public-key.pem)" '{
    name: "macbook-pro",
    owner: "harnam@example.com",
    public_key_pem: $key
  }')"
```

Get a device:

```bash
curl -sS http://localhost:8080/devices/00000000-0000-0000-0000-000000000000
```

Create a challenge:

```bash
curl -sS -X POST http://localhost:8080/auth/challenge \
  -H "Content-Type: application/json" \
  -d '{"device_id":"00000000-0000-0000-0000-000000000000"}'
```

Verify a signed challenge:

```bash
curl -sS -X POST http://localhost:8080/auth/verify \
  -H "Content-Type: application/json" \
  -d '{
    "challenge_id": "00000000-0000-0000-0000-000000000000",
    "signature": "base64-encoded-ed25519-signature"
  }'
```

List audit events:

```bash
curl -sS "http://localhost:8080/audit/events?limit=20"
```

Delete a device:

```bash
curl -i -X DELETE http://localhost:8080/devices/00000000-0000-0000-0000-000000000000
```

## Docker Commands

```bash
docker compose up --build
```

Stop services:

```bash
docker compose down
```

## Test Commands

Run these checks before committing:

```bash
go test ./...
gofmt -w .
go vet ./...
```

Integration tests use `TEST_DATABASE_URL` when set. If it is not set, they default to the PostgreSQL service from `docker-compose.yml`:

```text
postgres://devicecheck:devicecheck@localhost:5432/devicecheck?sslmode=disable
```

## GitHub Push Commands

Use these exact commands to push the project to GitHub:

```bash
git init
git add .
git commit -m "Initial commit: build Zero Trust Device Check API"
git branch -M main
git remote add origin https://github.com/Harnamsingh27/zero-trust-device-check-api.git
git push -u origin main
```

## CI

GitHub Actions runs:

- `gofmt`
- `go vet ./...`
- `go test ./...`

The CI workflow starts a PostgreSQL service so integration tests can exercise real database behavior.
