# Design

## Device Trust Model

The API treats every device as untrusted at registration time. A registered device becomes trusted only after it proves possession of the private key corresponding to the stored public key.

The server stores:

- device metadata
- PEM-encoded Ed25519 public keys
- short-lived challenges
- audit events

The server never stores private keys. Private keys are expected to remain on the device or in a secure local keystore controlled by the device owner.

## Public-Key Challenge Verification

1. A device registers with a PEM-encoded Ed25519 public key.
2. The API validates that the key is a valid PKIX public key and rejects malformed or non-Ed25519 keys.
3. The device requests a challenge.
4. The API generates 32 bytes with `crypto/rand`, encodes them with base64url, stores the challenge, and assigns a short expiration time.
5. The device signs the exact challenge string with its private key.
6. The API verifies the base64-encoded signature using the stored public key.
7. On success, the API marks the challenge as used and marks the device as trusted in one database transaction.

Successful verification consumes the challenge. Reusing the same signed challenge returns a conflict response and does not authorize a new session.

## Audit Logging

Audit events are written for security-sensitive state changes:

- device registration success
- invalid public key registration attempt
- challenge issuance
- verification success
- verification failure
- device deletion

Audit events include event type, outcome, message, optional device ID, and timestamp. The API intentionally keeps audit messages concise so they are useful for operations without leaking private material.

## Failure States

The API uses typed JSON errors with stable error codes.

Expected failure cases include:

- malformed JSON or unknown request fields
- invalid UUID path or body values
- invalid public key material
- missing device
- expired challenge
- invalid challenge signature
- replayed challenge
- database outage

Database failures return a generic `database_error` response. Internal PostgreSQL details are not exposed to clients.

## Data At Rest

PostgreSQL stores public keys, device metadata, challenges, and audit events. This project assumes production deployments enable encrypted storage at the infrastructure layer, such as encrypted cloud disks or managed database encryption.

Private keys are out of scope for server storage and must never be sent to this API.

## Data In Transit

The local Docker setup uses plain HTTP for development. A production deployment should place the API behind TLS termination or configure TLS directly at the ingress layer.

Clients should send requests only over HTTPS in production, especially because signatures and authorization decisions are security-sensitive even though private keys are never transmitted.
