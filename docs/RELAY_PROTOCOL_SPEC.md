# DomainGate Relay & Mobile Push Protocol Specification (`DGv2`)

## 1. Design Principles
- **Outbound-Only from DC:** `DomainGate.Server` connects outward over `WSS:443` (`GET /v1/connect`) to a dedicated, single-tenant `DomainGate.Relay`. Zero inbound ports are opened to the DC or restricted network.
- **Relay-Only Transport:** All mobile pairing, challenge fetching, push wakeups, and signed approvals flow exclusively through the Relay. TOTP and recovery codes remain local offline fallbacks on the DC.
- **Zero-Knowledge Untrusted Relay:**
  - Every server-to-phone response is signed with the DC's P-256 **Server Signing Key** (pinned by fingerprint in the pairing QR code).
  - Every challenge payload (`user`, `machineName`, `clientIp`, `scenario`) is **end-to-end encrypted** to the phone's hardware P-256 **ECDH Encryption Key** using ECIES.
  - Push wakeup payloads sent through FCM/APNs contain **only** `{ type: "dg_wake", challengeId, expiresAtUtc }` (never user, machine, or IP).
  - Approvals are signed with the phone's non-exportable hardware P-256 **Signing Key** (`BiometricPrompt` `CryptoObject` on Android StrongBox/Keystore; Secure Enclave `.biometryCurrentSet` on iOS).

## 2. Cryptographic Profiles (NIST P-256 / SHA-256 / AES-256-GCM)

### 2.1 WebSocket Handshake Auth (`DomainGate.Server` → `DomainGate.Relay`)
- Headers on `GET /v1/connect`:
  - `X-DG-Tenant`: `<tenantId>`
  - `X-DG-Timestamp`: `<unixSeconds>` (±60s drift accepted)
  - `X-DG-Nonce`: 32-char random hex (single-use anti-replay)
  - `X-DG-Signature`: Base64 ASN.1 DER ECDSA-P256-SHA256 over:
    ```text
    DGv2|CONNECT|{tenantId}|{unixSeconds}|{nonce}
    ```

### 2.2 Server-Signed RPC Responses (`DomainGate.Server` → Phone)
- Every `RelayRpcResponse` includes `serverSignatureBase64` (ASN.1 DER ECDSA-P256-SHA256) over:
  ```text
  DGv2|RES|{tenantId}|{requestId}|{statusCode}|{lowercaseSha256Hex(bodyJson)}
  ```
- Mobile clients **MUST** verify this signature against the pinned `serverSignPubKeyB64` before displaying or acting on any response.

### 2.3 End-to-End Encrypted Challenge Details (ECIES-P256-HKDF-AES256GCM)
- Key agreement: `Z = ECDH_P256_RawX(ephemeralPrivateKey, phoneEncryptionPublicKey)` (32 bytes, raw big-endian X coordinate).
- KDF: `AES_KEY = HKDF-SHA256(ikm = Z, salt = empty (32 zero bytes per RFC 5869), info = UTF8("DomainGate-ECIES-v2|") || epkSpkiDer || recipientSpkiDer, length = 32)`.
- AEAD: `AES-256-GCM(key = AES_KEY, nonce = 12 random bytes, plaintext = UTF8(DecryptedChallengeDetails JSON), aad = UTF8(tenantId + "|" + challengeId:N))`.
- Wire envelope: `{ epkSpkiB64, nonceB64, ciphertextB64, tagB64 }`.

### 2.4 Phone Approval Signature (`DGv2`)
- Canonical UTF-8 string signed by the phone's hardware P-256 Signing Key (unlocked by biometrics):
  ```text
  DGv2|{tenantId}|{challengeId:N}|{challengeNonce}|{matchNumber}|{decision}
  ```
  - `decision` ∈ `{ APPROVE, DENY, FRAUD }` (`FRAUD` = user tapped **"This wasn't me"**).
  - For everyday **One-Tap + Biometric** approvals (`requireNumberMatch == false`), `matchNumber` is empty `""`.
  - Both ASN.1 DER and IEEE P1363 signatures are accepted by the server.

### 2.5 Pairing QR Format
```text
domaingate://pair?d=<base64url(JSON)>
```
JSON fields: `{ v: 2, relayUrl, tenantId, domain, username, pairingCode, serverSignPubKeyB64, serverKeyFingerprint }`.
Fingerprint format: `SHA256:XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX` (first 16 bytes of `SHA256(serverSignPubKeySpkiDer)`).

## 3. Relay Endpoints (Single-Tenant per Deployment)
- `GET /health` — Relay status & count of connected HA Auth Server nodes.
- `GET /v1/connect` — Outbound WebSocket from `DomainGate.Server` (supports multiple concurrent HA server nodes).
- `POST /v1/t/{tenantId}/rpc` — Opaque phone RPC (`pair` | `pending` | `respond`), forwarded over a live WebSocket with a 10s timeout.
- `POST /v1/t/{tenantId}/push-token` — Registers/rotates the phone's FCM/APNs token keyed by `deviceRoutingId` + `routingSecret`.
