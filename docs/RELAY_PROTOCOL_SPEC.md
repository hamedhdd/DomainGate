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
- Every `RelayRpcRequest` from a mobile client **MUST** include a fresh random 16-byte hex `clientNonce`.
- Every `RelayRpcResponse` echoes `clientNonce` and includes `serverSignatureBase64` (ASN.1 DER ECDSA-P256-SHA256) over:
  ```text
  DGv2|RES|{tenantId}|{clientNonce}|{action}|{deviceId}|{statusCode}|{lowercaseSha256Hex(bodyJson)}
  ```
  where `action` is lowercase (`pair`, `pending`, or `respond`) and `deviceId` is lowercase (`""` for `pair`).
- Mobile clients **MUST** check `response.clientNonce == sentClientNonce` and verify `serverSignatureBase64` against the pinned `serverSignPubKeyB64` before displaying or acting on any response. This prevents a compromised Relay from forging, modifying, or replaying older signed responses.

### 2.3 End-to-End Encrypted Challenge Details (ECIES-P256-HKDF-AES256GCM)
- Plaintext challenge details are **strictly forbidden** in Relay mode. Pairing through the Relay requires a valid NIST P-256 `encryptionPublicKeySpkiB64`, and mobile clients must reject any challenge missing `encryptedDetails`.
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
  - 2-digit number matching (`requireNumberMatch == true`) is **enabled by default** and always enforced for `RemoteDesktop`, remote source IPs, self-service factor changes, and error/miss fallbacks. When explicitly opted out for local `WorkstationUnlock` (`requireNumberMatch == false`), `matchNumber` is empty `""`.
  - Both ASN.1 DER and IEEE P1363 signatures are accepted by the server.

### 2.5 Pairing QR Format
```text
domaingate://pair?d=<base64url(JSON)>
```
JSON fields: `{ v: 2, relayUrl, tenantId, domain, username, pairingCode, serverSignPubKeyB64, serverKeyFingerprint }`.
Fingerprint format: `SHA256:XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX` (first 16 bytes of `SHA256(serverSignPubKeySpkiDer)`).

## 3. Relay Endpoints (Single-Tenant per Deployment)
- `GET /health` — Minimal unauthenticated liveness check (`{"status":"healthy"}`; omits tenant ID and device counts).
- `GET /internal/status` — Disabled by default (`InternalStatusPort = 0`); when enabled, served strictly on a separate loopback-only `127.0.0.1:<InternalStatusPort>` listener and refuses any forwarding headers (`X-Forwarded-For`, `X-Original-For`, `X-Real-IP`, `Forwarded`, `X-Forwarded-Host`).
- `GET /v1/connect` — Outbound WebSocket from `DomainGate.Server` (supports multiple concurrent HA server nodes and multiple allowed public keys via `Relay:AllowedServerPublicKeyPems`).
- `GET /v1/t/{tenantId}/wake-stream` — Lightweight zero-knowledge WebSocket stream for paired mobile devices (`X-DG-Routing-Id` + DC-signed `X-DG-Routing-Secret`), delivering opaque `dg_wake` messages instantaneously even without Firebase FCM.
- `POST /v1/t/{tenantId}/rpc` — Opaque phone RPC (`pair` | `pending` | `respond`), forwarded over a live WebSocket with a 10s timeout.
- `POST /v1/t/{tenantId}/push-token` — Registers/rotates the phone's FCM/APNs token keyed by `deviceRoutingId` + `routingSecret`.

## 4. Key Storage & Rotation Plan
- **HA Key Sharing:** Both `relay-client` and `server-signing` P-256 private keys are stored in the shared DomainGate database (`RelayIdentityKeys` table) encrypted with the cluster's AES-256-GCM master key (`HaMasterKeyBase64` / `master.key.dpapi`), ensuring every HA Auth Server node presents the identical Relay auth key and Server Signing Key.
- **Relay Auth Key Rotation (Supported Now):** Add the new `relay-client` public key to `Relay:AllowedServerPublicKeyPems` on `DomainGate.Relay`, rotate the key on the Auth Server cluster, then remove the old key.
- **Server Signing Key Hand-Over (Planned):** Future key rotation without re-pairing phones will deliver a signed hand-over envelope (`DGv2|KEYROT|{tenantId}|{oldKeyFp}|{newKeySpkiB64}|{notAfterUtc}`) signed by the old pinned `server-signing` key alongside a proof-of-possession signature from the new key. Mobile clients verify both signatures before updating their pinned key.
