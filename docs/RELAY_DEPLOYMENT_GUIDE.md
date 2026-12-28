# DomainGate Dedicated Push Relay Deployment Guide (`v2.4.0+`)

Each DomainGate customer or environment deploys its **own isolated, single-tenant `DomainGate.Relay`** on any public Linux or Windows host behind TLS (Nginx, Caddy, Traefik, or Cloudflare). The internal DomainGate Auth Server on your Domain Controller connects **outbound-only over TCP 443 (`WSS`)** — **zero inbound ports** are ever opened into your Active Directory network.

---

## 1. Zero-Knowledge Security Guarantees (`v2.8.0+`)
- **No user data on the Relay:** The Relay stores only the configured `TenantId`, the Auth Server's P-256 `AllowedServerPublicKeyPem`, and an opaque map of `deviceRoutingId -> pushToken`.
- **End-to-End Encrypted Pairing (`encryptedPairEnvelope`, `v2.8.0+`):** Pairing requests (username, one-time pairing code, and device public keys) are ECIES-encrypted directly to the Domain Controller's QR-pinned `server-pairing-ecdh` P-256 public key with `aad = "{tenantId}|PAIR|{clientNonce}"`, and the returned device bearer token is ECIES-encrypted back to the phone's encryption key. The DC signs SHA-256 fingerprints of the stored signing and encryption keys in the pair response, which the app verifies before completing pairing—stopping a compromised Relay from swapping device keys or reading pairing secrets.
- **End-to-End Encrypted Challenges (ECIES):** All challenge details (`user`, `machineName`, `clientIp`, `scenario`) are encrypted by the Auth Server to the phone's hardware P-256 ECDH key. The Relay sees only opaque ciphertext.
- **Server-Signed Responses (`DGv2|RES`):** Every RPC response is signed by the Auth Server's cluster-shared `server-signing` P-256 key. The app pins this key fingerprint from the pairing QR code and rejects any unsigned, tampered, or replayed response.
- **Biometric-Bound Approvals (`DGv2`):** Every approval or fraud report is signed inside Android StrongBox/Keystore unlocked by live `BiometricPrompt` (`CryptoObject`), or by hardware WebAuthn (`UV=1`) verified directly by the Domain Controller for opt-in PWA authenticators.

---

## 2. Step-by-Step Setup (New Dedicated Relay)

### Step A — Get your Auth Server's Relay Client Public Key
On `v2.8.0+`, `DomainGate.Server` automatically stores all three cluster-shared P-256 identity keys (`relay-client`, `server-signing`, and `server-pairing-ecdh`) in the shared database (`RelayIdentityKeys` table), encrypted with your cluster master key (`HaMasterKeyBase64` / `master.key.dpapi`). Every HA node automatically shares the exact same keys! (Existing installs are upgraded seamlessly on first boot.)

Retrieve `relayClientPublicKeyPem` from the authenticated Admin Console dashboard API (`/api/v1/admin/dashboard` → `relay.relayClientPublicKeyPem`).

### Step B — Deploy `DomainGate.Relay` on your public host (Docker or Native)

#### Option 1: Docker (Recommended, 1 minute)
Create `relay-config.json`:
```json
{
  "Relay": {
    "TenantId": "acme-prod",
    "AllowedServerPublicKeyPems": [
      "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
    ],
    "KnownProxies": [ "127.0.0.1", "::1" ],
    "KnownNetworks": [ "172.16.0.0/12" ],
    "FcmServiceAccountJsonPath": "/app/secrets/firebase-admin.json",
    "TokenStorePath": "/app/data/push-tokens.json",
    "EnablePwa": false,
    "AllowedPwaCorsOrigins": [],
    "MaxPayloadBytes": 65536,
    "RpcTimeoutSeconds": 10,
    "RpcRateLimitPerIpPerMinute": 120
  }
}
```
Build and run behind a TLS-terminating reverse proxy (Caddy/Nginx serving `https://relay.yourdomain.com`):
```bash
docker build -t domaingate-relay -f src/DomainGate.Relay/Dockerfile .
docker run -d --name domaingate-relay --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -v /opt/domaingate-relay/data:/app/data \
  -v /opt/domaingate-relay/relay-config.json:/app/appsettings.Production.json:ro \
  -v /opt/domaingate-relay/firebase-admin.json:/app/secrets/firebase-admin.json:ro \
  domaingate-relay
```
*(If you do not have a Firebase Service Account JSON yet, leave `FcmServiceAccountJsonPath` blank — the Relay runs with `NoOpPushSender` and the Android app still receives requests via foreground polling / pull-to-refresh.)*

Verify Relay health:
```bash
curl https://relay.yourdomain.com/health
# Expected (minimal public liveness): {"status":"healthy"}
# Loopback-only operator diagnostics on the relay host itself:
curl http://127.0.0.1:8080/internal/status
```

### Step C — Point `DomainGate.Server` (on your DC) Outbound to the Relay
In `<InstallDir>\appsettings.Production.json` (must use `https://` — plaintext `http://` is strictly refused unless `AllowInsecureHttpForDevelopment` is explicitly set for local tests):
```json
"DomainGate": {
  "Security": {
    "AllowPrivilegedWebAppAuthenticators": false
  },
  "Relay": {
    "Url": "https://relay.yourdomain.com",
    "TenantId": "acme-prod",
    "PwaOrigin": "",
    "ProxyUrl": ""
  }
}
```
Restart `DomainGateAuthServer`.
- Setting `DomainGate:Relay:Url` automatically enables **Relay-Only mode** (disabling direct `/api/v1/mobile/*` HTTP routes) and opens one persistent outbound `WSS:443` connection.
- For HA clusters (2+ Auth Server nodes sharing SQL Server/PostgreSQL and `HaMasterKeyBase64`), both `relay-client` and `server-signing` keys are automatically loaded from the shared `RelayIdentityKeys` table — no manual key copying between nodes is required.
- Check loopback `http://127.0.0.1:<port>/internal/status` on the Relay (`"connectedServers": 1+`) and the **Push relay** indicator in the Admin Console **Overview**.

---

## 3. Building the Native Android Authenticator App (`mobile/android`)

The Android workspace is split into two Gradle modules:
- `:crypto-core` — pure Kotlin/JCA cryptography (`RelayCrypto`) & wire models (`Models.kt`), cross-verified against `.NET 9` via `docs/relay-test-vectors.json` (uses Maven Central only).
- `:app` — Jetpack Compose UI, Android Keystore StrongBox/TEE `BiometricPrompt`, CameraX + ZXing offline QR scanner, and OkHttp Relay client.

### Verify Cross-Platform `.NET <-> Kotlin` Crypto Parity
```powershell
cd mobile\android
gradle :crypto-core:test -PcryptoCoreOnly --no-daemon
```

### Standard Debug Build (Android Studio / GitHub Actions CI / Gradle 8.9 + JDK 17)
```powershell
cd mobile\android
gradle :crypto-core:test :app:assembleDebug --no-daemon
# Output APK: mobile\android\app\build\outputs\apk\debug\app-debug.apk
```
*(GitHub Actions workflow `.github/workflows/android-build.yml` also runs `:crypto-core:test` and builds a downloadable debug APK artifact on every push to `mobile/android/**`.)*

### White-Label / Per-Customer Isolated Build with Firebase FCM (Model A)
1. Copy your customer Firebase project's `google-services.json` to `mobile/android/app/google-services.json` (see `mobile/android/app/google-services.json.template`; automatically activates `com.google.gms.google-services` and `DomainGateMessagingService`).
2. Pass a unique `-PappId` matching `package_name` in `google-services.json`:
```powershell
cd mobile\android
gradle :app:assembleRelease -PappId=com.customername.authenticator --no-daemon
```

### Pairing & Everyday Sign-In Flow
1. In Admin Console → **Users & Factors** → open a user → click **Issue push pairing code** → a scannable **QR code** (`domaingate://pair?d=...`) appears with the server's `SHA256:...` key fingerprint. (An **iPhone / Android PWA Link** is emitted only if the user is permitted to use web-app authenticators under policy.)
2. **Option A — Native Android Authenticator App (`mobile/android`) (Recommended for All Users):**
   - Open **DomainGate Authenticator** on Android (`v2.9.0+`) → tap **+** → scan the QR code → verify the fingerprint → tap **Pair this device**.
   - **End-to-end untrusted Relay from pairing onwards (`v2.8.0+`):** Because pairing requests are ECIES-encrypted to the QR-pinned `server-pairing-ecdh` key (`aad = "{tenantId}|PAIR|{clientNonce}"`), plaintext downgrades are refused for all `v2.8.0+` codes, the DC returns signed SHA-256 fingerprints of the stored device keys plus an ECIES-encrypted bearer token, and the signed APK runs hardware StrongBox/TEE keys locally, the native Android app keeps the Relay genuinely untrusted from pairing onwards. *(Note: Prior to `v2.8.0`, native pairing transmitted device public keys and pairing codes over Relay-terminated TLS, so pairing depended on Relay honesty; if upgrading from `< v2.8.0` after any suspected Relay compromise, revoke and re-pair older devices.)*
3. **Option B — Universal iPhone (iOS 16.4+) & Android PWA (Opt-In; Dual-Gated for Privileged Accounts):**
   - **Security & Trust Model (`v2.9.0+`):**
     - `Relay:EnablePwa` is **`false` by default**. We **strongly recommend** hosting the static PWA (`src/DomainGate.Relay/wwwroot/app/`) on a separate **company-controlled static site** (`DomainGate:Relay:PwaOrigin` on the DC + `Relay:AllowedPwaCorsOrigins` on the Relay, keeping `Relay:EnablePwa = false`) rather than serving it from the public Relay. If you set `Relay:EnablePwa = true`, the Relay delivers the web-app code and becomes **security-critical** (harden the host, use read-only rootfs/containers, and restrict SSH/TLS).
     - **DC-Verified Hardware WebAuthn (Registration & Approvals):** During pairing, the PWA transmits the raw `attestationObject` and `clientDataJSON` from `navigator.credentials.create()`; the Domain Controller verifies `type == "webauthn.create"`, exact `origin`, `rpIdHash`, `UP+UV+AT` flags, and that `challenge` is bound to the pairing code, then extracts the COSE public key directly from `authData` (blocking malformed registrations and simple key swaps). On every **Approve**, **Deny**, and **Fraud** decision, the DC verifies a live `navigator.credentials.get` hardware biometric assertion (`UV=1`, `origin`, `rpIdHash`, `challenge = SHA-256(DGv2 canonical)`, monotonic `signCount`) with zero fallback—so a compromised Relay cannot silently approve sign-ins in the background.
     - **Policy & Privileged Account Opt-In Requirements (`v2.9.0+`):**
       - Standard users require an enabled policy rule with **Allow web-app authenticators** (`AllowWebAppAuthenticators = true`, off by default).
       - **Privileged / Tier-0 AD accounts** (`adminCount >= 1`, Domain/Enterprise/Schema Admins, `ExtraPrivilegedGroups`, and mapped Admin Console groups) are blocked by default and can use web-app authenticators **only when ALL FOUR safeguards are satisfied**:
         1. **Server config file switch:** `DomainGate:Security:AllowPrivilegedWebAppAuthenticators: true` in `appsettings.Production.json` on the Domain Controller (cannot be turned on from the Admin Console alone).
         2. **Per-rule SuperAdmin flag:** `AllowPrivilegedWebAppAuthenticators = true` (alongside `AllowWebAppAuthenticators = true`) on the matched policy rule, audited with `SecurityAlert_PrivilegedWebAppPolicyChanged`.
         3. **Separately hosted web app:** `DomainGate:Relay:PwaOrigin` MUST be configured on a distinct hostname from `DomainGate:Relay:Url` (if the PWA is served from the Relay itself, privileged accounts stay blocked and the DC logs a startup warning).
         4. **Second-admin out-of-band fingerprint approval:** Every privileged web-app pairing creates an **inactive `Pending`** device (`SecurityAlert_PrivilegedWebAppPendingApproval`); the PWA shows **"Waiting for administrator approval"** with its `SHA256:...` signing-key fingerprint. A **different** SuperAdmin (self-approval is strictly blocked with `403` using domain + SAM and AD `objectSid` matching) must verify the fingerprint out-of-band with the user and approve it via **Overview / User Drawer → Approve** (`POST /api/v1/admin/push-devices/{id}/approve`). If a user pairs a web-app device while non-privileged (or prior to `v2.9.0`) and later becomes privileged, push initiation drops the unapproved device and the next phone fetch/decision moves it to inactive `Pending` (`SecurityAlert_PrivilegedWebAppRequiresApproval`, HTTP `403`) until a second SuperAdmin approves its fingerprint. *(Transient AD hiccups return `AccountPrivilegeStatus.Unknown` via a single unified AD lookup and temporarily refuse only that request with HTTP `503` `"Directory unavailable, try again."` without demoting normal users' devices.)* *Operational requirement: dual control assumes each SuperAdmin is a distinct individual; SuperAdmin and local break-glass console accounts must never be shared across people or used by the same person to approve their own device.*
       - Every approved sign-in by a privileged web-app device always enforces 2-digit number matching, rechecks policy on every decision (turning off the config switch or rule flag immediately fails subsequent decisions with `403`), and emits a dedicated **`SecurityAlert_PrivilegedWebAppApproval`** SIEM event.
     - **Remaining Web-App Design Limits:**
       - **Pairing-time trust:** For standard (non-privileged) users, web-app security depends on the web-app host being honest at pairing time (`attestation: "none"` on iOS/Android). For privileged accounts, the second-admin out-of-band fingerprint check detects a compromised web host attempting to substitute its own key at pairing time.
       - **In-flight request swapping:** While a user is actively approving their own sign-in, compromised web-app code could prompt Face ID / Touch ID / fingerprint over an attacker's simultaneous pending challenge instead, because OS biometric sheets display only the site name (`rpId`), not which workstation sign-in is being approved. For privileged accounts, **`SecurityAlert_PrivilegedWebAppApproval`** provides real-time SIEM detection, and a native mobile app (Android APK today; native iOS long-term) eliminates this risk completely.
       - **Synced passkeys are safe:** Even if iCloud Keychain or Google Password Manager syncs the user's WebAuthn passkey to their other devices, building a valid approval still requires the challenge's secret `challengeNonce`, which is sent only inside the ECIES-encrypted payload decryptable solely by the paired device's local non-extractable IndexedDB ECDH key.
     - **Incident Response Plan:** If the Relay (when `EnablePwa = true`) or the company web-app host (`PwaOrigin`) is ever suspected of compromise, immediately trigger **Users & Factors → Revoke all web-app devices** (`POST /api/v1/admin/push-devices/revoke-web-apps`, SuperAdmin-only with typed confirmation and SIEM audit reason), remediate the host, and have users re-pair their web-app devices. Native Android devices and TOTP enrollments are unaffected.
     - **Home Screen Install Gate:** Adding DomainGate to the phone's Home Screen is a **usability, storage-persistence, and iOS Web Push requirement** (iOS Safari requires Home Screen installation for `PushManager` alerts), **not** a security boundary—the real security boundary is DC-verified WebAuthn biometrics plus the policy and dual-control approval gates above.
   - **Enrollment:** Open the PWA URL on iPhone Safari or Android Chrome → add to Home Screen → launch from the Home Screen icon → tap **Enable Face ID / Fingerprint** → tap **+** → scan the QR code → complete the WebAuthn biometric prompt to register the hardware signing key → tap **Enable** for W3C Web Push notifications (RFC 8291/8292 VAPID to Apple `web.push.apple.com` / Google `fcm.googleapis.com`).
4. On Windows/RDP sign-in, click **Send Push Approval** → the phone receives an opaque lock-screen alert (`"Sign-in request"`) → tap the matching 2-digit number from the 3 CSPRNG choices → confirm biometrics → Windows signs straight into the desktop automatically without pressing Enter!
5. A wrong number tap immediately blocks the challenge on try 1/1 (`FailedMatch`), clears it on the phone, logs `SecurityAlert_PushWrongMatchNumber`, and counts toward the 3-in-10-minute anti-fatigue cooldown. Tapping **"This wasn't me"** logs `SecurityAlert_PushFraudReported` and applies an immediate 5-minute cooldown.
