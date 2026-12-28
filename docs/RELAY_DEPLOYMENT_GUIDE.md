# DomainGate Dedicated Push Relay Deployment Guide (`v2.4.0+`)

Each DomainGate customer or environment deploys its **own isolated, single-tenant `DomainGate.Relay`** on any public Linux or Windows host behind TLS (Nginx, Caddy, Traefik, or Cloudflare). The internal DomainGate Auth Server on your Domain Controller connects **outbound-only over TCP 443 (`WSS`)** — **zero inbound ports** are ever opened into your Active Directory network.

---

## 1. Zero-Knowledge Security Guarantees
- **No user data on the Relay:** The Relay stores only the configured `TenantId`, the Auth Server's P-256 `AllowedServerPublicKeyPem`, and an opaque map of `deviceRoutingId -> pushToken`.
- **End-to-End Encrypted Challenges (ECIES):** All challenge details (`user`, `machineName`, `clientIp`, `scenario`) are encrypted by the Auth Server to the phone's hardware P-256 ECDH key. The Relay sees only opaque ciphertext.
- **Server-Signed Responses (`DGv2|RES`):** Every RPC response is signed by the Auth Server's DPAPI-sealed `data\server-signing.key.dpapi`. The Android app pins this key fingerprint from the pairing QR code and rejects any unsigned or tampered response.
- **Biometric-Bound Approvals (`DGv2`):** Every approval or fraud report is signed inside Android StrongBox/Keystore unlocked by live `BiometricPrompt` (`CryptoObject`).

---

## 2. Step-by-Step Setup (New Dedicated Relay)

### Step A — Get your Auth Server's Relay Client Public Key
On `v2.4.1+`, `DomainGate.Server` automatically stores both cluster-shared P-256 identity keys (`relay-client` and `server-signing`) in the shared database (`RelayIdentityKeys` table), encrypted with your cluster master key (`HaMasterKeyBase64` / `master.key.dpapi`). Every HA node automatically shares the exact same keys! (Existing `v2.4.0` installs with local `data\*.key.dpapi` files are migrated seamlessly into the database on first boot.)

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
1. In Admin Console → **Users & Factors** → open a user → click **Issue push pairing code** → a scannable **QR code** (`domaingate://pair?d=...`) appears with the server's `SHA256:...` key fingerprint. (An **iPhone / Android PWA Link** is emitted only if the user's matched policy enables **Allow web-app authenticators** AND the user is not a privileged/Tier-0 AD account.)
2. **Option A — Native Android Authenticator App (`mobile/android`) (Recommended, Mandatory for Admins):**
   - Open **DomainGate Authenticator** on Android → tap **+** → scan the QR code → verify the fingerprint → tap **Pair this device**.
   - Hardware StrongBox/TEE keys and signed APK code keep the Relay completely untrusted even if the Relay host is compromised.
3. **Option B — Universal iPhone (iOS 16.4+) & Android PWA (Opt-In for Non-Privileged Users):**
   - **Security & Trust Model (`v2.7.0+`):**
     - `Relay:EnablePwa` is **`false` by default**. If you set `Relay:EnablePwa = true` on `DomainGate.Relay`, the Relay delivers the web-app JavaScript and therefore becomes **security-critical** (harden the Relay host, use read-only rootfs/containers, and lock down SSH/TLS).
     - **DC-Verified Hardware WebAuthn:** Even if a Relay is compromised after pairing, it can **never** silently approve sign-ins in the background—every **Approve**, **Deny**, and **Fraud** decision requires a live `navigator.credentials.get` hardware biometric assertion (`UV=1`, `origin`, `rpIdHash`, `challenge = SHA-256(DGv2 canonical)`, monotonic `signCount`) verified directly by the Domain Controller.
     - **Decoupled Static Hosting (Maximum Isolation):** To prevent the Relay from ever serving pairing/app JavaScript, keep `Relay:EnablePwa = false`, deploy `src/DomainGate.Relay/wwwroot/app/` to a separate company-controlled static origin (e.g. `https://mfa.corp.example`), configure `Relay:AllowedPwaCorsOrigins: ["https://mfa.corp.example"]` on the Relay, and set `DomainGate:Relay:PwaOrigin: "https://mfa.corp.example"` on the Domain Controller.
     - **Policy Enforcement:** Enable **Allow web-app authenticators** (`AllowWebAppAuthenticators = true`) on a non-privileged policy rule in the Admin Console. Privileged / Tier-0 AD accounts (`adminCount >= 1`, Domain/Enterprise/Schema Admins, `ExtraPrivilegedGroups`, and mapped Admin Console groups) are **always blocked** from pairing or using web-app authenticators even if a wildcard `*` rule opts in.
     - **Home Screen Install Gate:** Adding DomainGate to the phone's Home Screen is a **usability, storage-persistence, and iOS Web Push requirement** (iOS Safari requires Home Screen installation for `PushManager` alerts), **not** a security boundary—the real security boundary is DC-verified WebAuthn biometrics plus the `AllowWebAppAuthenticators` policy.
   - **Enrollment:** Open the PWA URL on iPhone Safari or Android Chrome → add to Home Screen → launch from the Home Screen icon → tap **Enable Face ID / Fingerprint** → tap **+** → scan the QR code → complete the WebAuthn biometric prompt to create the hardware signing key → tap **Enable** for W3C Web Push notifications (RFC 8291/8292 VAPID to Apple `web.push.apple.com` / Google `fcm.googleapis.com`).
4. On Windows/RDP sign-in, click **Send Push Approval** → the phone receives an opaque lock-screen alert (`"Sign-in request"`) → tap the matching 2-digit number from the 3 CSPRNG choices → confirm biometrics → Windows signs straight into the desktop automatically without pressing Enter!
5. A wrong number tap immediately blocks the challenge on try 1/1 (`FailedMatch`), clears it on the phone, logs `SecurityAlert_PushWrongMatchNumber`, and counts toward the 3-in-10-minute anti-fatigue cooldown. Tapping **"This wasn't me"** logs `SecurityAlert_PushFraudReported` and applies an immediate 5-minute cooldown.
