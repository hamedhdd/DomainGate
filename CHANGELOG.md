# Changelog

All notable changes to **DomainGate** are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Semantic Versioning.

## [Unreleased]

### Added
- Added OSI-approved MIT [LICENSE](LICENSE) file and License section in `README.md`.

## [2.9.2] - 2026-12-28

### Fixed & Hardened (3-State AD Privilege Check & Single-Lookup Web-App Evaluation)
- **Prevent Transient AD Hiccups from Demoting Normal Users' Web-App Devices (`Contracts.cs`, `Abstractions.cs`, `PolicyEngine.cs`, `MfaOrchestrator.cs`, `RelayRpcDispatcher.cs`):**
  - Added three-state `AccountPrivilegeStatus` (`NotPrivileged`, `Privileged`, `Unknown`) and unified `WebAppAuthenticatorEvaluation` (`EvaluateWebAppAuthenticatorAsync`) performing **one single Active Directory lookup** for both policy eligibility and privilege classification—eliminating the TOCTOU window between the two checks and halving AD LDAP round trips on `pair`, `pending`, `respond`, and `InitiatePushAsync`.
  - On `Unknown` (AD outage, unreachable DC, or unreadable `tokenGroups` without explicit privileged indicators), `RelayRpcDispatcher` and `MfaOrchestrator` fail closed for **only that request** (HTTP `503 Service Unavailable`, `"Directory unavailable, try again."`) without modifying `PushDevice.IsActive` or `ApprovalStatus`. Only a definite `Privileged` classification demotes an unapproved web-app device to `Pending`.
- **Tests & Documentation (`RelayEndToEndTests.cs`, `docs/RELAY_DEPLOYMENT_GUIDE.md`, `README.md`, `PROJECT_MAP.md`):**
  - Added `WebAppAuthenticator_TransientAdOutage_Returns503WithoutDemotingNormalUserDevice_AndRecoversImmediately` verifying single AD lookup, `503` without demotion on both AD exceptions and incomplete `tokenGroups`, and immediate HTTP `200` recovery once AD returns.

## [2.9.1] - 2026-12-28

### Security & Fixed (Post-Pairing Privilege Elevation Enforcement & AD SID Self-Approval Check)
- **Close Post-Pairing Privilege Elevation Bypass (`Entities.cs`, `MfaOrchestrator.cs`, `RelayRpcDispatcher.cs`, `app.js`, `sw.js`):**
  - Added `PushDevice.HasSecondAdminApproval` (`ApprovedByAdmin` non-empty and `ApprovalStatus == "Approved"`).
  - Updated `MfaOrchestrator.InitiatePushAsync` to check `IsPrivilegedAccountAsync` once per request and drop any active web-app device lacking second-admin approval (catching both users promoted after pairing and pre-`v2.9.0` web-app devices).
  - Updated `RelayRpcDispatcher` (`pending` & `respond`) and `MfaOrchestrator.RespondToPushAsync` so an unapproved web-app device whose owner became privileged is automatically deactivated (`IsActive = false`, `ApprovalStatus = "Pending"`, `SigningKeyFingerprint` populated), audited with `SecurityAlert_PrivilegedWebAppRequiresApproval`, and refused with HTTP `403` (`"This device needs administrator approval."`).
  - Updated the PWA (`app.js`, `sw.js` -> `domaingate-pwa-v2.9.1`) to immediately transition the account card to **"Waiting for administrator approval"** showing its `SHA256:...` fingerprint when HTTP `403` requires administrator approval.
- **Domain-Qualified & AD `objectSid` Self-Approval Matching (`Contracts.cs`, `LdapActiveDirectoryService.cs`, `AdminRoutes.cs`):**
  - Added `ObjectSid` to `AdUserInfo` (populated from LDAP `objectSid` binary SID in `LdapActiveDirectoryService` and deterministic synthetic SID in `LocalDirectoryService`).
  - Replaced SAM-only `ExtractSamFromAdminUsername` with `IsSelfApprovalAsync` comparing canonicalized `Domain\SamAccountName` (so `OTHERDOM\jsmith` is not falsely blocked from approving `CORP\jsmith`) AND comparing AD `objectSid` / resolved canonical identity for AD-backed console accounts (blocking UPN/alias self-approval under different usernames).
- **Documentation & Tests (`docs/RELAY_DEPLOYMENT_GUIDE.md`, `README.md`, `PROJECT_MAP.md`, `RelayEndToEndTests.cs`, `EndToEndAuthApiTests.cs`):**
  - Documented post-pairing promotion downgrade to `Pending` and the operational rule that dual control assumes distinct individuals (never share SuperAdmin or break-glass accounts).
  - Added automated tests covering post-pairing privilege elevation (`403` -> `Pending` -> second-admin approval -> `200` + `SecurityAlert_PrivilegedWebAppApproval`) and domain + AD `objectSid` self-approval enforcement.

## [2.9.0] - 2026-12-28

### Security & Added (Dual-Gated Privileged Web-App Authenticators & Second-Admin Approval)
- **Two-Switch Opt-In + Separate Host Enforcement (`Contracts.cs`, `Entities.cs`, `DatabaseSchemaUpgrader.cs`, `PolicyEngine.cs`, `InfrastructureServiceCollectionExtensions.cs`, `Program.cs`):**
  - Added server-file-only config switch `DomainGate:Security:AllowPrivilegedWebAppAuthenticators` (default `false`) so compromising the Admin Console alone cannot enable web-app authenticators for privileged accounts.
  - Added SuperAdmin-only per-rule flag `DomainPolicyRule.AllowPrivilegedWebAppAuthenticators` (default `false`, auto-migrated across SQLite, SQL Server, and PostgreSQL) emitting `SecurityAlert_PrivilegedWebAppPolicyChanged` whenever changed.
  - Enforced separate static hosting at startup (`DomainGate:Relay:PwaOrigin` must be set on a different host from `DomainGate:Relay:Url`, logging a startup warning if the config switch is enabled without a separate host). Privileged accounts remain blocked unless **all three** conditions hold.
  - Added `IPolicyEngine.IsPrivilegedAccountAsync` and hardened `ShouldRequirePushNumberMatchingAsync` so privileged AD accounts never match the one-tap opt-out.
- **Second-Admin Out-of-Band Fingerprint Approval (`Entities.cs`, `EnrollmentAndMachineServices.cs`, `RelayRpcDispatcher.cs`, `AdminRoutes.cs`, `index.html`, `admin.js`, `app.js`):**
  - Added `ApprovalStatus` (`"Approved" | "Pending" | "Rejected"`, upgrader default `'Approved'`), `ApprovedByAdmin`, `ApprovedAtUtc`, and `SigningKeyFingerprint` on `PushDevices`.
  - Pairing a privileged account via PWA now creates an **inactive `Pending`** device and writes `SecurityAlert_PrivilegedWebAppPendingApproval`; the PWA displays **"Waiting for administrator approval"** alongside its `SHA256:...` signing-key fingerprint and automatically transitions to active once approved.
  - Added SuperAdmin-only `POST /api/v1/admin/push-devices/{id}/approve` and `/reject` endpoints plus Overview and User Drawer approval controls showing the full signing-key fingerprint. Self-approval by the device owner is strictly refused (`403` + `SecurityAlert_SelfApprovalBlocked`).
- **SIEM Alerting & Immediate `403` Enforcement (`MfaOrchestrator.cs`, `RelayRpcDispatcher.cs`):**
  - Every privileged web-app sign-in approval now emits `SecurityAlert_PrivilegedWebAppApproval` for real-time SIEM alerting.
  - Re-checks policy on every `respond` call and immediately returns `403 Forbidden` if the server config switch or per-rule flag is turned off.
- **Documentation & Tests (`docs/RELAY_DEPLOYMENT_GUIDE.md`, `README.md`, `PROJECT_MAP.md`, `RelayEndToEndTests.cs`, `EndToEndAuthApiTests.cs`):**
  - Updated deployment documentation for privileged web-app dual-control opt-in and added comprehensive tests covering both switches, separate-host enforcement, pending inactive pairing, self-approval blocking, approved SIEM telemetry, and immediate `403` revocation when the config switch is disabled.

## [2.8.0] - 2026-12-28

### Security (End-to-End Encrypted Pairing, Registered Key Confirmation & Encrypted Bearer Token)
- **Closed Relay Key-Swap MITM During Pairing (`RelayKeyStore.cs`, `RelayModels.cs`, `RelayCrypto.cs`, `RelayRpcDispatcher.cs`, `AdminRoutes.cs`, `EnrollmentAndMachineServices.cs`):**
  - Added a third cluster-shared NIST P-256 ECDH identity key (`server-pairing-ecdh`) persisted in `RelayIdentityKeys` encrypted with the cluster HA master key, and embedded its public key (`serverEncryptionPublicKeySpkiB64`) in every pairing QR code (`PairingQrPayload`) and `pwaPairingUrl`.
  - Mobile apps (native Android `v2.8.0` and PWA `v2.8.0`) now ECIES-encrypt the entire pairing request (`username`, `pairingCode`, device public keys, and WebAuthn registration data) to `server-pairing-ecdh` with `aad = "{tenantId}|PAIR|{clientNonce}"` and transmit only `{ encryptedPairEnvelope }` through the Relay.
  - Added `Users.PushPairingCodeRequiresEncryption` (idempotently migrated across SQLite, SQL Server, and PostgreSQL): every `v2.8.0+` pairing code strictly refuses plaintext downgrade (`SecurityAlert_PlaintextPairingRejected`), while in-flight pre-upgrade QR codes remain usable during rollout with a `SecurityAlert_LegacyPlaintextPairingUsed` SIEM alert. Tampered envelopes or swapped `clientNonce` values fail ECIES decryption (`SecurityAlert_TamperedPairingRequest`).
  - `RelayPairResponse` (signed by `server-signing`) now includes `registeredSigningKeyFingerprint` and `registeredEncryptionKeyFingerprint` (SHA-256 fingerprints of the exact keys persisted by the DC) plus an ECIES-encrypted `encryptedDeviceBearerToken` (`aad = "{tenantId}|PAIRRES|{deviceId:N}|{clientNonce}"`, leaving plaintext `deviceBearerToken` empty). Both Android and PWA refuse pairing if either returned fingerprint does not match the device's own keys.
  - Native Android pairing now keeps the Relay genuinely untrusted from pairing onwards.
- **Android & PWA Client Upgrades (`RelayCrypto.kt`, `RelayApiClient.kt`, `HardwareKeyManager.kt`, `Models.kt`, `crypto.js`, `app.js`, `sw.js`):**
  - Implemented `eciesEncrypt` (P-256 ECDH + HKDF-SHA256 + AES-256-GCM) and `verifyRegisteredPairKeyFingerprints` in both Kotlin (`:crypto-core`, bumped Android app to `2.8.0` / `versionCode 280`) and WebCrypto (`crypto.js`), verified end-to-end across `.NET`, Kotlin, and Chromium Playwright tests.
- **ASCII-Only Pairing Code Normalization (`RelayCrypto.cs`, `EnrollmentAndMachineServices.cs`, `RelayRpcDispatcher.cs`):** Standardized pairing/invite code cleanup to `char.IsAsciiLetterOrDigit` on the server to match the browser's `/[^A-Za-z0-9]/g` rule identically.
- **Documentation (`docs/RELAY_DEPLOYMENT_GUIDE.md`, `README.md`, `PROJECT_MAP.md`):** Updated trust-model documentation to note that prior to `v2.8.0` native pairing depended on the Relay too, and explained how `v2.8.0` E2EE pairing makes the Relay untrusted from pairing onwards for the native Android app while keeping the PWA's documented pairing-time limit clear.

## [2.7.1] - 2026-12-28

### Security & Added (WebAuthn Registration Verification, Mass PWA Revocation & Trust-Limit Docs)
- **DC-Side WebAuthn `create()` Registration Verification (`WebAuthnRegistrationVerifier.cs`, `RelayModels.cs`, `RelayRpcDispatcher.cs`, `app.js`):**
  - PWA pairing now sends the raw `attestationObject` and `clientDataJSON` from `navigator.credentials.create()` with a challenge bound to the normalized pairing code (`SHA-256("DGv2|PAIR|{tenantId}|{normCode}")`).
  - Added pure `.NET 9` RFC 8949 CBOR / COSE public-key parser and W3C §7.1 verifier on the Domain Controller: checks `clientDataJSON.type == "webauthn.create"`, `crossOrigin != true`, exact `origin`, `rpIdHash`, `UP + UV + AT` flags, and pairing-code challenge match, extracts the authoritative EC2/RSA public key, `credentialId`, and initial `signCount` directly from `authData`, and rejects key-swap mismatches or malformed registrations.
- **Incident Response — One-Click `"Revoke all web-app devices"` (`AdminRoutes.cs`, `index.html`, `admin.js`):**
  - Added SuperAdmin-only `POST /api/v1/admin/push-devices/revoke-web-apps` (requires incident reason/ticket, revokes all active `Platform == "pwa"` devices without touching native Android devices or TOTP, and emits `SecurityAlert_AllWebAppDevicesRevoked`).
  - Added **Revoke all web-app devices** action in the Admin Console **Users & Factors** toolbar gated behind SuperAdmin RBAC + typed confirmation (`REVOKE-ALL-PWA`) + mandatory audit reason, and exposed `activeWebAppDevices` in `/api/v1/admin/dashboard`.
- **Documented Remaining Web-App Design Limits (`docs/RELAY_DEPLOYMENT_GUIDE.md`, `README.md`, `PROJECT_MAP.md`):**
  - Explicitly documented pairing-time host trust (`attestation: "none"` on mobile passkeys), recommended company-controlled static PWA hosting (`PwaOrigin`) over Relay hosting, documented the compromise incident plan (revoke and re-pair all web-app devices), documented in-flight request swapping (why privileged accounts stay native/TOTP-only), and explained why synced passkeys remain safe due to ECIES-encrypted per-challenge nonces.

## [2.7.0] - 2026-12-28

### Security (DC-Verified WebAuthn for PWA, Opt-In Policy & Decoupled Hosting)
- **Domain Controller–Side W3C WebAuthn Verification for Every PWA Decision (`WebAuthnAssertionVerifier.cs`, `MfaOrchestrator.cs`, `RelayRpcDispatcher.cs`, `crypto.js`, `app.js`):**
  - Eliminated the critical trust gap where a compromised Relay serving modified PWA JavaScript could silently sign approvals in the background using IndexedDB WebCrypto keys.
  - During PWA pairing, the browser creates a dedicated per-account hardware WebAuthn platform credential (`authenticatorAttachment: "platform"`, `userVerification: "required"`, ES256/RS256) and sends its exported SPKI public key, `webAuthnCredentialId`, and `webAuthnOrigin` to the Domain Controller. No software signing key is stored in IndexedDB.
  - On every **Approve**, **Deny**, or **Fraud** decision from a `pwa` device, the PWA calls `navigator.credentials.get` with `challenge = SHA-256(UTF8(DGv2 canonical payload))` and transmits `authenticatorData`, `clientDataJSON`, and `signature` to the DC.
  - `MfaOrchestrator.RespondToPushAsync` refuses plain ECDSA signatures for `pwa` devices (zero fallback) and verifies all W3C §7.2 invariants directly on the Domain Controller: public key signature over `authenticatorData || SHA-256(clientDataJSON)`, `clientDataJSON.type == "webauthn.get"`, `crossOrigin != true`, exact `origin`, `rpIdHash == SHA-256(expectedRpId)`, `challenge == base64url(SHA-256(canonical))`, both `UP` and `UV` (biometric user verification) flags set, and monotonically increasing `WebAuthnSignCount` (rejecting rollbacks/replays while permitting zero-counter authenticators).
- **Opt-In PWA Hosting & Decoupled Static Origin Support (`RelayOptions.cs`, `DomainGate.Relay/Program.cs`, `RelayClientOptions.cs`):**
  - Changed `Relay:EnablePwa` default from `true` to **`false`** so the Relay remains strictly zero-trust unless an administrator explicitly enables Relay-hosted PWA or serves `wwwroot/app/` from a separate company-controlled static host.
  - Added `Relay:AllowedPwaCorsOrigins` (exact HTTPS origin allowlist with strict `GET/POST/OPTIONS` + `Content-Type` CORS on `/health`, `/v1/t/{tenant}/rpc`, `/v1/t/{tenant}/vapid-public-key`, and `/v1/t/{tenant}/push-token`; never allows `*`) and `DomainGate:Relay:PwaOrigin` on the DC to bind expected WebAuthn `origin`/`rpId` and Admin Console pairing links to a decoupled PWA origin.
- **Device Platform Tracking & `AllowWebAppAuthenticators` Policy (`Entities.cs`, `PrivilegedAccountEvaluator.cs`, `PolicyEngine.cs`, `DatabaseSchemaUpgrader.cs`, `AdminRoutes.cs`, `index.html`, `admin.js`):**
  - Stored `Platform` (`"android-native"` vs `"pwa"`), `WebAuthnCredentialId`, `WebAuthnRpId`, `WebAuthnOrigin`, and `WebAuthnSignCount` (`Int64`/`bigint`) on `PushDevices`, with idempotent SQLite, SQL Server, and PostgreSQL schema upgrades.
  - Added `DomainPolicyRule.AllowWebAppAuthenticators` (default **`false`**) and enforced it on pairing, challenge initiation, pending-challenge fetch, and response verification.
  - **Privileged / Tier-0 AD accounts** (`adminCount >= 1`, Domain/Enterprise/Schema Admins, built-in privileged groups, `ExtraPrivilegedGroups`, and mapped AD Admin Console groups) are **always refused** web-app authenticators—even if a wildcard `*` policy enables them—and Admin Console pairing modals automatically suppress the PWA link for disallowed accounts.
  - Added **Native Android** vs **Web App (WebAuthn)** device platform badges in the Admin Console user drawer and the **Allow web-app authenticators** checkbox + table column in Policy Management.

### Fixed (Relay `fcmEnabled` & Android FCM-Primary Reliability)
- **Explicit `fcmEnabled` Flag on Relay Token Registration (`PushNotificationSender.cs`, `WebPushNotificationSender.cs`, `DomainGate.Relay/Program.cs`):** `POST /v1/t/{tenantId}/push-token` now returns `fcmEnabled` (`true` only when `FcmHttpV1PushSender` is active, `false` when running WebPush-only or `NoOp`).
- **Android Safe FCM-Primary Activation (`Models.kt`, `RelayApiClient.kt`, `DomainGateMessagingService.kt`, `MainActivity.kt`):** Android now marks FCM as primary (and stops the fallback `RelayWakeService`) **only** when every paired account's Relay confirms `fcmEnabled == true`. On Relays without Firebase configured, `RelayWakeService` stays active automatically so push notifications are never silently lost. Bumped Android app version to `2.7.0` (`versionCode = 270`).

### Documentation
- Updated `docs/RELAY_DEPLOYMENT_GUIDE.md`, `README.md`, and `PROJECT_MAP.md` to document `EnablePwa = false` by default, the security-critical trust note when hosting PWA files on the Relay, decoupled static PWA hosting with CORS + `PwaOrigin`, and the distinction between the Home Screen install gate (usability / iOS Web Push requirement) and DC-verified WebAuthn biometrics (real security boundary).

## [2.6.1] - 2026-12-28

### Security & Changed (Mandatory Installed PWA & Biometric Enforcement)
- **Strict Home-Screen Install Gate (`wwwroot/app/index.html`, `app.js`, `styles.css`):**
  - Blocked browser-tab usage of the DomainGate Authenticator PWA completely (`!isStandaloneMode()`). Opening `/app/` in a normal browser tab now immediately presents an install gate: capturing `beforeinstallprompt` at script load for a one-tap **Install DomainGate app** prompt on Android Chrome/Edge, and a 3-step visual **Safari → Share → Add to Home Screen** guide on iPhone/iPad (with one-tap copy if opened from a `#pair=...` link).
- **Mandatory Platform Biometrics (`app.js`, `index.html`, `sw.js`):**
  - Removed the optional biometric toggle and enforced WebAuthn platform biometrics (`Face ID`, `Touch ID`, or device fingerprint with `userVerification: "required"`) as a hard prerequisite inside the installed PWA.
  - Devices without platform biometrics enabled are blocked on `viewBiometricGate` until biometrics are configured; pairing accounts, approving/denying sign-ins, and removing accounts all strictly require live biometric verification.

## [2.6.0] - 2026-12-28

### Added (Universal iOS 16.4+ & Android PWA + Native VAPID Web Push)
- **Relay-Hosted Cross-Platform PWA (`src/DomainGate.Relay/wwwroot/app/`):**
  - Added a self-contained Progressive Web App served directly from `DomainGate.Relay` at `/app/` (automatic Light/Dark Graphite + Steel-Cobalt UI, zero external CDN dependencies, strict no-`unsafe-inline` CSP, offline app-shell Service Worker, safe-area support for iPhone notch/Dynamic Island).
  - Implements full `DGv2` zero-knowledge cryptography in WebCrypto (`crypto.js` + `store.js`): non-extractable `ECDSA P-256` signing keys and `ECDH P-256` ECIES decryption keys stored in `IndexedDB`, pinned server key fingerprint verification, anti-replay `clientNonce` signing, 3-number tap selection, single-try wrong-number clearing, and strict notification challenge matching.
  - Includes offline local Camera QR scanning (`BarcodeDetector` with vendored MIT `jsQR` fallback for iOS Safari), guided iPhone **Share → Add to Home Screen** onboarding, and an optional local WebAuthn biometric confirmation toggle (`Face ID / Touch ID / Fingerprint`).
- **Native .NET 9 W3C Web Push / VAPID (`VapidKeyStore.cs`, `WebPushCrypto.cs`, `WebPushNotificationSender.cs`, `Program.cs`, `RelayOptions.cs`):**
  - Added pure .NET 9 RFC 8291 (`aes128gcm`) encryption and RFC 8292 (`ES256` VAPID JWT) push delivery — zero Firebase or Apple Developer credentials required for background lock-screen notifications on iOS 16.4+ and Android.
  - Added `CompositePushNotificationSender` routing `platform: "webpush"` to `WebPushNotificationSender` (with strict browser push host allowlist + private/loopback/CGNAT IP SSRF `ConnectCallback` protection and HTTP 404/410 automatic subscription eviction) and `platform: "android"` to `FcmHttpV1PushSender`.
  - Exposed `GET /v1/t/{tenantId}/vapid-public-key`, `GET /app/config.json`, and updated `POST /v1/t/{tenantId}/push-token` to validate and store `webpush` subscriptions.
- **Admin Console PWA Pairing Link (`AdminRoutes.cs`, `admin.js`):** `POST /api/v1/admin/users/{id}/push-pairing-code` now returns `pwaPairingUrl` (`https://<relay>/app/#pair=...`, fragment-only so secrets never hit server logs) alongside the QR code.

## [2.5.2] - 2026-12-27

### Security & Fixed (Single-Try Number Match, Random Decoys, Android 15 FGS & Strict Relay Binding)
- **Single-Try Number Matching & Anti-Fatigue Alerting (`MfaOrchestrator.cs`, `ApprovalActivity.kt`, `RelayApiClient.kt`):**
  - Failing a 2-digit number match now immediately transitions the `PushChallenge` to `FailedMatch` on the **first** wrong tap (removing the 3-tries-on-3-choices bypass where a user under push fatigue could tap every choice to accidentally approve an attacker).
  - Wrong-number taps now count toward the shared `"3 denies in 10 minutes"` 5-minute cooldown bucket (`push-deny:{domain}\{user}`) and emit dedicated `SecurityAlert_PushWrongMatchNumber` (and `SecurityAlert_PushFatigueDetected` on repeat) SIEM audit events.
  - `ApprovalActivity` now clears `activeChallengeState` immediately upon any signed rejection and displays `"Wrong number — sign-in blocked. Try again on Windows."` instead of leaving the challenge tappable.
- **Unpredictable Server-Side CSPRNG Decoys (`Entities.cs`, `DatabaseSchemaUpgrader.cs`, `RelayCrypto.cs`, `MfaOrchestrator.cs`, `RelayKeyStore.cs`, `RelayRpcDispatcher.cs`):**
  - Eliminated the public-seed (`challengeId + challengeNonce`) decoy derivation oracle. `MfaOrchestrator.InitiatePushAsync` now generates two cryptographically random distinct decoys (`RandomNumberGenerator.GetInt32`) and persists the sorted choices on `PushChallenges.MatchNumberChoicesCsv` (auto-migrated on SQLite, SQL Server, and PostgreSQL).
  - For legacy in-flight rows predating the column, `RelayKeyStore.DeriveFallbackMatchNumberChoices` uses an HMAC-SHA256 secret derived strictly from the cluster-private server-signing key so neither the Relay nor a modified mobile client can determine which options are decoys.
- **Android 15 Foreground Service Compliance & FCM-Primary Wake (`RelayWakeService.kt`, `BootCompletedReceiver.kt`, `DomainGateMessagingService.kt`, `AndroidManifest.xml`, `MainActivity.kt`, `AccountsAndStatusScreens.kt`, `NotificationHelper.kt`):**
  - Made FCM the primary wake delivery mechanism whenever Firebase is bundled and registered with the Relay, stopping `RelayWakeService` automatically when FCM is active.
  - Migrated the non-FCM fallback wake listener from `dataSync` (subject to Android 15's 6-hour limit and `BOOT_COMPLETED` block) to `foregroundServiceType="specialUse"` with `PROPERTY_SPECIAL_USE_FGS_SUBTYPE`, overrode `onTimeout(startId, fgsType)` to call `stopSelf()` cleanly, surfaced a `"Background listener stopped — open app"` warning banner + quiet reminder notification if paused/restricted after reboot, and automatically reconnected on `MainActivity.onResume()`.
- **Strict Notification Challenge Matching (`ApprovalActivity.kt`):** When opened for a specific notification's `challengeId` that is no longer pending, `ApprovalActivity` now displays `"This sign-in request has expired or was already handled."` instead of falling back to another pending sign-in request.
- **Auto-Logon 60-Second TTL (`DomainGateCredential.h`):** Stamped `PendingAutoLogonData` with `steady_clock::now()` and discarded/scrubbed entries older than 60 seconds inside `ProviderAutoLogonBridge::TakePending` so staged credentials and decision tokens never linger in memory.
- **Strict Relay `Urls` Validation (`RelayListenEndpointParser.cs`, `DomainGate.Relay/Program.cs`):** Refuses to start if an `https://` URL is configured alongside `InternalStatusPort` (preventing silent downgrade to plaintext HTTP), if an unrecognized hostname would be silently dropped, or if a public listen port collides with `InternalStatusPort`.
- **Android App Version Alignment (`mobile/android/app/build.gradle.kts`):** Updated Android `versionName` to `2.5.2` (`versionCode = 252`) to match the unified solution version.

## [2.5.1] - 2026-12-27

### Changed (Windows LogonUI Automatic Sign-In on Push Approval)
- **Zero-Click Sign-In After Push Approval (`DomainGateCredential.h/.cpp`, `DomainGateProvider.h/.cpp`):**
  - Added a thread-safe, zero-circular-ref `ProviderAutoLogonBridge` between `DomainGateProvider` and `DomainGateCredential`. As soon as the mobile device approves a Push request and the server issues the single-use `DecisionToken`, the background poll worker stages a one-shot auto-logon payload and fires `ICredentialProviderEvents::CredentialsChanged`.
  - LogonUI automatically re-enumerates (`*pbAutoLogonWithDefault = TRUE` in `GetCredentialCount` and one-shot `*pbAutoLogon = TRUE` in `SetSelected`) and calls `GetSerialization` straight away—completing Windows/RDP sign-in immediately without requiring the user to press Enter or click Submit.
  - Updated the Windows logon prompt wording to `"Push sent. Tap <NN> on your phone to sign in."` to match the 3-number tap selection UI on Android.

## [2.5.0] - 2026-12-27

### Added & Changed (Android UX, Instant Push Wake-Stream & Security Hardening)
- **3-Number Tap Selection UX (`RelayCrypto.BuildMatchNumberChoices`, `RelayRpcDispatcher.cs`, `ApprovalScreen.kt`):**
  - Instead of manually typing a 2-digit code, ECIES-encrypted challenge details now include 3 deterministically derived, sorted 2-digit options (`matchNumberChoices`) — the real number plus 2 decoys (identical across repeated polls to prevent oracle leaks). Tapping the number displayed on Windows immediately triggers hardware `BiometricPrompt` (`CryptoObject`) and signs `DGv2`.
- **Zero-Firebase Real-Time Push Notifications (`RelayConnectionPool.cs`, `DomainGate.Relay/Program.cs`, `RelayWakeService.kt`, `BootCompletedReceiver.kt`):**
  - Added zero-knowledge `GET /v1/t/{tenantId}/wake-stream` WebSocket endpoint on `DomainGate.Relay` (authenticated by the device's stateless DC-signed `routingSecret`) and lightweight Android background `RelayWakeService` so real high-priority Android push notifications appear instantaneously even when the app is closed, the screen is locked, or Google Firebase is not configured (while continuing to support FCM HTTP v1 in parallel when configured).
- **Android UI & Visual Polish (`Theme.kt`, `AccountsAndStatusScreens.kt`, `PairScreen.kt`, `ApprovalScreen.kt`, `res/mipmap-anydpi-v26/`):**
  - Added adaptive vector app launcher icon (`ic_launcher` / `ic_launcher_round`) and monochrome shield notification icon (`ic_notification_shield`).
  - Replaced the `"Add account"` text button with a clean `FilledTonalIconButton` (`+` icon) and added bottom-bar Material icons.
  - Added full device-following Light & Dark Material 3 theme (`isSystemInDarkTheme()`) across every screen.

### Security & Fixed
- **Lock-Screen Privacy Isolation (`ApprovalActivity.kt`, `MainActivity.kt`, `AndroidManifest.xml`, `NotificationHelper.kt`):**
  - Removed `showWhenLocked` and `turnScreenOn` from `MainActivity` so Accounts, Diagnostics, and Pairing can never be opened over a locked phone.
  - Moved sign-in approvals into an isolated, `excludeFromRecents` `ApprovalActivity` that checks `KeyguardManager.isKeyguardLocked` and displays only `"Sign-in request — unlock to review"` while calling `requestDismissKeyguard()` — fetching and decrypting challenge details strictly after the device is unlocked.
- **Google Play Policy Compliance (`NotificationHelper.kt`):** Changed notification category from `CATEGORY_CALL` to `CATEGORY_MESSAGE` and gated `setFullScreenIntent` behind `NotificationManager.canUseFullScreenIntent()` on Android 14+, falling back cleanly to heads-up notifications.
- **Fail-Fast `RelayKeyStore` (`RelayKeyStore.cs`, `DatabaseInitializer.cs`):** Removed the silent random key fallback in production (`EnsureLoaded()` now throws `InvalidOperationException` unless `InitializeFromDatabaseAsync` ran or `allowEphemeralFallbackForTests: true` was explicitly passed); `DatabaseInitializer` now requires `ISecretProtector` whenever `RelayKeyStore` is registered.
- **Locked RDP Session Policy Classification (`DomainGateCredential.cpp`):** `ScenarioToApiString()` now returns `RemoteDesktop` whenever `GetSystemMetrics(SM_REMOTESESSION) != 0` across both `CPUS_LOGON` and `CPUS_UNLOCK_WORKSTATION` (including locked non-NLA RDP unlocks), ensuring RDP policies and number matching are never skipped.
- **Isolated `/internal/status` Port (`DomainGate.Relay/Program.cs`, `RelayOptions.cs`):** Disabled `/internal/status` by default (`InternalStatusPort = 0`); when enabled, it binds strictly to a separate loopback-only `127.0.0.1:<InternalStatusPort>` listener and rejects `X-Forwarded-For`, `X-Original-For`, `X-Real-IP`, `Forwarded`, and `X-Forwarded-Host` so no same-host reverse proxy can ever expose it.

## [2.4.1] - 2026-12-27

### Security & Fixed (Push Relay, HA Key Sharing, Number Matching & Android FCM)
- **Number Matching Safe-by-Default (`Entities.cs`, `PolicyEngine.cs`, `MfaOrchestrator.cs`, `AdminRoutes.cs`, `DatabaseSchemaUpgrader.cs`, `index.html`, `admin.js`):**
  - Defaulted `DomainPolicyRule.RequirePushNumberMatching` and `UpsertPolicyRuleRequest.RequirePushNumberMatching` to `true` (and schema migration default to `1`).
  - `PolicyEngine.ShouldRequirePushNumberMatchingAsync` now always enforces 2-digit number matching for `RemoteDesktop`, remote/non-local source IPs, unmatched rules, and AD lookup errors; one-tap approval is allowed strictly on local console `WorkstationUnlock` when a matched policy rule explicitly opts out.
- **HA Cluster-Shared Relay Identity Keys (`RelayKeyStore.cs`, `RelayIdentityKey`, `DatabaseInitializer.cs`, `DatabaseSchemaUpgrader.cs`, `RelayOptions.cs`):**
  - Stored both `relay-client` and `server-signing` P-256 private keys in the shared database (`RelayIdentityKeys` table) encrypted via `ISecretProtector` (`HaMasterKeyBase64` / `master.key.dpapi`), migrating legacy `v2.4.0` local DPAPI files seamlessly on first startup and handling concurrent HA startup races cleanly.
  - Added `Relay:AllowedServerPublicKeyPems` on `DomainGate.Relay` to accept multiple server public keys for zero-downtime key rotation.
- **Android FCM Push Wakeups & Vault Safety (`mobile/android/`):**
  - Added `firebase-messaging-ktx`, `DomainGateMessagingService` (registers FCM token after pairing and on `onNewToken`; displays `"Sign-in request"` high-priority lock-screen-safe notification with full-screen intent directly into `ApprovalScreen` on `dg_wake`), conditional `com.google.gms.google-services` plugin when `google-services.json` is provided, and `google-services.json.template`.
  - Hardened `SecureAccountStore` to rethrow `AccountVaultException` on Keystore/decrypt errors (never returning `emptyList()` that could overwrite stored accounts) and verify `renameTo` results.
- **Strict ECIES Enforcement & Anti-Replay `clientNonce` (`RelayModels.cs`, `RelayCrypto.cs`, `RelayRpcDispatcher.cs`, `RelayApiClient.kt`, `docs/RELAY_PROTOCOL_SPEC.md`, `docs/relay-test-vectors.json`):**
  - Removed `PlaintextDetails` from `RelayPendingChallengeItem`; Relay pairing now strictly requires a valid P-256 `encryptionPublicKeySpkiB64`, and both server and mobile app refuse unencrypted challenge details.
  - Required a fresh 16-byte random `clientNonce` on every phone RPC request and bound `DGv2|RES|{tenantId}|{clientNonce}|{action}|{deviceId}|{statusCode}|{sha256(bodyJson)}` in the server's ECDSA signature so a compromised Relay cannot replay older signed responses.
- **Relay & DC Hardening (`RelayConnectorHostedService.cs`, `RelayClientOptions.cs`, `DomainGate.Relay/Program.cs`, `PushNotificationSender.cs`, `MfaOrchestrator.cs`):**
  - Capped concurrent DC Relay RPC dispatches with a `SemaphoreSlim` (`MaxConcurrentRpcs = 32`), returning an immediate signed HTTP 429 when saturated.
  - Replaced unbounded manual IP dictionary on `DomainGate.Relay` with `UseForwardedHeaders` (`KnownProxies`/`KnownNetworks`) + built-in ASP.NET Core `AddRateLimiter` fixed-window policies.
  - Preserved existing longer user lockouts during push fraud / repeated-deny cooldowns (never shortening an existing lockout).
  - Refused plaintext `http://`/`ws://` Relay URLs on `DomainGate.Server` unless `DomainGate:Relay:AllowInsecureHttpForDevelopment=true` is explicitly set.
  - Dispatched push wake-ups non-blocking with a 2-second bounded timeout so a stalled Relay never delays the Windows logon prompt.
  - Minimized public `GET /health` on `DomainGate.Relay` to `{"status":"healthy"}` (moving detailed diagnostics to loopback-only `GET /internal/status`).
  - Automatically evicted dead FCM tokens from `RelayTokenStore` when FCM HTTP v1 returns `404` or `UNREGISTERED`.

## [2.4.0] - 2026-12-27

### Added (Zero-Knowledge Outbound Push Relay & Native Kotlin Android Authenticator)
- **Shared Relay Protocol & ECIES Crypto (`src/DomainGate.Relay.Protocol`, `docs/RELAY_PROTOCOL_SPEC.md`, `docs/relay-test-vectors.json`):**
  - Defined `DGv2` wire contracts (`RelayFrame`, `RelayRpcRequest`, `RelayRpcResponse`, `PushWakeMessage`, `PairingQrPayload`, `EncryptedChallengeEnvelope`, `DecryptedChallengeDetails`) and pure standard-library NIST P-256 cryptography: domain-separated `DGv2|{tenant}|{challengeId}|{nonce}|{match}|{APPROVE|DENY|FRAUD}` approvals, server-signed RPC responses (`DGv2|RES`), and ECIES (`P-256 ECDH + HKDF-SHA256 + AES-256-GCM`) end-to-end challenge encryption.
- **Standalone Dedicated Single-Tenant Relay (`src/DomainGate.Relay`, `Dockerfile`, `docs/RELAY_DEPLOYMENT_GUIDE.md`):**
  - Built an isolated, zero-knowledge ASP.NET Core Relay (`GET /health`, `GET /v1/connect`, `POST /v1/t/{tenant}/rpc`, `POST /v1/t/{tenant}/push-token`) designed to be deployed separately per organization/customer.
  - Supports multiple concurrent HA Auth Server nodes over outbound `WSS:443`, anti-replay WebSocket connect handshakes, stateless DC-signed push-token registration proofs, strict 64 KB payload caps, per-IP rate limits, and a pure `.NET 9` Google **FCM HTTP v1** high-priority data-only wake-up sender (`FcmHttpV1PushSender` + `NoOpPushSender` fallback via `IPushNotificationSender`).
- **Outbound-Only `RelayConnector` & Relay-Only Mode (`src/DomainGate.Server/Relay/`, `RelayKeyStore.cs`, `AdminRoutes.cs`):**
  - Added `RelayKeyStore` storing DPAPI-sealed `data\relay-client.key.dpapi` and `data\server-signing.key.dpapi` inside `<InstallDir>\data\`.
  - Added `RelayConnectorHostedService` (outbound `WSS:443` with optional HTTP `CONNECT` proxy, exponential backoff reconnect, keepalive pings, and `IPushWakeupNotifier`) + in-process `RelayRpcDispatcher` (ECIES-encrypted challenge delivery + server-signed responses).
  - Configuring `DomainGate:Relay:Url` automatically enforces **Relay-Only mode** (disabling direct `/api/v1/mobile/*` routes), surfaces live Relay status on the Admin Console Overview strip, and emits scannable `domaingate://pair?d=...` QR codes with server key fingerprints.
- **One-Tap Biometric Push Approval & Anti-MFA-Fatigue (`MfaOrchestrator.cs`, `DomainGateCredential.cpp`, `DatabaseSchemaUpgrader.cs`, `index.html`, `admin.js`):**
  - Defaulted everyday push approvals to **One-Tap Approve + Biometric** (`DomainPolicyRule.RequirePushNumberMatching = false`, configurable per policy for Tier-0/admin opt-in; self-service factor changes keep number matching).
  - Enforced single active pending push per user, 3-deny fatigue detection (`SecurityAlert_PushFatigueDetected`), and **"This wasn't me"** fraud reporting (`SecurityAlert_PushFraudReported` + 5-minute push cooldown).
  - Added automatic multi-provider DB column migrations for `PushDevices.EncryptionPublicKeySpkiPem`, `PushDevices.RelayRoutingId`, `PushChallenges.RequireNumberMatch`, and `PolicyRules.RequirePushNumberMatching`.
- **Native Kotlin Android Authenticator App (`mobile/android/`):**
  - Built a 4-screen Jetpack Compose Material 3 app (Pair with CameraX+ZXing offline QR scanner + manual URI, `FLAG_SECURE` full-screen Approval prompt with One-Tap `BiometricPrompt.CryptoObject(Signature)` + Deny + "This wasn't me", Multi-Account vault encrypted with AndroidKeyStore AES-256-GCM, and Relay Diagnostics).
  - Uses StrongBox/Keystore non-exportable P-256 signing & ECDH keys, verifies every server response signature against the QR-pinned server key, decrypts ECIES challenge details locally, supports per-customer white-label `-PappId`, and passes cross-platform JUnit parity tests against `.NET`-generated `docs/relay-test-vectors.json`.

## [2.3.11] - 2026-12-26

### Fixed
- **Immediate Fail-Fast on TLS Certificate Errors in Health Check (`SetupSteps.cs`, `Install-DomainGateDC.ps1`):** Because Kestrel only opens port `8443` after database initialization completes, a TLS handshake error (`AuthenticationException` / `WebExceptionStatus.TrustFailure`) means the server is up and the certificate is untrusted or mismatched. Both the C# Setup Wizard and `Install-DomainGateDC.ps1` now fail immediately with the certificate trust/SAN guidance instead of waiting out the full 240s deadline.

## [2.3.10] - 2026-12-26

### Fixed & Changed
- **Post-Install Health Check Deadline Alignment (`WizardModels.cs`, `Install-DomainGateDC.ps1`):** Raised default `HealthCheckTimeoutSeconds` from `120s` to `240s` so the wizard never rolls back ahead of the server's `180s` boot-time DB retry window plus up to `60s` distributed schema lock wait.
- **Strict `IsServiceStopped` Contract (`ISetupServices.cs`):** Removed the default interface implementation (`ServiceExists && !IsServiceRunning`) that could treat `StartPending` as stopped, requiring every implementation to explicitly inspect `Stopped`.
- **Wrapped Transient DB Error Classification (`DatabaseStartupRetry.cs`):** Removed the early `InvalidOperationException` short-circuit so transient `SqlException` (e.g., `40613`), `PostgresException` (`57P03`/`08*`), `NpgsqlException`, and transient `DbException` errors wrapped inside `InvalidOperationException` (such as from `VerifyAllDbSetsAsync`) are properly retried while bare/permission errors still fail immediately.

## [2.3.9] - 2026-12-26

### Fixed & Changed
- **Deadline-Based Post-Install Health Check with Service-Crash Fast-Fail (`SetupSteps.cs`, `WizardModels.cs`, `WindowsSecurityHelpers.cs`, `Install-DomainGateDC.ps1`):**
  - Replaced the fixed 6-attempt / 1s loop in `PostInstallHealthCheckStep` and `Install-DomainGateDC.ps1` with a configurable deadline (`HealthCheckTimeoutSeconds`, default `120s`) and a `2s` wait after every non-healthy or failed probe (fixing the spin bug when the endpoint replied without `"healthy"`).
  - Checked the Windows service status on every iteration so a service that transitions to `Stopped` during database initialization fails immediately with an actionable Event Log message instead of waiting for the deadline.
- **Transient Database Connection Retries at Boot (`DatabaseStartupRetry.cs`, `Program.cs`):**
  - Wrapped `DatabaseInitializer.InitializeAsync(...)` in `DatabaseInitializationHostedService.StartingAsync` with a 3-minute exponential-backoff retry (`2s, 5s, 10s, 15s, 20s, 30s`) strictly for transient database connectivity/startup errors (`DbException.IsTransient`, `SqlException` network/startup error numbers, `NpgsqlException` transport errors, `PostgresException` `57P03`/`08*`, `SocketException`, `TimeoutException`), while respecting `CancellationToken` and failing immediately on schema, permission, or authentication errors.
- **Operational Readiness Note (`DEPLOYMENT_GUIDE.md`):**
  - Because database initialization runs asynchronously after Windows SCM marks `DomainGateAuthServer` as `Running` (starting in `v2.3.8`), **`Running` in the Windows Services list no longer means ready**. Configure monitoring, load balancers, and automation to probe **`https://<fqdn>:8443/api/v1/health`** (`status == "healthy"`) as the authoritative readiness signal.

## [2.3.8] - 2026-12-26

### Fixed
- **Fast Windows Service Boot Handshake (`Program.cs`):**
  - Moved `DatabaseInitializer.InitializeAsync(...)` out of top-level `Program.cs` (which ran before `app.Run()` / `StartServiceCtrlDispatcher`) into `DatabaseInitializationHostedService : IHostedLifecycleService` (`StartingAsync`).
  - `WindowsServiceLifetime` now connects to Windows Service Control Manager immediately at process start while still guaranteeing schema initialization completes strictly before Kestrel opens port 8443 — allowing immediate `Automatic` startup without Event ID 7009 timeouts or `delayed-auto` 2-minute login delays.

## [2.3.7] - 2026-12-26

### Changed
- **Version Fallback & Test Longevity (`DomainGateVersion.cs`, `SecurityCryptoTests.cs`):**
  - Replaced the unreachable hardcoded `"2.3.6"` fallback in `DomainGateVersion.ResolveVersion()` with `"0.0.0"` so it never goes stale on future bumps.
  - Updated `DomainGateVersion_ResolveMinimumAgentVersion_UsesValidConfigOrFallsBackToCurrent` to assert `DomainGateVersion.Current` matches `typeof(DomainGateVersion).Assembly.GetName().Version` instead of hardcoding `Major == 2`.

## [2.3.6] - 2026-12-26

### Fixed
- **Assembly Version Resolution (`DomainGateVersion.cs`):** Read `AssemblyInformationalVersionAttribute` from `typeof(DomainGateVersion).Assembly` (`DomainGate.Core`) instead of `Assembly.GetEntryAssembly()`, preventing non-DomainGate host processes (such as `testhost.dll` `17.x` or IIS `w3wp.exe`) from masking `DomainGateVersion.Current`.

## [2.3.5] - 2026-12-26

### Fixed & Changed
- **Numeric Agent Version Comparison & `DomainGate:MinimumAgentVersion` (`DomainGateVersion.cs`, `AdminRoutes.cs`, `appsettings.json`):**
  - Replaced exact string inequality in `/api/v1/admin/dashboard` and `/api/v1/admin/machines` with `DomainGateVersion.IsAgentOutdated(agentVersion, minimumVersion)` using numeric `Version.TryParse` (stripping any `-prerelease` / `+build` suffix), so agents that are equal to or newer than the server/minimum are never flagged as outdated.
  - Added optional `DomainGate:MinimumAgentVersion` setting (defaults to the running server version when blank) so server-only patches do not force-flag all workstations as outdated.
- **Full Prerelease Version in Native Header & Safe C++ Fallback (`build-native.ps1`, `AuthHttpClient.cpp`):**
  - Kept numeric `Major.Minor.Patch.0` for Win32 `rc.exe` `VERSIONINFO`, while passing the full raw SemVer string (`$rawVer`, including `-beta` suffixes) to `/DDG_AGENT_VER_STR`.
  - Moved `DG_AGENT_VER_STR` macros and `kAgentVersionW`/`kUserAgentW` constants to the top of `AuthHttpClient.cpp` and changed the non-script fallback from a stale hardcoded version to `"0.0.0-dev"`.
- **Compiled Static Regex & Security Annotation (`EnrollmentAndMachineServices.cs`):**
  - Replaced per-request `Regex.IsMatch` with a compiled `static readonly Regex` with a `100ms` timeout, and documented that `X-DomainGate-Agent-Version` is self-reported, unsigned telemetry that must never be used for allow/deny decisions.

## [2.3.4] - 2026-12-26

### Fixed
- **Endpoint Agent Version Reporting (`AuthHttpClient.cpp`, `build-native.ps1`, `MachineAuthEndpointFilter.cs`, `EnrollmentAndMachineServices.cs`):**
  - Previously, `RegisteredMachine.AgentVersion` defaulted to `"1.0.0"` and was never updated on endpoint check-ins, causing the Admin Console Overview telemetry strip to permanently report every endpoint as outdated (`N outdated (expect v2.3.x)`).
  - Updated `DomainGateCP.dll` (`AuthHttpClient.cpp`) to send its compile-time version (driven from `Directory.Build.props`) in both `X-DomainGate-Agent-Version` and `User-Agent: DomainGateCP/<version>`.
  - Updated `MachineAuthMiddleware` and `MachineRegistrationService.AuthenticateMachineAsync` to validate (strict SemVer pattern, max 32 chars) and persist `X-DomainGate-Agent-Version` on both mTLS and HMAC-authenticated check-ins, plus added an automated test (`MachineAuth_RecordsValidAgentVersionHeader_AndIgnoresMalformedValues`).

## [2.3.3] - 2026-12-26

### Fixed
- **Fail-Safe Lockout Row Default (`admin.js`):** Defaulted missing `lk.kind` in the Overview Active Lockouts table to `''` (rendered as `-`) instead of `'User'`, ensuring the **Unlock** action button only appears when `kind === 'User'` is explicitly present.

## [2.3.2] - 2026-12-26

### Fixed
- **Strict CSP Inline-Style Compliance (`index.html`, `companion.html`, `self-service.html`, `app.css`):**
  - Removed all 16 inline `style="..."` attributes across all static HTML pages that were silently blocked by `Content-Security-Policy: style-src 'self'` (including the AD search results scroll container `.ad-results-wrap`, `.session-banner`, `.toolbar-search`, `.code-confirm-input`, `.brand-row-flush`, and spacing utilities `.mt-12`/`.mt-16`/`.mb-12`/`.mb-16`). Kept the strict CSP without `'unsafe-inline'`.
  - Added an automated server test (`StaticHtmlPages_HaveStrictStyleCsp_AndZeroInlineStyleAttributes`) enforcing zero inline `style=` attributes across `/`, `/companion.html`, and `/self-service.html`.
- **Overview 24h Verification Meter Math & Animation (`admin.js`, `app.css`):**
  - Computed `authFailPct` directly from `m.authFailed24h / authTotal` instead of `100 - authOkPct`, so non-success/non-failure audit outcomes no longer inflate the red failure segment.
  - Changed `.meter-fill`, `.meter-fill-ok`, and `.meter-fill-err` transitions from `transform` to `width 240ms var(--ease)` (with `width: 0` default) so meter bars animate smoothly.
  - Removed obsolete pre-v2.3.1 fallback field names (`recentPush`, `activeLockouts`, `pendingMachines`, `lk.type`, `remainingMinutes`) from `loadDashboard()`.
- **Accessibility Reduced Motion (`app.css`):**
  - Added `@media (prefers-reduced-motion: reduce)` to disable modal, drawer, and meter animations for users requesting reduced motion.
- **Prerelease-Safe MSBuild Versions (`Directory.Build.props`):**
  - Derived `AssemblyVersion` and `FileVersion` from `$(Version.Split('-')[0]).0` so prerelease versions (e.g., `2.4.0-beta.1`) build cleanly while preserving the full SemVer string in `InformationalVersion`.

## [2.3.1] - 2026-12-26

### Fixed
- **Admin Console Overview Auto-Refresh Error (`admin.js`):**
  - Fixed `TypeError: Cannot read properties of undefined (reading 'length')` thrown on every Overview load and 60-second auto-refresh when `loadDashboard()` read `data.recentPush.length` instead of the server's `data.recentChallenges` field.
  - Aligned Overview **Active Lockouts** (`data.lockedAccounts` with `kind` and `remainingSeconds`) and **Pending Approvals** (`m.pendingMachineApprovals`) with the exact `/api/v1/admin/dashboard` payload shape, and guarded `data.recentAudit || []`.

## [2.3.0] - 2026-12-26

### Changed (Web UI `unslop` + `impeccable` Operate Redesign)
- **Graphite-Ink Instrument Rail + Warm-Alabaster Workspace (`app.css`, `index.html`, `companion.html`, `self-service.html`, `admin.js`):**
  - Replaced the generic flat slate-gray template shell with a high-contrast deep graphite-ink sidebar (`#14161a` with subtle top-highlight active rows) paired with a warm-alabaster operational workspace (`#f6f6f4`), pure white `#ffffff` cards, `1px` hairlines, and a single steel-cobalt accent (`#1b56c6`, contrast $\ge 6.8:1$).
  - Consolidated the 4 separate `health-item` boxes on Overview into one unified horizontal **System Telemetry Strip** separated by vertical hairlines, and added live **Enrollment Coverage** and **24h Verification Ratio** progress meters inside the Overview metric cards.
  - Upgraded the console sign-in screen to a composed two-column split card (dark `#14161a` brand/security context rail + crisp `#ffffff` form panel) and normalized all spacing to a strict 4px grid (`form-stack` `16px` field gaps, `12px`/`8px`/`4px` nested radii).
  - Themed browser surfaces (custom thin scrollbars, selection highlight, focus rings, caret color, underline offset), added subtle `180ms` modal/drawer entrance transitions (`cubic-bezier(0.22, 1, 0.36, 1)`), and shortened placeholder copy (`Search users`, `Search endpoints`).
  - Refreshed `docs/screenshots/admin-console-overview.jpg` to reflect the v2.3.0 visual design.

## [2.2.17] - 2026-12-22

### Fixed (MSI Same-Version Upgrades & Prerelease Version Parsing)
- **Allow Same-Version MSI Rebuilds (`DomainGateEndpoint.wxs`):** Added `AllowSameVersionUpgrades="yes"` to `<MajorUpgrade>` so reinstalling a rebuilt MSI with the same version replaces the existing product instead of installing a duplicate entry in Programs and Features.
- **Prerelease SemVer Support (`build-native.ps1`, `build-msi.ps1`):** Stripped any `-prerelease` suffix before parsing numeric version parts for `VERSIONINFO` and MSI `ProductVersion`.
- **Legacy `2.0.1` Upgrade Note:** When upgrading from legacy `2.0.1`, re-apply any local `EnableFor*` / `TimeoutMs` overrides (or manage them via GPO); all upgrades from `2.2.16+` preserve every value permanently.

## [2.2.16] - 2026-12-22

### Security & Fixed (Endpoint MSI Upgrades, `VERSIONINFO` Resource & Safe Uninstall Order)
- **Dynamic MSI Version & DLL `VERSIONINFO` Resource (`DomainGateEndpoint.wxs`, `build-msi.ps1`, `DomainGateCP.rc`, `build-native.ps1`):**
  - Replaced hardcoded `Version="2.0.1.0"` in `DomainGateEndpoint.wxs` with `$(var.ProductVersion)` driven from `Directory.Build.props` in `build-msi.ps1`, so `MajorUpgrade` cleanly replaces older endpoint MSI versions via GPO/Intune/SCCM.
  - Added a compiled Win32 `VS_VERSION_INFO` resource (`DomainGateCP.rc`) to `DomainGateCP.dll` so file properties display the exact installed version (`2.2.16.0`).
- **Preserve Endpoint Config on MSI Upgrade/Repair (`DomainGateEndpoint.wxs`, `docs/DEPLOYMENT_GUIDE.md`):**
  - Moved `HKLM\SOFTWARE\DomainGate` defaults (`EnableFor*`, `FailOpenOnServerError`, `AllowSafeModeBypass`, `TimeoutMs`) and optional `ServerUrl` / `DefaultDomain` into separate `NeverOverwrite="yes"` components with 64-bit `RegistrySearch` (`AppSearch`) for `SERVERURL`/`DEFAULTDOMAIN`, and removed hardcoded `https://mfa.corp.local:8443` / `CORP` fallbacks.
  - Documented GPO (`HKLM\SOFTWARE\Policies\DomainGate`) as the recommended source of truth and noted that `Register-DomainGateMachine` applies the SYSTEM/Administrators-only ACL on `HKLM\SOFTWARE\DomainGate` when writing machine secrets.
- **Filter-First Safe Uninstall & COM Registration Hardening (`DllMain.cpp`, `Uninstall-DomainGateLab.ps1`, `Guids.h`):**
  - Reordered `DllUnregisterServer` and `Uninstall-DomainGateLab.ps1` to remove the **filter** key first and abort immediately if filter removal fails, preventing LogonUI from being left with an active allowlist filter and no provider tile.
  - Updated `DllRegisterServer`/`DllUnregisterServer` to write/delete explicit `HKLM\SOFTWARE\Classes\CLSID\...` paths inside `try/catch` blocks (`E_OUTOFMEMORY` on allocation failure), and removed unused `CLSID_WindowsPasswordCredentialProvider` from `Guids.h`.

## [2.2.15] - 2026-12-22

### Fixed (Root Cause of SCM Error 1057 for `NT SERVICE\` Virtual Accounts)
- **Omit `password=` for `NT SERVICE\` / Built-in Virtual Accounts (`SetupSteps.cs`):** Manual `sc.exe` verification on Windows Server 2025 DC proved that `NT SERVICE\<name>` **does** work on Domain Controllers once `sc.exe sidtype <name> unrestricted` is set — the actual cause of SCM error `1057` was passing `password= ""` to `sc.exe config`. Updated `BuildServiceAccountArguments` to omit `password=` for `NT SERVICE\`, `NetworkService`, and `LocalService` (keeping `password= ""` for gMSA `DOMAIN\acct$` accounts), and removed the inaccurate DC-1057 hint.

## [2.2.14] - 2026-12-22

### Fixed
- **Verify `sc.exe delete` Result Before Clearing `ServiceCreatedByThisRun` (`SetupSteps.cs`):** `TryDeleteCreatedServiceAsync` now returns `bool` (`ExitCode == 0`) and only clears `UpgradeRollbackContext.ServiceCreatedByThisRun` when deletion actually succeeded, ensuring `SetupOrchestrator` retries deletion on rollback if the immediate delete failed. Added an explicit hint on SCM error `1057` noting that Domain Controllers require a gMSA rather than custom `NT SERVICE\` virtual accounts.

## [2.2.13] - 2026-12-22

### Security & Fixed (Prevent Orphaned `LocalSystem` Service on Virtual-Account Fresh Install Failure)
- **Demand-Start Creation, `sidtype` Check & Automatic Service Deletion (`SetupSteps.cs`, `SetupOrchestrator.cs`):**
  - Fresh installs targeting `NT SERVICE\<name>` now create the service with `start= demand` (never `start= auto`), check the exit code of `sc.exe sidtype <name> unrestricted`, and set `start= auto` only inside `sc.exe config` alongside `obj= "NT SERVICE\<name>"`.
  - If `sc.exe sidtype` or `sc.exe config` fails, `InstallWindowsServiceStep` immediately runs `sc.exe delete <ServiceName>` so no `LocalSystem` service is ever left behind.
  - Added `UpgradeRollbackContext.ServiceCreatedByThisRun` and a fresh-install rollback branch in `SetupOrchestrator` that stops and deletes any service created during a failed fresh install (including cancellation or health-check failures).

## [2.2.12] - 2026-12-22

### Fixed (Sealed Placeholder Preservation & Failed Fresh-Install Retry Guidance)
- **Preserve Existing `data\db.connstr.dpapi` on `__SEALED_DPAPI__` (`SetupSteps.cs`):** `WriteServerConfigStep` now treats `DatabaseConnectionString == "__SEALED_DPAPI__"` as "keep existing sealed file" — failing early if `data\db.connstr.dpapi` does not exist instead of deleting it and leaving a broken placeholder.
- **Fresh-Install Virtual Service Account (`NT SERVICE\<name>`) SCM Fix (`SetupSteps.cs`):** Fixed `CreateService FAILED 1057` caught during real Windows Server 2025 fresh-install wizard testing by running `sc.exe create` -> `sc.exe sidtype <name> unrestricted` -> `sc.exe config obj= "NT SERVICE\<name>" password= ""` before starting the service.
- **Failed Fresh-Install Retry Guidance (`SetupSteps.cs`):** Clarified the fresh-install pre-existing file refusal message to explain that a folder left behind by a previous failed DomainGate install can be safely deleted before retrying.

## [2.2.11] - 2026-12-22

### Security & Fixed (Fresh-Install `data\` Planting, Orphan Sealed DB File & Certificate/gMSA Hygiene)
- **Fresh-Install `data\` Planting Guard (`SetupSteps.cs`):** `FindUnexpectedPreExistingFile` now rejects any pre-existing file inside `data\` (such as planted `db.connstr.dpapi`, `domaingate.db`, or `master.key.dpapi`) or `appsettings.Production.json` on fresh installs (`!isExistingService`), skipping `data\` only during upgrades.
- **Explicit Placeholder Required for Sealed DB File (`AesGcmSecretProtector.cs`, `InfrastructureServiceCollectionExtensions.cs`):** `DbConnectionStringProtector.ResolveConnectionString` now unseals `data\db.connstr.dpapi` ONLY when `Database:ConnectionString` is explicitly `"__SEALED_DPAPI__"`. When empty and an orphaned file exists, it logs a warning and ignores the file.
- **HA gMSA Group Target OU (`SetupSteps.cs`):** `ProvisionGmsaStep` passes `-Path $targetOu` (from `AdGroupsTargetOu`) when creating `GmsaAllowedPrincipalsGroup` and warns when left blank (recommending a Tier-0 OU).
- **Stale Sealed DB Password Cleanup & Rollback Snapshot (`SetupSteps.cs`):** `WriteServerConfigStep` deletes any stale `data\db.connstr.dpapi` when switching away from SQL-auth passwords (e.g., to Integrated Security), and `UpgradeRollbackContext` snapshots and restores `data\db.connstr.dpapi` on failed upgrades.
- **Old TLS Certificate Key ACL Revocation (`ISetupServices.cs`, `CertificateInspector.cs`, `SetupOrchestrator.cs`):** After a successful upgrade that switches TLS certificates, `SetupOrchestrator` revokes the previous certificate's private-key Read ACL via `RevokePrivateKeyReadAccessByThumbprint`.

## [2.2.10] - 2026-12-22

### Security & Fixed (Setup Wizard DC Hardening & QR Window / Credential Provider)
- **Install Folder Ownership, Inheritance Reset & DLL-Planting Guard (`WindowsSecurityHelpers.cs`, `WizardModels.cs`, `SetupSteps.cs`):**
  - `NtfsAclHardener.ApplyProtectedAcl` now sets folder owner to `BUILTIN\Administrators` and recursively resets child ownership and inheritance (stripping explicit ACEs) across all files/subdirectories.
  - Refuses fresh installs when an existing target folder already contains unexpected files not in the server package (blocking pre-planted DLL hijacking such as `version.dll`).
  - Changed default `InstallDirectory` to `%ProgramFiles%\DomainGate\Server` (keeping `C:\Services\DomainGateServer` working for existing upgrades).
  - Gated the non-elevated ACL fallback in `CopyServerBinariesAndHardenAclStep` behind a test-only internal flag (`AllowNonElevatedTestFallback = false` in production).
- **Existing gMSA Audit & HA Server Group (`SetupSteps.cs`, `WizardModels.cs`):**
  - `ProvisionGmsaStep` now inspects existing gMSA `PrincipalsAllowedToRetrieveManagedPassword` (refusing overly broad principals like `Domain Computers`, `Domain Users`, `Authenticated Users`, `Everyone`, `Domain Controllers`) and warns on `DNSHostName` mismatches.
  - Added optional `GmsaAllowedPrincipalsGroup` for multi-node HA with `klist -li 0x3e7 purge` / reboot guidance.
- **DPAPI-Sealed SQL-Auth Connection String (`WindowsSecurityHelpers.cs`, `SetupSteps.cs`, `AesGcmSecretProtector.cs`, `InfrastructureServiceCollectionExtensions.cs`):**
  - Automatically seals `Database:ConnectionString` containing `Password=` / `Pwd=` via Windows DPAPI (`DomainGate.DbConnectionString.v1` entropy) into `data\db.connstr.dpapi`, writing `"__SEALED_DPAPI__"` to `appsettings.Production.json` with a warning recommending Integrated Security + gMSA.
- **Key Temp Cleanup, Break-Glass OU & TLS Key ACL Rollback (`WindowsSecurityHelpers.cs`, `CertificateInspector.cs`, `SetupSteps.cs`, `SetupOrchestrator.cs`, `docs/DEPLOYMENT_GUIDE.md`):**
  - `WriteProtectedKeyAndVerify` now deletes `master.key.dpapi.tmp` on verification/write failure and zeroes `protectedBytes` in `finally`.
  - Added optional `AdGroupsTargetOu` to `CreateAdSecurityGroupsStep` (warning to place `DomainGate-BreakGlass` in a Tier-0 OU and alert on Event IDs `4728`/`4732`).
  - Added `ICertificateInspector.RevokePrivateKeyReadAccess` and wired `SetupOrchestrator` rollback to revoke newly granted TLS private-key Read ACLs when an upgrade fails.
- **QR Enrollment Window & Credential Provider Security (`QrModalWindow.h`, `QrModalWindow.cpp`, `DomainGateCredential.cpp`):**
  - Removed the TOTP secret key from tile status text (`_statusText` / `FID_SMALL_TEXT`), emitting it only in the one-off `ppszOptionalStatusText` fallback when no QR window can be displayed, and resetting `_statusText` on successful logon.
  - Added `SetWindowDisplayAffinity` (`WDA_EXCLUDEFROMCAPTURE` with `WDA_MONITOR` fallback) on local sessions (skipped over RDP where it renders black) and restricted login-screen enrollment to the secure `Winlogon` desktop (refusing non-secure local user desktops with `"Set up 2FA from the self-service portal."`).
  - Capped `ValidateQrMatrix` at `qrSize <= 101` to prevent card overflow, made `WM_NCCREATE` fall through to `DefWindowProcW`, constrained `ResolveLogonOwnerWindow`'s `GetForegroundWindow()` fallback to `GetCurrentProcessId()`, explicitly called `DestroyWindow(hwnd)` after the message loop, and called `UnregisterClassW` before `FreeLibraryAndExitThread`.

## [2.2.9] - 2026-12-22

### Fixed (C++ Credential Provider Negative UPN Cache)
- **60-Second Negative UPN Lookup Cache (`DomainGateCredential.h`, `DomainGateCredential.cpp`):** Cached failed `TranslateNameW` UPN lookups for 60 seconds (`_lastUpnSucceeded = false`, `_lastUpnCachedAt`) so an offline laptop submitting a UPN does not wait for `TranslateNameW` to time out repeatedly on every logon attempt while still re-trying automatically once back on the network.

## [2.2.8] - 2026-12-22

### Fixed (C++ Credential Provider Lock-Free UPN, Expired Password & CredUI Guard Order)
- **Lock-Free UPN Lookup & Caching (`DomainGateCredential.h`, `DomainGateCredential.cpp`):**
  - Removed all `ParseDomainAndUser` calls while holding `_mutex` in `CommandLinkClicked`, `GetSerialization`, and `RunPushInitiateAndPoll` so slow or unreachable DC `TranslateNameW` lookups never block LogonUI's `GetFieldState` / `GetStringValue` / `SetStringValue` callbacks.
  - Moved UPN parsing for Push approval onto the detached worker thread (`RunPushInitiateAndPoll`), storing raw `_username` in `PushPollContext` and comparing raw strings with `_wcsicmp` on approval without another DC round-trip.
  - Added a dedicated `_upnCacheMutex` cache (`_lastUpnInput`, `_lastUpnDomain`, `_lastUpnUser`) for successful `TranslateNameW` resolutions so repeated submits avoid redundant network calls.
- **Expired / Must-Change Password Flow (`DomainGateCredential.cpp`):**
  - In `ReportResult`, return `S_OK` without overwriting status text or revealing the password field when `ntsStatus` is `STATUS_PASSWORD_MUST_CHANGE` (`0xC0000224`) or `STATUS_PASSWORD_EXPIRED` (`0xC0000071`), preventing interference with LogonUI's native change-password prompt.
- **32-bit CredUI Guard Order (`ScenarioPolicy.h`):**
  - Checked UAC flags (`CREDUIWIN_ENUMERATE_ADMINS | CREDUIWIN_SECURE_PROMPT`) and `IsRunningInConsentExe()` BEFORE declining `CREDUIWIN_PACK_32_WOW` so genuine 64-bit `consent.exe` UAC prompts can never be declined by the 32-bit app CredUI guard.

## [2.2.7] - 2026-12-22

### Security & Fixed (C++ Credential Provider Internals)
- **Expired / Must-Change & LAPS Password Pre-Check (`DomainGateCredential.h`, `DomainGateCredential.cpp`):**
  - Changed `VerifyWindowsPassword` to return `enum class PwdCheck { Ok, Bad, OkButMustChange }`.
  - Treats `ERROR_LOGON_TYPE_NOT_GRANTED` (`1385` — e.g. local/LAPS accounts with "Deny access to this computer from the network") as `PwdCheck::Ok`, and `ERROR_PASSWORD_EXPIRED` (`1330`) / `ERROR_PASSWORD_MUST_CHANGE` (`1907`) as `PwdCheck::OkButMustChange` so users complete MFA and reach Windows' built-in change-password flow instead of being locked out.
- **Authoritative UPN Resolution & `.\` Local Mapping (`DomainGateCredential.cpp`):**
  - Calls `TranslateNameW(..., NameUserPrincipal, NameSamCompatible, ...)` when the username contains `@` so alternate UPN suffixes and non-matching NetBIOS/DNS prefixes resolve to authoritative `DOMAIN\sAMAccountName`; maps `.\user` to `<LocalMachineName>\user`.
- **Machine Secrets Restricted to ACL-Locked Local Key (`Config.cpp`):**
  - Removed `MachineApiKey` / `MachineHmacKey` reads from `ApplyFromKey` so world-readable GPO keys (`HKLM\SOFTWARE\Policies\DomainGate`) can never supply machine secrets; reads DPAPI-protected `REG_BINARY` secrets exclusively from `HKLM\SOFTWARE\DomainGate` (and removed plaintext `REG_SZ` fallback in production builds).
- **Non-Blocking Push Initiation (`DomainGateCredential.cpp`):**
  - Moved `VerifyWindowsPassword` and `AuthHttpClient::InitiatePush` onto the detached push worker thread (`RunPushInitiateAndPoll`) so a slow or unreachable Auth Server never freezes LogonUI's UI thread when clicking "Send Push Approval".
- **32-bit CredUI Guard, `SecureWString` Hardening & Docs (`ScenarioPolicy.h`, `SecureMemory.h`, `docs/DEPLOYMENT_GUIDE.md`):**
  - Declines `CREDUIWIN_PACK_32_WOW` in `CPUS_CREDUI` (`E_NOTIMPL`) so 32-bit CredUI callers never receive 64-bit packed credentials.
  - Deleted `SecureWString(const std::wstring&)` to prevent accidental unscrubbed `std::wstring` copies of passwords.
  - Documented required UAC GPO (`ConsentPromptBehaviorAdmin = 1`) and offline/travelling laptop guidance in `docs/DEPLOYMENT_GUIDE.md`.

## [2.2.6] - 2026-12-22

### Fixed
- **Clear Missing-Database Permission Error (`DatabaseSchemaUpgrader.cs`, `docs/DEPLOYMENT_GUIDE.md`):** Separated the `CREATE DATABASE` permission catch in `EnsureCreatedAndUpgradeAsync` from the schema-upgrade catch so a missing database with insufficient `dbcreator`/`CREATEDB` rights reports `"Database '<name>' does not exist and the DomainGate service account cannot create it..."` instead of the `db_ddladmin` / `--print-schema-upgrade-sql` schema-upgrade error. Documented DBA pre-creation of the database as the recommended production setup in `docs/DEPLOYMENT_GUIDE.md`.

## [2.2.5] - 2026-12-22

### Fixed
- **Missing Database Creation Before Schema Lock (`DatabaseSchemaUpgrader.cs`):** In `EnsureCreatedAndUpgradeAsync`, check `IRelationalDatabaseCreator.ExistsAsync` and create the empty database via `CreateAsync` (race-safe when two HA nodes start concurrently) BEFORE opening the database connection and taking the database-wide schema lock (`sp_getapplock` / timed `pg_try_advisory_lock`).
- **Real-DB Missing-Database Fresh-Install Tests (`DatabaseUpgradeAndSchemaGuardTests.cs`):** Added `FreshInstall_RealSqlServer_MissingDatabase_CreatesDatabaseAndBootsCleanly` and `FreshInstall_RealPostgreSql_MissingDatabase_CreatesDatabaseAndBootsCleanly` (`[EnvVarFact]`), verified in GitHub Actions against real SQL Server 2022 and PostgreSQL 16.

## [2.2.4] - 2026-12-22

### Fixed & Polish
- **QR Window `WM_NCDESTROY` Fallthrough (`QrModalWindow.cpp`):** Replaced `return 0;` with `break;` after clearing `GWLP_USERDATA` so `DefWindowProcW` runs and frees internal Win32 window structures cleanly.
- **Setup Log Directory ACL Warning (`SetupWizardHelpers.cs`, `App.xaml.cs`, `MainWindow.xaml.cs`):** Surfaced a warning (`"Could not harden log directory ACLs..."`) to the console/GUI log if restricting `%ProgramData%\DomainGate\Setup` fails instead of silently swallowing the exception.
- **Database Upgrade Lock & Test Reporting (`DatabaseSchemaUpgrader.cs`, `DatabaseInitializer.cs`, `DatabaseUpgradeAndSchemaGuardTests.cs`):**
  - Moved `EnsureCreatedAsync` inside the database-wide exclusive lock (`EnsureCreatedAndUpgradeAsync`) on SQL Server and PostgreSQL so simultaneous multi-node startups on an empty database never race on `CREATE TABLE`.
  - Replaced blocking `pg_advisory_lock` with a 60-second `pg_try_advisory_lock` retry loop throwing `TimeoutException` on lock timeout.
  - Marked real SQL Server / PostgreSQL upgrade tests with `[EnvVarFact]` so they report explicitly as **Skipped** (not silently Passed) when their environment variables are unset.
- **Updated README Admin Console Screenshot (`docs/screenshots/admin-console-overview.jpg`):** Refreshed to reflect the v2.2.4 Graphite Operate-mode console (System Health strip, Admin Accounts tab, Change Password, version footer).

## [2.2.3] - 2026-12-22

### Security & Fixed
- **Dry-Run Policy Simulator (`Contracts.cs`, `PolicyEngine.cs`, `AdminRoutes.cs`):**
  - Added `bool DryRun = false` to `PolicyEvaluationRequest`; when `true`, `PolicyEngine.EvaluateAsync` skips all database mutations and `WriteAuditAsync` calls (never decrements `TemporaryBypassRemainingUses` or emits fake `SecurityAlert_TemporaryBypassUsed` alerts).
  - `POST /api/v1/admin/policies/test` now passes `DryRun: true` and writes a single `AdminPolicyTest` audit event.
- **Server-Side `MustChangePassword` Enforcement & Session Revocation (`AdminSessionStore.cs`, `AdminRoutes.cs`):**
  - `AdminAuthEndpointFilter` now returns `403 Forbidden` (`"Password change required."`) for every admin API route except `/me`, `/me/change-password`, and `/logout` while `AdminAccount.MustChangePassword == true`.
  - `POST /api/v1/admin/me/change-password` now revokes all other active sessions for that admin (`RevokeAllForAdmin`) and rotates the caller's session cookie.
- **Unattended Multi-Node Answer File Overrides & Silent Mode Hardening (`SetupWizardHelpers.cs`, `App.xaml.cs`, `MainWindow.xaml.cs`, `docs/DEPLOYMENT_GUIDE.md`):**
  - Rejects `***REDACTED***` DB connection strings in `ValidateStep` unless supplied via `--db-connstr-file <path>` or `DOMAINGATE_DB_CONNSTR` (exit code `2`).
  - Added `--tls-thumbprint <thumb>` override and verified the certificate exists in `LocalMachine\My` on the target server during validation.
  - Added `AttachConsole(ATTACH_PARENT_PROCESS)` so silent mode prints to the parent console, upfront elevation check returning exit code `3`, restricted `%ProgramData%\DomainGate\Setup` ACLs to `SYSTEM` + `Administrators`, added a failure summary dialog in GUI mode when `AllSucceeded == false`, and documented silent exit codes (`0`/`1`/`2`/`3`) and `Start-Process -Wait -PassThru` in `docs/DEPLOYMENT_GUIDE.md`.

## [2.2.2] - 2026-12-22

### Security & Hardening (C++ Credential Provider, QR Window & Setup Wizard Audit)
- **Zero Plaintext Password Temporary Copy in `SetStringValue` (`DomainGateCredential.cpp`):** Validated input length via `wcsnlen(psz, 513)` before allocating and assigned passwords/MFA codes directly into `SecureWString` without an intermediate `std::wstring` copy; also scrubbed `decisionToken` strings on response structs immediately after copying into `SecureWString`.
- **Hardened Modeless QR Window in `SYSTEM` (`QrModalWindow.cpp`):** Added GDI brush allocation checks before window creation so GDI exhaustion never reaches `PaintQrWindow` with a `NULL` `HBRUSH`, and cleared `GWLP_USERDATA` in `WM_NCDESTROY` so no late window message can dereference stack `QrWindowState` after teardown.
- **Hardened Upgrade Rollback Backup Directory (`SetupSteps.cs`):** Moved pre-upgrade binary and `appsettings.Production.json` snapshots out of `%TEMP%` into `%ProgramData%\DomainGate\Setup\Backups\Upgrade_<id>` locked down to `SYSTEM` + `Administrators` before copying any config file.

## [2.2.1] - 2026-12-22

### Added & Fixed
- **Setup Wizard Hardening & Unattended Mode (`SetupWizardHelpers.cs`, `MainWindow.xaml`, `MainWindow.xaml.cs`, `App.xaml.cs`):**
  - Wrapped `RunInstallBtn_Click` in `try/catch/finally` with `CancellationTokenSource` and a **Cancel** button that triggers orchestrator rollback (`D2`).
  - Saved masked installation logs to `%ProgramData%\DomainGate\Setup\setup-<timestamp>.log` (redacting DB passwords and HA keys) with **Copy log** and **Open log folder** buttons (`D3`).
  - Added per-page validation (FQDN, port range, Base DN, CIDR syntax, `<=15`-char gMSA name, TLS certificate selection, non-SQLite connection string) and automatic Base DN / NetBIOS derivation from AD discovery (`D4`).
  - Defaulted SQL Server connection string to `Integrated Security=True` (gMSA) with an inline warning when plaintext `Password=`/`Pwd=` is entered (`D5`).
  - Added **Export answer file** (secret-free JSON) and headless CLI mode `DomainGate.SetupWizard.exe --answers answers.json --silent [--ha-key-file <path>]` (`D6`).
  - Displayed generated bootstrap admin password once on the completion page with a Copy button and removed `initial-admin-password.txt` immediately (`D1`).
- **Admin Console Policy Editor, Audit Export, Paging, Health & Session Guard (`AdminRoutes.cs`, `index.html`, `admin.js`, `app.css`):**
  - Full policy edit form (`FailBehavior`, `BypassBreakGlass`, enabled toggle), priority Up/Down controls, audited soft-delete (`DELETE /api/v1/admin/policies/{id}`), and **Test policy** simulator (`POST /api/v1/admin/policies/test`) (`F2`).
  - Enhanced `GET /api/v1/admin/audit` with date range (`from`/`to`), `eventType`, `securityAlertsOnly`, server-side paging (`X-Total-Count`), `SecurityAlert_*` row highlighting, and formula-safe **Export CSV** (`GET /api/v1/admin/audit/export`) (`F3`).
  - Added search boxes, quick filters (*Not enrolled*, *Locked out*, *Break-glass*, *Bypass active*, *Quarantined*, *Pending approval*, *Silent > 24h*), and pagination to Users & Endpoints (`U2`).
  - Added 2-minute idle session expiry warning banner (**Stay signed in**) and 60-second Overview dashboard auto-refresh (`U5`).
  - Added Overview **System Health** strip (`serverVersion`, `databaseProvider`, `schemaStatus`, `adMode`, outdated endpoint agent count) and flagged outdated `AgentVersion` rows on Endpoints (`U6`).

## [2.2.0] - 2026-12-22

### Security & Added
- **Single-Source Product Versioning (`Directory.Build.props`, `DomainGateVersion.cs`):**
  - Centralized product `<Version>` in `Directory.Build.props` and read it dynamically at runtime in `/api/v1/health`, `/api/v1/admin/me`, the Admin Console sidebar footer, and the WPF Setup Wizard sidebar (`D7`).
- **Safe Bootstrap Password Lifecycle (`Entities.cs`, `DatabaseSchemaUpgrader.cs`, `DatabaseInitializer.cs`, `AdminRoutes.cs`, `admin.js`):**
  - Added `AdminAccount.MustChangePassword` (with SQLite/SQL Server/PostgreSQL schema upgrade migration), automatically set on generated bootstrap admin accounts (`D1`/`C5`).
  - Automatically deletes `data/initial-admin-password.txt` after the local admin's first successful MFA sign-in and writes a `BootstrapPasswordFileDeleted` audit event.
  - Added `POST /api/v1/admin/me/change-password` and a mandatory password-rotation modal (plus a voluntary "Change password" button in the sidebar footer for local admins).
- **Reusable Confirmation Dialog & Audited Justifications (`index.html`, `admin.js`, `AdminRoutes.cs`):**
  - Replaced all one-click dangerous actions and `window.prompt()` calls with a reusable confirmation modal (`C1`, `U4`).
  - Enabling Break-Glass (`PATCH /api/v1/admin/users/{id}`) and revoking a workstation (`DELETE /api/v1/admin/machines/{id}?reason=...`) now require typing the exact account/machine name and entering a ticket/justification reason recorded in `AuditEvents`.
- **Slide-Over User Detail Drawer & Complete Factor Revocation (`index.html`, `admin.js`, `AdminRoutes.cs`):**
  - Simplified the Users table to 4 scannable columns (`Account`, `Factors`, `Status`, `Last sign-in`) and added `GET /api/v1/admin/users/{id}` powering a slide-over User Detail Drawer (`U1`, `C2`).
  - Helpdesk and SuperAdmins can now revoke individual TOTP enrollments and Push devices, cancel active login QR invites and phone pairing codes, grant/revoke temporary bypasses via a real inline form, manage break-glass/unlock/disable, and view the user's last 20 audit events.
  - Made Login-Screen QR Invite the primary enrollment path and placed admin-provisioned TOTP under an "Advanced" disclosure with explicit `TotpAdminProvisioned` audit logging (`C4`).
- **One-Time Secret Reveal Modal (`index.html`, `admin.js`):**
  - All one-time secrets (machine API/HMAC keys, TOTP QR/Base32 secrets, recovery codes, invite/pairing codes) now display in a modal with Copy, "I've saved it" DOM clear, automatic 2-minute countdown clear, and automatic clear on tab switch (`C3`).
  - Endpoints tab promotes AD auto-enrollment and places manual key registration behind an "Advanced" disclosure.
- **Admin Accounts Management Tab & Role-Aware Controls (`index.html`, `admin.js`):**
  - Restored the SuperAdmin-only **Admin accounts** tab for creating local admins, changing roles, enabling/disabling, unlocking, and resetting admin MFA (`F1`).
  - Role-aware UI disables or hides unauthorized buttons with explicit `SuperAdmin only` / `Read-only Auditor role` tooltips (`U3`).

## [2.1.5] - 2026-12-22

### Added & Fixed
- **Distributed Schema Upgrade Locking (`DatabaseSchemaUpgrader.cs`):**
  - Holds an exclusive session lock across multi-node HA startups (`EXEC sp_getapplock @Resource='DomainGateSchema'` on SQL Server; `SELECT pg_advisory_lock(...)` on PostgreSQL, released in `finally`) so concurrent node startups never race on `ALTER TABLE`.
- **Least-Privilege DBA Upgrade Workflow (`DatabaseSchemaUpgrader.cs`, `Program.cs`, `docs/DEPLOYMENT_GUIDE.md`):**
  - Catches DDL permission errors (SQL Server errors `229`/`262`/`297`/`1088`; PostgreSQL SQLSTATE `42501`) and logs/throws an actionable message explaining required `db_ddladmin` / table-owner rights or manual script application.
  - Added CLI switch `DomainGate.Server.exe --print-schema-upgrade-sql [sqlserver|postgres|sqlite]` to print the complete idempotent SQL upgrade script without connecting to the database or starting Kestrel.
  - Added database backup and DBA upgrade guidance to `docs/DEPLOYMENT_GUIDE.md`.
- **Real SQL Server 2022 & PostgreSQL 16 Upgrade Verification (`DatabaseUpgradeAndSchemaGuardTests.cs`, `.github/workflows/db-upgrade-tests.yml`):**
  - Added real-engine v2.0.2 -> v2.1.5 upgrade tests (including concurrent dual-node locking, idempotent DBA script execution, and live HMAC machine authentication) executed in GitHub Actions against real `mcr.microsoft.com/mssql/server:2022-latest` and `postgres:16-alpine` containers.

## [2.1.4] - 2026-12-22

### Fixed & Security
- **Multi-Provider Schema Upgrader (`DatabaseSchemaUpgrader.cs`, `DatabaseInitializer.cs`):**
  - Replaced SQLite-only column patching with an idempotent multi-provider schema upgrader supporting **SQLite**, **SQL Server**, and **PostgreSQL** (`INFORMATION_SCHEMA.COLUMNS` + provider-native type mapping, `IF OBJECT_ID` table guards on SQL Server, `CREATE TABLE IF NOT EXISTS` on PostgreSQL/SQLite, and `DEFAULT FALSE`/`TRUE` for PostgreSQL booleans).
  - Runs before any database query on startup (including domain canonicalization and reserved-name checks) so upgrades from `<= v2.0.2` on SQL Server and PostgreSQL create all missing tables (`ConsumedDecisionTokens`, `TrustedMachineSessions`, `AdminSessions`, `SelfServiceSessions`, `RateLimitEvents`, `RateLimitCounters`, `UserMachineLockouts`) and columns (`HmacKeyVersion`, `QuarantinedAtUtc`, `QuarantineReason`, `LockoutCount`, `TotpKeyVersion`, `IsSelfService`, etc.).
- **Fail-Fast Startup Schema Guard (`DatabaseSchemaUpgrader.VerifyAllDbSetsAsync`):**
  - Queries `Take(1).ToListAsync()` on every `DbSet` (all 16 tables) immediately after schema upgrade; throws an actionable `InvalidOperationException("Database schema is out of date: ...")` on mismatch rather than failing logons one request at a time.
- **Regression Tests (`DatabaseUpgradeAndSchemaGuardTests.cs`):**
  - Added end-to-end legacy `v2.0.2` database upgrade test exercising live HMAC-signed machine authentication (`/api/v1/auth/policy`), negative startup schema-guard test, and EF Core model-verified DDL syntax tests for SQLite, SQL Server, and PostgreSQL (`70 / 70` tests passing).

## [2.1.3] - 2026-12-22

### Security & Fixed
- **Reserved `SELF-SERVICE` Machine Name & Explicit `PushChallenge.IsSelfService` Flag (`ReservedMachineNames.cs`, `EnrollmentAndMachineServices.cs`, `DatabaseInitializer.cs`, `SelfServiceRoutes.cs`, `MobilePushRoutes.cs`, `companion.js`):**
  - Centralized `ReservedMachineNames.SelfService` across `SelfServiceRoutes.cs` and refused registration and auto-enrollment of `SELF-SERVICE` (case-insensitive, returning `400 Bad Request` and writing a `ReservedName` audit event on auto-enroll).
  - Added startup `SECURITY WARNING` in `DatabaseInitializer` if any active workstation is already registered under `SELF-SERVICE`.
  - Added explicit `PushChallenge.IsSelfService` boolean column (with SQLite upgrade migration), exposed `isSelfService` on `/api/v1/mobile/challenges/pending`, updated `companion.js` to check `ch.isSelfService`, and updated `/api/v1/self-service/step-up/confirm` to require `ch.IsSelfService` so normal workstation pushes can never satisfy self-service step-up.

## [2.1.2] - 2026-12-22

### Fixed
- **SQLite Upgrade Migration for `AdminAccounts.LockoutCount` (`DatabaseInitializer.cs`):** Added missing `EnsureColumnAsync("AdminAccounts", "LockoutCount", "INTEGER NOT NULL DEFAULT 0")` migration so existing SQLite databases upgraded from `<= v2.0.2` do not throw `SQLite Error 1: no such column: a.LockoutCount` (`HTTP 500`) on `POST /api/v1/admin/login`.

## [2.1.1] - 2026-12-22

### Security & Fixed
1. **Closed Response-Signature Bypass Gaps (`AuthHttpClient.cpp`):**
   - mTLS-only workstations (without a machine HMAC key) now fail closed unless `ServerCertIssuerThumbprints` CA pinning is explicitly configured.
   - If CSPRNG nonce generation (`GenerateRandomHexNonce`) fails when an HMAC key is configured, the credential provider now fails closed immediately instead of sending an unsigned/unchecked request.
2. **Self-Service TOTP-Only CIDR Gate, Startup Warning & Phishing-Resistant Companion Warning (`SelfServiceRoutes.cs`, `AdminSessionStore.cs`, `companion.js`):**
   - TOTP-only self-service users (no active push device) are now permitted to modify MFA factors only when `DomainGate:SelfServiceAllowedCidrs` restricts the portal to internal networks; logs a startup `SECURITY WARNING` if the portal is enabled without `SelfServiceAllowedCidrs`.
   - Companion PWA (`companion.js`) prominently flags `SELF-SERVICE` pushes as `"Self-service: add a factor, requested from IP <clientIp>"` with a security warning banner.
3. **Session-Bound Step-Up Push Challenge (`Entities.cs`, `DatabaseInitializer.cs`, `SelfServiceRoutes.cs`):**
   - Stores `PendingStepUpChallengeId` on `SelfServiceSession` in `/step-up/push` and requires an exact match in `/step-up/confirm` so another open session for the same user cannot claim the approval.
4. **Isolated Self-Service Push Rate Limit (`Contracts.cs`, `MfaOrchestrator.cs`, `SelfServiceRoutes.cs`):**
   - Added `SkipMachineRateLimit` on `PushInitiationRequest` so `/step-up/push` skips the shared `push-machine:SELF-SERVICE` bucket while enforcing the per-user push limit.
5. **Machine HMAC Key Version Tracking (`Entities.cs`, `DatabaseInitializer.cs`, `EnrollmentAndMachineServices.cs`, `MachineAuthEndpointFilter.cs`):**
   - Added `RegisteredMachine.HmacKeyVersion` (persisted on register/rotate/auto-enroll approval) and passed it into `EncryptedPayload` during request verification and response signing with `CryptographicException` guards.

## [2.1.0] - 2026-12-22

### Security
1. **Self-Service Password Oracle Eliminated & Per-Account DB Rate Limit (`SelfServiceRoutes.cs`):**
   - `POST /api/v1/self-service/authenticate` now returns an identical generic `401 Unauthorized` (`{"error":"Invalid credentials or code."}`) for unmanaged domains, wrong passwords, wrong MFA codes, and disabled/missing users (detailed reasons are logged to the audit trail only).
   - Added a database-backed per-account rate limit (`self-service-user:{domain}\{user}`, 5 attempts per 15 minutes) checked before AD credential validation.
2. **Self-Service Push Step-Up, Out-of-Band Alerts & Network Allowlist (`SelfServiceRoutes.cs`, `AdminSessionStore.cs`, `Program.cs`):**
   - Users with an already-enrolled push device must complete a fresh push approval (`POST /api/v1/self-service/step-up/push` + `/step-up/confirm`) before minting recovery codes or phone pairing codes so a single phished TOTP code cannot establish a permanent factor; TOTP-only sessions remain permitted when no push device is enrolled.
   - Emits out-of-band notifications via `ISmsNotificationProvider` (when configured) and SIEM `SecurityAlert_SelfServiceFactorChanged` audit events on factor changes.
   - Added `DomainGate:SelfServiceAllowedCidrs` middleware (`SelfServiceNetworkAllowlistMiddleware`) guarding `/api/v1/self-service/*` and `/self-service.html`.
3. **Cryptographic Server Response Signing & Optional Server CA Issuer Pinning (`MachineAuthEndpointFilter.cs`, `AuthHttpClient.cpp`, `Config.h/.cpp`, `DomainGate.admx/.adml`):**
   - `DomainGateCP.dll` now sends a 16-byte CSPRNG `X-DomainGate-Request-Nonce` on every `/api/v1/auth/*` request; `MachineAuthMiddleware` signs the response (`X-DomainGate-Response-Signature = HMAC-SHA256(machineHmacKey, "{nonce}.{statusCode}.{sha256Hex(body)}")`) and the credential provider verifies it in constant time, failing closed unconditionally if missing or tampered.
   - Added optional GPO setting `ServerCertIssuerThumbprints` verified via `WINHTTP_OPTION_SERVER_CERT_CONTEXT` + `CertGetCertificateChain` before trusting any response bytes.
4. **Database-Backed Self-Service Sessions & Live Disabled Checks (`Entities.cs`, `DomainGateDbContext.cs`, `DatabaseInitializer.cs`, `DataRetentionHostedService.cs`, `SelfServiceRoutes.cs`):**
   - Moved self-service sessions from static in-memory `ConcurrentDictionary` to `SelfServiceSessions` with periodic 5-minute expiration cleanup.
   - Re-loads and checks `!user.IsDisabled` on every self-service endpoint (`/me`, `/recovery-codes`, `/phone-pairing-code`, `/trusted-machines`, `/step-up/*`).
5. **Isolated Self-Service from Shared Machine Limits & Spray Tracking (`Contracts.cs`, `MfaOrchestrator.cs`, `SelfServiceRoutes.cs`):**
   - Added `SkipMachineLimitsAndSpray` on `MfaVerificationRequest` so self-service portal traffic cannot exhaust `verify-machine:SELF-SERVICE` for other users or trigger `QuarantineTargetMissing` spray alerts.

## [2.0.5] - 2026-12-22

### Security & Fixed
- **Strict Quarantine-Only Machine Reactivation (`Entities.cs`, `DatabaseInitializer.cs`, `MfaOrchestrator.cs`, `AdminRoutes.cs`, `admin.js`):**
  - Added dedicated `QuarantinedAtUtc` and `QuarantineReason` fields to `RegisteredMachine`, populated exclusively by the spray-quarantine branch and cleared upon reactivation or permanent revocation.
  - `POST /api/v1/admin/machines/{id}/reactivate` now requires `QuarantinedAtUtc != null && ApprovalStatus == "Approved"` (returning `409 Conflict` for revoked, pending, or rejected machines) and never modifies `ApprovalStatus`.
  - Admin Console (`admin.js`) displays the `Quarantined` badge and **Reactivate** button exclusively on spray-quarantined approved rows.
- **Eliminated Remaining Sync-Over-Async DB Rate-Limit Calls (`EndpointAuthRoutes.cs`, `MobilePushRoutes.cs`):**
  - Switched `login-enroll:`, `login-enroll-mach:`, `login-enroll-confirm:`, and `mobile-pair-user:` rate-limit checks to `await rateLimiter.CheckAndConsumeAsync(..., ct)` so bursts never block thread-pool threads.

## [2.0.4] - 2026-12-22

### Fixed & Hardened
- **A. AD Admin Login Domain Canonicalization (`AdminRoutes.cs`):** Canonicalized `adDomain` via `IDomainCanonicalizer` before `users.FindByDomainUserAsync(...)` so AD admins signing in as `CORP\alice` always match their enrolled `UserAccount`.
- **B. Hybrid Lock-Free Async Rate Limiter (`EfRateLimiter.cs`, `MfaOrchestrator.cs`):** Kept pre-authentication per-IP buckets (`machine-auth-ip:`, `admin-login:`, `self-service-auth:`, etc.) strictly in-memory (`SlidingWindowRateLimiter`) so unauthenticated floods never hit the database; moved shared per-user and push buckets to lock-free async atomic `ExecuteUpdateAsync` counter rows in `RateLimitCounters`.
- **C. Periodic Data Retention Cleanup (`DataRetentionHostedService.cs`, `Program.cs`):** Added a 5-minute background service purging expired `AdminSessions`, `RateLimitCounters`, `RateLimitEvents`, `ConsumedDecisionTokens`, and `UserMachineLockouts` untouched for 30+ days.
- **D & E. Configurable Spray Detection, ID-Based Quarantine & Easy Reactivation (`MfaOrchestrator.cs`, `EndpointAuthRoutes.cs`, `AdminRoutes.cs`, `admin.js`):** Bound `DomainGate:MachineSpray` (`DistinctUserThreshold`, `WindowMinutes`, `QuarantineOnSpray`, `ExemptMachines` for RDS/multi-user hosts), passed `machine.Id` into `VerifyFactorAsync` for ID-based quarantine (falling through to normal lockout if quarantine does not occur), and added `POST /api/v1/admin/machines/{id}/reactivate` + one-click **Reactivate** button in the Admin Console.
- **F. Combined Pair & User-Wide Lockout Escalation (`MfaOrchestrator.cs`):** Combined per-(user, machine) escalation (up to 4 hours) with a gentler user-wide lockout floor based on `UserAccount.LockoutCount` (capped at 30 minutes) so hopping across workstations still escalates.
- **Tests (`EndToEndAuthApiTests.cs`):** Split combined `v2.0.3` test into 5 focused `[Fact]` tests, including `CORP\alice` AD admin login, hybrid rate limiter DB/memory verification, retention cleanup, user-wide lockout floor, and RDS exempt-host/missing-target spray tests.

## [2.0.3] - 2026-12-22

### Security
- **Stale AD Admin TOTP Secret Rejection (`AdminRoutes.cs`):**
  - When an AD-backed Admin Console account's linked `UserAccount` TOTP enrollment is revoked or missing (matched on both canonical domain and `SamAccountName`), `/mfa/confirm` and `/login/mfa` now refuse the login (`401 Unauthorized`), wipe the admin's copied secret (`EncryptedTotpSecretBase64`, nonce, tag, `IsMfaEnrolled = false`), and emit a `RevokedSecretRejected` audit event.
  - `POST /api/v1/admin/login` also re-validates unenrolled AD admins against their confirmed user TOTP before allowing step-up.
- **Safe Mode Bypass Disabled by Default (`Config.h`, `DomainGateEndpoint.wxs`, `DomainGate.adml`, `DEPLOYMENT_GUIDE.md`):**
  - Changed `AllowSafeModeBypass` default to `false` / `0` across C++ `ProviderConfig`, WiX MSI, and ADMX/ADML templates so Safe Mode remains guarded by DomainGate unless explicitly overridden; updated `DEPLOYMENT_GUIDE.md` to point to remote WinRM as the emergency recovery path.
- **Escalating Per-(User, Machine) Lockout & Cross-User Machine Spray Quarantine (`Entities.cs`, `DatabaseInitializer.cs`, `MfaOrchestrator.cs`, `EfUserMachineFailureTracker.cs`):**
  - Added `UserAccount.LockoutCount` and `UserMachineLockouts` table. Lockout duration now escalates per `(user, machine)` pair as `5 min × 2^LockoutCount` (capped at 4 hours), resetting only upon successful verification. Emits distinct `RepeatedLockout` audit events starting at the 3rd lockout and displays the exact next lockout duration in remaining-attempts messages.
  - Added cross-user per-machine failure tracking (`>= 15` distinct failing users within 10 minutes); when triggered, suppresses user lockouts from that workstation, emits `SecurityAlert_MachineSprayDetected`, and quarantines the machine (`IsActive = false`).
- **Database-Backed Admin Sessions & Shared Rate Limiter (`AdminSessionStore.cs`, `EfRateLimiter.cs`, `DomainGateDbContext.cs`):**
  - Migrated `AdminSessionStore` to the shared `AdminSessions` database table (SHA-256 token hash, expiry, idle timeout, and immediate revocation across multi-server nodes).
  - Migrated `IRateLimiter` to `EfRateLimiter` backed by the shared `RateLimitEvents` table so push, verify, mobile pairing, and admin login rate limits apply across all server nodes.
- **Admin TOTP Key Version & Safe Decrypt (`AdminAccount.TotpKeyVersion`, `AdminRoutes.cs`):**
  - Added `TotpKeyVersion` to `AdminAccount`, persisted it during AD admin sync and local enrollment, passed it into `EncryptedPayload`, and caught `CryptographicException` to return `401 Unauthorized` instead of `500`.
- **Multi-Domain LDAP Bind & Admin Login Timing/Allowlist Hardening (`LdapActiveDirectoryService.cs`, `AdminRoutes.cs`, `AdminSessionStore.cs`):**
  - Passed `effectiveDomain` instead of `_options.DefaultDomain` to `NetworkCredential` in `ValidateCredentialsAsync`.
  - Always executes `ResolveUserAsync` during AD admin login to eliminate the timing oracle between invalid AD passwords and valid AD passwords without an admin role, and logs a Production startup `SECURITY WARNING` when `DomainGate:AdminAllowedCidrs` is empty.

## [2.0.2] - 2026-12-16

### Security
- **Enterprise CA Issuer Pinning for mTLS Auto-Enrollment (`EndpointAuthRoutes.cs`, `README.md`):**
  - mTLS machine auto-enrollment now requires explicit Enterprise CA / Issuing CA SHA-1 thumbprint pinning via `DomainGate:AutoEnrollAllowedIssuerThumbprints` (empty by default, keeping Kerberos/Negotiate as the default machine identity proof). Certificates issued by public CAs or unpinned CAs are rejected even if trusted by the Windows root store.
- **Auto-Protect Mapped AD Admin Groups & Sync TOTP Anti-Replay (`InfrastructureServiceCollectionExtensions.cs`, `AdminRoutes.cs`):**
  - Automatically merges configured `DomainGate:AdAdminAuth` groups (`SuperAdminGroup`, `OperatorGroup`, `AuditorGroup`) into `ActiveDirectory:ExtraPrivilegedGroups` at startup so `Operator` accounts can never issue login invites or modify factors for console-mapped AD admins.
  - Synchronizes `TotpLastUsedTimeStep` between `AdminAccount` and `UserAccount.TotpEnrollments` for AD-backed admins so the same 6-digit TOTP code cannot be used at both Windows/RDP logon and the Admin Console within the same 30-second step.
- Documented gMSA HTTP SPN registration (`setspn -S HTTP/<server-fqdn> <domain>\<gmsa>$`) for Kerberos workstation auto-enrollment in `README.md`.

## [2.0.1] - 2026-12-16

### Security
- **Hardened Automatic Machine Registration (`Program.cs`, `EndpointAuthRoutes.cs`, `EnrollmentAndMachineServices.cs`, `DomainGate.psm1`, `AdminRoutes.cs`, `admin.js`):**
  - Made machine auto-enrollment strictly **opt-in** (`DomainGate:EnableMachineAutoEnroll = true`, default `false`).
  - Required cryptographic machine identity proof on `POST /api/v1/machines/auto-enroll`: either Windows Integrated Authentication (Kerberos/Negotiate `DOMAIN\MACHINE$`, with `-UseDefaultCredentials` in `Request-DomainGateAutoEnroll`) or a verified mTLS client certificate (valid chain, Client Authentication EKU, DNS SAN matching `<host>.<dnsDomain>`). Untrusted `ClientCertThumbprint` values in the JSON body are ignored.
  - Blocked overwriting active unexpired `Pending` requests (`409 Conflict`) to eliminate pickup-secret hijacking, and stored/displayed `EnrollmentRequestedFromIp` on the Admin Console approval row.
- **Eliminated Password-Only First-Login TOTP Takeover for AD Admins (`AdminRoutes.cs`):**
  - First-time AD-backed Admin Console logins (`DomainGate:AdAdminAuth`) now require an already-confirmed DomainGate user TOTP (reused as the admin second factor) instead of allowing password-only first-time TOTP enrollment (`403 Forbidden` if unenrolled).
- **Canonical Domain Enforcement in Self-Service Portal (`SelfServiceRoutes.cs`):**
  - Canonicalized and validated `Domain` once before AD credential validation, TOTP verification, and user lookup so all three steps always target the exact same managed domain.
- **DN-Only Bulk Onboarding (`AdminRoutes.cs`, `LdapActiveDirectoryService.cs`, `index.html`):**
  - Required full AD group Distinguished Names (`CN=...,DC=...`) for `POST /api/v1/admin/users/bulk-onboard`, eliminating ambiguous bare-CN group matches.

### Fixed
- **Operator Helpdesk Temporary Bypass (`AdminRoutes.cs`):** Allowed `Operator` accounts to grant/revoke short (<= 60 min) temporary bypasses for enrolled, non-privileged users (while keeping break-glass and Tier-0/privileged accounts strictly `SuperAdmin`-only).
- **HTTP 503 Failover & Docs (`AuthHttpClient.cpp`, `README.md`):** Extended multi-server endpoint failover to also skip peer nodes returning `HTTP 503 Service Unavailable` (e.g. restarting/draining), and documented shared SQL Server/PostgreSQL + plaintext internal Syslog requirements.

## [2.0.0] - 2026-12-16

### Added
- **Bulk Onboarding from AD Groups (`LdapActiveDirectoryService.cs`, `AdminRoutes.cs`, `index.html`, `admin.js`):**
  - Added `IActiveDirectoryService.ListGroupMembersAsync` (RFC 4515 escaped, recursive `LDAP_MATCHING_RULE_IN_CHAIN`) and `POST /api/v1/admin/users/bulk-onboard`.
  - Admin Console **Users** tab now includes a **Bulk onboard AD group** card that creates accounts and generates a printable / CSV-exportable table of one-time QR login invite codes while enforcing per-member Operator RBAC.
- **Automatic Machine Registration via AD Computer Account + Admin Approval (`Entities.cs`, `EnrollmentAndMachineServices.cs`, `EndpointAuthRoutes.cs`, `AdminRoutes.cs`, `DomainGate.psm1`, `admin.js`):**
  - Added `POST /api/v1/machines/auto-enroll` (verifies AD computer account `MACHINE$` exists & is enabled, creates `Pending` machine, rate-limited per IP), `POST /api/v1/machines/auto-enroll/{id}/pickup` (single-use AES-GCM encrypted credential pickup wiped atomically on delivery), SuperAdmin `POST /api/v1/admin/machines/{id}/approve` & `/reject`, and PowerShell `Request-DomainGateAutoEnroll` for zero-touch GPO startup rollout.
- **AD-Backed Admin Console Sign-In with AD-Group Role Mapping (`LdapActiveDirectoryService.cs`, `InfrastructureServiceCollectionExtensions.cs`, `AdminRoutes.cs`):**
  - Added `DomainGate:AdAdminAuth` (`Enabled`, `SuperAdminGroup`, `OperatorGroup`, `AuditorGroup`) authenticating domain admins via LDAPS/Kerberos bind, mapping highest AD group role on every login, preserving local break-glass admins, and continuing to enforce mandatory Admin TOTP MFA.
- **Operational Dashboard (`AdminRoutes.cs`, `index.html`, `admin.js`):**
  - Enriched `GET /api/v1/admin/dashboard` and the Overview tab with enrollment progress (`%`, active invites, active bypasses), **Silent endpoints (>24h)**, pending machine approval count, and **Active lockouts** with one-click **Unlock**.
- **Windows Event Log & RFC 5424 Syslog SIEM Output (`SiemAuditSinks.cs`, `CompositeAuditLogger.cs`, `InfrastructureServiceCollectionExtensions.cs`):**
  - Added pluggable `IAuditSink` fan-out supporting `WindowsEventLogAuditSink` (`DomainGate:Monitoring:EventLogEnabled`, Event IDs `1001`–`4001`) and non-blocking async `SyslogAuditSink` (`SyslogHost`, `SyslogPort`, `SyslogProtocol = Udp|Tcp`, bounded channel so SIEM outages never impact login latency).
- **Optional Self-Service Portal + Pluggable SMS Interface (`SelfServiceRoutes.cs`, `self-service.html`, `self-service.js`, `Abstractions.cs`):**
  - Added opt-in `/self-service.html` + `/api/v1/self-service/*` (`DomainGate:EnableSelfServicePortal = true`, default `false`) authenticated via AD password + live TOTP so users can regenerate recovery codes, issue a one-time phone pairing code, or revoke trusted-machine sessions.
  - Added `ISmsNotificationProvider` in `DomainGate.Core` (default `UnconfiguredSmsNotificationProvider`) ready for custom SMS panel API plugins.
- **Verification:** `54/54` `.NET` tests (`17` Core, `18` Setup, `19` Server) + `10/10` native COM harness checks passing.

## [1.7.0] - 2026-12-16

### Added
- **Configurable Trusted-Machine Window (`Entities.cs`, `Repositories.cs`, `PolicyEngine.cs`, `MfaOrchestrator.cs`, `AdminRoutes.cs`, `index.html`, `admin.js`):**
  - Added per-policy `TrustedMachineWindowMinutes` (0–1440 min; adjustable directly from Admin Console -> Domain policies) and `TrustedWindowIncludeLogon`, backed by a `TrustedMachineSessions` table keyed on `(UserId, AuthenticatedMachineName)`.
  - After one verified MFA on a workstation/RDP host, subsequent `RemoteDesktop` reconnects and `WorkstationUnlock` prompts for the same user on the same machine skip MFA until the window expires (UAC elevation is never bypassed; sessions are revoked immediately on lockout).
- **Temporary Helpdesk MFA Bypass (`Entities.cs`, `PolicyEngine.cs`, `AdminRoutes.cs`, `admin.js`):**
  - Added `POST/DELETE /api/v1/admin/users/{id}/temporary-bypass` supporting one-time (`maxUses = 1`) or time-limited exemptions with mandatory ticket/reason logging (`SecurityAlert_TemporaryBypassGranted` / `SecurityAlert_TemporaryBypassUsed` with granting admin attribution). Enforces `EnforceFactorModificationRbacAsync` (`Operator` capped at 60 min for non-privileged users; Tier-0 accounts are `SuperAdmin`-only).
- **Clearer Logon Tile Messages (`MfaOrchestrator.cs`, `PolicyEngine.cs`, `EndpointAuthRoutes.cs`):**
  - `/api/v1/auth/verify` and `/api/v1/auth/policy` now return `remainingAttempts` and `lockoutRemainingSeconds` alongside exact messages (e.g., `"Invalid code. 3 tries remaining before 5-minute lockout."`, `"Account locked due to too many failed attempts. Try again in 4m 32s."`).
- **Multi-Server Failover URLs on Endpoints (`Config.h/.cpp`, `AuthHttpClient.h/.cpp`, `DomainGate.psm1`, `DomainGate.admx/.adml`):**
  - Added optional `SecondaryServerUrls` (semicolon/comma-separated HTTPS URLs) across GPO ADMX/ADML, `Register-DomainGateMachine -SecondaryServerUrls`, and `DomainGateCP.dll`. Endpoints fail over sequentially only on genuine network/TLS transport errors (never on HTTP `4xx`/`5xx`).
- Added end-to-end integration tests covering Trusted-Machine Window, Temporary Helpdesk Bypass, and Lockout/Tries-Remaining responses (`53/53` `.NET` tests + `10/10` native COM harness checks passing).

## [1.6.1] - 2026-12-16

### Changed
- **DC Setup Wizard `v1.6.0` Feature Parity & UI Polish (`WizardModels.cs`, `SetupSteps.cs`, `MainWindow.xaml`, `MainWindow.xaml.cs`):**
  - Added optional **Extra Tier-0 privileged groups** (`ActiveDirectory:ExtraPrivilegedGroups`, semicolon- or newline-separated SIDs/DNs) to Page 1 of the WPF Setup Wizard, the Review summary, and `WriteServerConfigStep` (`appsettings.Production.json`).
  - Updated the wizard sidebar version label (`v1.6.0`), progress bar maximum (`12` steps), Page 5 post-install checklist (live AD picker, Login QR toggle, cookie-free phone pairing codes), and fixed two minor label-wrapping clips on Page 1.
- **Refreshed README Screenshots (`docs/screenshots/`, `README.md`):**
  - Re-captured live `dc-setup-wizard.png` from `DomainGate.SetupWizard.exe` (`v1.6.0` Page 1 with `ExtraPrivilegedGroups`).
  - Regenerated `windows11-logon.jpg` (modeless QR enrollment card), `companion-push-pwa.jpg` (cookie-free one-time pairing code + ECDSA P-256 number matching), and `admin-console-overview.jpg` (live AD user picker, Login QR policy toggle, and one-time phone pairing codes).

## [1.6.0] - 2026-12-16

### Security
- **Fixed `ActiveDirectory:ExtraPrivilegedGroups` DI Binding (`InfrastructureServiceCollectionExtensions.cs`):** Bound `ActiveDirectory:ExtraPrivilegedGroups` from `IConfiguration` into `ActiveDirectoryOptions` so custom Tier-0 groups are actually enforced by `EnforceFactorModificationRbacAsync` instead of being silently ignored.
- **Eliminated Unauthenticated 32 MiB Argon2id DoS on Machine & Mobile Auth (`HmacTokenHasher.cs`, `AesGcmSecretProtector.cs`, `EnrollmentAndMachineServices.cs`, `MachineAuthEndpointFilter.cs`, `MobilePushRoutes.cs`):**
  - Derived a purpose-separated HKDF `TokenHashKey` (`DomainGate:TokenHash:v1`) and switched high-entropy random tokens (`MachineApiKey`, `DeviceBearerToken`) from 32 MiB Argon2id to constant-time server-keyed HMAC-SHA256 (`hmac-sha256-v1$`), with transparent auto-upgrade for legacy Argon2id rows.
  - Reordered `AuthenticateMachineAsync` to verify the fast HMAC-SHA256 request signature **before** checking `ApiKeyHash` so an unauthenticated caller holding only a leaked `ApiKeyPrefix` can never trigger Argon2id.
  - Added pre-authentication per-IP rate limiting (`300/min` on `/api/v1/auth/*`, `120/min` on `/api/v1/mobile/*`) and replaced unbounded `CopyToAsync` buffering in `MachineAuthMiddleware` with a strict `64 KB` bounded read loop (matching Kestrel's `MaxRequestBodySize`).
- **One-Time Admin-Issued Mobile Push Pairing Codes (`Entities.cs`, `DatabaseInitializer.cs`, `EnrollmentAndMachineServices.cs`, `AdminRoutes.cs`, `MobilePushRoutes.cs`, `companion.html`, `companion.js`, `admin.js`):**
  - Added `POST/DELETE /api/v1/admin/users/{id}/push-pairing-code` (RBAC-enforced, Argon2id-hashed, 15-minute default TTL, single-use, auto-burned after 5 failed attempts) and unauthenticated `POST /api/v1/mobile/pair` (per-IP and per-user rate-limited).
  - Updated the Companion PWA to pair via Domain + Username + one-time pairing code — eliminating the need to ever sign an admin into a user's mobile browser, eliminating admin session cookies on phones, and working cleanly when `DomainGate:AdminAllowedCidrs` restricts `/api/v1/admin/*` to management subnets.
  - Documented reverse-proxy isolation for `/api/v1/mobile/*` and `/companion.html` so phones on Wi-Fi/VPN never need direct network access to a Domain Controller.

### Fixed
- **Eliminated Use-After-Free / LogonUI Crash Risk in First-Login QR Window (`QrModalWindow.h`, `QrModalWindow.cpp`, `DomainGateCredential.h`, `DomainGateCredential.cpp`):**
  - Replaced the blocking modal message loop inside `GetSerialization` with a non-blocking **modeless** QR window running on a dedicated detached thread (holding its own `HMODULE` ref released via `FreeLibraryAndExitThread` and zero raw pointers to `DomainGateCredential`).
  - `GetSerialization` now returns immediately with `FID_MFA_CODE` focused, while `UnAdvise`, `SetDeselected`, `SetStringValue`, logon completion, and `~DomainGateCredential` post a non-blocking `WM_CLOSE` via `QrWindowHandle::Close()`.
- Added regression tests covering `ExtraPrivilegedGroups` DI binding, fast `hmac-sha256-v1$` machine/device token hashing, and cookie-free one-time `/api/v1/mobile/pair` + single-use replay rejection (`52/52` `.NET` tests + `10/10` native COM harness checks passing).

## [1.5.7] - 2026-12-16

### Fixed
- **Winlogon Z-Order Band Placement for First-Login QR Modal (`QrModalWindow.cpp`):**
  - On Windows 10/11/Server 2025, `LogonUI.exe` hosts its XAML `CoreWindow` in a restricted Z-order band (`ZBID_ABOVELOCK_UX` / `ZBID_LOCK`). Standard `CreateWindowExW` always creates windows in `ZBID_DESKTOP` (band 1), which either fails with `ERROR_ACCESS_DENIED` when owned by a higher-band `CoreWindow` or renders behind LogonUI.
  - Resolved `GetWindowBand` and `CreateWindowInBand` dynamically from `user32.dll` inside `LogonUI.exe` so the QR enrollment dialog is created in `LogonUI.exe`'s exact Z-order band (with ordered fallback through `ZBID_ABOVELOCK_UX`, `ZBID_LOCK`, `ZBID_SYSTEM_TOOLS`, `ZBID_UIACCESS`, and `CreateWindowExW` for CredUI/UAC).

## [1.5.6] - 2026-12-16

### Fixed
- **XAML LogonUI Owner Window Resolution for QR Modal (`QrModalWindow.h`, `QrModalWindow.cpp`, `DomainGateCredential.cpp`):**
  - On Windows 10/11/Server 2025 XAML `LogonUI.exe`, `ICredentialProviderCredentialEvents::OnCreatingWindow(&hwndOwner)` frequently returns `E_NOTIMPL` or `NULL`, which previously prevented `ShowQrEnrollmentModal` from opening.
  - Added `ResolveLogonOwnerWindow(hwndFromEvents)` to fall back to enumerating the visible top-level window belonging to the current `LogonUI.exe` / `CredentialUIBroker.exe` / `consent.exe` process (never in headless test hosts) so the owned QR dialog reliably inherits LogonUI's secure Winlogon Z-order band.
  - Raised the validated QR matrix size ceiling from `65` to `177` (full QR v1–v40 range) and tightened extra quiet-zone padding since QRCoder already emits a 4-module quiet zone.

## [1.5.5] - 2026-12-16

### Fixed
- **Visible First-Login QR Code on Windows 10/11/Server 2025 LogonUI (`QrModalWindow.h`, `QrModalWindow.cpp`, `DomainGateCredential.h`, `DomainGateCredential.cpp`, `build-native.ps1`):**
  - Windows 10/11/Server 2025 XAML LogonUI ignores `CPFT_TILE_IMAGE` on user-bound credential tiles (`ICredentialProviderCredential2::GetUserSid`), causing the top circular user silhouette to remain unchanged during first-time enrollment.
  - Added a dedicated, DPI-aware native Win32 QR enrollment dialog (`ShowQrEnrollmentModal`) owned by LogonUI's `ICredentialProviderCredentialEvents::OnCreatingWindow` handle so it inherits LogonUI's secure Winlogon Z-order band and renders an uncropped, high-contrast square QR code with a 4-module white quiet zone, manual Base32 setup key, and a **Continue** button.
  - Skipped the redundant intermediate LogonUI `OK` screen once the QR modal closes, returning focus directly to the 6-digit code box.
  - Added instant QR re-open: pressing Enter with an empty code box while enrollment is pending re-displays the QR modal.
  - Hardened the modal with a 5-minute auto-close timer, a 500ms owner-window watchdog (closes automatically if LogonUI exits or RDP disconnects), and `SecureZeroMemory` scrubbing of the QR matrix and manual key on close.

## [1.5.4] - 2026-12-16

### Fixed
- **Admin Console Policy `Login QR` Toggle & Invite Warning (`index.html`, `admin.js`, `AdminRoutes.cs`, `PolicyEngine.cs`):**
  - Added a **Login QR** status column (`Allowed` / `Off`) and one-click **Enable login QR / Disable login QR** toggle button to every existing rule in the **Domain policies** table so SuperAdmins can opt existing rules (such as `Default Domain MFA`) into invite-gated login-screen QR enrollment without recreating rules.
  - Added `anyPolicyAllowsLoginEnrollment` to `POST /api/v1/admin/users/{id}/login-enrollment-invite` so the Admin Console immediately alerts the admin if an invite is issued while no enabled policy rule allows login-screen QR enrollment.
  - Logged explicit audit detail when an invited user hits `EnrollRequired` under a policy rule that still has `AllowLoginScreenEnrollment = false`.

## [1.5.3] - 2026-12-16

### Security
- **Comprehensive Tier-0 Privileged Account Detection (`Contracts.cs`, `LdapActiveDirectoryService.cs`, `AdminRoutes.cs`):**
  - Queried AD `adminCount` (`adminCount >= 1` immediately flags all SDProp-protected accounts as SuperAdmin-only).
  - Expanded built-in Tier-0 groups blocked from `Operator` modification to include `Print Operators` (`S-1-5-32-550`), `Group Policy Creator Owners` (`-520`), `Key Admins` (`-526`), `Enterprise Key Admins` (`-527`), `Cert Publishers` (`-517`), and `DnsAdmins`, plus configurable `ActiveDirectory:ExtraPrivilegedGroups` (SIDs or full DNs) for custom Tier-0 / DomainGate admin groups.
- **Fail-Closed `DomainGate:AdminAllowedCidrs` & Setup Integration (`AdminSessionStore.cs`, `WizardModels.cs`, `SetupSteps.cs`, `MainWindow.xaml`, `Install-DomainGateDC.ps1`, `README.md`, `DEPLOYMENT_GUIDE.md`):**
  - Server now refuses to start (`InvalidOperationException`) if `DomainGate:AdminAllowedCidrs` is configured with any invalid entry or zero valid CIDRs—preventing typos from silently leaving `/api/v1/admin/*` open.
  - Added `AdminAllowedCidrs` configuration and validation to both the WPF Setup Wizard and `Install-DomainGateDC.ps1` (`-AdminAllowedCidrs`) and documented it in the README and Deployment Guide.
- **Preserved Live Admin Sessions During External Login Lockout (`AdminSessionStore.cs`):** Removed `LockoutUntilUtc` from per-request session invalidation in `AdminAuthEndpointFilter` so 5 external wrong-password guesses lock out new logins (`423`) without terminating an already-authenticated admin's live session (while keeping instant revocation on disable, role change, and MFA reset).
- Added regression tests covering malformed CIDR startup fail-closed, live session survival under external lockout, and `DnsAdmins`/`Print Operators` Operator blocking (`50/50` `.NET` tests passing).

## [1.5.2] - 2026-12-16

### Security
- **Eliminated Operator MFA Takeover & Removed `autoConfirm` (`AdminRoutes.cs`, `admin.js`):**
  - Removed `autoConfirm` from `POST /api/v1/admin/users/{id}/totp` (API enrollments always require live 6-digit TOTP confirmation).
  - Restricted `Operator` accounts to onboarding **unenrolled, non-break-glass, non-privileged** AD users only (`EnforceFactorModificationRbacAsync`). Managing factors/recovery codes/invites for already-enrolled users, break-glass accounts, or Tier-0 AD groups (`Domain Admins`, `Enterprise Admins`, `Schema Admins`, `Administrators`, `Account/Backup/Server Operators`, or unresolved AD/tokenGroups) is strictly **SuperAdmin-only** (`HTTP 403`).
  - Moved factor revocation (`DELETE /users/{id}/totp/{enrollmentId}` and `DELETE /users/{id}/push-devices/{deviceId}`) to **SuperAdmin-only**.
- **Full Admin Attribution in Audit Logs (`AdminRoutes.cs`, `EnrollmentAndMachineServices.cs`):** Every mutating admin action (`AdminUserCreated`, `AdminUserUpdated`, `TotpEnroll`, `TotpConfirm`, `TotpRevoked`, `RecoveryCodesGenerated`, `PushDeviceEnroll`, `PushDeviceRevoked`, `MachineRegistered`, `MachineRevoked`, `PolicyCreated`, `PolicyUpdated`, `AdminAccountCreated`, `AdminAccountUpdated`, `AdminMfaReset`) now records the acting admin's username and role.
- **Admin Lifecycle Management & Live Database Session Re-Validation (`AdminSessionStore.cs`, `AdminRoutes.cs`):**
  - Added `GET /api/v1/admin/accounts`, `PATCH /api/v1/admin/accounts/{id}` (change role, disable/enable, unlock; prevents disabling/demoting the last active `SuperAdmin`), and `POST /api/v1/admin/accounts/{id}/reset-mfa`.
  - Updated `AdminAuthEndpointFilter` to re-validate every admin request against `AdminAccounts` in the database and added `AdminSessionStore.RevokeAllForAdmin`, so disabled, role-changed, or MFA-reset admins lose access immediately instead of keeping an 8-hour cached session.
- **Constant-Time Unknown-Admin Login & Optional Admin CIDR Allowlist (`AdminRoutes.cs`, `AdminSessionStore.cs`, `Program.cs`):**
  - Executed a dummy Argon2id verification on unknown admin usernames to eliminate username-enumeration timing differences.
  - Added `AdminNetworkAllowlistMiddleware` (`DomainGate:AdminAllowedCidrs`) to restrict `/api/v1/admin/*` (including `/login`) to management CIDR subnets before lockout logic runs.
- Added two new security integration tests covering Operator RBAC, `autoConfirm` removal, admin lifecycle & instant session revocation, audit attribution, and CIDR allowlist enforcement (`49/49` `.NET` tests passing).

## [1.5.1] - 2026-12-16

### Security
- **Eliminated TOFU / Passwordless MFA Takeover on Login-Screen Enrollment (`Entities.cs`, `PolicyEngine.cs`, `EnrollmentAndMachineServices.cs`, `EndpointAuthRoutes.cs`, `AdminRoutes.cs`, `DatabaseInitializer.cs`, `DomainGateCredential.cpp`):**
  - Made login-screen QR enrollment strictly **opt-in per policy rule (`DomainPolicyRule.AllowLoginScreenEnrollment`, default `false`)** with automatic idempotent SQLite schema migration on startup.
  - Gated `/api/v1/auth/enroll/totp/begin` and `/confirm` on a **time-limited, single-use, Argon2id-hashed per-user invitation code** (`XXXXX-XXXXX`, 24h default TTL, auto-burned after 5 failed attempts) issued out-of-band by an admin (`POST /api/v1/admin/users/{id}/login-enrollment-invite`). Neither a stolen AD password alone nor a compromised workstation API+HMAC key can enroll an unenrolled user without the admin-issued invite code.
  - Emits a high-visibility security audit alert (`SecurityAlert_LoginScreenMfaEnrolled` in DB + `LogWarning` in structured logs/Event Log) whenever login-screen enrollment completes.
- **Restricted RDP Password Pre-Check Deferral Strictly to NLA-Enforced Hosts (`DomainGateCredential.cpp`):**
  - Added `IsRdpNlaEnforcedOnHost()` checking GPO (`HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\UserAuthentication`) and local `RDP-Tcp\UserAuthentication == 1`; `CanDeferPasswordVerifyToLsa()` now fails closed (`false`) on any non-NLA host.
  - Prohibited initiating **Send Push Approval** (`CommandLinkClicked`) or **Login-Screen Enrollment** (`EnrollRequired`) while the password is still unverified locally (`deferPwdToLsa`); the Credential Provider reveals `FID_PASSWORD` to force local `LogonUserW` verification before Push or Enrollment.
- **Hardened `/api/v1/admin/ad/users` RBAC & Error Handling (`AdminRoutes.cs`):** Restricted directory enumeration to `SuperAdmin` and `Operator` roles (blocking read-only `Auditor` accounts with `HTTP 403`) and replaced raw exception messages with a generic `502` response while logging details server-side.

### Fixed
- **Preserved Previous Service Start Type on Upgrade Rollback (`ISetupServices.cs`, `WindowsSecurityHelpers.cs`, `SetupOrchestrator.cs`, `Install-DomainGateDC.ps1`):** Snapshots pre-upgrade `Start` + `DelayedAutostart` (`delayed-auto`, `auto`, `demand`, `disabled`) and restores the exact previous start type during rollback instead of hardcoding `start= auto`.
- Extended `EndToEndAuthApiTests.cs` and `SetupEngineTests.cs` to cover opt-in policy enforcement, per-user invite verification & burning, `SecurityAlert_LoginScreenMfaEnrolled` audit emission, `Auditor` `403` on `/admin/ad/users`, and `delayed-auto` rollback restoration (`47/47` `.NET` tests + all native COM harness checks passing).

## [1.5.0] - 2026-12-16

### Added
- **Live Active Directory User Picker & Read-Only Managed Domain (`LdapActiveDirectoryService.cs`, `AdminRoutes.cs`, `index.html`, `admin.js`, `app.css`):**
  - Added `IActiveDirectoryService.SearchUsersAsync` (RFC 4515-escaped LDAP search over LDAPS 636 / strict `AuthType.Kerberos` 389) and `GET /api/v1/admin/ad/users?q=...` returning live AD user accounts annotated with DomainGate enrollment state and the canonical managed domain.
  - Made the Domain field read-only on both the **Users and factors** and **Registered endpoints** Admin Console forms, replaced manual username typing with an interactive **Active Directory user search & select picker**, and enforced server-side AD user existence + managed-domain validation in `POST /api/v1/admin/users` and `POST /api/v1/admin/machines` to eliminate domain/username typos.
- **First-Time In-Login-Screen QR Code Enrollment & Confirmation (`EnrollmentAndMachineServices.cs`, `EndpointAuthRoutes.cs`, `AuthHttpClient.cpp`, `DomainGateProvider.cpp`, `DomainGateCredential.cpp`):**
  - Added `POST /api/v1/auth/enroll/totp/begin` and `POST /api/v1/auth/enroll/totp/confirm` (HMAC-SHA256 / mTLS workstation-authenticated, rate-limited, strictly gated on `PolicyDecision.EnrollRequired` and zero confirmed factors — already-enrolled accounts receive `HTTP 403 Forbidden`).
  - Added `FID_QR_BITMAP` (`CPFT_TILE_IMAGE`) and a pure-GDI circle-safe `256x256` DIB QR renderer (`CreateQrDibBitmap`, keeping all three finder patterns inside the inscribed circle safe zone) plus grouped Base32 manual-entry fallback in `DomainGateCP.dll`.
  - When an AD user covered by an MFA policy signs in to Windows or RDP (including NLA single-password tiles) for the first time without an enrolled factor, their AD password is validated first, the QR code and setup prompt appear directly on the Windows sign-in screen, and entering the live 6-digit TOTP code confirms enrollment, consumes a single-use decision token, and completes sign-in. Subsequent sign-ins prompt for TOTP/Push normally without showing the QR code again.
- Added end-to-end integration test `Admin_Ad_User_Search_And_First_Login_Qr_Enrollment_Work_End_To_End` (`47/47` `.NET` tests + all native COM harness checks passing).

## [1.4.1] - 2026-12-15

### Fixed
- **RDP NLA Reconnect (`CPUS_UNLOCK_WORKSTATION`) & Cross-Session `CredProtect` Handling (`DomainGateProvider.cpp`, `DomainGateCredential.cpp`, `ScenarioPolicy.h`, `SecureMemory.h`):**
  - Live tracing on Windows Server 2025 showed that reconnecting via RDP NLA to an existing disconnected session invokes `UpdateRemoteCredential` -> `SetSerialization` under **`CPUS_UNLOCK_WORKSTATION`** (`cpus = 2`) with a `CredProtect`-packed `KERB_INTERACTIVE_LOGON` (`cbSer = 228`), which `v1.4.0` dropped because `SetSerialization` only checked `CPUS_LOGON`.
  - Accepted both `CPUS_LOGON` and `CPUS_UNLOCK_WORKSTATION` in `DomainGateProvider::SetSerialization`, with `Advise`/`CredentialsChanged` support for late serialization handoffs.
  - Raised password buffer bounds for `CredProtect` blobs (`2048` UTF-16 chars, checked against `64 KB` max) with `+1` null-terminator sentinels; when `LogonUI` cannot decrypt a cross-session CredSSP/LSASS `CredProtect` blob via `CredUnprotectW(FALSE)`, preserved the genuine protected blob exclusively inside remote RDP sessions (`SM_REMOTESESSION != 0`) so LSASS decrypts and verifies it authoritatively in `LsaLogonUser` after full DomainGate MFA + single-use `/decision/consume`.
  - Matched NLA credentials against `ICredentialProviderUserArray` via `LookupAccountNameW` SID resolution + normalized domain/UPN comparison (`ABR\user`, `abr.test\user`, `user@abr.test`) while strictly obeying the Credential Provider v2 invariant (never emitting a SID absent from `_userArray` and never emitting a competing duplicate empty-SID tile).
  - Mapped incoming RDP NLA reconnects (`CPUS_UNLOCK_WORKSTATION` with `_remotePreAuthOnly && SM_REMOTESESSION != 0`) to the `RemoteDesktop` policy scenario and enforced `CPUS_UNLOCK_WORKSTATION` on remote sessions whenever `EnableForRdp` OR `EnableForUnlock` is enabled so disconnected sessions cannot bypass RDP MFA.
  - Added fail-safe password field reveal in `ReportResult(ntsStatus != 0)` if LSASS ever rejects a pre-authenticated NLA credential.

### Added
- Extended `tests/DomainGate.CpTestHarness/main.cpp` with a full `CPUS_UNLOCK_WORKSTATION` + `CredPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS)` + mock `ICredentialProviderUserArray` (UPN-to-SID match) + `ICredentialProviderEvents::CredentialsChanged` test.

## [1.4.0] - 2026-12-15

### Added
- **RDP Network Level Authentication (NLA) Single-Password 2FA-Only Logon (`DomainGateFilter.cpp`, `DomainGateProvider.cpp`, `DomainGateCredential.cpp`):** Implemented `ICredentialProviderFilter::UpdateRemoteCredential` and `ICredentialProvider::SetSerialization` with `CredUnPackAuthenticationBufferW` (`CRED_PACK_PROTECTED_CREDENTIALS` + plain fallback + `CredUnprotectW` support, scrubbing all temporary buffers with `SecureZeroMemory`). Administrators can now keep **RDP NLA enabled (`UserAuthentication = 1`)**—users enter their AD username and password **only once** at the initial RDP/NLA prompt, and Windows LogonUI presents a focused **2FA-only tile** (username and password fields hidden, cursor focused directly on the 6-digit TOTP code field, with one-click **Send Push Approval** and `*pbAutoLogonWithDefault = FALSE`).
- **Native COM Harness Verification (`tests/DomainGate.CpTestHarness/main.cpp`):** Added end-to-end `CredPackAuthenticationBufferW` -> `UpdateRemoteCredential` -> `SetSerialization` -> `GetFieldState` test asserting `FID_USERNAME`/`FID_PASSWORD` are `CPFS_HIDDEN`, `FID_MFA_CODE` is `CPFIS_FOCUSED`, and `autoLogon` is `FALSE`.

## [1.3.12] - 2026-12-15

### Fixed
- **Prevented Windows SCM Recovery Restart Racing Rollback (`SetupOrchestrator.cs`, `SetupSteps.cs`, `Install-DomainGateDC.ps1`):** Disarmed SCM failure actions (`sc.exe failure <svc> reset= 0 actions= ""`) until after startup verification passes, AND at the start of rollback disarmed SCM failure actions and disabled service startup (`sc.exe config <svc> start= disabled`) BEFORE stopping and restoring binaries/config—then re-enabled `start= auto` and crash-recovery actions (`restart/5000/restart/15000/restart/30000`) immediately before restarting the restored service. Prevents Windows SCM from launching a crashed new binary mid-rollback and causing locked files or mixed assemblies.
- **Bypassed System Proxy on Health Checks (`PostInstallHealthCheckStep`, `Install-DomainGateDC.ps1`, `DomainGate.psm1`):** Configured `HttpClientHandler { UseProxy = false }` in C# and bypassed `DefaultWebProxy` (`-NoProxy` on PS 7; save/null/restore `[System.Net.WebRequest]::DefaultWebProxy = $null` on PS 5.1) so local/DC HTTPS health checks never route out through corporate proxies and trigger false upgrade rollbacks.
- **Fail-Closed `tokenGroups` Guard & Automatic gMSA `Windows Authorization Access Group` (`S-1-5-32-560`) Membership (`Contracts.cs`, `LdapActiveDirectoryService.cs`, `PolicyEngine.cs`, `SetupSteps.cs`, `Install-DomainGateDC.ps1`):** Tracked `AdUserInfo.TokenGroupsResolved` (catching both LDAP errors and silent AD ACL filtering returning 0 SIDs). If `tokenGroups` cannot be read while any enabled SID-targeted policy rule exists, `PolicyEngine` now fails closed (`RequireMfa` if enrolled, `Deny` if unenrolled; explicit break-glass preserved) instead of letting users fall through to weaker `*` exemption/grace rules. Both gMSA installers now idempotently add the gMSA to the built-in `Windows Authorization Access Group` (`S-1-5-32-560`).
- **RFC 4514 Distinguished Name Normalization (`PolicyEngine.cs`, `AdminRoutes.cs`):** Added `PolicyEngine.NormalizeDistinguishedName` (trimming whitespace around unescaped commas and `=` while preserving escaped sequences such as `\,`) on policy save (`TargetAdGroup` and `TargetOuDn`) and during rule matching so DNs typed with spaces after commas match AD cleanly.

### Added
- 2 new Core tests + strengthened Setup rollback/gMSA assertions (`46/46` `.NET` tests passing) covering `tokenGroups` unavailable fail-closed behavior, RFC 4514 DN spacing/escape normalization, SCM recovery disarm/re-arm ordering during rollback, and `S-1-5-32-560` gMSA membership.

## [1.3.11] - 2026-12-15

### Security
- **Eliminated AD Group-Name Spoofing & Added Nested Group Resolution (`tokenGroups` SIDs + Full Group DNs):** Removed bare CN extraction (`ExtractCn`) from `LdapActiveDirectoryService.cs`, added constructed `tokenGroups` binary SID resolution (`TryFormatBinarySid` via `SearchScope.Base` on the user's DN so transitive nested AD security groups are honored), and restricted `PolicyEngine` + `/api/v1/admin/policies` (`POST`/`PUT`) to accept only `*`, unambiguous AD security group SIDs (`S-1-5-...`), or full Distinguished Names (`CN=...,DC=...`). Bare group names are rejected on policy save (`HTTP 400`) and fail closed in `PolicyEngine.FindMatchingRule`, preventing delegated OU admins or Account Operators from creating lookalike group CNs to inherit MFA exemptions.
- **Hardened `LdapKerberos` Against Silent NTLM Downgrade (`LdapActiveDirectoryService.cs`, `EnvironmentAndPreflightServices.cs`):** Switched `LdapKerberos` mode from `AuthType.Negotiate` to strict `AuthType.Kerberos` and rejected bare IP addresses in `DomainController` so missing SPNs or IP targets produce an explicit Kerberos error instead of silently falling back to NTLM.

### Fixed
- **Forest-Wide KDS Root Key DC Scope & Explicit Opt-In (`ProvisionGmsaStep`, `WizardModels.cs`, `MainWindow.xaml`, `Install-DomainGateDC.ps1`):** Counted Domain Controllers across **all domains in the AD forest** (`(Get-ADForest).Domains`) instead of only the current domain, and gated permanent forest-wide backdated `Add-KdsRootKey` initialization behind an explicit opt-in (`AllowLabKdsRootKeyInit` checkbox / `-AllowLabKdsRootKeyInit` switch, default off; interactive `[y/N]` prompt in interactive PowerShell mode).
- **Honored `-CreateLabCert` Strictly in `Install-DomainGateDC.ps1`:** When `-CreateLabCert` is passed without `-TlsCertThumbprint`, the installer now reuses only an existing `DomainGate*Lab TLS*` certificate or generates a fresh ECDSA P-256 lab cert instead of silently picking another valid certificate (such as the DC's own authentication certificate).
- **Closed All Four Transactional Upgrade Rollback Gaps (`SetupOrchestrator.cs`, `SetupSteps.cs`, `WindowsSecurityHelpers.cs`, `ISetupServices.cs`, `Install-DomainGateDC.ps1`):**
  1. **Startup Crash & Health-Check Rollback:** `StartAndVerifyRunningAsync` verifies the upgraded service stays `Running` past boot, and failures in `windows-service` or `health-check` now trigger full rollback (stopping any crashing/unhealthy new version first).
  2. **Service Account Change Rollback:** Snapshots pre-upgrade `ObjectName`, `ImagePath`, `ServiceSidType`, and `CertificateThumbprint` before stopping; rollback restores NTFS ACLs (`InstallDir` + `data\`), TLS private-key Read ACL, and `sc.exe config` (`obj=`, `binPath=`, `sidtype`) for the previous account before restarting.
  3. **Guaranteed Restart on Partial File-Restore Failure:** Each rollback phase (stop, per-file restore, ACL restore, SCM restore) runs independently with warning collection, and restarting the previous service runs unconditionally in `finally`.
  4. **Independent Rollback CancellationToken:** Rollback uses a fresh bounded `CancellationTokenSource(45s)` instead of reusing the caller's canceled run token.

### Added
- 5 new regression tests covering bare-CN group spoofing denial, `tokenGroups` nested SID matching & `TryFormatBinarySid`, `LdapKerberos` IP rejection, forest-wide KDS opt-in gating, startup-crash/health-check rollback with service-account restoration, and locked-file/canceled-token rollback restart (`44/44` `.NET` tests passing).

## [1.3.10] - 2026-12-15

### Fixed
- **Canonical Managed AD Domain Resolution (`DNS FQDN` <-> `NetBIOS`, e.g. `ABR.TEST` -> `ABR`):** Introduced `IDomainCanonicalizer` (`ActiveDirectoryDomainCanonicalizer`) wired through `PolicyEngine`, `MfaOrchestrator`, `EnrollmentService`, and `MachineRegistrationService`. Users or endpoints registered with the managed Active Directory DNS FQDN (`ABR.TEST`) now seamlessly match Windows Logon NetBIOS requests (`ABR\username`) and decision tokens—eliminating false `"MFA enrollment is required before login."` errors when an admin enters the FQDN—while foreign or local machine domains remain strictly isolated and fail-closed.
- **Automatic Startup Alias Migration (`DatabaseInitializer.NormalizeManagedDomainAliasesAsync`):** Safely normalizes existing `Users` and `RegisteredMachines` records stored under `ActiveDirectory:DnsDomainName` (`ABR.TEST`) to canonical `ActiveDirectory:DefaultDomain` (`ABR`) on startup whenever no colliding row exists, preserving all enrolled TOTP/Push/Recovery factors and break-glass flags with zero re-enrollment required.
- **Dynamic Default Domain in Admin Console (`AdminRoutes.cs`, `index.html`, `admin.js`):** Replaced hardcoded `value="CORP"` inputs on the **Add domain user** and **Register endpoint** forms with the server's configured `ActiveDirectory:DefaultDomain` returned by `/api/v1/admin/me` and `/api/v1/admin/dashboard`.

### Added
- Regression test `ManagedDomainCanonicalizer_And_Migration_Unify_DnsFqdn_And_NetBios_Without_CrossDomain_Leak` in `tests/DomainGate.Server.Tests/KestrelTlsThumbprintTests.cs` (`39/39` `.NET` tests passing).

## [1.3.9] - 2026-12-15

### Fixed
- **WinHTTP Optional-mTLS Client Certificate Handshake (`ERROR_WINHTTP_CLIENT_AUTH_CERT_NEEDED` 12044) in `DomainGateCP.dll` (`src/DomainGate.CredentialProvider/AuthHttpClient.cpp`, `AuthHttpClient.h`, `DomainGateCredential.cpp`):** Kestrel configures `ClientCertificateMode.AllowCertificate` to support optional AD CS machine mTLS, which causes WinHTTP to fail `WinHttpSendRequest` with Win32 error `12044` (`"DomainGate MFA server unreachable (fail-closed)."`) whenever no client certificate thumbprint is configured. `AuthHttpClient::SendJsonRequest` now explicitly sets `WINHTTP_OPTION_CLIENT_CERT_CONTEXT` to `WINHTTP_NO_CLIENT_CERT_CONTEXT` when no mTLS client cert is bound, adds auth/HMAC headers once via `WinHttpAddRequestHeaders` (scrubbed immediately via `SecureZeroMemory`), retries once on `ERROR_WINHTTP_CLIENT_AUTH_CERT_NEEDED` without duplicating headers, and surfaces the WinHTTP error code in fail-closed status text for rapid operator diagnostics—while preserving strict TLS 1.2/1.3 server certificate validation.
- **Dual-Stack IPv4 + IPv6 Kestrel HTTPS Binding (`src/DomainGate.Server/Security/TlsCertificateLoader.cs`, `src/DomainGate.Server/Program.cs`):** Defaulted unspecified `DomainGate:Tls:ListenAddress` to `kestrel.ListenAnyIP(...)` (binding dual-stack `[::]:8443` + `0.0.0.0:8443`) instead of IPv4-only `IPAddress.Any`, eliminating IPv6-first DNS fallback delays on Active Directory Domain Controllers and supporting IPv6-only endpoints.

### Verified Live
- Verified BEFORE vs. AFTER live on **Windows Server 2025 Standard Evaluation (`26100`) AD DC**: old `v1.3.7` `DomainGateCP.dll` reproduced `DomainGate MFA server unreachable (fail-closed).` (WinHTTP `12044`), and immediately after upgrading to `DomainGateEndpoint-1.3.9-x64.msi` and `DomainGateServer-1.3.9`, production `DomainGateCP.dll` completed strict TLS 1.2/1.3 + CNG HMAC-SHA256 policy evaluation (`HTTP 200`, `DllCanUnloadNow=S_OK`, zero reboot required) with `38/38` `.NET` tests and all native COM harness checks passing.

## [1.3.8] - 2026-12-15

### Fixed
- **Windows PowerShell 5.1 Compatibility in `DomainGate.psm1` (`src/DomainGate.Management/DomainGate.psm1`):** Replaced .NET Core-only `[Math]::Clamp` with `[Math]::Min`/`[Math]::Max`, added `StrictMode`-safe `Get-RegValue` helpers in `Test-DomainGateConnection` and `Get-DomainGateStatus` (fixing `PropertyNotFoundStrict` when no GPO registry key exists yet), added TLS 1.2/1.3 enforcement in `Test-DomainGateConnection`, added `HasDpapiHmacKey` reporting, and rejected placeholder API/HMAC keys (`PASTE_REAL...` / invalid Base64) in `Register-DomainGateMachine`.
- **Synchronous MSI Install Examples (`README.md`, `docs/DEPLOYMENT_GUIDE.md`):** Updated PowerShell MSI deployment examples to use `Start-Process msiexec -Wait` so `Import-Module` never races an asynchronous `msiexec /qn` install.

## [1.3.7] - 2026-12-15

### Fixed
- **Self-Contained `win-x64` Server & Wizard Bundles (Zero Runtime Prerequisites):** Switched `DomainGateServer-1.3.7-win-x64.zip` and `DomainGateSetupWizard-1.3.7-win-x64.zip` to `--self-contained true` so `DomainGate.Server.exe` and `DomainGate.SetupWizard.exe` run out of the box on clean Windows Server 2019/2022/2025 hosts without needing separate `.NET 9 Desktop` or `ASP.NET Core 9 Hosting Bundle` installs.
- **Windows PowerShell 5.1 `sc.exe` Empty Password & `StrictMode` Registry Fixes (`Install-DomainGateDC.ps1`):** Fixed two live-tested Windows Server 2025 PowerShell 5.1 issues: passing literal `'""'` for `password=` on `sc.exe create`/`config` with gMSA or virtual service accounts (avoiding `ERROR_INVALID_COMMAND_LINE` 1639 when PS 5.1 drops empty `''` args), guarding missing `Environment` property reads under `Set-StrictMode -Version Latest`, and reusing an already-valid TLS cert on re-runs.
- **Windows Server 2025 LDAPS Port-636 Reset & `0x80070032` Diagnostics (`EnvironmentAndPreflightServices.cs`, `SetupSteps.cs`):** Detected immediate TLS socket reset (`forcibly closed`) on TCP `636` when NTDS has no DC certificate yet (Directory Service Event 1220) and added targeted `0x80070032` Enterprise Admin token refresh guidance on newly promoted DCs.

### Verified Live
- Validated end-to-end on a live **Windows Server 2025 Standard Evaluation (`26100`) Active Directory Domain Controller** (`Windows2025Forest`): dedicated gMSA (`ABR\gmsa-domaingate$`), CNG private-key Read ACL grant, strict TLS `https://<dc>:8443/api/v1/health` + Admin Console (`/`) + Companion PWA (`/companion.html`) with `AllowInvalid: false`, protected install-root (`ReadAndExecute`) and `data\` (`Modify`) NTFS ACLs, Domain-profile firewall, SYSVOL ADMX/ADML, unlinked GPO, AD groups, MSI staging, and live running-service upgrade preserving `data\master.key.dpapi` (`37/37` `.NET` tests passing).

## [1.3.6] - 2026-12-15

### Fixed
- **Null-Safe `Get-KdsRootKey` Pipeline Guard (`ProvisionGmsaStep`, `Install-DomainGateDC.ps1`):** Added `$null -ne $_ -and ($_.EffectiveTime -is [DateTime])` before calling `.ToUniversalTime()`, fixing both the PowerShell `$null -le (Get-Date)` false-positive in `v1.3.4` and the `You cannot call a method on a null-valued expression` error in `v1.3.5` when `Get-KdsRootKey` returns a null/uninitialized entry on a fresh Active Directory forest.

## [1.3.5] - 2026-12-15

### Fixed
- **Timezone-Safe KDS Root Key Maturity Check, `-24h` Backdate & Auto-Retry (`ProvisionGmsaStep`, `Install-DomainGateDC.ps1`):** Fixed a subtle UTC vs. local-time comparison and 10h+5m KDS L0 interval boundary issue where `Get-KdsRootKey` could treat an immature key as active or `AddHours(-10)` could land inside the 10-hour + 5-minute clock-skew window. Both installers now explicitly import the `Kds` module, compare `EffectiveTime.ToUniversalTime() <= UtcNow.AddHours(-11)`, backdate single-DC lab keys by `-24h` (`AddHours(-24)`), wait 3 seconds for `kdssvc` to load the key, and retry `New-ADServiceAccount` up to 3 times on `Key does not exist` (`-2146893811`).
- **Clean CLIXML Wrapped Footer Stripping (`PowerShellErrorFormatter`):** Stopped collecting error lines at the first `At line:` / `+ CategoryInfo` / `+ FullyQualifiedErrorId` footer line so wrapped continuation fragments (`tion`, `viceAccount`) never leak into wizard log messages.

## [1.3.4] - 2026-12-15

### Added
- **Encrypted `LdapKerberos` Directory Mode (Port 389 with Mandatory Kerberos Signing + Sealing):** Added `ActiveDirectory:Mode = "LdapKerberos"` in `LdapActiveDirectoryService`, `InfrastructureServiceCollectionExtensions`, WPF Setup Wizard (`MainWindow.xaml`), and `Install-DomainGateDC.ps1` so fresh Active Directory Domain Controllers without AD CS / LDAPS (636) certificates yet can immediately authenticate over Kerberos-encrypted LDAP (`Signing = true`, `Sealing = true`, zero plaintext wire traffic).
- **Actionable LDAPS Preflight Diagnostics (`LdapsPreflightTester`):** Probes TCP `636` vs `389` and runs an `SslStream` chain check on LDAPS failures so operators see clearly whether port 636 isn't listening yet (no AD CS / DC cert) or whether a DC certificate chain/hostname error occurred, instead of Microsoft's opaque `"The LDAP server is unavailable"`.

### Fixed
- **Fresh Forest gMSA `Key does not exist` (`Add-KdsRootKey`) Auto-Init (`ProvisionGmsaStep`, `Install-DomainGateDC.ps1`):** Checks for an active AD KDS Root Key before calling `New-ADServiceAccount`; on single-DC lab/small forests (`Count <= 1`), automatically initializes `Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-10))` so gMSA provisioning succeeds on the first click, while multi-DC forests emit a clear 1-line command instead of failing with `-2146893811`.
- **Stripped Raw `#< CLIXML` Progress Output from Wizard Errors (`PowerShellErrorFormatter`, `SetupSteps.cs`):** Prepended `$ProgressPreference='SilentlyContinue'` to all `-EncodedCommand` scripts and parsed PowerShell CLIXML stderr so wizard errors display concise, human-readable text (`37/37` `.NET` tests passing).

## [1.3.3] - 2026-12-15

### Fixed
- **Safe Transactional Live-Server Upgrade Order (`SetupOrchestrator.cs`, `SetupSteps.cs`, `WindowsSecurityHelpers.cs`, `Install-DomainGateDC.ps1`):** Reordered both the C# WPF wizard and Server Core PowerShell installer so upgrades follow a strict 4-phase transactional lifecycle:
  1. **Read-Only Preflight First (`PreflightUpgradeValidationStep` / `Test-MasterKeyPreflightReadOnly`):** Runs all read-only master key checks (supplied HA key vs `data\master.key.dpapi`, supplied key vs legacy `v1.3.0` Registry key, and `data\master.key.dpapi` vs legacy Registry key) plus source/FQDN/port/TLS validation **before** stopping any running service—aborting conflicts with zero MFA downtime.
  2. **Stop Service & Wait for Handle Release (`StopExistingServiceStep` / `Stop-DomainGateServiceAndWait`):** Stops `DomainGateAuthServer` and polls until `Stopped` (up to 15s) **before** copying files, eliminating Windows `IOException` file-in-use failures on locked `.exe`/`.dll` binaries.
  3. **Snapshot, Copy, Config, Migrate & Start:** Snapshots existing binaries and `appsettings.Production.json` into a temporary rollback backup, copies new binaries, hardens ACLs, writes thumbprint-pinned config, migrates/scrubs any legacy `v1.3.0` Registry key, and starts the service.
  4. **Automatic Rollback on Post-Stop Failure (`UpgradeRollbackContext` + `catch` block):** If any step fails after stopping the previous service, deletes partially copied new files, restores the exact pre-upgrade binaries and `appsettings.Production.json` (preventing mixed old/new assemblies), and restarts the previous service rather than leaving MFA down.

### Added
- 3 real upgrade regression tests in `SetupEngineTests.cs` (`34/34` `.NET` tests passing) covering a live OS-locked `.exe` upgrade + `v1.3.0` key migration, zero-downtime preflight abort on key mismatch (`StopCalls == 0`), and post-stop failure rollback restoring original binaries/config (deleting stray new DLLs) and restarting the old service.

## [1.3.2] - 2026-12-15

### Fixed
- **Safe `v1.3.0` Legacy Registry Master Key Migration (`WindowsSecurityHelpers.cs`, `SetupSteps.cs`, `Install-DomainGateDC.ps1`):** Before removing a legacy plaintext `DOMAINGATE_MASTER_KEY_B64` entry from `HKLM\SYSTEM\CurrentControlSet\Services\DomainGateAuthServer\Environment`, both installers now check `data\master.key.dpapi`: if absent, they seal the legacy key into `data\master.key.dpapi` and verify DPAPI roundtrip before deleting the Registry entry; if present, they delete the Registry entry **only** when both 32-byte keys match in constant time (`CryptographicOperations.FixedTimeEquals`), otherwise preserving both and aborting before restarting the service to prevent domain-wide MFA lockout.
- **Prevented Accidental `data\master.key.dpapi` Overwrite (`DpapiMasterKeySealer`, `MainWindow.xaml`, `Install-DomainGateDC.ps1`):** Re-running the WPF wizard or PowerShell CLI with an HA key now compares against any existing `data\master.key.dpapi` (or active legacy `v1.3.0` Registry key) in constant time—treating identical keys as an idempotent no-op and refusing differing keys unless the operator explicitly enables `ForceOverwriteMasterKey` (`-ForceOverwriteMasterKey`) with a data-loss warning.

### Added
- 4 regression tests in `SetupEngineTests.cs` (`31/31` `.NET` tests passing) covering `v1.3.0` registry-only upgrade migration roundtripping through `MasterKeyProvider`, registry-vs-file key mismatch aborting before `sc.exe start`, idempotent matching re-runs, differing-key overwrite refusal, and explicit `ForceOverwriteMasterKey` replacement.

## [1.3.1] - 2026-12-15

### Security
- **Eliminated Plaintext HA Master Key in Service Registry (`SetupSteps.cs`, `WindowsSecurityHelpers.cs`, `Install-DomainGateDC.ps1`):** Removed writing `DOMAINGATE_MASTER_KEY_B64` to `HKLM\SYSTEM\CurrentControlSet\Services\DomainGateAuthServer\Environment` (which `BUILTIN\Users` can read on Windows). Supplied 32-byte HA cluster master keys are now sealed with Windows DPAPI (`LocalMachine`, entropy `DomainGate.MasterKey.v1`) directly into ACL-restricted `data\master.key.dpapi` (matching `MasterKeyProvider`), and upgrades automatically scrub any legacy plaintext `DOMAINGATE_MASTER_KEY_B64` value from the service Registry key.
- **Hardened Install Root NTFS ACL (`NtfsAclHardener`, `Install-DomainGateDC.ps1`):** Stripped inherited `C:\` permissions (`Authenticated Users` Modify / `BUILTIN\Users` CreateFiles) from the entire install folder (`C:\Services\DomainGateServer`), restricting it to `SYSTEM: FullControl`, `Administrators: FullControl`, and the service account `ReadAndExecute` only (preventing DLL hijacking and `appsettings.Production.json` tampering), while scoping `data\` separately to `Modify` for the service account.
- **Isolated Least-Privilege Service Identity Default (`MainWindow.xaml.cs`, `SetupSteps.cs`, `Install-DomainGateDC.ps1`):** Replaced the shared `NT AUTHORITY\NetworkService` default with a dedicated AD Group Managed Service Account (`<NETBIOS>\gmsa-domaingate$`, with optional automated `ProvisionGmsaStep` / `-ProvisionGmsa`) on Domain Controllers and an isolated per-service virtual account (`NT SERVICE\DomainGateAuthServer`, deterministic `S-1-5-80-...` SID + `sc.exe sidtype unrestricted`) on standalone/member hosts.
- **TLS Private-Key Read ACL Grant (`CertificateInspector.cs`, `Install-DomainGateDC.ps1`):** Automatically grants NTFS `Read` permission on the selected CNG/CSP machine private key file to the configured service account SID so Kestrel TLS handshakes do not fail with `Keyset does not exist`.
- **Masked HA Key Input (`MainWindow.xaml`):** Replaced the plaintext HA key `TextBox` with a masked `PasswordBox` plus explicit `Copy` and temporary `Reveal` controls.

### Fixed
- **Exact Thumbprint-Pinned Kestrel TLS Binding (`TlsCertificateLoader.cs`, `Program.cs`, `SetupSteps.cs`, `Install-DomainGateDC.ps1`):** Added `DomainGate:Tls:CertificateThumbprint` loading in `Program.cs` (clearing `appsettings.json`'s dev HTTP `Urls` when configured) so Kestrel binds the exact audited certificate rather than falling back to Kestrel JSON `Subject` substring matching and longest-expiry tie-breaking.
- **Trusted Lab Self-Signed Certificate Chain (`CertificateInspector.cs`, `Install-DomainGateDC.ps1`):** When generating a lab-only ECDSA P-256 certificate, the public certificate (without private key) is now installed into `LocalMachine\Root` so Kestrel (`AllowInvalid: false`) and the strict TLS post-install health check succeed out of the box without weakening certificate validation.
- **Server Authentication EKU & DNS SAN Validation Parity (`CertificateInspector.cs`, `Install-DomainGateDC.ps1`):** Enforced TLS Server Authentication EKU (`1.3.6.1.5.5.7.3.1`) and DNS SAN matching against `ListenFqdn` in both C# and PowerShell certificate audits.
- **Service Account Update on Re-Install (`InstallWindowsServiceStep`, `Install-DomainGateDC.ps1`):** Passed `obj=` and `password= ""` on `sc.exe config` (not just `sc.exe create`) so changing the service account on an existing installation applies cleanly.

### Added
- Real non-stand-in regression tests in `SetupEngineTests.cs` and `KestrelTlsThumbprintTests.cs` verifying actual NTFS ACLs on install root + `data\`, end-to-end DPAPI sealing <-> `MasterKeyProvider` decryption, Server Auth EKU/SAN rejection, and a live Kestrel HTTPS TLS 1.2/1.3 handshake verifying exact thumbprint selection over a longer-lived sibling certificate (`27/27` `.NET` tests passing).

## [1.3.0] - 2026-12-15

### Added
- **Domain Controller & Active Directory Setup Engine (`src/DomainGate.Setup.Core`):** SOLID modular provisioning engine (`IEnvironmentDetector`, `ICertificateInspector`, `ILdapsPreflightTester`, `IProcessRunner`, `SetupOrchestrator`, and 9 SRP `ISetupStep` implementations) with full `-DryRun` simulation mode.
- **Native Windows WPF Setup Wizard (`src/DomainGate.SetupWizard` -> `DomainGate.SetupWizard.exe`):** 6-step Graphite Operate-mode installer wizard with live AD/Tier-0 DC detection and advisory banner, one-click LDAPS (`636`, strict TLS) pre-flight testing, cryptographic `LocalMachine\My` TLS certificate audit (RSA >= 2048 / ECDSA >= P-256, SHA-256+, SAN match, expiry, self-signed warning + lab ECDSA P-256 generator), `DomainGateAuthServer` Windows Service & service-scoped HA master key provisioning, NTFS ACL hardening (`SYSTEM` + `Administrators` + service account), Domain-profile-only firewall rule (`TCP 8443`), SYSVOL Central Store ADMX/ADML deployment, unlinked Fail-Closed GPO creation (`DomainGate MFA Policy`), idempotent AD security group creation (`DomainGate-MFA-Users`, `DomainGate-BreakGlass`), MSI share staging, and live HTTPS `/api/v1/health` verification.
- **Windows Server Core / Headless PowerShell Wizard (`deploy/scripts/Install-DomainGateDC.ps1`):** Full interactive, `-NonInteractive`, `-DryRun`, and `-Uninstall` CLI parity for Server Core Domain Controllers and automated infrastructure pipelines.
- **Setup Regression Tests & Live Wizard Screenshot (`tests/DomainGate.Setup.Tests`, `docs/screenshots/dc-setup-wizard.png`):** 6 automated xUnit tests verifying TLS certificate audit rules, hardened Kestrel/LDAPS config generation, NTFS ACL protection, SYSVOL ADMX & MSI staging, Dry-Run zero side effects, Domain-only firewall & safe `sc.exe` argument handling, and injection payload rejection; plus a 2x DPI live WPF screenshot embedded in `README.md`.

## [1.2.2] - 2026-12-14

### Fixed
- **Exception-Safe `HMODULE` Pinning (`DomainGateCredential.cpp`):** Construct `std::unique_ptr<PushPollContext>` (including `_cfg.Clone()` and string copies) before `GetModuleHandleExW` and `AddRef()`, eliminating the OOM exception path that could leak a module reference.

## [1.2.1] - 2026-12-14

### Fixed
- **Safe COM DLL Unload Under Detached Polling (`DomainGateCredential.cpp`):** Replaced `std::thread::detach()` with Win32 `CreateThread` pinned via `GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, ...)` and terminated via `FreeLibraryAndExitThread` after running all C++ destructors and `Release()`, preventing the thread from ever executing in unmapped memory if `LogonUI` unloads `DomainGateCP.dll` immediately.
- **Immediate Lost-Token Push Recovery (`DomainGateCredential.cpp`):** Added an explicit branch when a poll sees `status == "Approved"` with an empty `decisionToken` (e.g., if a single-shot approval response was lost in transit), immediately notifying the user to send a fresh push instead of polling silently for 62 seconds.

## [1.2.0] - 2026-12-14

### Security
- **Single-Shot Push Token Issuance (`MfaOrchestrator.cs`, `Repositories.cs`):** Added `DecisionTokenIssued` flag on `PushChallenge` claimed atomically via SQL `ExecuteUpdateAsync` (checking `Status == Approved && !DecisionTokenIssued && ExpiresAtUtc >= now`), ensuring one approved push can mint at most one decision token and never past expiry.
- **Database-Backed Consumed Decision Tokens (`EfConsumedTokenStore`, `ConsumedDecisionToken`):** Replaced in-memory nonce tracking in `DomainGate.Server` with a unique-PK `ConsumedDecisionTokens` table so consumed decision tokens cannot be replayed across server restarts or multi-node HA clusters.
- **Expanded UAC Self-Elevation Coverage (`ScenarioPolicy.h`):** Consolidated filter and provider scenario logic into a shared `ShouldEnforceForScenario` helper covering `CREDUIWIN_ENUMERATE_ADMINS` (over-the-shoulder UAC), `CREDUIWIN_SECURE_PROMPT`, and `%SystemRoot%\System32\consent.exe` (Admin self-elevation `ConsentPromptBehaviorAdmin = 1`) while keeping ordinary non-UAC app CredUI dialogs untouched.

### Fixed
- **Eliminated LogonUI Thread Freeze & Deadlock on Credential Edit (`DomainGateCredential.cpp`):** Replaced synchronous `StopPushThread()` (`std::thread::join()`) in `SetStringValue` with an atomic monotonic `_pushGeneration` counter and detached polling worker; editing username/password during an active push returns immediately (`< 50ms`) without blocking on WinHTTP or risking a `SetFieldString` COM STA deadlock, while stale polling workers drop late approvals cleanly.

### Added
- Regression tests for single-shot push claim, cross-restart / multi-node HA consumed-token replay rejection (`EndToEndAuthApiTests.cs`), `CREDUIWIN_SECURE_PROMPT` UAC filtering, and `< 50ms` non-blocking password edits during pending push (`tests/DomainGate.CpTestHarness/main.cpp`).

## [1.1.0] - 2026-12-14

### Security
- **Strict Allowlist Credential Provider Filter (`DomainGateFilter.cpp`):** Replaced single-tile Windows Password blocking with a strict allowlist that hides Windows Password, Windows Hello PIN, Face/Fingerprint biometrics, Smartcard, and third-party sign-in tiles in protected scenarios, allowing only `CLSID_DomainGateCredentialProvider` (plus optional GPO-specified `AllowedExtraProviderGuids`).
- **Cross-User Push Reuse & Server-Side Single-Use Decision Consumption (`DomainGateCredential.cpp`, `HmacDecisionTokenService.cs`, `EndpointAuthRoutes.cs`):** Bound approved push tokens to `(domain, username, scenario)`, immediately cancel push polling and scrub approved push state on any username/password edit or tile deselection, and added `POST /api/v1/auth/decision/consume` enforcing single-use HMAC-SHA256 verification bound to `(domain, username, authenticatedMachine, scenario)`.
- **Fail-Closed Unresolved & Cross-Domain Policy Evaluation (`PolicyEngine.cs`, `LdapActiveDirectoryService.cs`):** Validated the logon domain against configured `ActiveDirectory:DefaultDomain` / `DnsDomainName` (preventing local machine accounts or foreign domains from matching `CORP` policies), denied disabled AD accounts, and changed unresolved/unmatched rule paths from `Bypass` to fail-closed (`Deny` or enforced `RequireMfa`).
- **Server-Derived Machine Identity & Per-Machine Throttling (`EndpointAuthRoutes.cs`, `MfaOrchestrator.cs`):** Removed caller-supplied `machineName` fields and the `?machineName=` push status override; all auth endpoints now derive workstation identity strictly from the authenticated `RegisteredMachine` and enforce per-machine rate limits.
- **Mandatory CNG HMAC-SHA256 Machine Request Signing (`MachineAuthMiddleware`, `AuthHttpClient.cpp`, `DomainGate.psm1`):** Made timestamped HMAC-SHA256 signatures over `{timestamp}.{METHOD}.{pathAndQuery}.{sha256(body)}` mandatory on all non-mTLS machine requests before JSON deserialization, implemented native Windows CNG (`bcrypt.lib`) signing in `DomainGateCP.dll`, and updated `Register-DomainGateMachine` to DPAPI-encrypt `-MachineHmacKey`.
- **Admin Console Mandatory TOTP MFA, Per-Account Lockout & RBAC (`AdminRoutes.cs`, `AdminSessionStore.cs`, `admin.js`):** Added mandatory Admin TOTP enrollment/step-up with session token rotation (blocking privileged endpoints with `403` until MFA-verified), 5-attempt / 15-minute per-account lockout (`423 Locked`), and strict `SuperAdmin` / `Operator` / `Auditor` role enforcement.
- **Stripped Production Test Hooks (`Config.h`, `Config.cpp`, `build-native.ps1`):** Gated all `DOMAINGATE_TEST_*` environment hooks, `SkipPasswordPreCheck`, and localhost plain-HTTP overrides behind `#ifdef DOMAINGATE_ENABLE_TEST_HOOKS`, producing a clean production `DomainGateCP.dll` separate from `DomainGateCP.Test.dll`.
- **Fail-Open vs. HTTP 4xx/5xx Separation (`AuthHttpClient.cpp`, `DomainGateCredential.cpp`):** Separated true network transport failures (`networkUnreachable`) from HTTP 4xx/5xx server/LDAP errors so server errors always fail closed even if `FailOpenOnServerError = 1` is set during a pilot.

### Fixed
- **RDP Scenario Wiring (`DomainGateFilter.cpp`, `DomainGateProvider.cpp`):** Wired `EnableForRdp` using `GetSystemMetrics(SM_REMOTESESSION)` on `CPUS_LOGON` so console and RDP settings operate independently; documented CredSSP/NLA architectural boundaries in GPO ADMX and README.
- **UAC-Only `CPUS_CREDUI` Scoping (`DomainGateFilter.cpp`, `DomainGateProvider.cpp`, `DomainGate.admx`):** Restricted `CPUS_CREDUI` interception to UAC elevation prompts (`CREDUIWIN_ENUMERATE_ADMINS`) by default so ordinary SMB/application CredUI prompts remain unaffected unless `ApplyCredUiToAllPrompts` is explicitly enabled.

### Added
- Expanded regression test coverage to 17 `.NET` unit/integration tests and 12 live native C++20 COM attack-simulation checks (`PolicyEngineSecurityTests.cs`, `EndToEndAuthApiTests.cs`, `tests/DomainGate.CpTestHarness/main.cpp`).

## [1.0.0] - 2026-12-14

### Added
- **DomainGate.Core**: SOLID domain models, abstractions, RFC 6238 TOTP engine with monotonic `LastUsedTimeStep` replay prevention, Argon2id password/recovery-code hasher (`m=32 MiB, t=2, p=1`), ECDSA P-256 Push approval signature verifier, sliding-window rate limiter, priority-ordered AD policy engine, HMAC-SHA256 decision token service, log sanitizer, and Phase 2 `IPkinitCertificateIssuer` seam.
- **DomainGate.Infrastructure**: EF Core 9 persistence (SQLite with WAL + UTC Unix-ms timestamp converters, SQL Server, PostgreSQL), AES-256-GCM + Windows DPAPI (`LocalMachine`) + HKDF key separation vault, LDAPS Active Directory resolver with RFC 4515 filter escaping, and composite database + Windows Event Log audit logger.
- **DomainGate.Server**: ASP.NET Core 9 Windows Service hosting Endpoint Auth API (`/api/v1/auth/*` protected by mTLS or per-machine key/HMAC), Mobile Push API (`/api/v1/mobile/*`), CSRF-hardened Admin API (`/api/v1/admin/*`), Graphite operational Admin Console (`/`), and Web Crypto non-extractable ECDSA P-256 Companion Push Approver PWA (`/companion.html`).
- **DomainGate.CredentialProvider**: Hardened native C++20 x64 Windows Credential Provider v2 COM DLL (`DomainGateCP.dll`) and `ICredentialProviderFilter` supporting `CPUS_LOGON`, `CPUS_UNLOCK_WORKSTATION`, RDP, and `CPUS_CREDUI` (UAC), pre-validating AD passwords before Push dispatch, displaying 2-digit Match Numbers asynchronously, and serializing `KERB_INTERACTIVE_UNLOCK_LOGON` with checked size arithmetic and `SecureZeroMemory`.
- **Deployment & Tooling**: Safe in-process C++ COM test harness (`DomainGate.CpTestHarness.exe`), `DomainGate.Management` PowerShell module (`Register-DomainGateMachine`, `Test-DomainGateConnection`, `Get-DomainGateStatus`), Group Policy ADMX/ADML templates, safe lab rollback script, and WiX v5 x64 MSI installer (`DomainGateEndpoint-1.0.0-x64.msi`).

### Security
- Enforced strict CSP (`script-src 'self'`, zero `innerHTML` sinks), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `HSTS` on HTTPS, `HttpOnly; SameSite=Strict` admin sessions, and custom CSRF header + origin validation.
- Enforced strict WinHTTP TLS 1.2/1.3 validation (zero cert-bypass flags), 64 KB request/response caps, and fail-closed defaults.
- Prevented unauthenticated Push bombing by validating AD passwords via `LogonUserW` before invoking the Push initiation endpoint and requiring CSPRNG 2-digit number matching signed by a device-bound ECDSA P-256 key.
