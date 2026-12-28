# DomainGate — Living Codebase Map (`PROJECT_MAP.md`)

## 1. Directory Tree & Component Index

```text
DomainGate/
├── DomainGate.sln                                  # .NET 9 solution (Core, Infrastructure, Server, Setup.Core, SetupWizard, Tests)
├── README.md                                       # Setup, visual walkthrough previews, wizard quick-start, GPO deployment & security guide
├── CHANGELOG.md                                    # Semantic version release history
├── PROJECT_MAP.md                                  # Living architecture & codebase reference (this file)
├── docs/
│   ├── DEPLOYMENT_GUIDE.md                         # Complete step-by-step lab, setup wizard & production AD GPO/MSI rollout guide
│   ├── RELAY_PROTOCOL_SPEC.md                      # Frozen DGv2 zero-knowledge outbound Relay & ECIES wire protocol specification
│   ├── RELAY_DEPLOYMENT_GUIDE.md                   # Dedicated single-tenant DomainGate.Relay Docker/Linux/Windows & Android APK build guide
│   ├── relay-test-vectors.json                     # Deterministic .NET <-> Kotlin/Swift byte-for-byte crypto test vectors
│   └── screenshots/                                # Visual previews & live wizard capture (windows11-logon, companion-push-pwa, admin-console-overview, dc-setup-wizard)
├── mobile/
│   └── android/                                    # Native Kotlin Jetpack Compose Android Authenticator app (StrongBox/Keystore BiometricPrompt CryptoObject, ECIES, offline CameraX+ZXing QR scanner, FLAG_SECURE, white-label -PappId)
├── src/
│   ├── DomainGate.Relay.Protocol/
│   │   ├── RelayModels.cs                          # Shared DGv2 Relay frame, RPC, ECIES envelope, PairingQrPayload, and opaque PushWakeMessage contracts
│   │   └── RelayCrypto.cs                          # NIST P-256 ECIES (ECDH+HKDF-SHA256+AES-256-GCM), DGv2 approval/response/handshake signing & QR URI codec
│   ├── DomainGate.Relay/
│   │   ├── Program.cs / Dockerfile                 # Dedicated single-tenant zero-knowledge ASP.NET Core Relay (/health, /v1/connect, /v1/t/{tenant}/rpc, /v1/t/{tenant}/push-token)
│   │   ├── RelayConnectionPool.cs                  # Concurrent HA Auth Server outbound WSS:443 pool, anti-replay handshake & 10s RPC correlation
│   │   ├── RelayTokenStore.cs                      # Zero-PII deviceRoutingId -> pushToken store
│   │   └── PushNotificationSender.cs               # IPushNotificationSender seam + pure .NET 9 Google FCM HTTP v1 data-only wake-up sender + NoOpPushSender
│   ├── DomainGate.Core/
│   │   ├── Models/Enums.cs                         # LogonScenario, MfaFactorType, PolicyDecision, AuthCompletionMode, PushChallengeStatus
│   │   ├── Models/Entities.cs                      # EF domain entities (UserAccount, TotpEnrollment, PushDevice, PushChallenge, RecoveryCode, RegisteredMachine, DomainPolicyRule, AuditEvent, AdminAccount)
│   │   ├── Models/Contracts.cs                     # Immutable request/response DTOs including Phase 2 PkinitIssuanceRequest/Result
│   │   ├── Interfaces/Abstractions.cs              # Narrow SOLID interfaces (ISecretProtector, ITotpAlgorithm, IMfaFactorProvider, IActiveDirectoryService, IPkinitCertificateIssuer, repositories)
│   │   ├── Crypto/Base32Encoder.cs                 # RFC 4648 Base32 encoder/decoder
│   │   ├── Crypto/TotpAlgorithm.cs                 # RFC 6238 TOTP generator/verifier with constant-time compare & anti-replay
│   │   ├── Crypto/Argon2PasswordHasher.cs          # Argon2id (m=32 MiB, t=2, p=1) PHC-format hasher for passwords, recovery codes, invites & pairing codes
│   │   ├── Crypto/HmacTokenHasher.cs               # Fast constant-time server-keyed HMAC-SHA256 hasher (hmac-sha256-v1$) for machine API keys & mobile bearer tokens
│   │   ├── Crypto/PushSignatureVerifier.cs         # ECDSA >= P-256 (IEEE P1363 & DER) signature validator
│   │   ├── Crypto/WebAuthnAssertionVerifier.cs     # Pure .NET 9 W3C WebAuthn §7.2 assertion verifier (rpIdHash, UP+UV, origin, challenge, ES256/RS256, signCount) for PWA authenticators
│   │   ├── Crypto/WebAuthnRegistrationVerifier.cs  # Pure .NET 9 W3C WebAuthn §7.1 registration verifier (CBOR attestationObject + COSE EC2/RSA public key extraction + pairing-code challenge binding)
│   │   ├── Crypto/HmacDecisionTokenService.cs      # Short-lived (90s) HMAC-SHA256 bound decision tokens
│   │   ├── Services/LogSanitizer.cs                # CR/LF stripping & domain/username normalization
│   │   ├── Services/PrivilegedAccountEvaluator.cs  # Shared Tier-0 / adminCount / privileged SID & ExtraPrivilegedGroups evaluator
│   │   ├── Services/SlidingWindowRateLimiter.cs    # Thread-safe sliding window throttle
│   │   ├── Services/PolicyEngine.cs                # Priority rule matcher against AD group SIDs (tokenGroups)/full DNs, OUs, scenarios, break-glass, AllowWebAppAuthenticators (zero bare CN spoofing)
│   │   ├── Services/FactorProviders.cs             # TotpFactorProvider, RecoveryCodeFactorProvider, UnconfiguredPkinitCertificateIssuer
│   │   └── Services/MfaOrchestrator.cs             # End-to-end MFA verify, Push number-matching lifecycle, lockout & audit
│   ├── DomainGate.Infrastructure/
│   │   ├── Crypto/AesGcmSecretProtector.cs         # AES-256-GCM envelope vault + Windows DPAPI & HKDF MasterKeyProvider
│   │   ├── Persistence/DomainGateDbContext.cs      # EF Core 9 DbContext with unique indexes & SQLite UTC ms converters
│   │   ├── Persistence/DatabaseSchemaUpgrader.cs   # Multi-provider (SQLite/SQL Server/PostgreSQL) idempotent schema upgrader & startup DbSet guard
│   │   ├── Persistence/DatabaseStartupRetry.cs     # Boot-time exponential-backoff DB connectivity retry (SQL/Postgres/socket transient errors only)
│   │   ├── Security/RelayKeyStore.cs               # Cluster-shared DB-encrypted (ISecretProtector) P-256 relay-client, server-signing & server-pairing-ecdh key manager
│   ├── DomainGate.Relay/                           # Standalone single-tenant public Relay (outbound WSS:443 router, native RFC 8291/8292 VAPID Web Push, optional FCM HTTP v1 with fcmEnabled status, /wake-stream, strict AllowedPwaCorsOrigins CORS, opt-in EnablePwa=false universal iOS 16.4+ / Android WebAuthn PWA under wwwroot/app/)
│   │   ├── Persistence/Repositories.cs             # User, PushChallenge, Machine, Policy, and Audit repositories
│   │   ├── ActiveDirectory/LdapActiveDirectoryService.cs # LDAPS (636 TLS), strict AuthType.Kerberos LdapKerberos (389 Signing+Sealing), tokenGroups nested SIDs & ActiveDirectoryDomainCanonicalizer
│   │   ├── Logging/CompositeAuditLogger.cs         # Dual DB + structured ILogger/EventLog audit sink
│   │   ├── Services/EnrollmentAndMachineServices.cs # TOTP/Recovery/Push enrollment & machine key/mTLS authentication
│   │   └── InfrastructureServiceCollectionExtensions.cs # DI registration (AddDomainGateServices)
│   ├── DomainGate.Server/
│   │   ├── Program.cs                              # Kestrel TLS 1.2/1.3 + mTLS host, Windows Service setup, route wiring
│   │   ├── appsettings.json                        # Default server, DB, and AD configuration
│   │   ├── Security/SecurityHeadersMiddleware.cs   # Strict CSP, HSTS, X-Frame-Options, no-store API headers, Correlation ID
│   │   ├── Security/TlsCertificateLoader.cs        # Exact SHA-1 thumbprint Kestrel HTTPS cert loader + dual-stack ListenAnyIP binding
│   │   ├── Security/AdminSessionStore.cs           # Opaque SHA-256 session store + CSRF header/origin endpoint filter
│   │   ├── Security/MachineAuthEndpointFilter.cs   # Endpoint auth filter (mTLS thumbprint or machine key/HMAC)
│   │   ├── Relay/RelayClientOptions.cs             # DomainGate:Relay outbound WSS:443 (HTTPS-enforced), MaxConcurrentRpcs=32 & Relay-Only mode config
│   │   ├── Relay/RelayRpcDispatcher.cs             # In-process C# dispatch for pair/pending/respond (mandatory ECIES, clientNonce anti-replay signatures)
│   │   ├── Relay/RelayConnectorHostedService.cs    # Outbound-only WSS:443 connector (HTTP proxy, SemaphoreSlim cap -> signed 429, backoff, IPushWakeupNotifier)
│   │   ├── Endpoints/EndpointAuthRoutes.cs         # /api/v1/health & /api/v1/auth/* routes
│   │   ├── Endpoints/MobilePushRoutes.cs           # /api/v1/mobile/* Companion PWA routes
│   │   ├── Endpoints/AdminRoutes.cs                # /api/v1/admin/* console management & SVG QR generation routes
│   │   ├── Endpoints/DatabaseInitializer.cs        # Schema creation, multi-provider upgrade + DbSet startup guard, SQLite WAL, default policy & admin bootstrap
│   │   └── wwwroot/
│   │       ├── index.html                          # Graphite Operate-mode Admin Console shell
│   │       ├── companion.html                      # Web Crypto ECDSA P-256 Companion Push Approver PWA
│   │       ├── css/app.css                         # 4px-grid Graphite design system tokens & component states
│   │       ├── js/admin.js                         # Zero-innerHTML Admin Console client logic
│   │       └── js/companion.js                     # IndexedDB non-extractable ECDSA P-256 Push Approver client
│   ├── DomainGate.CredentialProvider/
│   │   ├── Guids.h                                 # COM CLSIDs for Provider, Filter & Windows Password Provider
│   │   ├── ScenarioPolicy.h                        # Shared Logon/RDP/Unlock (enforcing remote reconnects under RDP or Unlock)/UAC policy
│   │   ├── SecureMemory.h                          # RAII SecureWString, CoTaskMemBuffer, checked KERB_INTERACTIVE_UNLOCK_LOGON serializer
│   │   ├── Config.h / Config.cpp                   # GPO > Local HKLM registry reader with DPAPI decryption
│   │   ├── AuthHttpClient.h / AuthHttpClient.cpp   # Hardened WinHTTP TLS 1.2/1.3 + optional mTLS + CNG HMAC JSON client (policy, verify, push, decision consume, first-login QR enroll)
│   │   ├── QrModalWindow.h / QrModalWindow.cpp     # Non-blocking modeless DPI-aware Win32 QR window on dedicated detached thread (zero UAF, FreeLibraryAndExitThread, Z-band aware, watchdog & secret scrubbing)
│   │   ├── DomainGateFilter.h / .cpp               # ICredentialProviderFilter strict allowlist + RDP NLA UpdateRemoteCredential redirector
│   │   ├── DomainGateCredential.h / .cpp           # ICredentialProviderCredential2 tile (standard + NLA 2FA-only + first-login QR modal enrollment), async Push polling + ProviderAutoLogonBridge one-shot auto-submit
│   │   ├── DomainGateProvider.h / .cpp             # ICredentialProvider + SetSerialization (CPUS_LOGON & CPUS_UNLOCK_WORKSTATION NLA CredUnPack, SID/UPN match, Advise/CredentialsChanged auto-logon) + SetUserArray
│   │   ├── DllMain.cpp / DomainGateCP.def          # COM class factory & DllRegisterServer / DllUnregisterServer
│   │   └── build-native.ps1                        # Hardened MSVC x64 build script (/W4 /WX /GS /guard:cf /sdl)
│   ├── DomainGate.Setup.Core/
│   │   ├── Models/WizardModels.cs                  # Discovery, TLS cert audit (EKU + SAN), LDAPS pre-flight, options & step execution DTOs
│   │   ├── Interfaces/ISetupServices.cs            # SOLID abstractions (IEnvironmentDetector, ICertificateInspector, ILdapsPreflightTester, IProcessRunner, IServiceRegistryKeyStore, IWindowsServiceLifecycle, ISetupStep)
│   │   ├── Services/WindowsSecurityHelpers.cs      # Deterministic NT SERVICE SID resolver, service lifecycle poller, install+data NTFS ACL hardener, read-only key preflight, DPAPI HA key sealer & v1.3.0 migrator
│   │   ├── Services/CertificateInspector.cs        # LocalMachine\My TLS cert auditor (EKU+SAN), lab ECDSA P-256 + Root trust & CNG/CSP private-key ACL grant
│   │   ├── Services/EnvironmentAndPreflightServices.cs # AD/DC Tier-0 detector, LDAPS/LdapKerberos preflight with TCP/TLS diagnostics, safe ArgumentList process runner
│   │   ├── Steps/SetupSteps.cs                     # 12 SRP steps + PowerShellErrorFormatter + UpgradeRollbackContext (read-only preflight, single-DC KDS+gMSA, stop service, backup+copy+ACL, thumbprint config, service+key migrate+start, firewall, SYSVOL ADMX, unlinked GPO, AD groups, MSI staging, HTTPS health)
│   │   └── SetupOrchestrator.cs                    # Transactional step orchestrator with automatic binary/config rollback + old service restart on post-stop failure
│   ├── DomainGate.SetupWizard/
│   │   ├── App.xaml / App.xaml.cs                  # WPF entry point supporting --demo-dc, --step, --capture-screenshot
│   │   └── MainWindow.xaml / MainWindow.xaml.cs    # 6-step Graphite Operate-mode Domain Controller & AD installation wizard GUI
│   └── DomainGate.Management/
│       ├── DomainGate.psm1 / DomainGate.psd1       # PowerShell endpoint registration (DPAPI + ACL) & diagnostics module
├── tests/
│   ├── DomainGate.Core.Tests/SecurityCryptoTests.cs # RFC 6238, Argon2id, AES-GCM, ECDSA, HMAC, LDAP escape, log sanitizer tests
│   ├── DomainGate.Server.Tests/EndToEndAuthApiTests.cs # Full WebApplicationFactory API, CSRF, anti-replay & Push tests
│   ├── DomainGate.Server.Tests/RelayEndToEndTests.cs # Full outbound WSS Relay + ECIES + DGv2 One-Tap Approve + Fraud Alert integration tests
│   ├── DomainGate.Server.Tests/KestrelTlsThumbprintTests.cs # Live Kestrel TLS 1.2/1.3 exact thumbprint & strict AllowInvalid=false tests
│   ├── DomainGate.Setup.Tests/SetupEngineTests.cs  # Real NTFS ACL, DPAPI<->MasterKeyProvider roundtrip, live file-lock upgrade, zero-downtime preflight, rollback restore, EKU/SAN, SYSVOL, Dry-Run, firewall & sc.exe tests
│   └── DomainGate.CpTestHarness/main.cpp           # User-mode C++ COM test harness for DomainGateCP.dll
└── deploy/
    ├── gpo/DomainGate.admx & en-US/DomainGate.adml # Active Directory Group Policy Administrative Templates
    ├── msi/DomainGateEndpoint.wxs & build-msi.ps1  # WiX v5 silent GPO/Intune x64 MSI installer
    └── scripts/
        ├── Install-DomainGateDC.ps1                # Windows Server Core / headless PowerShell DC setup wizard (-NonInteractive, -DryRun, -Uninstall)
        └── Uninstall-DomainGateLab.ps1             # Safe Mode / WinRM emergency rollback script
```

---

## 2. Data & Authentication Telemetry Flow

1. **LogonUI Entry (`DomainGateCP.dll`)**: Windows invokes `DomainGateFilter::Filter` (hiding the built-in Password Provider for enabled scenarios) and loads `DomainGateProvider` tiles (`CPUS_LOGON`, `CPUS_UNLOCK_WORKSTATION`, `CPUS_CREDUI`).
2. **Pre-Authentication (`LogonUserW`)**: Before contacting the server, `DomainGateCredential` verifies the user's AD password via `LOGON32_LOGON_NETWORK` and immediately closes the handle—stopping unauthenticated push bombing.
3. **Policy Evaluation (`POST /api/v1/auth/policy`)**: `DomainGate.Server` authenticates the workstation (mTLS / machine key), resolves AD group/OU membership via `IActiveDirectoryService` (LDAPS), and returns `RequireMfa | Bypass | EnrollRequired | Deny`.
4. **MFA Challenge & Verification**:
   - **TOTP / Recovery**: `POST /api/v1/auth/verify` verifies TOTP against decrypted AES-256-GCM seed (updating `LastUsedTimeStep` atomically) or consumes an Argon2id-hashed recovery code.
   - **Push + Number Matching (Auto-Submit)**: `POST /api/v1/auth/push/initiate` generates a 2-digit CSPRNG `matchNumber` plus 2 server-side CSPRNG random decoys persisted in `PushChallenges.MatchNumberChoicesCsv` (sent inside ECIES to Android); the Authenticator signs `(challengeId|nonce|matchNumber|APPROVE)` with its hardware-backed ECDSA P-256 key; a single wrong tap immediately fails the challenge (`FailedMatch`), writes `SecurityAlert_PushWrongMatchNumber`, and counts toward the 3-in-10-min fatigue cooldown; on approval, the Credential Provider fires `ICredentialProviderEvents::CredentialsChanged` via `ProviderAutoLogonBridge` (60 s TTL) to auto-submit Windows logon immediately without pressing Enter.
5. **Kerberos Logon & Audit**: `SerializeKerberosLogon` packs `KERB_INTERACTIVE_UNLOCK_LOGON` using checked arithmetic, scrubs memory via `SecureZeroMemory`, and returns `CPGSR_RETURN_CREDENTIAL_FINISHED` to `LogonUI`/`LSASS`. Every step writes sanitized telemetry to `AuditEvents` and Windows Event Log.

---

## 3. API & Route Catalog

| Route | Method | Auth Requirement | Purpose |
| :--- | :--- | :--- | :--- |
| `/api/v1/health` | `GET` | Public | Server liveness, version, PKINIT readiness flag |
| `/api/v1/auth/policy` | `POST` | Machine mTLS or `X-DomainGate-Machine-Key` | Evaluate AD MFA policy for user & scenario |
| `/api/v1/auth/verify` | `POST` | Machine mTLS or `X-DomainGate-Machine-Key` | Verify TOTP or single-use Recovery Code |
| `/api/v1/auth/push/initiate` | `POST` | Machine mTLS or `X-DomainGate-Machine-Key` | Start Push challenge & return 2-digit `matchNumber` |
| `/api/v1/auth/push/{id}/status` | `GET` | Machine mTLS or API Key + Mandatory HMAC-SHA256 | Poll Push challenge state (strictly bound to authenticated machine) |
| `/api/v1/auth/decision/consume` | `POST` | Machine mTLS or API Key + Mandatory HMAC-SHA256 | Single-use verification & consumption of decision token bound to `(domain, user, machine, scenario)` |
| `/api/v1/auth/enroll/totp/begin` | `POST` | Machine mTLS or API Key + Mandatory HMAC-SHA256 | First-time login-screen TOTP QR matrix provisioning (requires opt-in policy `AllowLoginScreenEnrollment=true` + admin-issued invite code) |
| `/api/v1/auth/enroll/totp/confirm` | `POST` | Machine mTLS or API Key + Mandatory HMAC-SHA256 | Confirm first-time login-screen TOTP code, consume invite, emit security alert & issue single-use decision token |
| `/api/v1/admin/ad/users` | `GET` | MFA-verified Admin session (`SuperAdmin` / `Operator` only) | Live RFC 4515-escaped Active Directory user search for Admin Console picker |
| `/api/v1/admin/users/{id}/login-enrollment-invite` | `POST` / `DELETE` | MFA-verified Admin session (`SuperAdmin` / `Operator` + CSRF) | Issue or revoke time-limited, single-use Argon2id-hashed login-screen QR enrollment invite |
| `/api/v1/admin/accounts` | `GET` / `POST` / `PATCH /{id}` / `POST /{id}/reset-mfa` | MFA-verified `SuperAdmin` + CSRF (+ optional `AdminAllowedCidrs`) | Full admin account lifecycle management with instant session revocation & DB re-validation |
| `/api/v1/auth/pkinit/issue` | `POST` | Machine mTLS or API Key + Mandatory HMAC-SHA256 | Phase 2 seam: request short-lived AD CS logon cert |
| `/api/v1/mobile/challenges/pending` | `GET` | `X-DomainGate-Device-Id` + `Bearer <deviceToken>` | List active Push challenges (omits `matchNumber`) |
| `/api/v1/mobile/challenges/{id}/respond` | `POST` | `X-DomainGate-Device-Id` + `Bearer <deviceToken>` | Submit ECDSA-signed Push approval/denial + match number |
| `/api/v1/admin/login` | `POST` | IP rate-limit + per-account lockout (5 fails -> 15m) | Verify admin password -> issue pre-MFA session |
| `/api/v1/admin/mfa/enroll` & `/mfa/confirm` | `POST` | Pre-MFA session + `X-DomainGate-Csrf: 1` | Mandatory first-login Admin TOTP enrollment & session rotation |
| `/api/v1/admin/login/mfa` | `POST` | Pre-MFA session + `X-DomainGate-Csrf: 1` | Admin TOTP step-up verification & session rotation |
| `/api/v1/admin/accounts` | `POST` | MFA-verified `SuperAdmin` + `X-DomainGate-Csrf: 1` | Provision `SuperAdmin`, `Operator`, or `Auditor` accounts |
| `/api/v1/admin/logout` | `POST` | Admin cookie | Revoke server-side session token |
| `/api/v1/admin/me` | `GET` | Admin cookie | Current admin session identity |
| `/api/v1/admin/dashboard` | `GET` | Admin cookie | 24h metrics, recent audit log, recent push challenges |
| `/api/v1/admin/users` (+ `/{id}`, `/totp`, `/recovery-codes`, `/push-devices`) | `GET/POST/PATCH/DELETE` | Admin cookie + `X-DomainGate-Csrf: 1` on mutations | Manage domain users, TOTP QR enrollment, backup codes & push devices |
| `/api/v1/admin/push-devices/revoke-web-apps` | `POST` | MFA-verified `SuperAdmin` + `X-DomainGate-Csrf: 1` | Incident response: revoke all active web-app (PWA) push devices across all users with mandatory audit reason |
| `/api/v1/admin/push-devices/{id}/approve` & `/reject` | `POST` | MFA-verified `SuperAdmin` + `X-DomainGate-Csrf: 1` | Dual-control second-admin approval (self-approval blocked with `403` via domain+SAM and AD `objectSid` matching) or rejection of pending privileged web-app devices (including devices moved to `Pending` on post-pairing privilege elevation) after out-of-band fingerprint check |
| `/api/v1/admin/policies` (+ `/{id}`) | `GET/POST/PUT` | Admin cookie + `X-DomainGate-Csrf: 1` | Manage priority-ordered AD MFA policies |
| `/api/v1/admin/machines` (+ `/{id}`) | `GET/POST/DELETE` | Admin cookie + `X-DomainGate-Csrf: 1` | Register/rotate/revoke Windows endpoints |
| `/api/v1/admin/audit` | `GET` | Admin cookie | Query filtered audit telemetry |

---

## 4. Database & Schema Map (`DomainGateDbContext`)

| Table | Primary Key | Key Indexes / Constraints | Foreign Keys |
| :--- | :--- | :--- | :--- |
| `Users` | `Id` (`Guid`, client-generated) | `UNIQUE (Domain, SamAccountName)`, `LockoutCount` | — |
| `TotpEnrollments` | `Id` (`Guid`) | `LastUsedTimeStep` monotonic anti-replay | `UserId -> Users.Id` (Cascade) |
| `PushDevices` | `Id` (`Guid`) | `PublicKeySpkiPem` (ECDSA >= P-256), `DeviceTokenHash` | `UserId -> Users.Id` (Cascade) |
| `PushChallenges` | `Id` (`Guid`) | `(UserId, Status, ExpiresAtUtc)` | `UserId -> Users.Id` (Cascade) |
| `RecoveryCodes` | `Id` (`Guid`) | `CodeHash` (Argon2id), `IsUsed` | `UserId -> Users.Id` (Cascade) |
| `RegisteredMachines` | `Id` (`Guid`) | `UNIQUE (Domain, MachineName)`, `UNIQUE (ApiKeyPrefix)`, `INDEX (ClientCertThumbprint)` | — |
| `PolicyRules` | `Id` (`Guid`) | `(IsEnabled, Priority)` | — |
| `AuditEvents` | `Id` (`long` identity) | `(TimestampUtc)`, `(Username, TimestampUtc)` | — |
| `ConsumedDecisionTokens` | `Nonce` (`string[64]`) | `INDEX (ExpiresAtUtc)` (unique PK prevents restart/HA replay) | — |
| `TrustedMachineSessions` | `Id` (`Guid`) | `UNIQUE (UserId, MachineName)`, `INDEX (TrustedUntilUtc)` | `UserId -> Users.Id` (Cascade) |
| `AdminAccounts` | `Id` (`Guid`) | `UNIQUE (Username)`, `TotpKeyVersion` | — |
| `AdminSessions` | `TokenHash` (`string[128]`) | `INDEX (AdminId)`, `INDEX (ExpiresAtUtc)` (SHA-256 opaque session tokens) | — |
| `SelfServiceSessions` | `TokenHash` (`string[128]`) | `INDEX (UserId)`, `INDEX (ExpiresAtUtc)` (DB-backed self-service sessions + push step-up state) | — |
| `RateLimitCounters` | `CounterKey` (`string[300]`) | `INDEX (ExpiresAtUtc)` (lock-free async atomic shared counters) | — |
| `RateLimitEvents` | `Id` (`Guid`) | `INDEX (BucketKey, TimestampUtc)`, `INDEX (ExpiresAtUtc)` (cross-user machine spray markers) | — |
| `UserMachineLockouts` | `Id` (`Guid`) | `UNIQUE (UserId, MachineName)` (per-(user, machine) escalating lockout counter) | — |

---

## 5. Frontend / View Layout (`wwwroot/`)

- **Admin Console (`index.html` + `js/admin.js`)**:
  - Views: `#loginView`, `#appShell`
  - Navigation Tabs (`data-tab` -> section ID): `overview` (`#tab-overview`), `users` (`#tab-users`), `policies` (`#tab-policies`), `machines` (`#tab-machines`), `audit` (`#tab-audit`)
  - Vital DOM Targets: `#overviewAuditBody`, `#overviewPushBody`, `#usersTableBody`, `#enrollmentResult` (inline QR + recovery code grid), `#policiesTableBody`, `#machinesTableBody`, `#machineSecretResult`, `#auditTableBody`, `#globalBanner`
- **Companion Push PWA (`companion.html` + `js/companion.js`)**:
  - Panels: `#enrollPanel` (`#pairForm`), `#activeDevicePanel` (`#pairedDeviceLabel`, `#pairedDeviceId`), `#challengesContainer` (live number-matching approval cards)
