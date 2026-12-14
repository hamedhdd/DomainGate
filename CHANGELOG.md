# Changelog

All notable changes to **DomainGate** are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Semantic Versioning.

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
