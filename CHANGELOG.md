# Changelog

All notable changes to **DomainGate** are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Semantic Versioning.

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
