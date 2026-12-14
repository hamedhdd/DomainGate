# DomainGate — Domain-Wide Windows 2FA & Passwordless MFA

**DomainGate** is an on-premises, domain-wide multi-factor authentication (MFA) platform for **Windows and Active Directory**, inspired by **REINER SCT Login**.

- **Phase 1 (Shipped in v1.0.0):** Enterprise **Password + 2FA** across Interactive Windows Logon, Workstation Unlock, Remote Desktop (RDP), and UAC Elevation (`CPUS_LOGON`, `CPUS_UNLOCK_WORKSTATION`, `CPUS_CREDUI`) with **TOTP (RFC 6238)**, **Push Approval with 2-Digit Number Matching**, and **Single-Use Recovery Codes**.
- **Phase 2 (Architected Upgrade Seam):** Clean `IPkinitCertificateIssuer` and `AuthCompletionMode.PkinitCertificateIssued` interfaces ready for AD CS Enrollment Agent short-lived smartcard certificates (`SMARTCARD_REQUIRED` + Kerberos PKINIT) to transition to true domain-wide passwordless authentication.

---

## Architecture Overview

```text
Windows Endpoint (LogonUI / ConsentUI)
  └─ DomainGateCP.dll (C++20 Credential Provider v2 + Filter)
       ├─ 1. Pre-validates AD password via LogonUserW(LOGON32_LOGON_NETWORK)
       ├─ 2. Authenticates endpoint over TLS 1.2/1.3 (mTLS or Machine Key)
       ├─ 3. Evaluates domain policy & verifies TOTP / Push / Recovery Code
       └─ 4. Packs KERB_INTERACTIVE_UNLOCK_LOGON and scrubs memory (SecureZeroMemory)

DomainGate Central Auth Server (.NET 9 / Windows Service / Kestrel)
  ├─ DomainGate.Core           (SOLID interfaces, TOTP, Argon2id, ECDSA P-256, Rate Limiter, Policy Engine)
  ├─ DomainGate.Infrastructure (EF Core SQLite/SQL Server/PostgreSQL, AES-256-GCM+DPAPI vault, LDAPS AD)
  └─ DomainGate.Server         (Auth API, Mobile Push API, Admin Console, Web Crypto Companion Push PWA)
```

---

## Prerequisites

- **Build Machine:**
  - .NET 9 SDK (`dotnet --version`)
  - Visual Studio 2022 with MSVC x64 C++20 build tools & Windows 10/11 SDK (`credentialprovider.h`)
  - WiX Toolset v5 (`dotnet tool install -g wix`) for building the MSI package
- **Production Deployment:**
  - Windows Server 2019/2022/2025 (or Linux for Kestrel) hosting `DomainGate.Server` behind a valid enterprise PKI TLS 1.2/1.3 certificate
  - Active Directory with LDAPS (TCP 636) enabled
  - Windows 10/11 / Server endpoints (x64)

---

## Quick Start (Build & Test Locally)

### 1. Build and Test the .NET 9 Server & Security Suite
```powershell
dotnet build DomainGate.sln
dotnet test DomainGate.sln
```

### 2. Build the Native C++20 Credential Provider & Safe COM Harness
```powershell
powershell -ExecutionPolicy Bypass -File src\DomainGate.CredentialProvider\build-native.ps1 -Configuration Release
```
Outputs:
- `out\native\Release\DomainGateCP.dll`
- `out\native\Release\DomainGate.CpTestHarness.exe`

### 3. Build the Domain-Deployable WiX v5 MSI Installer
```powershell
powershell -ExecutionPolicy Bypass -File deploy\msi\build-msi.ps1
```
Output:
- `dist\DomainGateEndpoint-1.0.0-x64.msi`

### 4. Run `DomainGate.Server` Locally
```powershell
$env:DomainGate__BootstrapAdminUser = "admin"
$env:DomainGate__BootstrapAdminPassword = "<choose-a-strong-password>"
dotnet run --project src\DomainGate.Server
```
Open `http://127.0.0.1:8443/` for the **Admin Console** and `http://127.0.0.1:8443/companion.html` for the **Companion Push Approver PWA**.  
*(If `DomainGate__BootstrapAdminPassword` is omitted, a random one-time password is written to `data/initial-admin-password.txt` on first run.)*

---

## Configuration Reference (`appsettings.json`)

| Key | Default | Description |
| :--- | :--- | :--- |
| `Database:Provider` | `Sqlite` | `Sqlite` (single node, WAL enabled), `SqlServer`, or `Postgres` (multi-node HA) |
| `Database:ConnectionString` | `data/domaingate.db` | Connection string for chosen provider |
| `ActiveDirectory:Mode` | `Local` | `Ldaps` (production AD over TLS 636) or `Local` (non-domain dev/test) |
| `ActiveDirectory:DomainController` | `dc01.corp.local` | FQDN of Domain Controller (must match TLS certificate SAN) |
| `ActiveDirectory:BaseDn` | `DC=corp,DC=local` | LDAP search base DN |
| `DomainGate:MasterKeyBase64` | *(DPAPI auto-generated)* | Optional 32-byte Base64 master key (env `DOMAINGATE_MASTER_KEY_B64`) for HA clusters |

---

## Domain-Wide Endpoint Deployment (GPO / MSI)

> **Safety Warning:** Always validate `DomainGateCP.dll` in an isolated AD Lab VM with WinRM enabled before rolling out via GPO to production workstations.

1. **Copy ADMX Templates:** Copy `deploy\gpo\DomainGate.admx` and `deploy\gpo\en-US\DomainGate.adml` to `\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions\`.
2. **Configure GPO:** Under *Computer Configuration -> Administrative Templates -> DomainGate MFA*, set:
   - **Authentication Server Connection:** `https://mfa.corp.local:8443`, default NetBIOS domain, and optional AD CS machine certificate thumbprint for mTLS.
   - **Protected Logon Scenarios:** Enable Logon, Unlock, RDP, and UAC as required.
   - **Failure Mode:** Keep **Fail-Closed** (`FailOpenOnServerError = 0`) in production.
3. **Deploy MSI Silently:**
   ```powershell
   msiexec /i DomainGateEndpoint-1.0.0-x64.msi /qn SERVERURL="https://mfa.corp.local:8443" DEFAULTDOMAIN="CORP"
   ```
4. **Register Machine Key (if not using mTLS):**
   ```powershell
   Import-Module "C:\Program Files\DomainGate\PowerShell\DomainGate.psd1"
   Register-DomainGateMachine -ServerUrl "https://mfa.corp.local:8443" -MachineApiKey "<key-from-console>"
   Get-DomainGateStatus
   Test-DomainGateConnection
   ```
5. **Emergency Rollback (Safe Mode or Remote WinRM):**
   ```powershell
   powershell -ExecutionPolicy Bypass -File deploy\scripts\Uninstall-DomainGateLab.ps1
   ```

---

## Security Boundaries & Hardening Checklist

- **Phase 1 vs. Phase 2:** Phase 1 Credential Provider enforces 2FA on interactive UI logons (Console, Unlock, UAC, non-NLA RDP). Non-interactive network logons (SMB, WinRM, LDAP) remain password-authenticated until Phase 2 PKINIT (`SMARTCARD_REQUIRED`) is enabled.
- **Physical Safe Mode:** Pair DomainGate endpoints with BitLocker, UEFI/BIOS passwords, and Windows LAPS to prevent physical Safe Mode bypasses.
- **Native Hardening:** `DomainGateCP.dll` compiles with `/W4 /WX /GS /guard:cf /sdl /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA`, enforces strict TLS 1.2/1.3 without certificate-bypass flags, validates AD passwords via `LogonUserW` before dispatching Push notifications, and scrubs secrets with `SecureZeroMemory`.
- **Secrets at Rest:** TOTP seeds and machine HMAC secrets are AES-256-GCM encrypted using HKDF-separated keys protected via Windows DPAPI (`LocalMachine`) or cluster KEK; recovery codes, device tokens, and admin passwords use Argon2id (`m=32 MiB, t=2, p=1`).
