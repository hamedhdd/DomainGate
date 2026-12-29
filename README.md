# DomainGate — Domain-Wide Windows 2FA & Passwordless MFA

**DomainGate** is an on-premises, domain-wide multi-factor authentication (MFA) platform for **Windows and Active Directory**, inspired by **REINER SCT Login**.

- **Phase 1 (Shipped in v1.5.4):** Enterprise **Password + 2FA** across Interactive Windows Logon, Workstation Unlock, **Remote Desktop (RDP with NLA enabled — single-password 2FA-only tile on both fresh `CPUS_LOGON` and session-reconnect `CPUS_UNLOCK_WORKSTATION` via `UpdateRemoteCredential` + `SetSerialization` + `CredProtect` passthrough, as well as non-NLA RDP)**, and UAC Elevation (`CPUS_LOGON`, `CPUS_UNLOCK_WORKSTATION`, `CPUS_CREDUI` covering `CREDUIWIN_ENUMERATE_ADMINS`, `CREDUIWIN_SECURE_PROMPT`, and `consent.exe`) with **TOTP (RFC 6238)**, **First-Time In-Login-Screen QR Code Enrollment** (`CPFT_TILE_IMAGE` + Base32 fallback), **Live Active Directory User Picker & Read-Only Managed Domain**, **Push Approval with 2-Digit Number Matching**, **Single-Use Recovery Codes**, and a self-contained **Domain Controller / Active Directory Setup Wizard** (native WPF GUI + Server Core PowerShell CLI, live-verified on Windows Server 2025 AD DC).
- **Phase 2 (Architected Upgrade Seam):** Clean `IPkinitCertificateIssuer` and `AuthCompletionMode.PkinitCertificateIssued` interfaces ready for AD CS Enrollment Agent short-lived smartcard certificates (`SMARTCARD_REQUIRED` + Kerberos PKINIT) to transition to true domain-wide passwordless authentication.

> **Deployment & Relay Guides:**
> - [docs/DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md) — 5-minute lab setup to production Active Directory GPO/MSI rollout
> - [docs/RELAY_DEPLOYMENT_GUIDE.md](docs/RELAY_DEPLOYMENT_GUIDE.md) — Dedicated single-tenant Push Relay (Docker/Linux/Windows) & native Android APK builds (`v2.4.0+`)
> - [docs/RELAY_PROTOCOL_SPEC.md](docs/RELAY_PROTOCOL_SPEC.md) — Frozen `DGv2` zero-knowledge Relay, ECIES & biometric approval protocol specification + [docs/relay-test-vectors.json](docs/relay-test-vectors.json)

---

## Visual Walkthrough (Previews)

### 1. Windows 11 / Server 2025 Logon Screen & First-Time Modeless QR Enrollment
Strict allowlist filtering hides Windows Password, Windows Hello PIN/biometrics, Smartcard, and unapproved third-party tiles. For invited first-time users, `DomainGateCP.dll` launches a non-blocking modeless QR enrollment card beside the focused 6-digit TOTP input box (with manual Base32 fallback and zero nested LogonUI message loops). For Push MFA, approving the 3-number tap prompt on Android automatically submits the Windows sign-in (`ICredentialProviderEvents::CredentialsChanged` one-shot auto-logon) without pressing Enter.

![Windows 11 LogonUI running DomainGate MFA Credential Provider with modeless QR enrollment](docs/screenshots/windows11-logon.jpg)

### 2. Universal iPhone (iOS 16.4+) & Android Push PWA (Company Static Origin `PwaOrigin` or Opt-In `Relay /app/`)
Opt-in (`Relay:EnablePwa = false` by default; **recommended** to host on a company-controlled static origin via `DomainGate:Relay:PwaOrigin` + `Relay:AllowedPwaCorsOrigins`) Progressive Web App working on **both iPhone (Safari → Add to Home Screen) and Android** with zero App Store review, zero Apple Developer account, and zero Firebase setup. Both WebAuthn `create()` registration (`attestationObject` + `clientDataJSON` + COSE key extraction) and every **Approve**, **Deny**, and **Fraud** decision (`navigator.credentials.get`, `UV=1`, `challenge = SHA-256(DGv2 canonical)`, monotonic `signCount`) are verified directly by the **Domain Controller**—so a compromised Relay cannot silently approve sign-ins, and synced passkeys remain safe because per-challenge nonces are ECIES-encrypted to the paired device's local ECDH key. Controlled by the opt-in **Allow web-app authenticators** policy (default `false`); privileged/Tier-0 AD accounts are blocked by default and can opt in **only** when the server config file switch (`DomainGate:Security:AllowPrivilegedWebAppAuthenticators`), per-rule SuperAdmin flag, separate `PwaOrigin` host, and second-admin out-of-band fingerprint approval are all satisfied—including automatic `403` + `Pending` quarantine if a user becomes privileged after pairing, domain + AD `objectSid` self-approval blocking, SIEM `SecurityAlert_PrivilegedWebAppApproval` on every approval, and one-click SuperAdmin **Revoke all web-app devices** incident response (see [docs/RELAY_DEPLOYMENT_GUIDE.md](docs/RELAY_DEPLOYMENT_GUIDE.md)). Uses pure .NET 9 **W3C Web Push (RFC 8291 `aes128gcm` + RFC 8292 VAPID)** for lock-screen push alerts. *(Home Screen installation is enforced for iOS Web Push & persistent storage reliability, not as a security boundary.)*

![DomainGate Universal iOS and Android Push PWA in Dark and Light themes](docs/screenshots/pwa-authenticator.jpg)

### 3. Admin Console — Live AD Picker, Policy Login QR & Pairing Codes (`/`)
Protected by mandatory Admin TOTP MFA, optional management CIDR allowlist (`DomainGate:AdminAllowedCidrs`), per-account lockout, and `SuperAdmin` / `Operator` / `Auditor` RBAC—featuring live Active Directory user lookup, one-click **Login QR** policy toggles, one-time login invites, and one-time phone pairing codes.

![DomainGate Admin Console Users and Enrollment](docs/screenshots/admin-console-overview.jpg)

### 4. Domain Controller & AD Setup Wizard (`DomainGate.SetupWizard.exe`)
Native WPF setup wizard (with Server Core PowerShell parity in `deploy/scripts/Install-DomainGateDC.ps1`) that auto-detects your Active Directory domain and Tier-0 DC role, tests LDAPS (`636`) / `LdapKerberos` (`389`), configures custom Tier-0 `ExtraPrivilegedGroups` and `AdminAllowedCidrs`, audits `LocalMachine\My` TLS certificates, hardens NTFS ACLs and Domain-only Firewall rules, deploys GPO ADMX/ADML templates into SYSVOL, creates an unlinked Fail-Closed GPO and AD security groups, and stages the endpoint MSI.

![DomainGate Domain Controller Setup Wizard](docs/screenshots/dc-setup-wizard.png)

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
  ├─ DomainGate.Core           (SOLID interfaces, TOTP, Argon2id, ECDSA P-256 DGv2, Rate Limiter, Policy Engine)
  ├─ DomainGate.Relay.Protocol (Shared DGv2 wire contracts, P-256 ECIES pairing/challenge encryption, key-fingerprint confirmation, server-signed responses)
  ├─ DomainGate.Infrastructure (EF Core SQLite/SQL Server/PostgreSQL, AES-256-GCM+DPAPI vault, RelayKeyStore, LDAPS AD)
  ├─ DomainGate.Server         (Auth API, Outbound-Only WSS:443 RelayConnector, Admin Console)
  ├─ DomainGate.Relay          (Standalone single-tenant zero-knowledge public Relay + FCM HTTP v1 wake-up sender)
  ├─ mobile/android            (Native Kotlin Jetpack Compose Authenticator — StrongBox/Keystore BiometricPrompt CryptoObject, ECIES, offline QR scanner, FLAG_SECURE)
  └─ DomainGate.SetupWizard    (WPF GUI + Server Core PowerShell wizard for DC / AD service, TLS, SYSVOL & GPO)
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
- `out\native\Release\DomainGateCP.dll` *(Production DLL — zero test hooks, strict HTTPS + CNG HMAC-SHA256)*
- `out\native\TestBuild\DomainGateCP.Test.dll` *(Test-only DLL compiled with `DOMAINGATE_ENABLE_TEST_HOOKS`)*
- `out\native\TestBuild\DomainGate.CpTestHarness.exe`

### 3. Build the Domain-Deployable WiX v5 MSI Installer
```powershell
powershell -ExecutionPolicy Bypass -File deploy\msi\build-msi.ps1
```
Output:
- `dist\DomainGateEndpoint-1.5.4-x64.msi`

### 4. Automated Domain Controller & Active Directory Setup Wizard (GUI or Server Core)
Run the native self-contained WPF setup wizard on any Windows Server (no separate `.NET` or ASP.NET Core runtime install required; member server recommended for large forests, direct Domain Controller install live-verified on Windows Server 2025 with dedicated gMSA):
```powershell
# Interactive GUI wizard (run from extracted DomainGateSetupWizard-1.5.4-win-x64.zip or built output)
.\DomainGate.SetupWizard.exe
```
Or run the headless **Server Core PowerShell CLI wizard** (supports interactive prompts, `-NonInteractive`, `-DryRun`, and `-Uninstall`):
```powershell
# Safe simulation (makes zero system modifications)
powershell -ExecutionPolicy Bypass -File deploy\scripts\Install-DomainGateDC.ps1 -NonInteractive -DryRun

# Live installation on a Domain Controller / AD member server (elevated Administrator)
powershell -ExecutionPolicy Bypass -File deploy\scripts\Install-DomainGateDC.ps1
```

### 5. Run `DomainGate.Server` Locally (Dev / Evaluation)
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
| `ActiveDirectory:Mode` | `Local` | `Ldaps` (production AD over TLS 636), `LdapKerberos` (Kerberos Signing+Sealing encrypted LDAP 389 for DCs without AD CS), or `Local` (non-domain dev/test) |
| `ActiveDirectory:DomainController` | `dc01.corp.local` | FQDN of Domain Controller (must match TLS certificate SAN) |
| `ActiveDirectory:BaseDn` | `DC=corp,DC=local` | LDAP search base DN |
| `DomainGate:MasterKeyBase64` | *(DPAPI auto-generated)* | Optional 32-byte Base64 master key (sealed DPAPI in `data\master.key.dpapi` by the setup wizard, or via `DOMAINGATE_MASTER_KEY_B64` in containers) |
| `DomainGate:Tls:CertificateThumbprint` | *(optional)* | Exact 40-hex SHA-1 thumbprint in `LocalMachine\My` for Kestrel HTTPS binding (prevents `Subject` substring drift; `AllowInvalid: false`) |
| `DomainGate:AdminAllowedCidrs` | *(all)* | Optional array of management IPv4/IPv6 CIDR subnets (e.g. `["127.0.0.1/32","::1/128","10.0.10.0/24"]`) allowed to reach `/api/v1/admin/*`; server refuses to start if any entry is malformed |
| `ActiveDirectory:ExtraPrivilegedGroups` | `[]` | Optional array of extra Tier-0 AD group SIDs/DNs restricted to `SuperAdmin` (in addition to `adminCount=1` and built-in Tier-0 groups) |

---

## Domain-Wide Endpoint Deployment (GPO / MSI)

> **Safety Warning:** Always validate `DomainGateCP.dll` in an isolated AD Lab VM with WinRM enabled before rolling out via GPO to production workstations.

1. **Copy ADMX Templates:** Copy `deploy\gpo\DomainGate.admx` and `deploy\gpo\en-US\DomainGate.adml` to `\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions\`.
2. **Configure GPO:** Under *Computer Configuration -> Administrative Templates -> DomainGate MFA*, set:
   - **Authentication Server Connection:** `https://mfa.corp.local:8443`, default NetBIOS domain, and optional AD CS machine certificate thumbprint for mTLS.
   - **Protected Logon Scenarios:** Enable Logon, Unlock, RDP, and UAC as required.
   - **Failure Mode:** Keep **Fail-Closed** (`FailOpenOnServerError = 0`) in production.
3. **Deploy MSI Silently (wait for completion in PowerShell):**
   ```powershell
   Start-Process msiexec.exe -Wait -ArgumentList '/i "DomainGateEndpoint-2.0.0-x64.msi" /qn SERVERURL="https://mfa.corp.local:8443" DEFAULTDOMAIN="CORP"'
   ```
4. **Register Machine Key & Mandatory HMAC Signing Key (if not using mTLS):**
   ```powershell
   Import-Module "C:\Program Files\DomainGate\PowerShell\DomainGate.psd1"
   Register-DomainGateMachine -ServerUrl "https://mfa.corp.local:8443" -MachineApiKey "<api-key-from-console>" -MachineHmacKey "<hmac-base64-from-console>"
   Get-DomainGateStatus
   Test-DomainGateConnection
   ```
5. **Emergency Rollback (Remote WinRM):**
   `AllowSafeModeBypass` defaults to `0` (disabled) so Windows Safe Mode stays guarded by DomainGate; use remote **WinRM** (`Invoke-Command`) for emergency recovery:
   ```powershell
   Invoke-Command -ComputerName WKSTN-01 -FilePath .\deploy\scripts\Uninstall-DomainGateLab.ps1
   ```

---

## Security Boundaries & Hardening Checklist

- **Phase 1 vs. Phase 2 & NLA RDP:** Phase 1 Credential Provider uses strict allowlist filtering (blocking Windows Password, Hello PIN/Biometrics, Smartcard, and unapproved tiles) for interactive Console, Unlock, UAC (`CREDUIWIN_ENUMERATE_ADMINS`), and non-NLA RDP. Because RDP with **Network Level Authentication (CredSSP)** authenticates before `LogonUI` runs on the target host and AD accounts still have passwords, enforce NLA RDP MFA via RD Gateway / NPS RADIUS or migrate to **Phase 2 PKINIT (`SMARTCARD_REQUIRED`)**, which also eliminates non-interactive SMB/WinRM/LDAP password bypasses.
- **Admin Console Security:** Enforces mandatory Admin TOTP MFA enrollment/step-up with session token rotation, 5-attempt / 15-minute per-account lockout, CSRF headers, and `SuperAdmin` / `Operator` / `Auditor` RBAC.
- **Native Hardening:** Production `DomainGateCP.dll` contains zero test hooks, compiles with `/W4 /WX /GS /guard:cf /sdl /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA`, signs every API-key request with Windows CNG HMAC-SHA256, verifies single-use decision tokens server-side (`/api/v1/auth/decision/consume`), keeps HTTP 4xx/5xx strictly fail-closed even in fail-open pilot mode, and scrubs secrets via `SecureZeroMemory`.
- **Secrets at Rest & Anti-DoS Token Hashing:** TOTP seeds and machine HMAC secrets are AES-256-GCM encrypted using HKDF-separated keys protected via Windows DPAPI (`LocalMachine`) or cluster KEK. Human-entered secrets (admin passwords, recovery codes, login invites, and mobile pairing codes) use Argon2id (`m=32 MiB, t=2, p=1`), while high-entropy random tokens (machine API keys and mobile device bearer tokens) use constant-time server-keyed HMAC-SHA256 (`hmac-sha256-v1$`) with pre-auth per-IP rate limiting so unauthenticated floods cannot trigger Argon2id CPU/memory exhaustion.
- **Mobile Companion Pairing & Network Isolation:** Phones pair via one-time admin-issued pairing codes redeemed at `POST /api/v1/mobile/pair` (no admin cookie ever touches a user's phone, and `/api/v1/admin/*` stays locked behind `DomainGate:AdminAllowedCidrs`). In production, avoid exposing a Domain Controller directly to Wi-Fi/VPN phones: place a reverse proxy (IIS ARR, Nginx, or Caddy) in front of the auth server that forwards **only** `/api/v1/mobile/*`, `/companion.html`, `/css/app.css`, and `/js/companion.js` to the internal server while blocking `/api/v1/admin/*` and `/api/v1/auth/*` from mobile subnets.
- **Multi-Node Failover, Auto-Enroll & SIEM Syslog Notes:**
  - Multi-server endpoint failover (`SecondaryServerUrls`, failing over on transport errors and HTTP `503`) requires all auth server nodes to share a **SQL Server or PostgreSQL** database and the same HA master key (`master.key.dpapi`); per-node SQLite databases do not share push challenges or decision tokens.
  - Opt-in workstation auto-enrollment (`DomainGate:EnableMachineAutoEnroll=true`) defaults to **Kerberos/Negotiate** (`Request-DomainGateAutoEnroll` running as `SYSTEM`). If `DomainGateAuthServer` runs as a **gMSA**, register its HTTP SPN (`setspn -S HTTP/<server-fqdn> <domain>\<gmsa>$`) so workstations obtain a Kerberos ticket for the gMSA instead of falling back to NTLM. To also permit mTLS machine certificates for auto-enrollment, explicitly pin your enterprise Issuing CA SHA-1 thumbprint(s) in `DomainGate:AutoEnrollAllowedIssuerThumbprints` (public CAs are never accepted).
  - Optional RFC 5424 Syslog output (`DomainGate:Monitoring:SyslogHost`) transmits plaintext UDP/TCP containing usernames and client IPs—use it only inside a trusted internal management network or route through a local TLS syslog forwarder.

---

## License

DomainGate is open-source software licensed under the [MIT License](LICENSE).





