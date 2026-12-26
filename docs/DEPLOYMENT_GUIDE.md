# DomainGate v1.5.4 — Step-by-Step Deployment & Usage Guide

This guide walks you from a **5-minute local lab test** all the way to a **production Active Directory domain-wide rollout**, including TLS/LDAPS hardening, Break-Glass safety, GPO/MSI deployment, and emergency rollback.

---

## Before You Start: Safety Rules

1. **Never install `DomainGateEndpoint-1.5.4-x64.msi` directly on your primary workstation first.** Always validate on a domain-joined test VM with **WinRM enabled** (`Enable-PSRemoting -Force`) so you can roll back remotely if anything is misconfigured.
2. **Always create at least one Break-Glass account** (marked `Break-Glass` in DomainGate) before enabling MFA policies on Domain Admins.
3. **Production endpoints must use HTTPS (TLS 1.2/1.3).** The production `DomainGateCP.dll` refuses plain HTTP unconditionally.
4. **Know the Phase 1 security boundary:** Phase 1 enforces 2FA on interactive UI logons (Console, Lock Screen, UAC elevation, RDP with NLA enabled for both fresh logons and session reconnects as well as non-NLA RDP). Non-interactive protocols (SMB, WinRM, LDAP) require firewall/network segmentation controls until Phase 2 PKINIT (`SMARTCARD_REQUIRED`) is enabled.

---

## Part 1 — Download or Build the Release

### Option A: Use Prebuilt Artifacts from GitHub Release (`v1.5.4`)
Download from [GitHub Releases (`v1.5.4`)](https://github.com/hamedhdd/DomainGate/releases/tag/v1.5.4):
- `DomainGateSetupWizard-1.5.4-win-x64.zip` — Self-contained all-in-one Domain Controller / AD Setup Wizard (`DomainGate.SetupWizard.exe` WPF GUI + `Install-DomainGateDC.ps1` Server Core CLI + self-contained server, GPO ADMX/ADML, and endpoint MSI — zero `.NET` runtime prereqs)
- `DomainGateServer-1.5.4-win-x64.zip` — Standalone self-contained Central Auth Server + Admin Console + Companion Push PWA
- `DomainGateEndpoint-1.5.4-x64.msi` — Windows x64 Credential Provider v2 installer (GPO-ready)
- `SHA256SUMS-1.5.4.txt` — Verify integrity before deploying:
  ```powershell
  Get-FileHash .\DomainGateSetupWizard-1.5.4-win-x64.zip, .\DomainGateEndpoint-1.5.4-x64.msi, .\DomainGateServer-1.5.4-win-x64.zip -Algorithm SHA256
  ```

### Option B: Build from Source
Prerequisites: **.NET 9 SDK**, **Visual Studio 2022 (MSVC C++20 x64 + Windows 10/11 SDK)**, **WiX v5** (`dotnet tool install -g wix`).

```powershell
git clone https://github.com/hamedhdd/DomainGate.git
cd DomainGate

# 1. Build and run all 37 .NET unit, setup & live Kestrel TLS tests
dotnet test DomainGate.sln --nologo

# 2. Build hardened native Production DLL, Test DLL, and safe COM Harness
powershell -ExecutionPolicy Bypass -File src\DomainGate.CredentialProvider\build-native.ps1 -Configuration Release

# 3. Build x64 GPO-deployable MSI
powershell -ExecutionPolicy Bypass -File deploy\msi\build-msi.ps1
```

---

## Part 2 — Quick 5-Minute Local Lab Walkthrough (No AD Required)

Run the Auth Server locally to explore the Admin Console, TOTP enrollment, Companion Push PWA, and safe COM testing without modifying Windows logon.

### Step 1: Start `DomainGate.Server`
```powershell
$env:DomainGate__BootstrapAdminUser = "secadmin"
$env:DomainGate__BootstrapAdminPassword = "ChangeMe-Lab-Admin!2026"
dotnet run --project src\DomainGate.Server
```
Verify health:
```powershell
Invoke-RestMethod http://127.0.0.1:8443/api/v1/health
# Expected: status = healthy, version = 1.2.2
```

### Step 2: Sign In & Enroll Mandatory Admin TOTP MFA
1. Open `http://127.0.0.1:8443/` in your browser.
2. Enter `secadmin` and your bootstrap password, then click **Continue**.
3. On first login, DomainGate enforces **mandatory Admin MFA**:
   - Scan the QR code with any RFC 6238 authenticator app (REINER SCT Authenticator, Microsoft Authenticator, Google Authenticator, 2FAS, etc.).
   - Enter the live 6-digit code and click **Verify and sign in**.
   - Your session rotates to an MFA-verified `SuperAdmin` session.

### Step 3: Add a Test User & Enroll 2FA Factors
1. Open **Users and factors** in the left sidebar.
2. Under **Add domain user**, enter Domain `CORP`, sAMAccountName `alice`, Display name `Alice Chen`, and click **Add user**.
3. Click **Enroll TOTP** on `CORP\alice`, scan the QR code with an authenticator app, enter a 6-digit code, and click **Confirm enrollment**.
4. Click **Recovery codes** on `CORP\alice` to generate 10 single-use Argon2id-hashed backup codes (save them offline; they are shown once).

### Step 4: Pair the Companion Push Approver PWA
1. In the same browser (signed in as admin), click **Companion Push PWA** in the sidebar (opens `/companion.html`).
2. Copy `alice`'s User ID (or query `GET /api/v1/admin/users`) into **User ID**, enter a device label (e.g. `Work Phone`), and click **Generate ECDSA key and pair**.
3. Your browser generates a non-extractable **ECDSA P-256** key pair in IndexedDB/Web Crypto and starts listening for Windows login Push prompts.

### Step 5: Register a Test Workstation & Run the Safe COM Harness
1. In the Admin Console, open **Endpoints**, enter Domain `CORP` and Computer name `$env:COMPUTERNAME`, and click **Register endpoint**.
2. Copy the one-time **API Key** and **HMAC Key (Base64)**.
3. Run the user-mode COM harness (loads `DomainGateCP.Test.dll` safely outside `LogonUI.exe`):
   ```powershell
   .\out\native\TestBuild\DomainGate.CpTestHarness.exe `
     --dll .\out\native\TestBuild\DomainGateCP.Test.dll `
     --prod-dll .\out\native\Release\DomainGateCP.dll `
     --server-url "http://127.0.0.1:8443" `
     --machine-key "<API_KEY>" `
     --hmac-key "<HMAC_BASE64>" `
     --user "CORP\alice" `
     --totp "<LIVE_6_DIGIT_TOTP>"
   ```
   You should see `ALL_HARDENED_COM_HARNESS_CHECKS_PASSED` and the live event immediately appear in the Admin Console **Overview** and **Audit log** tabs.

---

## Part 3 — Production Active Directory Deployment

### Option A (Recommended): Automated Domain Controller / AD Setup Wizard

Download and extract `DomainGateSetupWizard-1.5.4-win-x64.zip` from the latest GitHub Release onto your target Windows Server (dedicated domain-joined member server recommended for Tier-0 isolation in large forests; direct Domain Controller installation is supported for lab/small-domain deployments and defaults to a dedicated gMSA `CORP\gmsa-domaingate$`).

1. **Windows Server with Desktop Experience (GUI Wizard):**
   - Launch `DomainGate.SetupWizard.exe` (starts unprivileged for safe inspection and Dry-Run; click **Restart as Administrator** before live execution).
   - Step through **1. Environment & Pre-flight** -> **2. Active Directory & LDAPS** (use `Ldaps` on port `636` when AD CS / a DC TLS cert is installed, or switch to `LdapKerberos` on port `389` for encrypted Kerberos Signing+Sealing on fresh DCs without AD CS yet, and click **Test AD connection**) -> **3. TLS Certificate & Database** (select a valid AD CS Enterprise PKI certificate from `LocalMachine\My` or generate a lab-only ECDSA P-256 cert, which also installs its public cert into `LocalMachine\Root` for strict `AllowInvalid=false` validation) -> **4. Service, GPO & Staging** (use a dedicated AD gMSA on Domain Controllers — single-DC forests automatically initialize the KDS Root Key — or `NT SERVICE\DomainGateAuthServer` on standalone/member servers) -> **5. Review & Install** (run **Dry-Run** first, then uncheck Dry-Run and click **Install DomainGate**).
   - The wizard automatically locks down NTFS ACLs on **both** the install folder (`ReadAndExecute` for service account; zero `Users`/`Authenticated Users` access) and `data\` (`Modify`), seals any supplied HA cluster master key via DPAPI into `data\master.key.dpapi`, grants TLS private-key `Read` ACL to the service account, pins Kestrel to the exact selected certificate thumbprint (`DomainGate:Tls:CertificateThumbprint`), installs & starts `DomainGateAuthServer`, creates a Domain-profile-only firewall rule on TCP `8443`, deploys `DomainGate.admx`/`adml` to SYSVOL Central Store, creates an **unlinked** Fail-Closed `DomainGate MFA Policy` GPO, creates AD security groups (`DomainGate-MFA-Users`, `DomainGate-BreakGlass`), stages the endpoint MSI, and verifies `https://<fqdn>:8443/api/v1/health`.
2. **Windows Server Core / Automated CI (PowerShell CLI Wizard):**
   ```powershell
   # Preview every action with zero system modifications
   powershell -ExecutionPolicy Bypass -File deploy\scripts\Install-DomainGateDC.ps1 -NonInteractive -DryRun

   # Interactive Server Core wizard (elevated Administrator)
   powershell -ExecutionPolicy Bypass -File deploy\scripts\Install-DomainGateDC.ps1

   # Unattended deployment with enterprise cert & MSI share staging
   powershell -ExecutionPolicy Bypass -File deploy\scripts\Install-DomainGateDC.ps1 `
     -NonInteractive -ListenFqdn "mfa.corp.local" -Port 8443 `
     -DomainControllerFqdn "dc01.corp.local" -MsiStagingDir "\\files01.corp.local\Deploy\DomainGate"

   # Clean rollback (removes service + firewall rule, preserves data\ directory)
   powershell -ExecutionPolicy Bypass -File deploy\scripts\Install-DomainGateDC.ps1 -Uninstall
   ```
3. Retrieve the bootstrap password from `C:\Services\DomainGateServer\data\initial-admin-password.txt`, sign in at `https://<fqdn>:8443/`, enroll your Admin TOTP MFA, delete `initial-admin-password.txt`, and skip directly to **Step 2: Configure Break-Glass Accounts & Domain Policies** below.

---

### Option B: Manual Server Provisioning (Step 1)

1. **Publish & extract the server** to `C:\Services\DomainGateServer`:
   ```powershell
   dotnet publish src\DomainGate.Server\DomainGate.Server.csproj -c Release -o C:\Services\DomainGateServer
   # Or extract DomainGateServer-1.5.4-win-x64.zip to C:\Services\DomainGateServer
   ```

2. **Issue an Enterprise PKI TLS Certificate (AD CS):**
   - Enroll a Web Server certificate for the Auth Server's FQDN (e.g. `mfa.corp.local`) with RSA ≥ 2048 or ECDSA P-256+, SHA-256, and matching DNS SAN (`DNS=mfa.corp.local`), installed in `LocalMachine\My`.
   - Ensure all domain workstations trust your Enterprise Root CA via GPO (standard in AD CS).

3. **Configure Production `appsettings.Production.json`** in `C:\Services\DomainGateServer`:
   ```json
   {
     "Urls": "",
     "Database": {
       "Provider": "SqlServer",
       "ConnectionString": "Server=sql01.corp.local;Database=DomainGate;Integrated Security=True;Encrypt=True;TrustServerCertificate=False;"
     },
     "ActiveDirectory": {
       "Mode": "Ldaps",
       "DomainController": "dc01.corp.local",
       "Port": 636,
       "BaseDn": "DC=corp,DC=local",
       "DefaultDomain": "CORP",
       "DnsDomainName": "corp.local",
       "UseKerberosServiceAccount": true
     },
     "DomainGate": {
       "BootstrapAdminUser": "secadmin",
       "Tls": {
         "ListenPort": 8443,
         "CertificateThumbprint": "<40-HEX-CERT-THUMBPRINT>",
         "StoreName": "My",
         "StoreLocation": "LocalMachine",
         "AllowInvalid": false
       }
     }
   }
   ```
   > **Single-server vs. Multi-Node HA:** For a single server, `"Provider": "Sqlite"` works out of the box (WAL mode + DPAPI-protected `data\master.key.dpapi`). For **multi-node HA** behind a load balancer, use **SQL Server** or **PostgreSQL** and set the same 32-byte Base64 cluster master key in `DOMAINGATE_MASTER_KEY_B64` (stored via a hardened gMSA/machine secret store, backed up offline!).
   >
   > Generate a 32-byte HA master key:
   > ```powershell
   > $b = New-Object byte[] 32; [System.Security.Cryptography.RandomNumberGenerator]::Fill($b); [Convert]::ToBase64String($b)
   > ```

4. **Install & Start as a Native Windows Service** (run under a Group Managed Service Account or dedicated least-privilege AD service account that has read access to AD user `memberOf` and SQL DB):
   ```powershell
   sc.exe create DomainGateAuthServer binPath= "C:\Services\DomainGateServer\DomainGate.Server.exe" start= auto DisplayName= "DomainGate MFA Authentication Server"
   sc.exe start DomainGateAuthServer
   ```
   - Restrict `C:\Services\DomainGateServer\data` NTFS ACLs to `SYSTEM`, `Administrators`, and the service account only.
   - Retrieve the one-time initial password from `C:\Services\DomainGateServer\data\initial-admin-password.txt`, sign in at `https://mfa.corp.local:8443/`, enroll your Admin TOTP MFA, and **immediately delete `initial-admin-password.txt`**.
   - Lock down firewall TCP `8443`: allow `/api/v1/auth/*` from domain workstation subnets, and restrict Admin Console access to your management/jump-host VLAN (or reverse proxy).

---

### Step 2: Configure Break-Glass Accounts & Domain Policies

1. In **Users and factors**, add your emergency break-glass domain account(s) (e.g., `CORP\bg-admin`) with **Break-glass exemption** checked (`SuperAdmin` only). Store break-glass credentials in a physical/offline vault and alert on any `BypassBreakGlass` audit event.
2. In **Domain policies**, configure priority-ordered rules (lower priority number evaluates first):
   - **Rule 10 — `Domain Admins Strict`:** Target AD Group `Domain Admins`, Logon + Unlock + RDP + UAC checked, `AllowUnenrolledGrace = false`, `FailBehavior = FailClosed`.
   - **Rule 50 — `Pilot Group`:** Target AD Group `MFA-Pilot-Users`, enable scenarios needed, optionally set `AllowUnenrolledGrace = false` once users have enrolled TOTP/Push.
   - **Rule 100 — `Default Domain MFA`:** Target AD Group `*` (catch-all). Remember: accounts that cannot be resolved in AD or match no rule fail closed (`Deny` or enforced `RequireMfa`), never `Bypass`.
3. Create **Operator** (helpdesk user enrollment) and **Auditor** (read-only SIEM/compliance) admin accounts via `POST /api/v1/admin/accounts` so day-to-day operators cannot alter security policies or break-glass exemptions.
4. Enroll pilot users' TOTP authenticators (hardware tokens like REINER SCT Authenticator / Authenticator mini or phone apps), Companion Push devices, and print/store their recovery codes **before** installing the endpoint MSI on their workstations.

---

### Step 3: Validate on an Isolated Pilot Lab VM First

1. On a domain-joined Windows 10/11 test VM, **confirm remote rollback access works first**:
   ```powershell
   # From your management machine, confirm WinRM works before installing:
   Invoke-Command -ComputerName LAB-VM01 -ScriptBlock { hostname }
   ```
2. Register `LAB-VM01` in the Admin Console (**Endpoints -> Register endpoint**) and copy the **API Key** and **HMAC Key (Base64)** (or enter the VM's AD CS Computer certificate SHA-1 thumbprint for mTLS!).
3. Install the MSI on `LAB-VM01`:
   ```powershell
   Start-Process msiexec.exe -Wait -ArgumentList '/i "DomainGateEndpoint-1.5.4-x64.msi" /qn SERVERURL="https://mfa.corp.local:8443" DEFAULTDOMAIN="CORP"'
   ```
4. Apply the machine credentials securely (DPAPI `LocalMachine` + `SYSTEM`/`Administrators`-only registry ACL):
   ```powershell
   Import-Module "C:\Program Files\DomainGate\PowerShell\DomainGate.psd1"
   Register-DomainGateMachine `
     -ServerUrl "https://mfa.corp.local:8443" `
     -MachineApiKey "<API_KEY>" `
     -MachineHmacKey "<HMAC_BASE64>" `
     -DefaultDomain "CORP"

   Test-DomainGateConnection
   Get-DomainGateStatus
   ```
5. **Run the Lab Verification Checklist on `LAB-VM01`:**
   - [ ] Lock the workstation (`Win+L`) -> confirm ONLY the **DomainGate MFA** tile is shown (Windows Password & Windows Hello PIN are hidden).
   - [ ] Unlock with AD password + 6-digit TOTP code -> succeeds; verify immediate TOTP code reuse is rejected.
   - [ ] Sign out & sign back in using **Send Push Approval** -> verify 2-digit match number appears on `LogonUI`, approve in Companion PWA, submit -> succeeds.
   - [ ] Trigger a **UAC elevation prompt** (Run PowerShell as Administrator) under both `ConsentPromptBehaviorUser = 1` (standard user over-the-shoulder) and `ConsentPromptBehaviorAdmin = 1` (admin self-prompt) -> confirm DomainGate MFA appears and Windows Hello PIN cannot bypass it.
   - [ ] Open a normal SMB share (`\\fileserver\share`) credential prompt -> confirm generic non-UAC CredUI still works normally.
   - [ ] Confirm your Break-Glass account can sign in cleanly.
   - [ ] Test emergency rollback script (`Uninstall-DomainGateLab.ps1`) via remote WinRM so you know recovery works under pressure.

---

### Step 4: Domain-Wide Rollout via Group Policy (GPO)

1. **Install GPO ADMX Templates into AD Central Store:**
   Copy to your Domain Controller:
   - `deploy\gpo\DomainGate.admx` -> `\\<your-domain>\SYSVOL\<your-domain>\Policies\PolicyDefinitions\DomainGate.admx`
   - `deploy\gpo\en-US\DomainGate.adml` -> `\\<your-domain>\SYSVOL\<your-domain>\Policies\PolicyDefinitions\en-US\DomainGate.adml`

2. **Create and Link a GPO** (start with a Pilot OU, then expand to all Workstation & Server OUs):
   Open **Group Policy Management** -> Edit GPO -> **Computer Configuration -> Policies -> Administrative Templates -> DomainGate MFA**:
   - **Authentication Server Connection:**
     - Auth Server HTTPS URL: `https://mfa.corp.local:8443`
     - Default NetBIOS Domain: `CORP`
     - mTLS Machine Certificate Thumbprint: *(optional if deploying per-machine mTLS via AD CS)*
     - HTTP Timeout: `8000` ms
   - **Protected Logon Scenarios:**
     - Check **Interactive Windows logon**, **Workstation unlock**, **Remote Desktop logon**, and **UAC elevation**.
     - Leave **Also intercept non-UAC generic CredUI prompts** unchecked.
     - Leave **Additional allowlisted provider GUIDs** empty unless explicitly authorizing hardware Smartcard/FIDO2 alongside DomainGate.
   - **Failure Mode and Safe Mode Recovery:**
     - Keep **Pilot only: allow login if Auth Server is unreachable** **UNCHECKED** (`Fail-Closed`) in production!
     - Keep **Bypass third-party provider filter in Windows Safe Mode** **UNCHECKED** (`AllowSafeModeBypass=0`, the default) so DomainGate continues guarding Safe Mode logons. Use remote **WinRM** (`Invoke-Command`) from a management workstation for emergency recovery.

3. **Deploy `DomainGateEndpoint-1.5.4-x64.msi` Across the Domain:**
   - Via **GPO Software Installation** (*Computer Configuration -> Policies -> Software Settings -> Software installation -> New -> Package* pointing to a DFS/UNC share holding `DomainGateEndpoint-1.5.4-x64.msi`), OR via **Intune / SCCM / PDQ**:
     ```powershell
     Start-Process msiexec.exe -Wait -ArgumentList '/i "\\fileserver\deploy$\DomainGateEndpoint-1.5.4-x64.msi" /qn SERVERURL="https://mfa.corp.local:8443" DEFAULTDOMAIN="CORP"'
     ```
   - For fleets, **AD CS Machine mTLS certificates** eliminate per-machine API/HMAC key distribution; otherwise automate `Register-DomainGateMachine` during workstation onboarding.

4. **Pair with Endpoint OS Hardening (Mandatory for Production):**
   - Enable **BitLocker** and **Windows LAPS** via GPO/Intune, and keep `AllowSafeModeBypass=0` (default) so DomainGate still enforces MFA in Windows Safe Mode; use remote **WinRM** as the emergency recovery path.
   - **Required GPO for Admin UAC Elevation MFA (`ConsentPromptBehaviorAdmin = 1`):** Windows' default UAC setting (`5`, Consent prompt / Yes-No) does **not** invoke any Credential Provider. To enforce MFA on administrator UAC prompts, configure *Computer Configuration -> Windows Settings -> Security Settings -> Local Policies -> Security Options -> User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode* = **Prompt for credentials on the secure desktop** (`ConsentPromptBehaviorAdmin = 1`).
   - **Offline / Travelling Laptops Warning:** With fail-closed enforcement (`FailOpenOnServerError = 0`), a laptop that cannot reach the DomainGate Auth Server (e.g. off-VPN, airplane, hotel Wi-Fi) cannot complete logon or unlock. For mobile/travelling laptops, deploy **Always-On VPN (Device Tunnel)** / pre-logon VPN so the Auth Server is reachable before logon, or scope a dedicated Mobile Laptops OU with an appropriate offline policy until offline cached TOTP is deployed.
   - Restrict **SMB (445)**, **WinRM (5985/5986)**, and **RDP (3389)** with Windows Firewall rules; use **RD Gateway / NPS** for NLA RDP until Phase 2 PKINIT is deployed.

---

## Part 4 — Day-2 Operations & Emergency Recovery

### Checking Endpoint Status
```powershell
Import-Module "C:\Program Files\DomainGate\PowerShell\DomainGate.psd1"
Get-DomainGateStatus
Test-DomainGateConnection
```

### Upgrading DomainGate Auth Server (SQLite, SQL Server, PostgreSQL)
1. **Back up the database before upgrading.**
   - **SQLite**: Stop `DomainGateAuthServer` and copy `C:\Services\DomainGateServer\data\domaingate.db` (and `-wal`/`-shm` if present) plus `master.key.dpapi` to a safe backup location.
   - **SQL Server / PostgreSQL**: Take a full database backup (`BACKUP DATABASE` / `pg_dump`) before deploying new binaries.
   - **Recommended production setup**: Have a DBA pre-create the `DomainGate` database ahead of time rather than granting `dbcreator` (SQL Server) or `CREATEDB` (PostgreSQL) to the DomainGate service account.
2. **Schema upgrade permissions & multi-node safety**:
   - On startup, DomainGate automatically acquires an exclusive database lock (`sp_getapplock` on SQL Server, `pg_advisory_lock` on PostgreSQL) so multiple HA nodes starting simultaneously never race on `ALTER TABLE`, applies all missing tables and columns idempotently, and verifies every `DbSet` before accepting traffic.
   - **Service readiness monitoring (`v2.3.8+`)**: `DomainGateAuthServer` connects to Windows SCM immediately on boot and performs database connectivity retries (up to 3 minutes for unreachable/booting SQL servers) and schema initialization before opening port `8443`. Consequently, **`Running` in the Windows service list does not yet guarantee readiness** — monitor **`https://<fqdn>:8443/api/v1/health`** (`"status": "healthy"`) as the authoritative readiness signal.
   - Automatic schema upgrades require **`db_ddladmin`** on SQL Server or **table-owner rights** on PostgreSQL.
   - **Least-privilege DBAs (`db_datareader` / `db_datawriter` only):** Generate the exact idempotent SQL script without starting Kestrel or touching the database, and have your DBA apply it before starting the new server version:
     ```powershell
     # SQL Server
     C:\Services\DomainGateServer\DomainGate.Server.exe --print-schema-upgrade-sql sqlserver > upgrade-sqlserver.sql

     # PostgreSQL
     C:\Services\DomainGateServer\DomainGate.Server.exe --print-schema-upgrade-sql postgres > upgrade-postgres.sql
     ```
     If you omit the provider argument, the CLI reads `Database:Provider` from `appsettings.Production.json` / `appsettings.json`.

### Unattended / Silent Installation for Additional HA Nodes
Export a sanitized answer file (without secrets) from Step 5 of the Setup Wizard, then run the wizard headless on peer nodes from an **elevated** PowerShell prompt using `Start-Process -Wait -PassThru`:
```powershell
$p = Start-Process -FilePath "C:\Deploy\DomainGateSetupWizard\DomainGate.SetupWizard.exe" `
  -ArgumentList @(
    '--answers', 'C:\Deploy\domaingate-answers.json',
    '--silent',
    '--ha-key-file', 'C:\Secure\ha-master.key',
    '--db-connstr-file', 'C:\Secure\db-connstr.txt',
    '--tls-thumbprint', '<NODE2_LOCALMACHINE_MY_THUMBPRINT>'
  ) -Wait -PassThru
Write-Host "Setup exit code: $($p.ExitCode)"
```
You can also pass the database connection string via the `DOMAINGATE_DB_CONNSTR` environment variable instead of `--db-connstr-file`. Masked logs are written to `%ProgramData%\DomainGate\Setup\` (ACL restricted to `SYSTEM` and `Administrators`).

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Installation succeeded |
| `1` | Runtime installation failure (check `%ProgramData%\DomainGate\Setup\setup-silent-*.log`) |
| `2` | Missing/invalid answer file, redacted DB connection string without override, or certificate/field validation error |
| `3` | Administrator elevation required (re-run from an elevated prompt) |

### Emergency Uninstallation / Rollback (Remote WinRM)
If a workstation cannot reach the Auth Server or gets misconfigured in a lab, recover remotely via **WinRM** from an admin workstation:
```powershell
Invoke-Command -ComputerName WKSTN-01 -FilePath .\deploy\scripts\Uninstall-DomainGateLab.ps1
```
This immediately unregisters the DomainGate Credential Provider & Filter CLSIDs and restores the built-in Windows Password Provider without rebooting.

### Troubleshooting Quick Reference

| Symptom | Likely Cause | Fix |
| :--- | :--- | :--- |
| `DomainGate MFA server unreachable (fail-closed)` | TLS trust error, firewall blocking TCP 8443, or plain `http://` configured in production DLL | Run `Test-DomainGateConnection` on endpoint; verify Enterprise Root CA is trusted in `LocalMachine\Root` and `ServerUrl` starts with `https://`. |
| `DomainGate server returned HTTP error 401` | Missing/invalid machine API key, missing HMAC key, or clock skew `> 120s` | Check domain NTP/W32Time sync (`w32tm /query /status`); re-run `Register-DomainGateMachine` with both `-MachineApiKey` and `-MachineHmacKey`. |
| `Account is not authorized for domain MFA bypass` | User typed local `MACHINE\user` or unmanaged domain, or account doesn't exist in AD | Sign in with `CORP\username`; verify `ActiveDirectory:DefaultDomain` and `DnsDomainName` match your AD domain. |
| `Push was approved, but the approval token was lost or already claimed` | Network drop lost the single-shot poll response | Click **Send Push Approval** again or enter a 6-digit TOTP code. |
| Locked out after 5 failed attempts | Account hit 5-minute user lockout (or 15-minute admin lockout) | Wait for lockout window to expire, or an Operator/SuperAdmin clicks **Unlock** in **Users and factors**. |

---

## Part 5 — Planning Phase 2 (True Passwordless PKINIT)

When ready to remove AD user passwords domain-wide (just like REINER SCT Login's passwordless tier):
1. Deploy **Active Directory Certificate Services (AD CS)** with a **Smartcard Logon** certificate template (short validity, e.g. 15 minutes) and an **Enrollment Agent** certificate bound to the DomainGate Auth Server.
2. Implement `IPkinitCertificateIssuer` in `DomainGate.Infrastructure` and register it in `InfrastructureServiceCollectionExtensions.cs` (plugs directly into `POST /api/v1/auth/pkinit/issue`).
3. Add a `KERB_CERTIFICATE_LOGON` serialization path in `DomainGateCredential.cpp` alongside `SerializeKerberosLogon`.
4. Flip pilot users' `PreferredCompletionMode` to `PkinitCertificateIssued` and enable `SMARTCARD_REQUIRED` on their AD accounts—eliminating usable AD password hashes domain-wide.





---

## Production Hardening: Restrict Admin Console to Management Subnets
Set DomainGate:AdminAllowedCidrs during Setup Wizard / Install-DomainGateDC.ps1 -AdminAllowedCidrs "127.0.0.1/32,::1/128,10.0.10.0/24" (or in ppsettings.Production.json) so only PAW / management subnets can reach /api/v1/admin/*. If configured with any malformed CIDR, the server refuses to start fail-closed rather than leaving the admin API open. To protect custom Tier-0 groups (such as your DomainGate server admins) from Operator accounts in addition to dminCount=1 and built-in Tier-0 groups, add their SIDs or full DNs to ActiveDirectory:ExtraPrivilegedGroups.


### Install Folder, gMSA HA Group & Break-Glass Group Hardening
- **Install Directory (`%ProgramFiles%\DomainGate\Server`)**: New installations default to `%ProgramFiles%\DomainGate\Server` (where standard users cannot pre-create folders or plant DLLs). Existing upgrades under `C:\Services\DomainGateServer` continue working, and the Setup Wizard resets folder/child ownership to `BUILTIN\Administrators` and enforces inheritance.
- **gMSA in Multi-Node HA**: Create a dedicated AD security group (e.g. `DomainGate-Servers`), pass it as `GmsaAllowedPrincipalsGroup` in the Setup Wizard, and add each Auth Server's computer account. After adding a node's computer account to the group, run `klist -li 0x3e7 purge` (or reboot the node) so its machine ticket reflects the new group membership before `Install-ADServiceAccount` / service start.
- **Break-Glass Security Group OU & SIEM Alerting**: Place `DomainGate-BreakGlass` in a restricted **Tier-0 OU** (via `AdGroupsTargetOu`) rather than `CN=Users` so Account Operators and delegated helpdesk roles cannot add themselves to MFA-exempt groups. Configure SIEM alerts on **Windows Security Event IDs `4728` and `4732`** (member added to a security-enabled global/local group) for any membership change to `DomainGate-BreakGlass`.
- **SQL-Auth Connection Strings**: Integrated Security with the gMSA is strongly recommended for SQL Server. When a SQL-auth password (`Password=` / `Pwd=`) is supplied to the Setup Wizard, it is automatically sealed via Windows DPAPI into `data\db.connstr.dpapi` (with `"__SEALED_DPAPI__"` written to `appsettings.Production.json`) so plaintext database credentials never appear in config backups or support bundles.

### Endpoint MSI Upgrades & Registry Permissions
- **GPO as Source of Truth**: Manage endpoint `ServerUrl`, `DefaultDomain`, and `EnableFor*` settings via Group Policy (`HKLM\SOFTWARE\Policies\DomainGate`). The MSI places local `HKLM\SOFTWARE\DomainGate` defaults in `NeverOverwrite="yes"` components and only writes `ServerUrl`/`DefaultDomain` on a fresh install when explicitly passed via `SERVERURL=`/`DEFAULTDOMAIN=`, so silent GPO/Intune/SCCM upgrades and repairs never reset endpoint configuration.
- **Registry Key ACLs**: The MSI intentionally leaves `HKLM\SOFTWARE\DomainGate` ACL hardening to `Register-DomainGateMachine`, which locks down the key to `SYSTEM` and `Administrators` before writing DPAPI-protected `MachineApiKey` and `MachineHmacKey` values.
