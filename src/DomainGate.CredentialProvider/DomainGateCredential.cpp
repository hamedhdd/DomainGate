#include "DomainGateCredential.h"
#include "DomainGateFilter.h"
#include "AuthHttpClient.h"
#include "QrModalWindow.h"
#include "Guids.h"
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#include <security.h>
#include <algorithm>
#include <chrono>
#include <memory>
#include <new>

namespace DomainGate {

namespace {
struct PushPollContext {
    DomainGateCredential* credential;
    HMODULE selfModule;
    ProviderConfig cfg;
    std::wstring rawUsername;
    SecureWString password;
    bool skipPwd;
    std::wstring scenario;
    uint64_t generation;
};

/// Renders a validated '0'/'1' QR module matrix into a 256x256 32-bit BGRA DIB.
/// The QR matrix is centered inside a 176x176 inscribed square so all 3 finder patterns
/// remain 100% intact even when Windows LogonUI applies a circular avatar crop to CPFT_TILE_IMAGE.
HBITMAP CreateQrDibBitmap(int qrSize, const std::string& qrModules) noexcept {
    if (qrSize < 21 || qrSize > 177) return nullptr;
    const size_t expected = static_cast<size_t>(qrSize) * static_cast<size_t>(qrSize);
    if (qrModules.size() != expected) return nullptr;
    for (char c : qrModules) {
        if (c != '0' && c != '1') return nullptr;
    }

    constexpr int kCanvas = 256;
    constexpr int kSafeInner = 176; // 176 / sqrt(2) = 124.45 < 128 radius
    const int cellPx = (std::max)(2, kSafeInner / qrSize);
    const int qrPx = cellPx * qrSize;
    if (qrPx > kCanvas) return nullptr;
    const int offset = (kCanvas - qrPx) / 2;

    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = kCanvas;
    bmi.bmiHeader.biHeight = -kCanvas; // top-down DIB
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void* bits = nullptr;
    HBITMAP hBmp = CreateDIBSection(nullptr, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!hBmp || !bits) {
        if (hBmp) DeleteObject(hBmp);
        return nullptr;
    }

    auto* pixels = static_cast<uint32_t*>(bits);
    constexpr uint32_t kWhite = 0xFFFFFFFFu;
    constexpr uint32_t kBlack = 0xFF000000u;
    std::fill(pixels, pixels + (static_cast<size_t>(kCanvas) * static_cast<size_t>(kCanvas)), kWhite);

    for (int my = 0; my < qrSize; ++my) {
        for (int mx = 0; mx < qrSize; ++mx) {
            if (qrModules[static_cast<size_t>(my) * static_cast<size_t>(qrSize) + static_cast<size_t>(mx)] != '1') {
                continue;
            }
            const int baseY = offset + my * cellPx;
            const int baseX = offset + mx * cellPx;
            for (int dy = 0; dy < cellPx; ++dy) {
                const int py = baseY + dy;
                if (py < 0 || py >= kCanvas) continue;
                uint32_t* row = pixels + (static_cast<size_t>(py) * static_cast<size_t>(kCanvas));
                for (int dx = 0; dx < cellPx; ++dx) {
                    const int px = baseX + dx;
                    if (px >= 0 && px < kCanvas) {
                        row[px] = kBlack;
                    }
                }
            }
        }
    }
    return hBmp;
}

std::wstring FormatBase32Groups(const std::wstring& secret) {
    std::wstring out;
    out.reserve(secret.size() + (secret.size() / 4));
    for (size_t i = 0; i < secret.size(); ++i) {
        if (i > 0 && (i % 4) == 0) out.push_back(L' ');
        out.push_back(secret[i]);
    }
    return out;
}

/// Returns true ONLY when this host enforces RDP Network Level Authentication (UserAuthentication == 1)
/// via Group Policy or the local RDP-Tcp listener. Fail-closed (false) if unset, 0, or unreadable.
bool IsRdpNlaEnforcedOnHost() noexcept {
    auto readDword = [](const wchar_t* subKey, const wchar_t* valueName, DWORD& outVal) noexcept -> bool {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subKey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
            return false;
        }
        DWORD type = 0;
        DWORD cb = sizeof(DWORD);
        DWORD val = 0;
        LONG rc = RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<BYTE*>(&val), &cb);
        RegCloseKey(hKey);
        if (rc == ERROR_SUCCESS && type == REG_DWORD) {
            outVal = val;
            return true;
        }
        return false;
    };

    DWORD val = 0;
    // GPO overrides local RDP-Tcp setting when present
    if (readDword(L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", L"UserAuthentication", val)) {
        return val == 1;
    }
    if (readDword(L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp", L"UserAuthentication", val)) {
        return val == 1;
    }
    return false;
}
} // namespace

DomainGateCredential::DomainGateCredential(
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
    const ProviderConfig& cfg,
    const std::wstring& userSid,
    const std::wstring& qualifiedUserName,
    const std::wstring& displayName,
    const std::wstring& preAuthPassword,
    bool remotePreAuthOnly,
    bool remotePasswordIsCredProtected,
    std::shared_ptr<ProviderAutoLogonBridge> autoLogonBridge) noexcept
    : _cpus(cpus),
      _cfg(cfg.Clone()),
      _userSid(userSid),
      _displayName(displayName.empty() ? L"DomainGate MFA" : displayName),
      _remotePreAuthOnly(remotePreAuthOnly),
      _remotePasswordIsCredProtected(remotePreAuthOnly && remotePasswordIsCredProtected),
      _username(qualifiedUserName),
      _statusText(remotePreAuthOnly
          ? L"Signed in via RDP. Enter your 6-digit TOTP code, click Send Push Approval, or press Enter for first-time setup / if exempt."
          : L"Enter your password and 6-digit TOTP code, or leave code blank for first-time QR setup."),
      _autoLogonBridge(std::move(autoLogonBridge))
{
    if (!preAuthPassword.empty()) {
        _password.assign(preAuthPassword);
    }
    DllAddRef();
}

DomainGateCredential::~DomainGateCredential() noexcept {
    CancelActivePushNonBlocking();
    std::lock_guard<std::mutex> lock(_mutex);
    if (_events) {
        _events->Release();
        _events = nullptr;
    }
    _password.scrub();
    _mfaCode.scrub();
    _approvedPush.Clear();
    _pendingEnrollment.Clear();
    DllRelease();
}

void DomainGateCredential::CancelActivePushNonBlocking() noexcept {
    _pushGeneration.fetch_add(1, std::memory_order_acq_rel);
}

IFACEMETHODIMP_(ULONG) DomainGateCredential::AddRef() noexcept {
    return static_cast<ULONG>(++_refCount);
}

IFACEMETHODIMP_(ULONG) DomainGateCredential::Release() noexcept {
    LONG c = --_refCount;
    if (c == 0) {
        delete this;
    }
    return static_cast<ULONG>(c);
}

IFACEMETHODIMP DomainGateCredential::QueryInterface(REFIID riid, void** ppv) noexcept {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (IsEqualIID(riid, IID_IUnknown) ||
        IsEqualIID(riid, IID_ICredentialProviderCredential) ||
        IsEqualIID(riid, IID_ICredentialProviderCredential2)) {
        *ppv = static_cast<ICredentialProviderCredential2*>(this);
        AddRef();
        return S_OK;
    }
    return E_NOINTERFACE;
}

IFACEMETHODIMP DomainGateCredential::Advise(ICredentialProviderCredentialEvents* pcpce) noexcept {
    std::lock_guard<std::mutex> lock(_mutex);
    if (_events) _events->Release();
    _events = pcpce;
    if (_events) _events->AddRef();
    return S_OK;
}

IFACEMETHODIMP DomainGateCredential::UnAdvise() noexcept {
    CancelActivePushNonBlocking();
    std::lock_guard<std::mutex> lock(_mutex);
    if (_pendingEnrollment.qrWindow) {
        _pendingEnrollment.qrWindow->Close();
        _pendingEnrollment.qrWindow.reset();
    }
    if (_events) {
        _events->Release();
        _events = nullptr;
    }
    return S_OK;
}

void DomainGateCredential::ApplyPendingAutoLogon(PendingAutoLogonData& data) noexcept {
    std::lock_guard<std::mutex> lock(_mutex);
    if (!data.rawUsername.empty()) {
        _username = data.rawUsername;
    }
    if (!data.password.empty()) {
        _password.assign(data.password.str());
    }
    _remotePreAuthOnly = data.remotePreAuthOnly;
    _remotePasswordIsCredProtected = data.remotePreAuthOnly && data.remotePasswordIsCredProtected;
    _approvedPush.token.assign(data.approvedPush.token.str());
    _approvedPush.domain = data.approvedPush.domain;
    _approvedPush.username = data.approvedPush.username;
    _approvedPush.scenario = data.approvedPush.scenario;
    _statusText = L"Push approved. Signing in...";
    _autoLogonOnSelect = !_approvedPush.token.empty();
}

IFACEMETHODIMP DomainGateCredential::SetSelected(BOOL* pbAutoLogon) noexcept {
    if (!pbAutoLogon) return E_POINTER;
    bool autoLogon = false;
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_autoLogonOnSelect && !_approvedPush.token.empty()) {
            autoLogon = true;
            _autoLogonOnSelect = false; // Strictly one-shot so a failed logon never loops
        }
    }
    *pbAutoLogon = autoLogon ? TRUE : FALSE;
    return S_OK;
}

IFACEMETHODIMP DomainGateCredential::SetDeselected() noexcept {
    CancelActivePushNonBlocking();
    std::lock_guard<std::mutex> lock(_mutex);
    _autoLogonOnSelect = false;
    _approvedPush.Clear();
    _pendingEnrollment.Clear();
    return S_OK;
}

IFACEMETHODIMP DomainGateCredential::GetFieldState(
    DWORD dwFieldID,
    CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
    CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) noexcept
{
    if (!pcpfs || !pcpfis) return E_POINTER;
    *pcpfis = CPFIS_NONE;

    bool remotePreAuthOnly = false;
    bool hasUserSid = false;
    bool hasQrBitmap = false;
    {
        std::lock_guard<std::mutex> lock(_mutex);
        remotePreAuthOnly = _remotePreAuthOnly;
        hasUserSid = !_userSid.empty();
        hasQrBitmap = (_pendingEnrollment.qrBitmap != nullptr);
    }

    switch (dwFieldID) {
        case FID_LARGE_TEXT:
            *pcpfs = CPFS_DISPLAY_IN_BOTH;
            return S_OK;
        case FID_SMALL_TEXT:
            *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
            return S_OK;
        case FID_USERNAME:
            *pcpfs = (remotePreAuthOnly || hasUserSid) ? CPFS_HIDDEN : CPFS_DISPLAY_IN_SELECTED_TILE;
            *pcpfis = (!remotePreAuthOnly && !hasUserSid) ? CPFIS_FOCUSED : CPFIS_NONE;
            return S_OK;
        case FID_PASSWORD:
            *pcpfs = remotePreAuthOnly ? CPFS_HIDDEN : CPFS_DISPLAY_IN_SELECTED_TILE;
            *pcpfis = (!remotePreAuthOnly && hasUserSid) ? CPFIS_FOCUSED : CPFIS_NONE;
            return S_OK;
        case FID_MFA_CODE:
            *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
            *pcpfis = (remotePreAuthOnly || hasQrBitmap) ? CPFIS_FOCUSED : CPFIS_NONE;
            return S_OK;
        case FID_SEND_PUSH_LINK:
        case FID_SUBMIT:
            *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
            return S_OK;
        case FID_QR_BITMAP:
            *pcpfs = hasQrBitmap ? CPFS_DISPLAY_IN_SELECTED_TILE : CPFS_HIDDEN;
            return S_OK;
        default:
            return E_INVALIDARG;
    }
}

IFACEMETHODIMP DomainGateCredential::GetStringValue(DWORD dwFieldID, PWSTR* ppsz) noexcept {
    if (!ppsz) return E_POINTER;
    try {
        std::lock_guard<std::mutex> lock(_mutex);
        switch (dwFieldID) {
            case FID_LARGE_TEXT:     return AllocCoTaskString(_displayName, ppsz);
            case FID_SMALL_TEXT:     return AllocCoTaskString(_statusText, ppsz);
            case FID_USERNAME:       return AllocCoTaskString(_username, ppsz);
            case FID_PASSWORD:       return AllocCoTaskString(L"", ppsz);
            case FID_MFA_CODE:       return AllocCoTaskString(_mfaCode.str(), ppsz);
            case FID_SEND_PUSH_LINK: return AllocCoTaskString(L"Send Push Approval", ppsz);
            default:                 return E_INVALIDARG;
        }
    } catch (...) {
        return E_FAIL;
    }
}

IFACEMETHODIMP DomainGateCredential::GetBitmapValue(DWORD dwFieldID, HBITMAP* phbmp) noexcept {
    if (!phbmp) return E_POINTER;
    *phbmp = nullptr;
    if (dwFieldID == FID_QR_BITMAP) {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_pendingEnrollment.qrBitmap) {
            // Return an owned copy to LogonUI so DeleteObject in LogonUI cannot double-free our HBITMAP.
            HBITMAP copy = static_cast<HBITMAP>(CopyImage(_pendingEnrollment.qrBitmap, IMAGE_BITMAP, 0, 0, LR_CREATEDIBSECTION));
            if (copy) {
                *phbmp = copy;
                return S_OK;
            }
        }
    }
    return E_NOTIMPL;
}

IFACEMETHODIMP DomainGateCredential::GetCheckboxValue(DWORD /*dwFieldID*/, BOOL* /*pbChecked*/, PWSTR* /*ppszLabel*/) noexcept {
    return E_NOTIMPL;
}

IFACEMETHODIMP DomainGateCredential::GetSubmitButtonValue(DWORD dwFieldID, DWORD* pdwAdjacentTo) noexcept {
    if (!pdwAdjacentTo) return E_POINTER;
    if (dwFieldID == FID_SUBMIT) {
        *pdwAdjacentTo = FID_MFA_CODE;
        return S_OK;
    }
    return E_INVALIDARG;
}

IFACEMETHODIMP DomainGateCredential::GetComboBoxValueCount(DWORD /*dwFieldID*/, DWORD* /*pcItems*/, DWORD* /*pdwSelectedItem*/) noexcept {
    return E_NOTIMPL;
}

IFACEMETHODIMP DomainGateCredential::GetComboBoxValueAt(DWORD /*dwFieldID*/, DWORD /*dwItem*/, PWSTR* /*ppszItem*/) noexcept {
    return E_NOTIMPL;
}

IFACEMETHODIMP DomainGateCredential::SetStringValue(DWORD dwFieldID, PCWSTR psz) noexcept {
    try {
        const size_t len = psz ? wcsnlen(psz, 513) : 0;
        if (len > 512) return E_INVALIDARG;

        // SECURITY & UI RESPONSIVENESS: Atomically bump _pushGeneration without blocking the UI thread
        // (no thread::join on LogonUI STA -> eliminates freezes during HTTP calls and COM SetFieldString deadlocks).
        if (dwFieldID == FID_USERNAME || dwFieldID == FID_PASSWORD) {
            CancelActivePushNonBlocking();
        }

        std::lock_guard<std::mutex> lock(_mutex);
        switch (dwFieldID) {
            case FID_USERNAME:
                _approvedPush.Clear();
                _pendingEnrollment.Clear();
                _remotePasswordIsCredProtected = false;
                _username.assign(psz ? psz : L"", len);
                return S_OK;
            case FID_PASSWORD:
                _approvedPush.Clear();
                _pendingEnrollment.Clear();
                _remotePasswordIsCredProtected = false;
                _password.assign(psz ? psz : L"");
                return S_OK;
            case FID_MFA_CODE:
                _mfaCode.assign(psz ? psz : L"");
                return S_OK;
            default:
                return E_INVALIDARG;
        }
    } catch (...) {
        return E_FAIL;
    }
}

IFACEMETHODIMP DomainGateCredential::SetCheckboxValue(DWORD /*dwFieldID*/, BOOL /*bChecked*/) noexcept {
    return E_NOTIMPL;
}

IFACEMETHODIMP DomainGateCredential::SetComboBoxSelectedValue(DWORD /*dwFieldID*/, DWORD /*dwSelectedItem*/) noexcept {
    return E_NOTIMPL;
}

void DomainGateCredential::UpdateStatusText(const std::wstring& text, uint64_t expectedGen) noexcept {
    try {
        if (expectedGen != 0 && _pushGeneration.load(std::memory_order_acquire) != expectedGen) {
            return;
        }
        ICredentialProviderCredentialEvents* ev = nullptr;
        {
            std::lock_guard<std::mutex> lock(_mutex);
            if (expectedGen != 0 && _pushGeneration.load(std::memory_order_acquire) != expectedGen) {
                return;
            }
            _statusText = text;
            ev = _events;
            if (ev) ev->AddRef();
        }
        if (ev) {
            // Final generation check immediately before COM callback outside _mutex
            if (expectedGen == 0 || _pushGeneration.load(std::memory_order_acquire) == expectedGen) {
                ev->SetFieldString(this, FID_SMALL_TEXT, text.c_str());
            }
            ev->Release();
        }
    } catch (...) {}
}

IFACEMETHODIMP DomainGateCredential::CommandLinkClicked(DWORD dwFieldID) noexcept {
    if (dwFieldID != FID_SEND_PUSH_LINK) return E_INVALIDARG;

    try {
        const uint64_t myGen = _pushGeneration.fetch_add(1, std::memory_order_acq_rel) + 1;

        std::wstring rawUsername;
        SecureWString pwdCopy;
        {
            std::lock_guard<std::mutex> lock(_mutex);
            rawUsername = _username;
            pwdCopy.assign(_password.str());
            _approvedPush.Clear();
        }

#ifdef DOMAINGATE_ENABLE_TEST_HOOKS
        const bool skipPwd = _cfg.skipPasswordPreCheck;
#else
        constexpr bool skipPwd = false;
#endif

        const bool deferPwdToLsa = CanDeferPasswordVerifyToLsa();
        if (rawUsername.empty() || (!skipPwd && pwdCopy.empty())) {
            UpdateStatusText(L"Enter your username and password first, then click Send Push Approval.", myGen);
            return S_OK;
        }

        // SECURITY: Never send a Push notification while the password has not been locally verified via LogonUserW.
        // If an opaque CredProtect blob could not be decrypted in LogonUI, reveal the password field or let the user use TOTP.
        if (!skipPwd && deferPwdToLsa) {
            ICredentialProviderCredentialEvents* ev = nullptr;
            {
                std::lock_guard<std::mutex> lock(_mutex);
                _remotePreAuthOnly = false;
                _remotePasswordIsCredProtected = false;
                ev = _events;
                if (ev) ev->AddRef();
            }
            if (ev) {
                ev->SetFieldState(this, FID_PASSWORD, CPFS_DISPLAY_IN_SELECTED_TILE);
                ev->SetFieldInteractiveState(this, FID_PASSWORD, CPFIS_FOCUSED);
                ev->Release();
            }
            UpdateStatusText(L"Enter your password to send a Push approval, or enter a 6-digit TOTP code.", myGen);
            return S_OK;
        }

        // Move LogonUserW pre-check AND AuthHttpClient::InitiatePush off LogonUI's UI thread so a slow or
        // unreachable Auth Server never freezes the Windows logon screen.
        UpdateStatusText(L"Sending push approval...", myGen);

        std::wstring scenario = ScenarioToApiString();

        // Allocate and populate PushPollContext BEFORE pinning our DLL module or calling AddRef(),
        // so any std::bad_alloc inside _cfg.Clone() or string copies cannot leak an HMODULE or COM refcount.
        auto ctx = std::make_unique<PushPollContext>();
        ctx->credential = this;
        ctx->selfModule = nullptr;
        ctx->cfg = _cfg.Clone();
        ctx->rawUsername = std::move(rawUsername);
        ctx->password.assign(pwdCopy.str());
        ctx->skipPwd = skipPwd;
        ctx->scenario = std::move(scenario);
        ctx->generation = myGen;

        HMODULE hSelfMod = nullptr;
        if (!GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                reinterpret_cast<LPCWSTR>(&DomainGateCredential::PushPollThreadProc),
                &hSelfMod) || !hSelfMod) {
            UpdateStatusText(L"Unable to start Push polling worker.", myGen);
            return S_OK;
        }
        ctx->selfModule = hSelfMod;

        AddRef(); // Transferred to PushPollThreadProc on CreateThread success
        HANDLE hThread = CreateThread(nullptr, 0, &DomainGateCredential::PushPollThreadProc, ctx.get(), 0, nullptr);
        if (!hThread) {
            ctx.reset();
            Release();
            FreeLibrary(hSelfMod);
            UpdateStatusText(L"Unable to start Push polling thread.", myGen);
            return S_OK;
        }
        ctx.release();
        CloseHandle(hThread);

        return S_OK;
    } catch (...) {
        return E_FAIL;
    }
}

void DomainGateCredential::RunPushInitiateAndPoll(
    const ProviderConfig& cfgCopy,
    const std::wstring& rawUsername,
    const SecureWString& password,
    bool skipPwd,
    const std::wstring& scenario,
    uint64_t myGen) noexcept
{
    if (_pushGeneration.load(std::memory_order_acquire) != myGen) return;

    // Resolve UPN / domain\user off the UI thread and without holding _mutex
    // so a slow or unreachable DC during TranslateNameW never freezes LogonUI.
    std::wstring domain, user;
    ParseDomainAndUser(rawUsername, domain, user);
    if (_pushGeneration.load(std::memory_order_acquire) != myGen) return;
    if (user.empty()) {
        UpdateStatusText(L"Enter your username and password first, then click Send Push Approval.", myGen);
        return;
    }

    if (!skipPwd && VerifyWindowsPassword(domain, user, password) == PwdCheck::Bad) {
        UpdateStatusText(L"Invalid username or password.", myGen);
        return;
    }
    if (_pushGeneration.load(std::memory_order_acquire) != myGen) return;

    AuthHttpClient pollClient(cfgCopy);
    PushInitResponse init = pollClient.InitiatePush(domain, user, scenario);
    if (_pushGeneration.load(std::memory_order_acquire) != myGen) return;
    if (init.networkUnreachable || !init.succeeded) {
        UpdateStatusText(init.message.empty() ? L"Unable to initiate Push approval." : init.message, myGen);
        return;
    }

    if (init.matchNumber.empty()) {
        UpdateStatusText(L"Push sent. Approve the sign-in request with biometrics on your phone.", myGen);
    } else {
        UpdateStatusText(L"Push sent. Tap " + init.matchNumber + L" on your phone to sign in.", myGen);
    }

    const std::wstring challengeId = init.challengeId;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(62);
    while (_pushGeneration.load(std::memory_order_acquire) == myGen && std::chrono::steady_clock::now() < deadline) {
        // Sleep in 50ms slices so generation cancellation takes effect promptly without blocking UI
        for (int slice = 0; slice < 8; ++slice) {
            if (_pushGeneration.load(std::memory_order_acquire) != myGen) break;
            Sleep(50);
        }
        if (_pushGeneration.load(std::memory_order_acquire) != myGen) break;

        PushPollResponse st = pollClient.PollPushStatus(challengeId);
        if (_pushGeneration.load(std::memory_order_acquire) != myGen) break;
        if (st.networkUnreachable || st.httpStatus != 200) continue;

        if (st.status == L"Approved") {
            if (st.decisionToken.empty()) {
                // Single-shot token was lost in transit or already claimed — inform user immediately instead of spinning 62s.
                UpdateStatusText(L"Push was approved, but the approval token was lost or already claimed. Click Send Push Approval again.", myGen);
                break;
            }

            bool accepted = false;
            PendingAutoLogonData autoData;
            std::shared_ptr<ProviderAutoLogonBridge> bridge;
            {
                std::lock_guard<std::mutex> lock(_mutex);
                if (_pushGeneration.load(std::memory_order_acquire) == myGen &&
                    _wcsicmp(_username.c_str(), rawUsername.c_str()) == 0) {
                    _approvedPush.token.assign(st.decisionToken);
                    _approvedPush.domain = domain;
                    _approvedPush.username = user;
                    _approvedPush.scenario = scenario;
                    accepted = true;

                    autoData.userSid = _userSid;
                    autoData.rawUsername = _username;
                    autoData.password.assign(_password.str());
                    autoData.remotePreAuthOnly = _remotePreAuthOnly;
                    autoData.remotePasswordIsCredProtected = _remotePasswordIsCredProtected;
                    autoData.approvedPush.token.assign(st.decisionToken);
                    autoData.approvedPush.domain = domain;
                    autoData.approvedPush.username = user;
                    autoData.approvedPush.scenario = scenario;
                    bridge = _autoLogonBridge;
                }
            }
            if (accepted) {
                UpdateStatusText(L"Push approved. Signing in...", myGen);
                bool autoTriggered = bridge && bridge->TriggerAutoLogon(std::move(autoData));
                if (!autoTriggered) {
                    UpdateStatusText(L"Push approved. Submit to complete Windows sign-in.", myGen);
                }
            }
            autoData.Clear();
            break;
        }
        if (st.status == L"Denied") {
            UpdateStatusText(L"Push login request was denied on your device.", myGen);
            break;
        }
        if (st.status == L"FailedMatch") {
            UpdateStatusText(L"Push rejected after incorrect match number attempts.", myGen);
            break;
        }
        if (st.status == L"Expired") {
            UpdateStatusText(L"Push approval timed out. Try again or enter a TOTP code.", myGen);
            break;
        }
    }
}

DWORD WINAPI DomainGateCredential::PushPollThreadProc(LPVOID param) noexcept {
    auto* ctx = static_cast<PushPollContext*>(param);
    DomainGateCredential* self = ctx->credential;
    HMODULE hSelfMod = ctx->selfModule;

    // Run inside dedicated scope so all C++ objects destruct cleanly before FreeLibraryAndExitThread.
    {
        self->RunPushInitiateAndPoll(
            ctx->cfg, ctx->rawUsername, ctx->password, ctx->skipPwd, ctx->scenario, ctx->generation);
    }

    delete ctx;
    self->Release();
    FreeLibraryAndExitThread(hSelfMod, 0);
}

IFACEMETHODIMP DomainGateCredential::GetSerialization(
    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
    PWSTR* ppszOptionalStatusText,
    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) noexcept
{
    if (!pcpgsr || !pcpcs) return E_POINTER;
    *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    ZeroMemory(pcpcs, sizeof(*pcpcs));
    if (ppszOptionalStatusText) *ppszOptionalStatusText = nullptr;
    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

    try {
        std::wstring rawUsername, domain, user;
        std::wstring scenario = ScenarioToApiString();
        SecureWString password, mfaCode, pushDecisionToken;
        std::wstring pendingEnrollId;
        int pendingQrSize = 0;
        std::string pendingQrModules;
        SecureWString pendingGroupedKey;
        bool hasMatchingPush = false;
        bool hasMatchingPendingEnroll = false;
        {
            std::lock_guard<std::mutex> lock(_mutex);
            rawUsername = _username;
            password.assign(_password.str());
            mfaCode.assign(_mfaCode.str());
        }

        // Parse outside _mutex so TranslateNameW never blocks LogonUI tile callbacks.
        ParseDomainAndUser(rawUsername, domain, user);

        {
            std::lock_guard<std::mutex> lock(_mutex);
            if (_approvedPush.Matches(domain, user, scenario)) {
                pushDecisionToken.assign(_approvedPush.token.str());
                hasMatchingPush = true;
            }
            if (_pendingEnrollment.Matches(domain, user, scenario)) {
                pendingEnrollId = _pendingEnrollment.enrollmentId;
                pendingQrSize = _pendingEnrollment.qrSize;
                pendingQrModules = _pendingEnrollment.qrModules;
                pendingGroupedKey.assign(_pendingEnrollment.groupedManualKey.str());
                hasMatchingPendingEnroll = true;
            }
        }

#ifdef DOMAINGATE_ENABLE_TEST_HOOKS
        const bool skipPwd = _cfg.skipPasswordPreCheck;
#else
        constexpr bool skipPwd = false;
#endif

        const bool deferPwdToLsa = CanDeferPasswordVerifyToLsa();
        if (user.empty() || (!skipPwd && password.empty())) {
            if (ppszOptionalStatusText) AllocCoTaskString(L"Enter your username and password.", ppszOptionalStatusText);
            if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
            return S_OK;
        }

        // Step 1: Verify AD/Windows password BEFORE contacting MFA server.
        // For CredSSP-protected RDP NLA credentials where LogonUI cannot decrypt the LSASS CredProtect blob,
        // CredSSP already validated the AD password before LogonUI launched and LSASS will re-verify it in LsaLogonUser.
        if (!skipPwd && !deferPwdToLsa && VerifyWindowsPassword(domain, user, password) == PwdCheck::Bad) {
            if (ppszOptionalStatusText) AllocCoTaskString(L"Invalid username or password.", ppszOptionalStatusText);
            if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
            return S_OK;
        }

        // Step 2: Query Central Auth Server policy (or confirm an active first-login QR enrollment)
        AuthHttpClient client(_cfg);
        bool mfaSatisfied = false;

        if (hasMatchingPendingEnroll && mfaCode.empty()) {
            // Re-open the modeless QR window if the user pressed Enter with an empty code box
            ICredentialProviderCredentialEvents* ev = nullptr;
            {
                std::lock_guard<std::mutex> lock(_mutex);
                ev = _events;
                if (ev) ev->AddRef();
                if (_pendingEnrollment.qrWindow) {
                    _pendingEnrollment.qrWindow->Close();
                    _pendingEnrollment.qrWindow.reset();
                }
            }
            std::shared_ptr<QrWindowHandle> newWin;
            if (ev) {
                HWND hwndOwner = nullptr;
                (void)ev->OnCreatingWindow(&hwndOwner);
                std::wstring accountLabel = domain.empty() ? user : (domain + L"\\" + user);
                newWin = ShowQrEnrollmentModeless(hwndOwner, accountLabel, pendingQrSize, pendingQrModules, pendingGroupedKey.str());
                ev->SetFieldInteractiveState(this, FID_MFA_CODE, CPFIS_FOCUSED);
                ev->Release();
            }
            if (newWin) {
                std::lock_guard<std::mutex> lock(_mutex);
                if (_pendingEnrollment.Matches(domain, user, scenario)) {
                    _pendingEnrollment.qrWindow = std::move(newWin);
                } else {
                    newWin->Close();
                }
            }
            if (!pendingQrModules.empty()) SecureZeroMemory(pendingQrModules.data(), pendingQrModules.size());
            if (!newWin) {
                if (ppszOptionalStatusText) AllocCoTaskString(L"Enter the 6-digit code from your authenticator app to finish 2FA setup.", ppszOptionalStatusText);
                if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_WARNING;
            }
            return S_OK;
        } else if (hasMatchingPendingEnroll && !mfaCode.empty()) {
            if (!pendingQrModules.empty()) SecureZeroMemory(pendingQrModules.data(), pendingQrModules.size());
            EnrollConfirmResponse conf = client.ConfirmTotpEnrollment(domain, user, pendingEnrollId, mfaCode, scenario);
            if (!conf.networkUnreachable && conf.succeeded && !conf.decisionToken.empty()) {
                SecureWString enrollToken;
                enrollToken.assign(conf.decisionToken);
                SecureZeroMemory(conf.decisionToken.data(), conf.decisionToken.size() * sizeof(wchar_t));
                conf.decisionToken.clear();
                ConsumeDecisionResponse consumed = client.ConsumeDecisionToken(domain, user, scenario, enrollToken);
                if (!consumed.networkUnreachable && consumed.consumed) {
                    mfaSatisfied = true;
                } else {
                    if (ppszOptionalStatusText) AllocCoTaskString(consumed.message.empty() ? L"MFA decision token verification failed." : consumed.message, ppszOptionalStatusText);
                    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
                    return S_OK;
                }
            } else {
                if (ppszOptionalStatusText) AllocCoTaskString(conf.message.empty() ? L"Invalid 6-digit code. Scan the QR code above and try again." : conf.message, ppszOptionalStatusText);
                if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
                return S_OK;
            }
        } else {
            PolicyResponse policy = client.EvaluatePolicy(domain, user, scenario);

            if (policy.networkUnreachable) {
                // Pilot Fail-Open applies ONLY on genuine network unreachability — NEVER on HTTP 4xx/5xx errors.
                if (_cfg.failOpenOnServerError) {
                    mfaSatisfied = true;
                } else {
                    std::wstring errMsg = policy.winHttpError != 0
                        ? (L"DomainGate MFA server unreachable (fail-closed, WinHTTP " + std::to_wstring(policy.winHttpError) + L").")
                        : L"DomainGate MFA server unreachable (fail-closed).";
                    if (ppszOptionalStatusText) AllocCoTaskString(errMsg, ppszOptionalStatusText);
                    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
                    return S_OK;
                }
            } else if (policy.httpStatus != 200) {
                // HTTP 401/403/500 (e.g. invalid machine key or LDAP error) ALWAYS fails closed even if FailOpenOnServerError=1.
                if (ppszOptionalStatusText) AllocCoTaskString(policy.message.empty() ? L"DomainGate server error (fail-closed)." : policy.message, ppszOptionalStatusText);
                if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
                return S_OK;
            } else if (policy.decision == L"Bypass") {
                mfaSatisfied = true;
            } else if (policy.decision == L"EnrollRequired") {
                if (!policy.loginEnrollmentEligible) {
                    if (ppszOptionalStatusText) AllocCoTaskString(policy.message.empty() ? L"MFA enrollment is required before login." : policy.message, ppszOptionalStatusText);
                    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
                    return S_OK;
                }

#ifndef DOMAINGATE_ENABLE_TEST_HOOKS
                // SECURITY: Never expose first-time TOTP QR/secret on a non-secure interactive user desktop
                // (e.g. non-secure UAC or third-party CredUI where user-session processes could capture the screen).
                if (!IsRunningOnSecureWinlogonDesktop() && GetSystemMetrics(SM_REMOTESESSION) == 0) {
                    if (ppszOptionalStatusText) AllocCoTaskString(L"Set up 2FA from the self-service portal.", ppszOptionalStatusText);
                    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
                    return S_OK;
                }
#endif

                // SECURITY: Never initiate login-screen enrollment while the password is still unverified locally.
                if (!skipPwd && deferPwdToLsa) {
                    ICredentialProviderCredentialEvents* ev = nullptr;
                    {
                        std::lock_guard<std::mutex> lock(_mutex);
                        _remotePreAuthOnly = false;
                        _remotePasswordIsCredProtected = false;
                        ev = _events;
                        if (ev) ev->AddRef();
                    }
                    if (ev) {
                        ev->SetFieldState(this, FID_PASSWORD, CPFS_DISPLAY_IN_SELECTED_TILE);
                        ev->SetFieldInteractiveState(this, FID_PASSWORD, CPFIS_FOCUSED);
                        ev->Release();
                    }
                    if (ppszOptionalStatusText) AllocCoTaskString(L"First-time 2FA setup requires verifying your password. Enter your password and IT enrollment invite code.", ppszOptionalStatusText);
                    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_WARNING;
                    return S_OK;
                }

                if (mfaCode.empty()) {
                    UpdateStatusText(L"First-time 2FA setup: Enter the one-time enrollment invite code from IT in the code box, then press Enter.");
                    if (ppszOptionalStatusText) AllocCoTaskString(L"Enter your one-time IT enrollment invite code to display your setup QR code.", ppszOptionalStatusText);
                    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_WARNING;
                    return S_OK;
                }

                // First-time in-login-screen QR enrollment: requires verified AD password + policy opt-in + admin-issued one-time invite code.
                EnrollBeginResponse eb = client.BeginTotpEnrollment(domain, user, mfaCode, scenario);
                if (eb.networkUnreachable || !eb.succeeded || eb.enrollmentId.empty()) {
                    if (ppszOptionalStatusText) AllocCoTaskString(eb.message.empty() ? L"Invalid or expired enrollment invite code." : eb.message, ppszOptionalStatusText);
                    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
                    return S_OK;
                }

                HBITMAP qrBmp = CreateQrDibBitmap(eb.qrSize, eb.qrModules);
                std::wstring groupedKey = FormatBase32Groups(eb.base32Secret.str());
                // Never place the raw TOTP secret key into tile status text (_statusText / FID_SMALL_TEXT),
                // since LogonUI retains its own copy of field text. The QR window displays the key securely.
                const std::wstring prompt = L"Scan the QR code and enter the 6-digit code from your Authenticator app. (Leave blank + Enter to re-open QR)";

                ICredentialProviderCredentialEvents* ev = nullptr;
                HBITMAP bmpForEvent = nullptr;
                {
                    std::lock_guard<std::mutex> lock(_mutex);
                    _pendingEnrollment.Clear();
                    _pendingEnrollment.enrollmentId = eb.enrollmentId;
                    _pendingEnrollment.domain = domain;
                    _pendingEnrollment.username = user;
                    _pendingEnrollment.scenario = scenario;
                    _pendingEnrollment.qrSize = eb.qrSize;
                    _pendingEnrollment.qrModules = eb.qrModules;
                    _pendingEnrollment.groupedManualKey.assign(groupedKey);
                    _pendingEnrollment.qrBitmap = qrBmp;
                    _statusText = prompt;
                    ev = _events;
                    if (ev) ev->AddRef();
                    if (qrBmp) {
                        bmpForEvent = static_cast<HBITMAP>(CopyImage(qrBmp, IMAGE_BITMAP, 0, 0, LR_CREATEDIBSECTION));
                    }
                }

                std::shared_ptr<QrWindowHandle> qrWin;
                if (ev) {
                    if (bmpForEvent) {
                        ev->SetFieldBitmap(this, FID_QR_BITMAP, bmpForEvent);
                        ev->SetFieldState(this, FID_QR_BITMAP, CPFS_DISPLAY_IN_SELECTED_TILE);
                        DeleteObject(bmpForEvent);
                    }
                    ev->SetFieldString(this, FID_SMALL_TEXT, prompt.c_str());
                    ev->SetFieldString(this, FID_MFA_CODE, L"");

                    // Launch a non-blocking modeless QR window on a dedicated detached thread so
                    // GetSerialization returns immediately (zero nested message loop / zero UAF risk
                    // on Ctrl+Alt+Del, timeout, or RDP disconnect).
                    HWND hwndOwner = nullptr;
                    (void)ev->OnCreatingWindow(&hwndOwner);
                    std::wstring accountLabel = domain.empty() ? user : (domain + L"\\" + user);
                    qrWin = ShowQrEnrollmentModeless(hwndOwner, accountLabel, eb.qrSize, eb.qrModules, groupedKey);

                    ev->SetFieldInteractiveState(this, FID_MFA_CODE, CPFIS_FOCUSED);
                    ev->Release();
                } else if (bmpForEvent) {
                    DeleteObject(bmpForEvent);
                }

                if (qrWin) {
                    std::lock_guard<std::mutex> lock(_mutex);
                    if (_pendingEnrollment.Matches(domain, user, scenario)) {
                        _pendingEnrollment.qrWindow = std::move(qrWin);
                    } else {
                        qrWin->Close();
                    }
                }

                // Only show LogonUI's intermediate OK screen when the QR window could not be displayed
                // (e.g., headless COM harness). Include the manual setup key ONLY in this one-off fallback message.
                if (!qrWin) {
                    std::wstring fallbackMsg = L"Enter the setup key into your authenticator app and type the 6-digit code to finish 2FA setup.";
                    if (!groupedKey.empty()) {
                        fallbackMsg += L" Key: " + groupedKey;
                    }
                    if (ppszOptionalStatusText) AllocCoTaskString(fallbackMsg, ppszOptionalStatusText);
                    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;
                    SecureZeroMemory(fallbackMsg.data(), fallbackMsg.size() * sizeof(wchar_t));
                }

                if (!groupedKey.empty()) SecureZeroMemory(groupedKey.data(), groupedKey.size() * sizeof(wchar_t));
                if (!eb.qrModules.empty()) SecureZeroMemory(eb.qrModules.data(), eb.qrModules.size());
                return S_OK;
            } else if (policy.decision == L"Deny") {
                if (ppszOptionalStatusText) AllocCoTaskString(policy.message.empty() ? L"Sign-in denied by DomainGate policy." : policy.message, ppszOptionalStatusText);
                if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
                return S_OK;
            } else if (policy.decision == L"RequireMfa") {
                SecureWString decisionTokenToConsume;

                if (hasMatchingPush) {
                    decisionTokenToConsume.assign(pushDecisionToken.str());
                } else if (!mfaCode.empty()) {
                    bool allDigits = (mfaCode.size() >= 6 && mfaCode.size() <= 8) &&
                        std::all_of(mfaCode.str().begin(), mfaCode.str().end(), [](wchar_t c) { return c >= L'0' && c <= L'9'; });
                    std::wstring factor = allDigits ? L"Totp" : L"RecoveryCode";

                    VerifyResponse vr = client.VerifyFactor(domain, user, factor, mfaCode, scenario);
                    if (!vr.networkUnreachable && vr.succeeded && !vr.decisionToken.empty()) {
                        decisionTokenToConsume.assign(vr.decisionToken);
                        SecureZeroMemory(vr.decisionToken.data(), vr.decisionToken.size() * sizeof(wchar_t));
                        vr.decisionToken.clear();
                    } else {
                        if (ppszOptionalStatusText) AllocCoTaskString(vr.message.empty() ? L"MFA verification failed." : vr.message, ppszOptionalStatusText);
                        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
                        return S_OK;
                    }
                } else {
                    if (ppszOptionalStatusText) AllocCoTaskString(L"Enter your 6-digit TOTP code or click Send Push Approval.", ppszOptionalStatusText);
                    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_WARNING;
                    return S_OK;
                }

                // Step 3: Server-side single-use verification & consumption bound to (domain, user, authenticatedMachine, scenario)
                ConsumeDecisionResponse consumed = client.ConsumeDecisionToken(domain, user, scenario, decisionTokenToConsume);
                if (!consumed.networkUnreachable && consumed.consumed) {
                    mfaSatisfied = true;
                } else {
                    {
                        std::lock_guard<std::mutex> lock(_mutex);
                        _approvedPush.Clear();
                    }
                    if (ppszOptionalStatusText) AllocCoTaskString(consumed.message.empty() ? L"MFA decision token verification failed." : consumed.message, ppszOptionalStatusText);
                    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
                    return S_OK;
                }
            } else {
                if (ppszOptionalStatusText) AllocCoTaskString(L"Unexpected MFA policy response.", ppszOptionalStatusText);
                if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
                return S_OK;
            }
        }

        if (!mfaSatisfied) {
            return S_OK;
        }

        // Step 4: Serialize Kerberos logon buffer safely and zeroize stored secrets
        DWORD authPkg = 0;
        HRESULT hr = ResolveNegotiateAuthPackage(&authPkg);
        if (FAILED(hr)) {
            if (ppszOptionalStatusText) AllocCoTaskString(L"Unable to resolve Windows authentication package.", ppszOptionalStatusText);
            if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
            return hr;
        }

        BYTE* rawBuf = nullptr;
        DWORD rawSize = 0;
        hr = SerializeKerberosLogon(domain, user, password, _cpus == CPUS_UNLOCK_WORKSTATION, &rawBuf, &rawSize);
        if (FAILED(hr)) {
            return hr;
        }

        pcpcs->ulAuthenticationPackage = authPkg;
        pcpcs->clsidCredentialProvider = CLSID_DomainGateCredentialProvider;
        pcpcs->rgbSerialization = rawBuf;
        pcpcs->cbSerialization = rawSize;

        {
            std::lock_guard<std::mutex> lock(_mutex);
            _password.scrub();
            _mfaCode.scrub();
            _approvedPush.Clear();
            _pendingEnrollment.Clear();
            _statusText = L"Enter your domain credentials and 6-digit MFA code.";
        }

        *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
        return S_OK;
    } catch (...) {
        return E_FAIL;
    }
}

IFACEMETHODIMP DomainGateCredential::ReportResult(
    NTSTATUS ntsStatus,
    NTSTATUS /*ntsSubstatus*/,
    PWSTR* ppszOptionalStatusText,
    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) noexcept
{
    if (ppszOptionalStatusText) *ppszOptionalStatusText = nullptr;
    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;
    if (ntsStatus != 0) {
        // When Windows reports expired or must-change password, let LogonUI display its own
        // change-password flow without overwriting status text or forcing password-field reveal.
        constexpr NTSTATUS kStatusPasswordExpired = static_cast<NTSTATUS>(0xC0000071L);
        constexpr NTSTATUS kStatusPasswordMustChange = static_cast<NTSTATUS>(0xC0000224L);
        if (ntsStatus == kStatusPasswordMustChange || ntsStatus == kStatusPasswordExpired) {
            return S_OK;
        }

        ICredentialProviderCredentialEvents* ev = nullptr;
        bool revealPassword = false;
        {
            std::lock_guard<std::mutex> lock(_mutex);
            if (_remotePreAuthOnly) {
                _remotePreAuthOnly = false;
                _remotePasswordIsCredProtected = false;
                revealPassword = true;
                ev = _events;
                if (ev) ev->AddRef();
            }
        }
        if (revealPassword && ev) {
            ev->SetFieldState(this, FID_PASSWORD, CPFS_DISPLAY_IN_SELECTED_TILE);
            ev->SetFieldInteractiveState(this, FID_PASSWORD, CPFIS_FOCUSED);
            ev->Release();
        }
        if (ppszOptionalStatusText) AllocCoTaskString(L"Windows rejected the credentials. Verify your domain password.", ppszOptionalStatusText);
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
    }
    return S_OK;
}

IFACEMETHODIMP DomainGateCredential::GetUserSid(PWSTR* sid) noexcept {
    if (!sid) return E_POINTER;
    *sid = nullptr;
    if (_userSid.empty()) {
        return S_FALSE;
    }
    return AllocCoTaskString(_userSid, sid);
}

void DomainGateCredential::ParseDomainAndUser(const std::wstring& input, std::wstring& outDomain, std::wstring& outUser) const {
    outDomain.clear();
    outUser.clear();
    size_t slash = input.find(L'\\');
    if (slash != std::wstring::npos) {
        outDomain = input.substr(0, slash);
        outUser = input.substr(slash + 1);
        if (outDomain == L".") {
            outDomain = ConfigLoader::GetLocalMachineName();
        }
    } else {
        size_t at = input.find(L'@');
        if (at != std::wstring::npos) {
            constexpr auto kNegativeCacheTtl = std::chrono::seconds(60);
            const auto now = std::chrono::steady_clock::now();
            {
                std::lock_guard<std::mutex> cacheLock(_upnCacheMutex);
                if (!_lastUpnUser.empty() && _wcsicmp(_lastUpnInput.c_str(), input.c_str()) == 0) {
                    if (_lastUpnSucceeded || (now - _lastUpnCachedAt) < kNegativeCacheTtl) {
                        outDomain = _lastUpnDomain;
                        outUser = _lastUpnUser;
                        return;
                    }
                }
            }
            // Translate UPN (e.g. alice.smith@contoso.com) to authoritative NetBIOS\sAMAccountName (CORP\asmith)
            // via AD Global Catalog / DC lookup so alternate UPN suffixes and non-matching DNS prefixes work.
            ULONG translatedLen = 0;
            if (!TranslateNameW(input.c_str(), NameUserPrincipal, NameSamCompatible, nullptr, &translatedLen)
                && translatedLen > 1 && translatedLen <= 512) {
                std::wstring samCompat(translatedLen, L'\0');
                if (TranslateNameW(input.c_str(), NameUserPrincipal, NameSamCompatible, samCompat.data(), &translatedLen)) {
                    while (!samCompat.empty() && samCompat.back() == L'\0') samCompat.pop_back();
                    size_t samSlash = samCompat.find(L'\\');
                    if (samSlash != std::wstring::npos && samSlash > 0 && samSlash + 1 < samCompat.size()) {
                        outDomain = samCompat.substr(0, samSlash);
                        outUser = samCompat.substr(samSlash + 1);
                        {
                            std::lock_guard<std::mutex> cacheLock(_upnCacheMutex);
                            _lastUpnInput = input;
                            _lastUpnDomain = outDomain;
                            _lastUpnUser = outUser;
                            _lastUpnSucceeded = true;
                            _lastUpnCachedAt = std::chrono::steady_clock::now();
                        }
                        return;
                    }
                }
            }
            // Fallback if offline or TranslateNameW fails; cache the negative result for 60s
            // so an offline laptop does not wait for TranslateNameW to time out on every submit.
            outUser = input.substr(0, at);
            outDomain = input.substr(at + 1);
            size_t dot = outDomain.find(L'.');
            if (dot != std::wstring::npos) outDomain = outDomain.substr(0, dot);
            {
                std::lock_guard<std::mutex> cacheLock(_upnCacheMutex);
                _lastUpnInput = input;
                _lastUpnDomain = outDomain;
                _lastUpnUser = outUser;
                _lastUpnSucceeded = false;
                _lastUpnCachedAt = std::chrono::steady_clock::now();
            }
        } else {
            outUser = input;
            outDomain = _cfg.defaultDomain.empty() ? ConfigLoader::GetLocalMachineName() : _cfg.defaultDomain;
        }
    }
}

std::wstring DomainGateCredential::ScenarioToApiString() const {
    if (_cpus == CPUS_CREDUI) return L"UacElevation";
    if (_cpus == CPUS_UNLOCK_WORKSTATION || _cpus == CPUS_LOGON) {
        // Any remote session (fresh RDP logon, NLA reconnect, or unlocking a locked RDP session)
        // is ALWAYS evaluated as RemoteDesktop so RDP policies and number matching are never bypassed.
        if (GetSystemMetrics(SM_REMOTESESSION) != 0)
            return L"RemoteDesktop";
        return (_cpus == CPUS_UNLOCK_WORKSTATION) ? L"WorkstationUnlock" : L"InteractiveLogon";
    }
    return L"Unknown";
}

bool DomainGateCredential::CanDeferPasswordVerifyToLsa() const noexcept {
    std::lock_guard<std::mutex> lock(_mutex);
    if (!_remotePreAuthOnly || !_remotePasswordIsCredProtected) {
        return false;
    }
#ifdef DOMAINGATE_ENABLE_TEST_HOOKS
    return true;
#else
    // Deferring LogonUserW pre-check to LSASS is strictly restricted to remote sessions
    // on hosts where RDP NLA (UserAuthentication=1) is enforced so CredSSP already verified the password.
    return (GetSystemMetrics(SM_REMOTESESSION) != 0) && IsRdpNlaEnforcedOnHost();
#endif
}

PwdCheck DomainGateCredential::VerifyWindowsPassword(
    const std::wstring& domain,
    const std::wstring& user,
    const SecureWString& password) const noexcept
{
    HANDLE hToken = nullptr;
    BOOL ok = LogonUserW(
        user.c_str(),
        domain.empty() ? nullptr : domain.c_str(),
        password.c_str(),
        LOGON32_LOGON_NETWORK,
        LOGON32_PROVIDER_DEFAULT,
        &hToken);

    if (ok && hToken) {
        CloseHandle(hToken);
        return PwdCheck::Ok;
    }

    const DWORD err = GetLastError();
    // 1385 (ERROR_LOGON_TYPE_NOT_GRANTED): password was verified, but account has "Deny access to this computer
    // from the network" (Microsoft Security Baseline sets this on local/LAPS workstation accounts).
    if (err == ERROR_LOGON_TYPE_NOT_GRANTED) {
        return PwdCheck::Ok;
    }
    // 1330 (ERROR_PASSWORD_EXPIRED) / 1907 (ERROR_PASSWORD_MUST_CHANGE): password is correct; continue MFA
    // and serialize to LSA so LogonUI opens its built-in change-password flow.
    if (err == ERROR_PASSWORD_EXPIRED || err == ERROR_PASSWORD_MUST_CHANGE) {
        return PwdCheck::OkButMustChange;
    }
    return PwdCheck::Bad;
}

} // namespace DomainGate
