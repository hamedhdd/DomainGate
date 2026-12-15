#include "DomainGateCredential.h"
#include "DomainGateFilter.h"
#include "AuthHttpClient.h"
#include "Guids.h"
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
    std::wstring challengeId;
    std::wstring domain;
    std::wstring user;
    std::wstring scenario;
    uint64_t generation;
};
} // namespace

DomainGateCredential::DomainGateCredential(
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
    const ProviderConfig& cfg,
    const std::wstring& userSid,
    const std::wstring& qualifiedUserName,
    const std::wstring& displayName,
    const std::wstring& preAuthPassword,
    bool remotePreAuthOnly,
    bool remotePasswordIsCredProtected) noexcept
    : _cpus(cpus),
      _cfg(cfg.Clone()),
      _userSid(userSid),
      _displayName(displayName.empty() ? L"DomainGate MFA" : displayName),
      _remotePreAuthOnly(remotePreAuthOnly),
      _remotePasswordIsCredProtected(remotePreAuthOnly && remotePasswordIsCredProtected),
      _username(qualifiedUserName),
      _statusText(remotePreAuthOnly
          ? L"Signed in via RDP. Enter your 6-digit TOTP code, click Send Push Approval, or press Enter if exempt."
          : L"Enter your password and 6-digit TOTP code, or choose Send Push Approval.")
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
    if (_events) {
        _events->Release();
        _events = nullptr;
    }
    return S_OK;
}

IFACEMETHODIMP DomainGateCredential::SetSelected(BOOL* pbAutoLogon) noexcept {
    if (!pbAutoLogon) return E_POINTER;
    *pbAutoLogon = FALSE;
    return S_OK;
}

IFACEMETHODIMP DomainGateCredential::SetDeselected() noexcept {
    CancelActivePushNonBlocking();
    std::lock_guard<std::mutex> lock(_mutex);
    _approvedPush.Clear();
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
    {
        std::lock_guard<std::mutex> lock(_mutex);
        remotePreAuthOnly = _remotePreAuthOnly;
        hasUserSid = !_userSid.empty();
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
            *pcpfis = remotePreAuthOnly ? CPFIS_FOCUSED : CPFIS_NONE;
            return S_OK;
        case FID_SEND_PUSH_LINK:
        case FID_SUBMIT:
            *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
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

IFACEMETHODIMP DomainGateCredential::GetBitmapValue(DWORD /*dwFieldID*/, HBITMAP* phbmp) noexcept {
    if (!phbmp) return E_POINTER;
    *phbmp = nullptr;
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
        std::wstring val = psz ? psz : L"";
        if (val.size() > 512) return E_INVALIDARG;

        // SECURITY & UI RESPONSIVENESS: Atomically bump _pushGeneration without blocking the UI thread
        // (no thread::join on LogonUI STA -> eliminates freezes during HTTP calls and COM SetFieldString deadlocks).
        if (dwFieldID == FID_USERNAME || dwFieldID == FID_PASSWORD) {
            CancelActivePushNonBlocking();
        }

        std::lock_guard<std::mutex> lock(_mutex);
        switch (dwFieldID) {
            case FID_USERNAME:
                _approvedPush.Clear();
                _remotePasswordIsCredProtected = false;
                _username = std::move(val);
                return S_OK;
            case FID_PASSWORD:
                _approvedPush.Clear();
                _remotePasswordIsCredProtected = false;
                _password.assign(val);
                if (!val.empty()) SecureZeroMemory(val.data(), val.size() * sizeof(wchar_t));
                return S_OK;
            case FID_MFA_CODE:
                _mfaCode.assign(val);
                if (!val.empty()) SecureZeroMemory(val.data(), val.size() * sizeof(wchar_t));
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

        std::wstring domain, user;
        SecureWString pwdCopy;
        {
            std::lock_guard<std::mutex> lock(_mutex);
            ParseDomainAndUser(_username, domain, user);
            pwdCopy.assign(_password.str());
            _approvedPush.Clear();
        }

#ifdef DOMAINGATE_ENABLE_TEST_HOOKS
        const bool skipPwd = _cfg.skipPasswordPreCheck;
#else
        constexpr bool skipPwd = false;
#endif

        const bool deferPwdToLsa = CanDeferPasswordVerifyToLsa();
        if (user.empty() || (!skipPwd && pwdCopy.empty())) {
            UpdateStatusText(L"Enter your username and password first, then click Send Push Approval.", myGen);
            return S_OK;
        }

        if (!skipPwd && !deferPwdToLsa && !VerifyWindowsPassword(domain, user, pwdCopy)) {
            UpdateStatusText(L"Invalid username or password.", myGen);
            return S_OK;
        }

        AuthHttpClient client(_cfg);
        std::wstring scenario = ScenarioToApiString();

        PushInitResponse init = client.InitiatePush(domain, user, scenario);
        if (init.networkUnreachable || !init.succeeded) {
            UpdateStatusText(init.message.empty() ? L"Unable to initiate Push approval." : init.message, myGen);
            return S_OK;
        }

        UpdateStatusText(L"Push sent. Enter match number " + init.matchNumber + L" on your Companion device.", myGen);

        // Allocate and populate PushPollContext BEFORE pinning our DLL module or calling AddRef(),
        // so any std::bad_alloc inside _cfg.Clone() or string copies cannot leak an HMODULE or COM refcount.
        auto ctx = std::make_unique<PushPollContext>(PushPollContext{
            this,
            nullptr,
            _cfg.Clone(),
            init.challengeId,
            domain,
            user,
            scenario,
            myGen
        });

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

void DomainGateCredential::RunPushPollLoop(
    const ProviderConfig& cfgCopy,
    const std::wstring& challengeId,
    const std::wstring& domain,
    const std::wstring& user,
    const std::wstring& scenario,
    uint64_t myGen) noexcept
{
    AuthHttpClient pollClient(cfgCopy);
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
            {
                std::lock_guard<std::mutex> lock(_mutex);
                if (_pushGeneration.load(std::memory_order_acquire) == myGen) {
                    std::wstring curDomain, curUser;
                    ParseDomainAndUser(_username, curDomain, curUser);
                    if (_wcsicmp(curDomain.c_str(), domain.c_str()) == 0 &&
                        _wcsicmp(curUser.c_str(), user.c_str()) == 0) {
                        _approvedPush.token.assign(st.decisionToken);
                        _approvedPush.domain = domain;
                        _approvedPush.username = user;
                        _approvedPush.scenario = scenario;
                        accepted = true;
                    }
                }
            }
            if (accepted) {
                UpdateStatusText(L"Push approved. Submit to complete Windows sign-in.", myGen);
            }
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
        self->RunPushPollLoop(ctx->cfg, ctx->challengeId, ctx->domain, ctx->user, ctx->scenario, ctx->generation);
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
        std::wstring domain, user;
        std::wstring scenario = ScenarioToApiString();
        SecureWString password, mfaCode, pushDecisionToken;
        bool hasMatchingPush = false;
        {
            std::lock_guard<std::mutex> lock(_mutex);
            ParseDomainAndUser(_username, domain, user);
            password.assign(_password.str());
            mfaCode.assign(_mfaCode.str());
            if (_approvedPush.Matches(domain, user, scenario)) {
                pushDecisionToken.assign(_approvedPush.token.str());
                hasMatchingPush = true;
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
        if (!skipPwd && !deferPwdToLsa && !VerifyWindowsPassword(domain, user, password)) {
            if (ppszOptionalStatusText) AllocCoTaskString(L"Invalid username or password.", ppszOptionalStatusText);
            if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
            return S_OK;
        }

        // Step 2: Query Central Auth Server policy
        AuthHttpClient client(_cfg);
        PolicyResponse policy = client.EvaluatePolicy(domain, user, scenario);

        bool mfaSatisfied = false;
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
        } else if (policy.decision == L"Deny" || policy.decision == L"EnrollRequired") {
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
    } else {
        size_t at = input.find(L'@');
        if (at != std::wstring::npos) {
            outUser = input.substr(0, at);
            outDomain = input.substr(at + 1);
            size_t dot = outDomain.find(L'.');
            if (dot != std::wstring::npos) outDomain = outDomain.substr(0, dot);
        } else {
            outUser = input;
            outDomain = _cfg.defaultDomain.empty() ? ConfigLoader::GetLocalMachineName() : _cfg.defaultDomain;
        }
    }
}

std::wstring DomainGateCredential::ScenarioToApiString() const {
    if (_cpus == CPUS_CREDUI) return L"UacElevation";
    if (_cpus == CPUS_UNLOCK_WORKSTATION) {
        bool remotePreAuthOnly = false;
        {
            std::lock_guard<std::mutex> lock(_mutex);
            remotePreAuthOnly = _remotePreAuthOnly;
        }
        // Incoming RDP NLA reconnect (UpdateRemoteCredential -> SetSerialization over remote session)
        // is evaluated as RemoteDesktop so RDP MFA policies apply consistently to both fresh logons and reconnects.
        return (remotePreAuthOnly && GetSystemMetrics(SM_REMOTESESSION) != 0)
            ? L"RemoteDesktop"
            : L"WorkstationUnlock";
    }
    if (_cpus == CPUS_LOGON) {
        return (GetSystemMetrics(SM_REMOTESESSION) != 0) ? L"RemoteDesktop" : L"InteractiveLogon";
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
    return GetSystemMetrics(SM_REMOTESESSION) != 0;
#endif
}

bool DomainGateCredential::VerifyWindowsPassword(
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
        return true;
    }
    return false;
}

} // namespace DomainGate
