#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <credentialprovider.h>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include "Config.h"
#include "QrModalWindow.h"
#include "SecureMemory.h"

namespace DomainGate {

enum FieldId : DWORD {
    FID_LARGE_TEXT     = 0,
    FID_SMALL_TEXT     = 1,
    FID_USERNAME       = 2,
    FID_PASSWORD       = 3,
    FID_MFA_CODE       = 4,
    FID_SEND_PUSH_LINK = 5,
    FID_SUBMIT         = 6,
    FID_QR_BITMAP      = 7,
    FID_COUNT          = 8
};

struct PendingEnrollmentState {
    std::wstring enrollmentId;
    std::wstring domain;
    std::wstring username;
    std::wstring scenario;
    int qrSize = 0;
    std::string qrModules;
    SecureWString groupedManualKey;
    HBITMAP qrBitmap = nullptr;
    std::shared_ptr<QrWindowHandle> qrWindow;

    void Clear() noexcept {
        enrollmentId.clear();
        domain.clear();
        username.clear();
        scenario.clear();
        qrSize = 0;
        if (!qrModules.empty()) {
            SecureZeroMemory(qrModules.data(), qrModules.size());
            qrModules.clear();
        }
        groupedManualKey.scrub();
        if (qrWindow) {
            qrWindow->Close();
            qrWindow.reset();
        }
        if (qrBitmap) {
            DeleteObject(qrBitmap);
            qrBitmap = nullptr;
        }
    }

    bool Matches(const std::wstring& d, const std::wstring& u, const std::wstring& s) const noexcept {
        return !enrollmentId.empty()
            && _wcsicmp(domain.c_str(), d.c_str()) == 0
            && _wcsicmp(username.c_str(), u.c_str()) == 0
            && _wcsicmp(scenario.c_str(), s.c_str()) == 0;
    }
};

struct ApprovedPushState {
    SecureWString token;
    std::wstring domain;
    std::wstring username;
    std::wstring scenario;

    void Clear() noexcept {
        token.scrub();
        domain.clear();
        username.clear();
        scenario.clear();
    }

    bool Matches(const std::wstring& d, const std::wstring& u, const std::wstring& s) const noexcept {
        return !token.empty()
            && _wcsicmp(domain.c_str(), d.c_str()) == 0
            && _wcsicmp(username.c_str(), u.c_str()) == 0
            && _wcsicmp(scenario.c_str(), s.c_str()) == 0;
    }
};

struct PendingAutoLogonData {
    bool active = false;
    std::chrono::steady_clock::time_point createdAt{};
    std::wstring userSid;
    std::wstring rawUsername;
    SecureWString password;
    bool remotePreAuthOnly = false;
    bool remotePasswordIsCredProtected = false;
    ApprovedPushState approvedPush;

    void Clear() noexcept {
        active = false;
        createdAt = {};
        userSid.clear();
        rawUsername.clear();
        password.scrub();
        remotePreAuthOnly = false;
        remotePasswordIsCredProtected = false;
        approvedPush.Clear();
    }
};

/// Thread-safe bridge between DomainGateProvider and its DomainGateCredential tiles so an
/// approved Push challenge from a worker thread can trigger an automatic one-shot Windows
/// LogonUI submission via ICredentialProviderEvents::CredentialsChanged without circular COM refs.
struct ProviderAutoLogonBridge {
    std::mutex mutex;
    ICredentialProviderEvents* events = nullptr;
    UINT_PTR adviseContext = 0;
    PendingAutoLogonData pending;

    ~ProviderAutoLogonBridge() noexcept {
        Reset();
    }

    void SetEvents(ICredentialProviderEvents* pcpe, UINT_PTR ctx) noexcept {
        ICredentialProviderEvents* oldEv = nullptr;
        {
            std::lock_guard<std::mutex> lock(mutex);
            oldEv = events;
            events = pcpe;
            adviseContext = ctx;
            if (events) events->AddRef();
        }
        if (oldEv) oldEv->Release();
    }

    void Reset() noexcept {
        ICredentialProviderEvents* oldEv = nullptr;
        {
            std::lock_guard<std::mutex> lock(mutex);
            oldEv = events;
            events = nullptr;
            adviseContext = 0;
            pending.Clear();
        }
        if (oldEv) oldEv->Release();
    }

    bool TriggerAutoLogon(PendingAutoLogonData&& data) noexcept {
        ICredentialProviderEvents* ev = nullptr;
        UINT_PTR ctx = 0;
        {
            std::lock_guard<std::mutex> lock(mutex);
            pending.Clear();
            pending = std::move(data);
            pending.active = true;
            pending.createdAt = std::chrono::steady_clock::now();
            ev = events;
            ctx = adviseContext;
            if (ev) ev->AddRef();
        }
        if (ev) {
            ev->CredentialsChanged(ctx);
            ev->Release();
            return true;
        }
        {
            // No provider advise sink (e.g. standalone tile harness); scrub staged copy so secrets don't linger.
            std::lock_guard<std::mutex> lock(mutex);
            pending.Clear();
        }
        return false;
    }

    bool TakePending(PendingAutoLogonData& out) noexcept {
        out.Clear();
        std::lock_guard<std::mutex> lock(mutex);
        if (!pending.active) return false;

        // Enforce a 60-second TTL so staged password & decision token never linger in memory
        // if LogonUI does not re-enumerate tiles promptly.
        constexpr auto kAutoLogonTtl = std::chrono::seconds(60);
        if (pending.createdAt == std::chrono::steady_clock::time_point{} ||
            (std::chrono::steady_clock::now() - pending.createdAt) > kAutoLogonTtl) {
            pending.Clear();
            return false;
        }

        out = std::move(pending);
        pending.Clear();
        return out.active;
    }
};

enum class PwdCheck {
    Ok,
    Bad,
    OkButMustChange
};

class DomainGateCredential final : public ICredentialProviderCredential2 {
public:
    DomainGateCredential(
        CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
        const ProviderConfig& cfg,
        const std::wstring& userSid,
        const std::wstring& qualifiedUserName,
        const std::wstring& displayName,
        const std::wstring& preAuthPassword = L"",
        bool remotePreAuthOnly = false,
        bool remotePasswordIsCredProtected = false,
        std::shared_ptr<ProviderAutoLogonBridge> autoLogonBridge = nullptr) noexcept;

    ~DomainGateCredential() noexcept;

    const std::wstring& UserSidRef() const noexcept { return _userSid; }
    void ApplyPendingAutoLogon(PendingAutoLogonData& data) noexcept;

    // IUnknown
    IFACEMETHODIMP_(ULONG) AddRef() noexcept override;
    IFACEMETHODIMP_(ULONG) Release() noexcept override;
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) noexcept override;

    // ICredentialProviderCredential
    IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents* pcpce) noexcept override;
    IFACEMETHODIMP UnAdvise() noexcept override;
    IFACEMETHODIMP SetSelected(BOOL* pbAutoLogon) noexcept override;
    IFACEMETHODIMP SetDeselected() noexcept override;
    IFACEMETHODIMP GetFieldState(DWORD dwFieldID, CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs, CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) noexcept override;
    IFACEMETHODIMP GetStringValue(DWORD dwFieldID, PWSTR* ppsz) noexcept override;
    IFACEMETHODIMP GetBitmapValue(DWORD dwFieldID, HBITMAP* phbmp) noexcept override;
    IFACEMETHODIMP GetCheckboxValue(DWORD dwFieldID, BOOL* pbChecked, PWSTR* ppszLabel) noexcept override;
    IFACEMETHODIMP GetSubmitButtonValue(DWORD dwFieldID, DWORD* pdwAdjacentTo) noexcept override;
    IFACEMETHODIMP GetComboBoxValueCount(DWORD dwFieldID, DWORD* pcItems, DWORD* pdwSelectedItem) noexcept override;
    IFACEMETHODIMP GetComboBoxValueAt(DWORD dwFieldID, DWORD dwItem, PWSTR* ppszItem) noexcept override;
    IFACEMETHODIMP SetStringValue(DWORD dwFieldID, PCWSTR psz) noexcept override;
    IFACEMETHODIMP SetCheckboxValue(DWORD dwFieldID, BOOL bChecked) noexcept override;
    IFACEMETHODIMP SetComboBoxSelectedValue(DWORD dwFieldID, DWORD dwSelectedItem) noexcept override;
    IFACEMETHODIMP CommandLinkClicked(DWORD dwFieldID) noexcept override;
    IFACEMETHODIMP GetSerialization(
        CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
        PWSTR* ppszOptionalStatusText,
        CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) noexcept override;
    IFACEMETHODIMP ReportResult(
        NTSTATUS ntsStatus,
        NTSTATUS ntsSubstatus,
        PWSTR* ppszOptionalStatusText,
        CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) noexcept override;

    // ICredentialProviderCredential2
    IFACEMETHODIMP GetUserSid(PWSTR* sid) noexcept override;

private:
    void ParseDomainAndUser(const std::wstring& input, std::wstring& outDomain, std::wstring& outUser) const;
    std::wstring ScenarioToApiString() const;
    bool CanDeferPasswordVerifyToLsa() const noexcept;
    PwdCheck VerifyWindowsPassword(const std::wstring& domain, const std::wstring& user, const SecureWString& password) const noexcept;
    void CancelActivePushNonBlocking() noexcept;
    void UpdateStatusText(const std::wstring& text, uint64_t expectedGen = 0) noexcept;
    void RunPushInitiateAndPoll(
        const ProviderConfig& cfgCopy,
        const std::wstring& rawUsername,
        const SecureWString& password,
        bool skipPwd,
        const std::wstring& scenario,
        uint64_t myGen) noexcept;
    static DWORD WINAPI PushPollThreadProc(LPVOID param) noexcept;

    std::atomic<LONG> _refCount{ 1 };
    CREDENTIAL_PROVIDER_USAGE_SCENARIO _cpus;
    ProviderConfig _cfg;
    std::wstring _userSid;
    std::wstring _displayName;
    bool _remotePreAuthOnly = false;
    bool _remotePasswordIsCredProtected = false;

    mutable std::mutex _mutex;
    std::wstring _username;
    SecureWString _password;
    SecureWString _mfaCode;
    std::wstring _statusText;
    ApprovedPushState _approvedPush;
    PendingEnrollmentState _pendingEnrollment;
    ICredentialProviderCredentialEvents* _events = nullptr;
    std::shared_ptr<ProviderAutoLogonBridge> _autoLogonBridge;
    bool _autoLogonOnSelect = false;

    mutable std::mutex _upnCacheMutex;
    mutable std::wstring _lastUpnInput;
    mutable std::wstring _lastUpnDomain;
    mutable std::wstring _lastUpnUser;
    mutable bool _lastUpnSucceeded = false;
    mutable std::chrono::steady_clock::time_point _lastUpnCachedAt{};

    // Monotonic generation counter: bumping this atomically invalidates any in-flight push polling
    // thread without ever blocking or calling join() on the LogonUI UI thread.
    std::atomic<uint64_t> _pushGeneration{ 0 };
};

} // namespace DomainGate
