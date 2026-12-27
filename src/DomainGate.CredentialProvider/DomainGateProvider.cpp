#include "DomainGateProvider.h"
#include "DomainGateFilter.h"
#include "Guids.h"
#include "ScenarioPolicy.h"
#include <propkey.h>
#include <sddl.h>
#include <wincred.h>

namespace DomainGate {

namespace {

void SplitNormalizedAccount(const std::wstring& input, std::wstring& outDomPrefix, std::wstring& outUser) {
    outDomPrefix.clear();
    outUser.clear();
    size_t slash = input.find(L'\\');
    if (slash != std::wstring::npos) {
        outDomPrefix = input.substr(0, slash);
        outUser = input.substr(slash + 1);
    } else {
        size_t at = input.find(L'@');
        if (at != std::wstring::npos) {
            outUser = input.substr(0, at);
            outDomPrefix = input.substr(at + 1);
        } else {
            outUser = input;
        }
    }
    size_t dot = outDomPrefix.find(L'.');
    if (dot != std::wstring::npos) {
        outDomPrefix = outDomPrefix.substr(0, dot);
    }
}

bool NormalizedAccountsMatch(const std::wstring& a, const std::wstring& b) {
    std::wstring domA, userA, domB, userB;
    SplitNormalizedAccount(a, domA, userA);
    SplitNormalizedAccount(b, domB, userB);
    if (userA.empty() || userB.empty() || _wcsicmp(userA.c_str(), userB.c_str()) != 0) {
        return false;
    }
    if (domA.empty() || domB.empty()) {
        return true;
    }
    return _wcsicmp(domA.c_str(), domB.c_str()) == 0;
}

bool TryResolveAccountSidString(const std::wstring& accountName, std::wstring& outSid) noexcept {
    outSid.clear();
    if (accountName.empty() || accountName.size() > 512) {
        return false;
    }
    try {
        DWORD cbSid = 0;
        DWORD cchDom = 0;
        SID_NAME_USE use = SidTypeUnknown;
        LookupAccountNameW(nullptr, accountName.c_str(), nullptr, &cbSid, nullptr, &cchDom, &use);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || cbSid == 0 || cbSid > 1024 || cchDom > 512) {
            return false;
        }

        std::vector<BYTE> sidBuf(cbSid, 0);
        std::vector<wchar_t> domBuf(cchDom > 0 ? cchDom : 1, L'\0');
        if (!LookupAccountNameW(nullptr, accountName.c_str(), sidBuf.data(), &cbSid, domBuf.data(), &cchDom, &use)) {
            return false;
        }

        LPWSTR sidStr = nullptr;
        if (!ConvertSidToStringSidW(sidBuf.data(), &sidStr) || !sidStr) {
            return false;
        }
        outSid.assign(sidStr);
        LocalFree(sidStr);
        return !outSid.empty();
    } catch (...) {
        outSid.clear();
        return false;
    }
}

bool UnpackCredBufferAttempt(
    DWORD flags,
    const BYTE* raw,
    DWORD cbRaw,
    bool allowProtectedPassthrough,
    std::wstring& outUser,
    std::wstring& outDomain,
    SecureWString& outPassword,
    bool& outPasswordIsProtected) noexcept
{
    outUser.clear();
    outDomain.clear();
    outPassword.scrub();
    outPasswordIsProtected = false;

    DWORD cchUser = 0, cchDom = 0, cchPass = 0;
    BOOL probe = CredUnPackAuthenticationBufferW(
        flags,
        const_cast<BYTE*>(raw),
        cbRaw,
        nullptr, &cchUser,
        nullptr, &cchDom,
        nullptr, &cchPass);

    if (!probe && GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        return false;
    }

    constexpr DWORD kMaxIdentityChars = 512;
    constexpr DWORD kMaxPasswordChars = 2048;
    if (cchUser == 0 || cchUser > kMaxIdentityChars || cchDom > kMaxIdentityChars || cchPass > kMaxPasswordChars) {
        return false;
    }

    try {
        std::vector<wchar_t> userBuf(cchUser + 1, L'\0');
        std::vector<wchar_t> domBuf(cchDom + 1, L'\0');
        std::vector<wchar_t> passBuf(cchPass + 1, L'\0');

        DWORD uLen = cchUser;
        DWORD dLen = cchDom;
        DWORD pLen = cchPass;

        BOOL ok = CredUnPackAuthenticationBufferW(
            flags,
            const_cast<BYTE*>(raw),
            cbRaw,
            userBuf.data(), &uLen,
            cchDom > 0 ? domBuf.data() : nullptr, &dLen,
            cchPass > 0 ? passBuf.data() : nullptr, &pLen);

        if (ok) {
            userBuf.back() = L'\0';
            domBuf.back() = L'\0';
            passBuf.back() = L'\0';

            outUser.assign(userBuf.data());
            if (cchDom > 0) outDomain.assign(domBuf.data());

            if (cchPass > 0 && passBuf[0] != L'\0') {
                CRED_PROTECTION_TYPE protType = CredUnprotected;
                if (CredIsProtectedW(passBuf.data(), &protType) && protType != CredUnprotected) {
                    DWORD unprotLen = 0;
                    const DWORD passChars = static_cast<DWORD>(wcslen(passBuf.data()));
                    bool decrypted = false;
                    if (!CredUnprotectW(FALSE, passBuf.data(), passChars, nullptr, &unprotLen)
                        && GetLastError() == ERROR_INSUFFICIENT_BUFFER
                        && unprotLen > 0 && unprotLen <= kMaxPasswordChars) {
                        std::vector<wchar_t> clearBuf(unprotLen + 1, L'\0');
                        DWORD clearCap = unprotLen;
                        if (CredUnprotectW(FALSE, passBuf.data(), passChars, clearBuf.data(), &clearCap)) {
                            clearBuf.back() = L'\0';
                            if (clearBuf[0] != L'\0') {
                                outPassword.assign(clearBuf.data());
                                outPasswordIsProtected = false;
                                decrypted = true;
                            }
                        }
                        SecureZeroMemory(clearBuf.data(), clearBuf.size() * sizeof(wchar_t));
                    }
                    // On Windows Server/10/11 RDP NLA, CredSSP protects the password in termsrv/LSASS
                    // so LogonUI cannot decrypt it via CredUnprotectW(FALSE). Preserve the genuine
                    // CredProtect string for LSASS to decrypt authoritatively during LsaLogonUser.
                    if (!decrypted && allowProtectedPassthrough) {
                        outPassword.assign(passBuf.data());
                        outPasswordIsProtected = true;
                    }
                } else {
                    outPassword.assign(passBuf.data());
                    outPasswordIsProtected = false;
                }
            }
        }

        SecureZeroMemory(passBuf.data(), passBuf.size() * sizeof(wchar_t));
        return ok != FALSE && !outUser.empty() && !outPassword.empty();
    } catch (...) {
        outPassword.scrub();
        outPasswordIsProtected = false;
        return false;
    }
}

bool TryUnpackRemoteCredential(
    const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
    std::wstring& outQualifiedUser,
    SecureWString& outPassword,
    bool& outPasswordIsProtected) noexcept
{
    outQualifiedUser.clear();
    outPassword.scrub();
    outPasswordIsProtected = false;

    constexpr DWORD kMaxSerializedBytes = 64u * 1024u;
    if (!pcpcs || !pcpcs->rgbSerialization || pcpcs->cbSerialization == 0 || pcpcs->cbSerialization > kMaxSerializedBytes) {
        return false;
    }

    std::wstring user, dom;
    // 1. Try CredProtect-decrypting unpack first (cleartext when same-session decryption succeeds).
    bool ok = UnpackCredBufferAttempt(
        CRED_PACK_PROTECTED_CREDENTIALS,
        pcpcs->rgbSerialization,
        pcpcs->cbSerialization,
        /*allowProtectedPassthrough=*/false,
        user, dom, outPassword, outPasswordIsProtected);
    // 2. Fallback to raw unpack (flags=0): extracts cleartext OR preserves CredSSP/LSASS CredProtect blob.
    if (!ok) {
        ok = UnpackCredBufferAttempt(
            0,
            pcpcs->rgbSerialization,
            pcpcs->cbSerialization,
            /*allowProtectedPassthrough=*/true,
            user, dom, outPassword, outPasswordIsProtected);
    }
    if (!ok) {
        return false;
    }

    try {
        if (!dom.empty() && user.find(L'\\') == std::wstring::npos && user.find(L'@') == std::wstring::npos) {
            outQualifiedUser = dom + L"\\" + user;
        } else {
            outQualifiedUser = std::move(user);
        }
        return !outQualifiedUser.empty() && !outPassword.empty();
    } catch (...) {
        outQualifiedUser.clear();
        outPassword.scrub();
        outPasswordIsProtected = false;
        return false;
    }
}

struct FieldSpec {
    DWORD id;
    CREDENTIAL_PROVIDER_FIELD_TYPE type;
    const wchar_t* label;
    GUID fieldTypeGuid;
};

const FieldSpec kFieldSpecs[FID_COUNT] = {
    { FID_LARGE_TEXT,     CPFT_LARGE_TEXT,     L"DomainGate MFA",                           GUID_NULL },
    { FID_SMALL_TEXT,     CPFT_SMALL_TEXT,     L"Status",                                   GUID_NULL },
    { FID_USERNAME,       CPFT_EDIT_TEXT,      L"Domain\\Username",                         GUID_NULL },
    { FID_PASSWORD,       CPFT_PASSWORD_TEXT,  L"Password",                                 GUID_NULL },
    { FID_MFA_CODE,       CPFT_EDIT_TEXT,      L"TOTP or Recovery Code",                    GUID_NULL },
    { FID_SEND_PUSH_LINK, CPFT_COMMAND_LINK,   L"Send Push Approval",                       GUID_NULL },
    { FID_SUBMIT,         CPFT_SUBMIT_BUTTON,  L"Sign in",                                  GUID_NULL },
    { FID_QR_BITMAP,      CPFT_TILE_IMAGE,     L"2FA Enrollment QR Code",                   GUID_NULL }
};

} // namespace

DomainGateProvider::DomainGateProvider() noexcept {
    DllAddRef();
}

DomainGateProvider::~DomainGateProvider() noexcept {
    if (_autoLogonBridge) {
        _autoLogonBridge->Reset();
    }
    ReleaseCredentials();
    ClearRemoteCredentials();
    if (_events) {
        _events->Release();
        _events = nullptr;
    }
    if (_userArray) {
        _userArray->Release();
        _userArray = nullptr;
    }
    DllRelease();
}

void DomainGateProvider::ClearRemoteCredentials() noexcept {
    _hasRemotePreAuthCreds = false;
    _remotePasswordIsCredProtected = false;
    _remoteQualifiedUser.clear();
    _remotePassword.scrub();
}

void DomainGateProvider::ReleaseCredentials() noexcept {
    for (auto* cred : _credentials) {
        if (cred) cred->Release();
    }
    _credentials.clear();
}

IFACEMETHODIMP_(ULONG) DomainGateProvider::AddRef() noexcept {
    return static_cast<ULONG>(++_refCount);
}

IFACEMETHODIMP_(ULONG) DomainGateProvider::Release() noexcept {
    LONG c = --_refCount;
    if (c == 0) {
        delete this;
    }
    return static_cast<ULONG>(c);
}

IFACEMETHODIMP DomainGateProvider::QueryInterface(REFIID riid, void** ppv) noexcept {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_ICredentialProvider)) {
        *ppv = static_cast<ICredentialProvider*>(this);
        AddRef();
        return S_OK;
    }
    if (IsEqualIID(riid, IID_ICredentialProviderSetUserArray)) {
        *ppv = static_cast<ICredentialProviderSetUserArray*>(this);
        AddRef();
        return S_OK;
    }
    return E_NOINTERFACE;
}

IFACEMETHODIMP DomainGateProvider::SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD dwFlags) noexcept {
    try {
        ClearRemoteCredentials();
        _cfg = ConfigLoader::Load();
        _cpus = cpus;
        return ShouldEnforceForScenario(_cfg, cpus, dwFlags) ? S_OK : E_NOTIMPL;
    } catch (...) {
        return E_FAIL;
    }
}

IFACEMETHODIMP DomainGateProvider::SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs) noexcept {
    ClearRemoteCredentials();
    // Accept NLA / CredSSP credentials for BOTH fresh RDP logon (CPUS_LOGON) and
    // RDP reconnect to an existing disconnected/locked session (CPUS_UNLOCK_WORKSTATION).
    const bool allowedScenario = (_cpus == CPUS_LOGON || _cpus == CPUS_UNLOCK_WORKSTATION);
    if (!allowedScenario || !_cfg.enableForRdp || !pcpcs) {
        return S_OK;
    }
    if (!IsEqualGUID(pcpcs->clsidCredentialProvider, CLSID_DomainGateCredentialProvider)) {
        return S_OK;
    }

    std::wstring qualUser;
    SecureWString pwd;
    bool pwdIsProtected = false;
    if (TryUnpackRemoteCredential(pcpcs, qualUser, pwd, pwdIsProtected)) {
#ifndef DOMAINGATE_ENABLE_TEST_HOOKS
        // Never accept an undecrypted CredProtect passthrough blob outside a genuine remote RDP session
        // where CredSSP already authenticated the password on the server.
        if (pwdIsProtected && GetSystemMetrics(SM_REMOTESESSION) == 0) {
            pwd.scrub();
            return S_OK;
        }
#endif
        _remoteQualifiedUser = std::move(qualUser);
        _remotePassword = std::move(pwd);
        _remotePasswordIsCredProtected = pwdIsProtected;
        _hasRemotePreAuthCreds = true;

        // If LogonUI already enumerated tiles before calling SetSerialization, prompt a tile refresh.
        if (_events && !_credentials.empty()) {
            _events->CredentialsChanged(_adviseContext);
        }
    }
    return S_OK;
}

IFACEMETHODIMP DomainGateProvider::Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) noexcept {
    if (_events) {
        _events->Release();
        _events = nullptr;
    }
    _events = pcpe;
    _adviseContext = upAdviseContext;
    if (_events) {
        _events->AddRef();
    }
    if (_autoLogonBridge) {
        _autoLogonBridge->SetEvents(_events, _adviseContext);
    }
    return S_OK;
}

IFACEMETHODIMP DomainGateProvider::UnAdvise() noexcept {
    if (_autoLogonBridge) {
        _autoLogonBridge->Reset();
    }
    if (_events) {
        _events->Release();
        _events = nullptr;
    }
    _adviseContext = 0;
    return S_OK;
}

IFACEMETHODIMP DomainGateProvider::GetFieldDescriptorCount(DWORD* pdwCount) noexcept {
    if (!pdwCount) return E_POINTER;
    *pdwCount = FID_COUNT;
    return S_OK;
}

IFACEMETHODIMP DomainGateProvider::GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) noexcept {
    if (!ppcpfd) return E_POINTER;
    *ppcpfd = nullptr;
    if (dwIndex >= FID_COUNT) return E_INVALIDARG;

    auto* desc = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR)));
    if (!desc) return E_OUTOFMEMORY;

    ZeroMemory(desc, sizeof(*desc));
    desc->dwFieldID = kFieldSpecs[dwIndex].id;
    desc->cpft = kFieldSpecs[dwIndex].type;
    desc->guidFieldType = kFieldSpecs[dwIndex].fieldTypeGuid;
    HRESULT hr = SHStrDupW(kFieldSpecs[dwIndex].label, &desc->pszLabel);
    if (FAILED(hr)) {
        CoTaskMemFree(desc);
        return hr;
    }

    *ppcpfd = desc;
    return S_OK;
}

IFACEMETHODIMP DomainGateProvider::SetUserArray(ICredentialProviderUserArray* users) noexcept {
    if (_userArray) {
        _userArray->Release();
        _userArray = nullptr;
    }
    _userArray = users;
    if (_userArray) {
        _userArray->AddRef();
    }
    return S_OK;
}

void DomainGateProvider::BuildCredentials() noexcept {
    ReleaseCredentials();
    try {
        bool emittedRemoteTile = false;
        bool remoteTileHasSid = false;

        // When RDP NLA / CredSSP already supplied the user's username + password via UpdateRemoteCredential -> SetSerialization
        // (for either fresh CPUS_LOGON or reconnect CPUS_UNLOCK_WORKSTATION), present a 2FA-only tile at index 0
        // (username & password hidden, TOTP box focused) so the user enters their password only once.
        if (_hasRemotePreAuthCreds && !_remoteQualifiedUser.empty() && !_remotePassword.empty()) {
            std::wstring matchedSid;
            std::wstring matchedQual = _remoteQualifiedUser;
            std::wstring matchedDisp = _remoteQualifiedUser;
            DWORD userArrayCount = 0;

            if (_userArray && SUCCEEDED(_userArray->GetCount(&userArrayCount)) && userArrayCount > 0) {
                std::wstring resolvedRemoteSid;
                TryResolveAccountSidString(_remoteQualifiedUser, resolvedRemoteSid);

                for (DWORD i = 0; i < userArrayCount && i < 64; ++i) {
                    ICredentialProviderUser* user = nullptr;
                    if (SUCCEEDED(_userArray->GetAt(i, &user)) && user) {
                        PWSTR sid = nullptr;
                        PWSTR qualName = nullptr;
                        PWSTR dispName = nullptr;
                        user->GetSid(&sid);
                        user->GetStringValue(PKEY_Identity_QualifiedUserName, &qualName);
                        user->GetStringValue(PKEY_Identity_DisplayName, &dispName);

                        bool isMatch = false;
                        if (!resolvedRemoteSid.empty() && sid && _wcsicmp(sid, resolvedRemoteSid.c_str()) == 0) {
                            isMatch = true;
                        } else if (qualName && _wcsicmp(qualName, _remoteQualifiedUser.c_str()) == 0) {
                            isMatch = true;
                        } else if (qualName && NormalizedAccountsMatch(qualName, _remoteQualifiedUser)) {
                            isMatch = true;
                        }

                        if (isMatch) {
                            // Credential Provider v2 invariant: GetUserSid must ONLY return a SID present in _userArray.
                            if (sid) matchedSid = sid;
                            if (qualName && qualName[0] != L'\0') matchedQual = qualName;
                            if (dispName && dispName[0] != L'\0') matchedDisp = dispName;
                        }
                        if (sid) CoTaskMemFree(sid);
                        if (qualName) CoTaskMemFree(qualName);
                        if (dispName) CoTaskMemFree(dispName);
                        user->Release();
                        if (!matchedSid.empty()) break;
                    }
                }
            }

            // On CPUS_UNLOCK_WORKSTATION with a populated user array, only emit the 2FA-only tile when
            // matched to the locked session user's SID; otherwise fall through to normal user tiles so LogonUI
            // never hides the unlock tile.
            if (_cpus != CPUS_UNLOCK_WORKSTATION || userArrayCount == 0 || !matchedSid.empty()) {
                _credentials.push_back(new DomainGateCredential(
                    _cpus,
                    _cfg,
                    matchedSid,
                    matchedQual,
                    matchedDisp,
                    _remotePassword.str(),
                    /*remotePreAuthOnly=*/true,
                    /*remotePasswordIsCredProtected=*/_remotePasswordIsCredProtected,
                    _autoLogonBridge));
                emittedRemoteTile = true;
                remoteTileHasSid = !matchedSid.empty();
            }
        }

        if (_userArray && !emittedRemoteTile) {
            DWORD count = 0;
            if (SUCCEEDED(_userArray->GetCount(&count))) {
                for (DWORD i = 0; i < count && i < 64; ++i) {
                    ICredentialProviderUser* user = nullptr;
                    if (SUCCEEDED(_userArray->GetAt(i, &user)) && user) {
                        PWSTR sid = nullptr;
                        PWSTR qualName = nullptr;
                        PWSTR dispName = nullptr;

                        user->GetSid(&sid);
                        user->GetStringValue(PKEY_Identity_QualifiedUserName, &qualName);
                        user->GetStringValue(PKEY_Identity_DisplayName, &dispName);

                        std::wstring sSid  = sid ? sid : L"";
                        std::wstring sQual = qualName ? qualName : L"";
                        std::wstring sDisp = dispName ? dispName : sQual;

                        if (sid) CoTaskMemFree(sid);
                        if (qualName) CoTaskMemFree(qualName);
                        if (dispName) CoTaskMemFree(dispName);
                        user->Release();

                        if (!sSid.empty()) {
                            _credentials.push_back(new DomainGateCredential(
                                _cpus, _cfg, sSid, sQual, sDisp, L"", false, false, _autoLogonBridge));
                        }
                    }
                }
            }
        }

        // Expose a manual ("Other user" / UAC) tile when needed, without creating a duplicate competing
        // empty-SID tile behind an already-emitted empty-SID RDP NLA 2FA-only tile.
        const bool needOtherUserTile =
            _credentials.empty() ||
            _cpus == CPUS_CREDUI ||
            (_cpus == CPUS_LOGON && (!emittedRemoteTile || remoteTileHasSid));
        if (needOtherUserTile) {
            _credentials.push_back(new DomainGateCredential(
                _cpus, _cfg, L"", L"", L"DomainGate MFA", L"", false, false, _autoLogonBridge));
        }
    } catch (...) {}
}

IFACEMETHODIMP DomainGateProvider::GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) noexcept {
    if (!pdwCount || !pdwDefault || !pbAutoLogonWithDefault) return E_POINTER;

    PendingAutoLogonData pendingAuto;
    const bool hasPendingAuto = _autoLogonBridge && _autoLogonBridge->TakePending(pendingAuto);

    BuildCredentials();
    *pdwCount = static_cast<DWORD>(_credentials.size());
    *pdwDefault = _credentials.empty() ? CREDENTIAL_PROVIDER_NO_DEFAULT : 0;
    *pbAutoLogonWithDefault = FALSE;

    if (hasPendingAuto && !_credentials.empty()) {
        DWORD matchedIdx = CREDENTIAL_PROVIDER_NO_DEFAULT;
        for (DWORD i = 0; i < static_cast<DWORD>(_credentials.size()); ++i) {
            const auto& tileSid = _credentials[i]->UserSidRef();
            if (!pendingAuto.userSid.empty()) {
                if (_wcsicmp(tileSid.c_str(), pendingAuto.userSid.c_str()) == 0) {
                    matchedIdx = i;
                    break;
                }
            } else if (tileSid.empty()) {
                matchedIdx = i;
                break;
            }
        }

        if (matchedIdx != CREDENTIAL_PROVIDER_NO_DEFAULT) {
            _credentials[matchedIdx]->ApplyPendingAutoLogon(pendingAuto);
            *pdwDefault = matchedIdx;
            *pbAutoLogonWithDefault = TRUE;
        }
        pendingAuto.Clear();
    }
    return S_OK;
}

IFACEMETHODIMP DomainGateProvider::GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) noexcept {
    if (!ppcpc) return E_POINTER;
    *ppcpc = nullptr;
    if (dwIndex >= _credentials.size()) return E_INVALIDARG;

    return _credentials[dwIndex]->QueryInterface(IID_ICredentialProviderCredential, reinterpret_cast<void**>(ppcpc));
}

} // namespace DomainGate
