#include "DomainGateProvider.h"
#include "DomainGateFilter.h"
#include "Guids.h"
#include "ScenarioPolicy.h"
#include <propkey.h>
#include <wincred.h>

namespace DomainGate {

namespace {

bool UnpackCredBufferAttempt(
    DWORD flags,
    const BYTE* raw,
    DWORD cbRaw,
    std::wstring& outUser,
    std::wstring& outDomain,
    SecureWString& outPassword) noexcept
{
    outUser.clear();
    outDomain.clear();
    outPassword.scrub();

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

    constexpr DWORD kMaxFieldChars = 512;
    if (cchUser == 0 || cchUser > kMaxFieldChars || cchDom > kMaxFieldChars || cchPass > kMaxFieldChars) {
        return false;
    }

    try {
        std::vector<wchar_t> userBuf(cchUser, L'\0');
        std::vector<wchar_t> domBuf(cchDom > 0 ? cchDom : 1, L'\0');
        std::vector<wchar_t> passBuf(cchPass > 0 ? cchPass : 1, L'\0');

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
                    if (!CredUnprotectW(FALSE, passBuf.data(), static_cast<DWORD>(wcslen(passBuf.data())), nullptr, &unprotLen)
                        && GetLastError() == ERROR_INSUFFICIENT_BUFFER
                        && unprotLen > 0 && unprotLen <= kMaxFieldChars) {
                        std::vector<wchar_t> clearBuf(unprotLen, L'\0');
                        if (CredUnprotectW(FALSE, passBuf.data(), static_cast<DWORD>(wcslen(passBuf.data())), clearBuf.data(), &unprotLen)) {
                            clearBuf.back() = L'\0';
                            outPassword.assign(clearBuf.data());
                        }
                        SecureZeroMemory(clearBuf.data(), clearBuf.size() * sizeof(wchar_t));
                    }
                } else {
                    outPassword.assign(passBuf.data());
                }
            }
        }

        SecureZeroMemory(passBuf.data(), passBuf.size() * sizeof(wchar_t));
        return ok != FALSE && !outUser.empty() && !outPassword.empty();
    } catch (...) {
        outPassword.scrub();
        return false;
    }
}

bool TryUnpackRemoteCredential(
    const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
    std::wstring& outQualifiedUser,
    SecureWString& outPassword) noexcept
{
    outQualifiedUser.clear();
    outPassword.scrub();

    constexpr DWORD kMaxSerializedBytes = 64u * 1024u;
    if (!pcpcs || !pcpcs->rgbSerialization || pcpcs->cbSerialization == 0 || pcpcs->cbSerialization > kMaxSerializedBytes) {
        return false;
    }

    std::wstring user, dom;
    // Try CredProtect-aware unpack first (standard for Windows 10/11/Server NLA CredSSP), then plain buffer fallback.
    bool ok = UnpackCredBufferAttempt(CRED_PACK_PROTECTED_CREDENTIALS, pcpcs->rgbSerialization, pcpcs->cbSerialization, user, dom, outPassword);
    if (!ok) {
        ok = UnpackCredBufferAttempt(0, pcpcs->rgbSerialization, pcpcs->cbSerialization, user, dom, outPassword);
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
    { FID_SUBMIT,         CPFT_SUBMIT_BUTTON,  L"Sign in",                                  GUID_NULL }
};

} // namespace

DomainGateProvider::DomainGateProvider() noexcept {
    DllAddRef();
}

DomainGateProvider::~DomainGateProvider() noexcept {
    ReleaseCredentials();
    ClearRemoteCredentials();
    if (_userArray) {
        _userArray->Release();
        _userArray = nullptr;
    }
    DllRelease();
}

void DomainGateProvider::ClearRemoteCredentials() noexcept {
    _hasRemotePreAuthCreds = false;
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
    if (_cpus != CPUS_LOGON || !_cfg.enableForRdp || !pcpcs) {
        return S_OK;
    }
    if (!IsEqualGUID(pcpcs->clsidCredentialProvider, CLSID_DomainGateCredentialProvider)) {
        return S_OK;
    }

    std::wstring qualUser;
    SecureWString pwd;
    if (TryUnpackRemoteCredential(pcpcs, qualUser, pwd)) {
        _remoteQualifiedUser = std::move(qualUser);
        _remotePassword = std::move(pwd);
        _hasRemotePreAuthCreds = true;
    }
    return S_OK;
}

IFACEMETHODIMP DomainGateProvider::Advise(ICredentialProviderEvents* /*pcpe*/, UINT_PTR /*upAdviseContext*/) noexcept {
    return S_OK;
}

IFACEMETHODIMP DomainGateProvider::UnAdvise() noexcept {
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
        // When RDP NLA / CredSSP already supplied the user's username + password via UpdateRemoteCredential -> SetSerialization,
        // present a 2FA-only tile at index 0 (username & password hidden, TOTP box focused) so the user enters their password only once.
        if (_hasRemotePreAuthCreds && !_remoteQualifiedUser.empty() && !_remotePassword.empty()) {
            std::wstring matchedSid;
            std::wstring matchedDisp = _remoteQualifiedUser;
            if (_userArray) {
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
                            if (qualName && _wcsicmp(qualName, _remoteQualifiedUser.c_str()) == 0) {
                                if (sid) matchedSid = sid;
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
            }

            _credentials.push_back(new DomainGateCredential(
                _cpus,
                _cfg,
                matchedSid,
                _remoteQualifiedUser,
                matchedDisp,
                _remotePassword.str(),
                /*remotePreAuthOnly=*/true));
        }

        if (_userArray && !_hasRemotePreAuthCreds) {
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
                            _credentials.push_back(new DomainGateCredential(_cpus, _cfg, sSid, sQual, sDisp));
                        }
                    }
                }
            }
        }

        // Always expose a manual ("Other user" / UAC) tile when no user array exists or for interactive logon/UAC
        if (_credentials.empty() || _cpus == CPUS_LOGON || _cpus == CPUS_CREDUI) {
            _credentials.push_back(new DomainGateCredential(_cpus, _cfg, L"", L"", L"DomainGate MFA"));
        }
    } catch (...) {}
}

IFACEMETHODIMP DomainGateProvider::GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) noexcept {
    if (!pdwCount || !pdwDefault || !pbAutoLogonWithDefault) return E_POINTER;

    BuildCredentials();
    *pdwCount = static_cast<DWORD>(_credentials.size());
    *pdwDefault = _credentials.empty() ? CREDENTIAL_PROVIDER_NO_DEFAULT : 0;
    *pbAutoLogonWithDefault = FALSE;
    return S_OK;
}

IFACEMETHODIMP DomainGateProvider::GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) noexcept {
    if (!ppcpc) return E_POINTER;
    *ppcpc = nullptr;
    if (dwIndex >= _credentials.size()) return E_INVALIDARG;

    return _credentials[dwIndex]->QueryInterface(IID_ICredentialProviderCredential, reinterpret_cast<void**>(ppcpc));
}

} // namespace DomainGate
