#include "DomainGateProvider.h"
#include "DomainGateFilter.h"
#include "Guids.h"
#include <propkey.h>
#include <wincred.h>

namespace DomainGate {

namespace {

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
    if (_userArray) {
        _userArray->Release();
        _userArray = nullptr;
    }
    DllRelease();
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
        _cfg = ConfigLoader::Load();
        _cpus = cpus;

        switch (cpus) {
            case CPUS_LOGON: {
                const bool isRdp = (GetSystemMetrics(SM_REMOTESESSION) != 0);
                return (isRdp ? _cfg.enableForRdp : _cfg.enableForLogon) ? S_OK : E_NOTIMPL;
            }
            case CPUS_UNLOCK_WORKSTATION:
                return _cfg.enableForUnlock ? S_OK : E_NOTIMPL;
            case CPUS_CREDUI: {
                bool enabled = _cfg.enableForUac &&
                    (_cfg.applyCredUiToAllPrompts || ((dwFlags & CREDUIWIN_ENUMERATE_ADMINS) != 0));
                return enabled ? S_OK : E_NOTIMPL;
            }
            default:
                return E_NOTIMPL;
        }
    } catch (...) {
        return E_FAIL;
    }
}

IFACEMETHODIMP DomainGateProvider::SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* /*pcpcs*/) noexcept {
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
