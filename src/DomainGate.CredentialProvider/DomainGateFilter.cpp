#include "DomainGateFilter.h"
#include "Config.h"
#include "Guids.h"
#include <shlwapi.h>

namespace DomainGate {

DomainGateFilter::DomainGateFilter() noexcept {
    DllAddRef();
}

DomainGateFilter::~DomainGateFilter() noexcept {
    DllRelease();
}

IFACEMETHODIMP_(ULONG) DomainGateFilter::AddRef() noexcept {
    return static_cast<ULONG>(++_refCount);
}

IFACEMETHODIMP_(ULONG) DomainGateFilter::Release() noexcept {
    LONG c = --_refCount;
    if (c == 0) {
        delete this;
    }
    return static_cast<ULONG>(c);
}

IFACEMETHODIMP DomainGateFilter::QueryInterface(REFIID riid, void** ppv) noexcept {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_ICredentialProviderFilter)) {
        *ppv = static_cast<ICredentialProviderFilter*>(this);
        AddRef();
        return S_OK;
    }
    return E_NOINTERFACE;
}

IFACEMETHODIMP DomainGateFilter::Filter(
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
    DWORD /*dwFlags*/,
    GUID* rgclsidProviders,
    BOOL* rgbAllow,
    DWORD cProviders) noexcept
{
    if (!rgclsidProviders || !rgbAllow) return E_INVALIDARG;

    try {
        ProviderConfig cfg = ConfigLoader::Load();

        // Optional Safe Mode recovery bypass
        if (cfg.allowSafeModeBypass && GetSystemMetrics(SM_CLEANBOOT) != 0) {
            return S_OK;
        }

        bool shouldFilter = false;
        switch (cpus) {
            case CPUS_LOGON:
                shouldFilter = cfg.enableForLogon;
                break;
            case CPUS_UNLOCK_WORKSTATION:
                shouldFilter = cfg.enableForUnlock;
                break;
            case CPUS_CREDUI:
                shouldFilter = cfg.enableForUac;
                break;
            default:
                shouldFilter = false;
                break;
        }

        if (!shouldFilter) {
            return S_OK;
        }

        for (DWORD i = 0; i < cProviders; ++i) {
            if (IsEqualGUID(rgclsidProviders[i], CLSID_WindowsPasswordCredentialProvider)) {
                rgbAllow[i] = FALSE;
            }
        }
        return S_OK;
    } catch (...) {
        return E_FAIL;
    }
}

IFACEMETHODIMP DomainGateFilter::UpdateRemoteCredential(
    const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* /*pcpcsIn*/,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* /*pcpcsOut*/) noexcept
{
    return E_NOTIMPL;
}

} // namespace DomainGate
