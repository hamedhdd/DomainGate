#include "DomainGateFilter.h"
#include "Config.h"
#include "Guids.h"
#include "ScenarioPolicy.h"
#include <cstring>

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
    DWORD dwFlags,
    GUID* rgclsidProviders,
    BOOL* rgbAllow,
    DWORD cProviders) noexcept
{
    if (!rgclsidProviders || !rgbAllow) return E_INVALIDARG;

    try {
        ProviderConfig cfg = ConfigLoader::Load();

        // Optional Safe Mode recovery bypass (must be backed by BitLocker + UEFI password + LAPS)
        if (cfg.allowSafeModeBypass && GetSystemMetrics(SM_CLEANBOOT) != 0) {
            return S_OK;
        }

        if (!ShouldEnforceForScenario(cfg, cpus, dwFlags)) {
            return S_OK;
        }

        // STRICT ALLOWLIST: disable all non-DomainGate providers (Password, Windows Hello PIN/Biometrics,
        // Picture Password, Smartcard, and third-party tiles) unless explicitly allowlisted via GPO.
        for (DWORD i = 0; i < cProviders; ++i) {
            bool allowed = IsEqualGUID(rgclsidProviders[i], CLSID_DomainGateCredentialProvider);
            if (!allowed) {
                for (const GUID& extra : cfg.allowedExtraProviders) {
                    if (IsEqualGUID(rgclsidProviders[i], extra)) {
                        allowed = true;
                        break;
                    }
                }
            }
            rgbAllow[i] = allowed ? TRUE : FALSE;
        }
        return S_OK;
    } catch (...) {
        return E_FAIL;
    }
}

IFACEMETHODIMP DomainGateFilter::UpdateRemoteCredential(
    const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcsIn,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcsOut) noexcept
{
    if (!pcpcsIn || !pcpcsOut) return E_INVALIDARG;
    ZeroMemory(pcpcsOut, sizeof(*pcpcsOut));

    try {
        ProviderConfig cfg = ConfigLoader::Load();

        if (cfg.allowSafeModeBypass && GetSystemMetrics(SM_CLEANBOOT) != 0) {
            return E_NOTIMPL;
        }
        if (!cfg.enableForRdp) {
            return E_NOTIMPL;
        }

        // Do not hijack explicitly allowlisted third-party/smartcard providers (e.g. Phase 2 PKINIT)
        for (const GUID& extra : cfg.allowedExtraProviders) {
            if (IsEqualGUID(pcpcsIn->clsidCredentialProvider, extra)) {
                return E_NOTIMPL;
            }
        }

        constexpr DWORD kMaxSerializedBytes = 64u * 1024u;
        if (!pcpcsIn->rgbSerialization || pcpcsIn->cbSerialization == 0 || pcpcsIn->cbSerialization > kMaxSerializedBytes) {
            return E_INVALIDARG;
        }

        auto* copy = static_cast<BYTE*>(CoTaskMemAlloc(pcpcsIn->cbSerialization));
        if (!copy) {
            return E_OUTOFMEMORY;
        }

        std::memcpy(copy, pcpcsIn->rgbSerialization, pcpcsIn->cbSerialization);
        pcpcsOut->ulAuthenticationPackage = pcpcsIn->ulAuthenticationPackage;
        pcpcsOut->clsidCredentialProvider = CLSID_DomainGateCredentialProvider;
        pcpcsOut->rgbSerialization = copy;
        pcpcsOut->cbSerialization = pcpcsIn->cbSerialization;
        return S_OK;
    } catch (...) {
        return E_FAIL;
    }
}

} // namespace DomainGate
