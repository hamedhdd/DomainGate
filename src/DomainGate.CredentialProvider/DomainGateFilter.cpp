#include "DomainGateFilter.h"
#include "Config.h"
#include "Guids.h"
#include <wincred.h>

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

        bool shouldEnforce = false;
        switch (cpus) {
            case CPUS_LOGON: {
                const bool isRdp = (GetSystemMetrics(SM_REMOTESESSION) != 0);
                shouldEnforce = isRdp ? cfg.enableForRdp : cfg.enableForLogon;
                break;
            }
            case CPUS_UNLOCK_WORKSTATION:
                shouldEnforce = cfg.enableForUnlock;
                break;
            case CPUS_CREDUI:
                // Scope CredUI strictly to UAC administrator elevation prompts (CREDUIWIN_ENUMERATE_ADMINS)
                // unless an administrator explicitly opts in to filtering all generic CredUI prompts.
                shouldEnforce = cfg.enableForUac &&
                    (cfg.applyCredUiToAllPrompts || ((dwFlags & CREDUIWIN_ENUMERATE_ADMINS) != 0));
                break;
            default:
                shouldEnforce = false;
                break;
        }

        if (!shouldEnforce) {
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
    const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* /*pcpcsIn*/,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* /*pcpcsOut*/) noexcept
{
    // Note: RDP with Network Level Authentication (CredSSP) authenticates before LogonUI runs on the RDS host.
    // Enforce MFA for NLA RDP via RD Gateway / NPS RADIUS or Phase 2 PKINIT (SMARTCARD_REQUIRED).
    return E_NOTIMPL;
}

} // namespace DomainGate
