#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <credentialprovider.h>
#include <atomic>

namespace DomainGate {

void DllAddRef() noexcept;
void DllRelease() noexcept;

class DomainGateFilter final : public ICredentialProviderFilter {
public:
    DomainGateFilter() noexcept;
    ~DomainGateFilter() noexcept;

    // IUnknown
    IFACEMETHODIMP_(ULONG) AddRef() noexcept override;
    IFACEMETHODIMP_(ULONG) Release() noexcept override;
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) noexcept override;

    // ICredentialProviderFilter
    IFACEMETHODIMP Filter(
        CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
        DWORD dwFlags,
        GUID* rgclsidProviders,
        BOOL* rgbAllow,
        DWORD cProviders) noexcept override;

    IFACEMETHODIMP UpdateRemoteCredential(
        const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcsIn,
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcsOut) noexcept override;

private:
    std::atomic<LONG> _refCount{ 1 };
};

} // namespace DomainGate
