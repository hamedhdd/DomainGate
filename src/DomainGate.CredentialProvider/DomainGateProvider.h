#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <credentialprovider.h>
#include <atomic>
#include <vector>
#include "Config.h"
#include "DomainGateCredential.h"

namespace DomainGate {

class DomainGateProvider final
    : public ICredentialProvider,
      public ICredentialProviderSetUserArray
{
public:
    DomainGateProvider() noexcept;
    ~DomainGateProvider() noexcept;

    // IUnknown
    IFACEMETHODIMP_(ULONG) AddRef() noexcept override;
    IFACEMETHODIMP_(ULONG) Release() noexcept override;
    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) noexcept override;

    // ICredentialProvider
    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD dwFlags) noexcept override;
    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs) noexcept override;
    IFACEMETHODIMP Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) noexcept override;
    IFACEMETHODIMP UnAdvise() noexcept override;
    IFACEMETHODIMP GetFieldDescriptorCount(DWORD* pdwCount) noexcept override;
    IFACEMETHODIMP GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) noexcept override;
    IFACEMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) noexcept override;
    IFACEMETHODIMP GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) noexcept override;

    // ICredentialProviderSetUserArray
    IFACEMETHODIMP SetUserArray(ICredentialProviderUserArray* users) noexcept override;

private:
    void ReleaseCredentials() noexcept;
    void BuildCredentials() noexcept;
    void ClearRemoteCredentials() noexcept;

    std::atomic<LONG> _refCount{ 1 };
    CREDENTIAL_PROVIDER_USAGE_SCENARIO _cpus = CPUS_INVALID;
    ProviderConfig _cfg;
    ICredentialProviderUserArray* _userArray = nullptr;
    ICredentialProviderEvents* _events = nullptr;
    UINT_PTR _adviseContext = 0;
    std::shared_ptr<ProviderAutoLogonBridge> _autoLogonBridge = std::make_shared<ProviderAutoLogonBridge>();
    std::vector<DomainGateCredential*> _credentials;

    // Remote RDP (NLA / CredSSP or mstsc pre-supplied) credentials unpacked in SetSerialization
    bool _hasRemotePreAuthCreds = false;
    bool _remotePasswordIsCredProtected = false;
    std::wstring _remoteQualifiedUser;
    SecureWString _remotePassword;
};

} // namespace DomainGate
