#pragma once

#include "SecureMemory.h"
#include <guiddef.h>
#include <string>
#include <vector>

namespace DomainGate {

struct ProviderConfig {
    std::wstring serverUrl = L"https://127.0.0.1:8443";
    std::vector<std::wstring> secondaryServerUrls;
    SecureWString machineApiKey;
    SecureWString machineHmacKeyB64;
    std::wstring clientCertThumbprint;
    std::vector<std::wstring> serverCertIssuerThumbprints;
    std::wstring defaultDomain;
    std::vector<GUID> allowedExtraProviders;
    bool enableForLogon = true;
    bool enableForUnlock = true;
    bool enableForRdp = true;
    bool enableForUac = true;
    bool applyCredUiToAllPrompts = false; // Default false: intercept UAC elevation only, not generic CredUI dialogs
    bool failOpenOnServerError = false;   // Default strictly Fail-Closed
    bool allowSafeModeBypass = false;
    DWORD timeoutMs = 8000;

#ifdef DOMAINGATE_ENABLE_TEST_HOOKS
    // Compiled ONLY into non-production DomainGateCP.Test.dll for in-process COM harness testing.
    bool skipPasswordPreCheck = false;
    bool allowInsecureLocalhostHttp = false;
#endif

    ProviderConfig Clone() const {
        ProviderConfig out;
        out.serverUrl = serverUrl;
        out.secondaryServerUrls = secondaryServerUrls;
        out.machineApiKey.assign(machineApiKey.str());
        out.machineHmacKeyB64.assign(machineHmacKeyB64.str());
        out.clientCertThumbprint = clientCertThumbprint;
        out.serverCertIssuerThumbprints = serverCertIssuerThumbprints;
        out.defaultDomain = defaultDomain;
        out.allowedExtraProviders = allowedExtraProviders;
        out.enableForLogon = enableForLogon;
        out.enableForUnlock = enableForUnlock;
        out.enableForRdp = enableForRdp;
        out.enableForUac = enableForUac;
        out.applyCredUiToAllPrompts = applyCredUiToAllPrompts;
        out.failOpenOnServerError = failOpenOnServerError;
        out.allowSafeModeBypass = allowSafeModeBypass;
        out.timeoutMs = timeoutMs;
#ifdef DOMAINGATE_ENABLE_TEST_HOOKS
        out.skipPasswordPreCheck = skipPasswordPreCheck;
        out.allowInsecureLocalhostHttp = allowInsecureLocalhostHttp;
#endif
        return out;
    }
};

class ConfigLoader {
public:
    static ProviderConfig Load() noexcept;
    static std::wstring GetLocalMachineName() noexcept;
};

} // namespace DomainGate
