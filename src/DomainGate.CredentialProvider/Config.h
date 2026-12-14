#pragma once

#include "SecureMemory.h"
#include <string>

namespace DomainGate {

struct ProviderConfig {
    std::wstring serverUrl = L"https://127.0.0.1:8443";
    SecureWString machineApiKey;
    SecureWString machineHmacKeyB64;
    std::wstring clientCertThumbprint;
    std::wstring defaultDomain;
    bool enableForLogon = true;
    bool enableForUnlock = true;
    bool enableForRdp = true;
    bool enableForUac = true;
    bool failOpenOnServerError = false; // Default strictly Fail-Closed
    bool allowSafeModeBypass = true;
    bool skipPasswordPreCheck = false;  // Strictly false in production; only for non-domain COM harness
    bool allowInsecureLocalhostHttp = false;
    DWORD timeoutMs = 8000;

    ProviderConfig Clone() const {
        ProviderConfig out;
        out.serverUrl = serverUrl;
        out.machineApiKey.assign(machineApiKey.str());
        out.machineHmacKeyB64.assign(machineHmacKeyB64.str());
        out.clientCertThumbprint = clientCertThumbprint;
        out.defaultDomain = defaultDomain;
        out.enableForLogon = enableForLogon;
        out.enableForUnlock = enableForUnlock;
        out.enableForRdp = enableForRdp;
        out.enableForUac = enableForUac;
        out.failOpenOnServerError = failOpenOnServerError;
        out.allowSafeModeBypass = allowSafeModeBypass;
        out.skipPasswordPreCheck = skipPasswordPreCheck;
        out.allowInsecureLocalhostHttp = allowInsecureLocalhostHttp;
        out.timeoutMs = timeoutMs;
        return out;
    }
};

class ConfigLoader {
public:
    static ProviderConfig Load() noexcept;
    static std::wstring GetLocalMachineName() noexcept;
};

} // namespace DomainGate
