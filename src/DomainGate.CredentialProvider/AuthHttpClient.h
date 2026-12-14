#pragma once

#include "Config.h"
#include <string>
#include <vector>

namespace DomainGate {

struct PolicyResponse {
    bool transportOk = false;
    std::wstring decision;     // "RequireMfa", "Bypass", "EnrollRequired", "Deny"
    std::wstring message;
    bool supportsTotp = false;
    bool supportsPush = false;
    bool supportsRecovery = false;
};

struct VerifyResponse {
    bool transportOk = false;
    bool succeeded = false;
    std::wstring decisionToken;
    std::wstring message;
};

struct PushInitResponse {
    bool transportOk = false;
    bool succeeded = false;
    std::wstring challengeId;
    std::wstring matchNumber;
    std::wstring message;
};

struct PushPollResponse {
    bool transportOk = false;
    std::wstring status; // "Pending", "Approved", "Denied", "Expired", "FailedMatch"
    std::wstring decisionToken;
    std::wstring message;
};

class AuthHttpClient {
public:
    explicit AuthHttpClient(const ProviderConfig& cfg) noexcept : _cfg(cfg) {}

    PolicyResponse EvaluatePolicy(
        const std::wstring& domain,
        const std::wstring& username,
        const std::wstring& machineName,
        const std::wstring& scenario) const noexcept;

    VerifyResponse VerifyFactor(
        const std::wstring& domain,
        const std::wstring& username,
        const std::wstring& factor,
        const SecureWString& code,
        const std::wstring& machineName,
        const std::wstring& scenario) const noexcept;

    PushInitResponse InitiatePush(
        const std::wstring& domain,
        const std::wstring& username,
        const std::wstring& machineName,
        const std::wstring& scenario) const noexcept;

    PushPollResponse PollPushStatus(
        const std::wstring& challengeId,
        const std::wstring& machineName) const noexcept;

private:
    bool SendJsonRequest(
        const wchar_t* method,
        const std::wstring& path,
        const std::string& jsonBodyUtf8,
        DWORD& outHttpStatus,
        std::string& outResponseUtf8) const noexcept;

    const ProviderConfig& _cfg;
};

} // namespace DomainGate
