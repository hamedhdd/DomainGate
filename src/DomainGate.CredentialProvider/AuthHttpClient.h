#pragma once

#include "Config.h"
#include <string>

namespace DomainGate {

struct PolicyResponse {
    bool networkUnreachable = true; // True ONLY on WinHTTP network/transport failure (never on HTTP 4xx/5xx)
    DWORD httpStatus = 0;
    DWORD winHttpError = 0;
    std::wstring decision;          // "RequireMfa", "Bypass", "EnrollRequired", "Deny"
    std::wstring message;
    bool supportsTotp = false;
    bool supportsPush = false;
    bool supportsRecovery = false;
};

struct VerifyResponse {
    bool networkUnreachable = true;
    DWORD httpStatus = 0;
    bool succeeded = false;
    std::wstring decisionToken;
    std::wstring message;
};

struct PushInitResponse {
    bool networkUnreachable = true;
    DWORD httpStatus = 0;
    bool succeeded = false;
    std::wstring challengeId;
    std::wstring matchNumber;
    std::wstring message;
};

struct PushPollResponse {
    bool networkUnreachable = true;
    DWORD httpStatus = 0;
    std::wstring status; // "Pending", "Approved", "Denied", "Expired", "FailedMatch"
    std::wstring decisionToken;
    std::wstring message;
};

struct ConsumeDecisionResponse {
    bool networkUnreachable = true;
    DWORD httpStatus = 0;
    bool consumed = false;
    std::wstring message;
};

class AuthHttpClient {
public:
    explicit AuthHttpClient(const ProviderConfig& cfg) noexcept : _cfg(cfg) {}

    PolicyResponse EvaluatePolicy(
        const std::wstring& domain,
        const std::wstring& username,
        const std::wstring& scenario) const noexcept;

    VerifyResponse VerifyFactor(
        const std::wstring& domain,
        const std::wstring& username,
        const std::wstring& factor,
        const SecureWString& code,
        const std::wstring& scenario) const noexcept;

    PushInitResponse InitiatePush(
        const std::wstring& domain,
        const std::wstring& username,
        const std::wstring& scenario) const noexcept;

    PushPollResponse PollPushStatus(
        const std::wstring& challengeId) const noexcept;

    ConsumeDecisionResponse ConsumeDecisionToken(
        const std::wstring& domain,
        const std::wstring& username,
        const std::wstring& scenario,
        const SecureWString& decisionToken) const noexcept;

private:
    bool SendJsonRequest(
        const wchar_t* method,
        const std::wstring& path,
        const std::string& jsonBodyUtf8,
        DWORD& outHttpStatus,
        std::string& outResponseUtf8,
        DWORD* outWinHttpError = nullptr) const noexcept;

    const ProviderConfig& _cfg;
};

} // namespace DomainGate
