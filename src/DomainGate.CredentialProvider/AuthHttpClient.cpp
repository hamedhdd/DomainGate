#include "AuthHttpClient.h"
#include <winhttp.h>
#include <wincrypt.h>
#include <sstream>

namespace DomainGate {

namespace {

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), needed);
    return out;
}

std::string JsonEscape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
            case '\"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string ExtractJsonString(const std::string& json, const char* key) {
    std::string pattern = std::string("\"") + key + "\"";
    size_t pos = json.find(pattern);
    if (pos == std::string::npos) return {};
    pos = json.find(':', pos + pattern.size());
    if (pos == std::string::npos) return {};
    pos++;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t')) pos++;
    if (pos >= json.size() || json[pos] != '\"') return {};
    pos++;

    std::string val;
    while (pos < json.size()) {
        char c = json[pos++];
        if (c == '\\' && pos < json.size()) {
            char next = json[pos++];
            switch (next) {
                case '\"': val.push_back('\"'); break;
                case '\\': val.push_back('\\'); break;
                case '/':  val.push_back('/'); break;
                case 'n':  val.push_back('\n'); break;
                case 'r':  val.push_back('\r'); break;
                case 't':  val.push_back('\t'); break;
                default:   val.push_back(next); break;
            }
        } else if (c == '\"') {
            break;
        } else {
            val.push_back(c);
        }
    }
    return val;
}

bool ExtractJsonBool(const std::string& json, const char* key) {
    std::string pattern = std::string("\"") + key + "\"";
    size_t pos = json.find(pattern);
    if (pos == std::string::npos) return false;
    pos = json.find(':', pos + pattern.size());
    if (pos == std::string::npos) return false;
    pos++;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t')) pos++;
    return json.compare(pos, 4, "true") == 0;
}

bool HexToBytes(const std::wstring& hex, std::vector<BYTE>& out) {
    out.clear();
    std::wstring clean;
    for (wchar_t c : hex) {
        if (c != L' ' && c != L':') clean.push_back(c);
    }
    if (clean.empty() || (clean.size() % 2) != 0 || clean.size() > 128) return false;
    auto nibble = [](wchar_t c) -> int {
        if (c >= L'0' && c <= L'9') return c - L'0';
        if (c >= L'a' && c <= L'f') return 10 + (c - L'a');
        if (c >= L'A' && c <= L'F') return 10 + (c - L'A');
        return -1;
    };
    out.reserve(clean.size() / 2);
    for (size_t i = 0; i < clean.size(); i += 2) {
        int hi = nibble(clean[i]);
        int lo = nibble(clean[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<BYTE>((hi << 4) | lo));
    }
    return true;
}

bool IsLocalhostHost(const std::wstring& host) {
    return _wcsicmp(host.c_str(), L"127.0.0.1") == 0
        || _wcsicmp(host.c_str(), L"localhost") == 0
        || _wcsicmp(host.c_str(), L"::1") == 0;
}

} // namespace

bool AuthHttpClient::SendJsonRequest(
    const wchar_t* method,
    const std::wstring& path,
    const std::string& jsonBodyUtf8,
    DWORD& outHttpStatus,
    std::string& outResponseUtf8) const noexcept
{
    outHttpStatus = 0;
    outResponseUtf8.clear();

    try {
        URL_COMPONENTS uc{};
        uc.dwStructSize = sizeof(uc);
        wchar_t hostBuf[256]{};
        wchar_t pathBuf[512]{};
        uc.lpszHostName = hostBuf;
        uc.dwHostNameLength = _countof(hostBuf);
        uc.lpszUrlPath = pathBuf;
        uc.dwUrlPathLength = _countof(pathBuf);

        if (!WinHttpCrackUrl(_cfg.serverUrl.c_str(), static_cast<DWORD>(_cfg.serverUrl.size()), 0, &uc)) {
            return false;
        }

        const bool isHttps = (uc.nScheme == INTERNET_SCHEME_HTTPS);
        const std::wstring host(uc.lpszHostName, uc.dwHostNameLength);
        if (!isHttps) {
            // Never permit plaintext HTTP to remote hosts (CodeGuard: strict TLS enforcement)
            if (!_cfg.allowInsecureLocalhostHttp || !IsLocalhostHost(host)) {
                return false;
            }
        }

        HINTERNET hSession = WinHttpOpen(L"DomainGateCP/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!hSession) return false;

        DWORD tlsProtocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
        WinHttpSetOption(hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &tlsProtocols, sizeof(tlsProtocols));
        WinHttpSetTimeouts(hSession, static_cast<int>(_cfg.timeoutMs), static_cast<int>(_cfg.timeoutMs), static_cast<int>(_cfg.timeoutMs), static_cast<int>(_cfg.timeoutMs));

        HINTERNET hConnect = WinHttpConnect(hSession, host.c_str(), uc.nPort, 0);
        if (!hConnect) {
            WinHttpCloseHandle(hSession);
            return false;
        }

        std::wstring fullPath = path;
        DWORD flags = isHttps ? WINHTTP_FLAG_SECURE : 0;
        HINTERNET hRequest = WinHttpOpenRequest(hConnect, method, fullPath.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
        if (!hRequest) {
            WinHttpCloseHandle(hConnect);
            WinHttpCloseHandle(hSession);
            return false;
        }

        // Disable HTTP redirects to prevent SSRF / credential leakage to unintended hosts
        DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        WinHttpSetOption(hRequest, WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy));

        // Optional mTLS client certificate from LOCAL_MACHINE\MY
        HCERTSTORE hStore = nullptr;
        PCCERT_CONTEXT pCert = nullptr;
        if (isHttps && !_cfg.clientCertThumbprint.empty()) {
            std::vector<BYTE> hashBytes;
            if (HexToBytes(_cfg.clientCertThumbprint, hashBytes)) {
                hStore = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, L"MY");
                if (hStore) {
                    CRYPT_HASH_BLOB blob{ static_cast<DWORD>(hashBytes.size()), hashBytes.data() };
                    pCert = CertFindCertificateInStore(hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &blob, nullptr);
                    if (pCert) {
                        WinHttpSetOption(hRequest, WINHTTP_OPTION_CLIENT_CERT_CONTEXT, (LPVOID)pCert, sizeof(CERT_CONTEXT));
                    }
                }
            }
        }

        std::wstring headers = L"Content-Type: application/json\r\nAccept: application/json\r\n";
        if (!_cfg.machineApiKey.empty()) {
            headers += L"X-DomainGate-Machine-Key: ";
            headers += _cfg.machineApiKey.str();
            headers += L"\r\n";
        }

        BOOL sent = WinHttpSendRequest(
            hRequest,
            headers.c_str(),
            static_cast<DWORD>(headers.size()),
            jsonBodyUtf8.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(jsonBodyUtf8.data()),
            static_cast<DWORD>(jsonBodyUtf8.size()),
            static_cast<DWORD>(jsonBodyUtf8.size()),
            0);

        // Scrub headers containing machine API key immediately after send
        if (!headers.empty()) {
            SecureZeroMemory(headers.data(), headers.size() * sizeof(wchar_t));
        }

        bool ok = false;
        if (sent && WinHttpReceiveResponse(hRequest, nullptr)) {
            DWORD statusCode = 0;
            DWORD statusSize = sizeof(statusCode);
            if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize, WINHTTP_NO_HEADER_INDEX)) {
                outHttpStatus = statusCode;
                ok = true;

                // Hard 64 KB response cap
                constexpr size_t kMaxResp = 64u * 1024u;
                DWORD avail = 0;
                while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
                    if (outResponseUtf8.size() + avail > kMaxResp) {
                        ok = false;
                        break;
                    }
                    std::string chunk(avail, '\0');
                    DWORD readBytes = 0;
                    if (!WinHttpReadData(hRequest, chunk.data(), avail, &readBytes)) {
                        ok = false;
                        break;
                    }
                    outResponseUtf8.append(chunk.data(), readBytes);
                }
            }
        }

        if (pCert) CertFreeCertificateContext(pCert);
        if (hStore) CertCloseStore(hStore, 0);
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return ok;
    } catch (...) {
        return false;
    }
}

PolicyResponse AuthHttpClient::EvaluatePolicy(
    const std::wstring& domain,
    const std::wstring& username,
    const std::wstring& machineName,
    const std::wstring& scenario) const noexcept
{
    PolicyResponse resp;
    try {
        std::string body = "{\"domain\":\"" + JsonEscape(WideToUtf8(domain)) +
            "\",\"username\":\"" + JsonEscape(WideToUtf8(username)) +
            "\",\"machineName\":\"" + JsonEscape(WideToUtf8(machineName)) +
            "\",\"scenario\":\"" + JsonEscape(WideToUtf8(scenario)) + "\"}";

        DWORD status = 0;
        std::string raw;
        if (!SendJsonRequest(L"POST", L"/api/v1/auth/policy", body, status, raw) || status != 200) {
            resp.message = L"Unable to contact DomainGate Authentication Server.";
            return resp;
        }

        resp.transportOk = true;
        resp.decision = Utf8ToWide(ExtractJsonString(raw, "decision"));
        resp.message = Utf8ToWide(ExtractJsonString(raw, "message"));
        resp.supportsTotp = (raw.find("\"Totp\"") != std::string::npos);
        resp.supportsPush = (raw.find("\"Push\"") != std::string::npos);
        resp.supportsRecovery = (raw.find("\"RecoveryCode\"") != std::string::npos);
    } catch (...) {}
    return resp;
}

VerifyResponse AuthHttpClient::VerifyFactor(
    const std::wstring& domain,
    const std::wstring& username,
    const std::wstring& factor,
    const SecureWString& code,
    const std::wstring& machineName,
    const std::wstring& scenario) const noexcept
{
    VerifyResponse resp;
    try {
        std::string codeUtf8 = WideToUtf8(code.str());
        std::string body = "{\"domain\":\"" + JsonEscape(WideToUtf8(domain)) +
            "\",\"username\":\"" + JsonEscape(WideToUtf8(username)) +
            "\",\"factor\":\"" + JsonEscape(WideToUtf8(factor)) +
            "\",\"code\":\"" + JsonEscape(codeUtf8) +
            "\",\"machineName\":\"" + JsonEscape(WideToUtf8(machineName)) +
            "\",\"scenario\":\"" + JsonEscape(WideToUtf8(scenario)) + "\"}";

        if (!codeUtf8.empty()) SecureZeroMemory(codeUtf8.data(), codeUtf8.size());

        DWORD status = 0;
        std::string raw;
        bool sent = SendJsonRequest(L"POST", L"/api/v1/auth/verify", body, status, raw);
        if (!body.empty()) SecureZeroMemory(body.data(), body.size());
        if (!sent) {
            resp.message = L"Unable to contact DomainGate Authentication Server.";
            return resp;
        }

        resp.transportOk = true;
        resp.succeeded = (status == 200) && ExtractJsonBool(raw, "succeeded");
        resp.decisionToken = Utf8ToWide(ExtractJsonString(raw, "decisionToken"));
        resp.message = Utf8ToWide(ExtractJsonString(raw, "message"));
        if (resp.message.empty()) {
            resp.message = resp.succeeded ? L"Verified." : L"Invalid verification code.";
        }
    } catch (...) {}
    return resp;
}

PushInitResponse AuthHttpClient::InitiatePush(
    const std::wstring& domain,
    const std::wstring& username,
    const std::wstring& machineName,
    const std::wstring& scenario) const noexcept
{
    PushInitResponse resp;
    try {
        std::string body = "{\"domain\":\"" + JsonEscape(WideToUtf8(domain)) +
            "\",\"username\":\"" + JsonEscape(WideToUtf8(username)) +
            "\",\"machineName\":\"" + JsonEscape(WideToUtf8(machineName)) +
            "\",\"scenario\":\"" + JsonEscape(WideToUtf8(scenario)) + "\"}";

        DWORD status = 0;
        std::string raw;
        if (!SendJsonRequest(L"POST", L"/api/v1/auth/push/initiate", body, status, raw)) {
            resp.message = L"Unable to contact DomainGate Authentication Server.";
            return resp;
        }

        resp.transportOk = true;
        resp.succeeded = (status == 200) && ExtractJsonBool(raw, "succeeded");
        resp.challengeId = Utf8ToWide(ExtractJsonString(raw, "challengeId"));
        resp.matchNumber = Utf8ToWide(ExtractJsonString(raw, "matchNumber"));
        resp.message = Utf8ToWide(ExtractJsonString(raw, "message"));
    } catch (...) {}
    return resp;
}

PushPollResponse AuthHttpClient::PollPushStatus(
    const std::wstring& challengeId,
    const std::wstring& machineName) const noexcept
{
    PushPollResponse resp;
    try {
        std::wstring path = L"/api/v1/auth/push/" + challengeId + L"/status?machineName=" + machineName;
        DWORD status = 0;
        std::string raw;
        if (!SendJsonRequest(L"GET", path, {}, status, raw) || status != 200) {
            resp.message = L"Unable to query push status.";
            return resp;
        }

        resp.transportOk = true;
        resp.status = Utf8ToWide(ExtractJsonString(raw, "status"));
        resp.decisionToken = Utf8ToWide(ExtractJsonString(raw, "decisionToken"));
        resp.message = Utf8ToWide(ExtractJsonString(raw, "message"));
    } catch (...) {}
    return resp;
}

} // namespace DomainGate
