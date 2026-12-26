#include "AuthHttpClient.h"
#include <winhttp.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <chrono>
#include <vector>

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

std::string BytesToLowerHex(const BYTE* bytes, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(bytes[i] >> 4) & 0x0F]);
        out.push_back(kHex[bytes[i] & 0x0F]);
    }
    return out;
}

bool ComputeSha256Hex(const std::string& data, std::string& outHex) noexcept {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    BYTE digest[32]{};
    bool ok = false;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
            if (BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())), static_cast<ULONG>(data.size()), 0) == 0 &&
                BCryptFinishHash(hHash, digest, sizeof(digest), 0) == 0) {
                try {
                    outHex = BytesToLowerHex(digest, sizeof(digest));
                    ok = true;
                } catch (...) {}
            }
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    SecureZeroMemory(digest, sizeof(digest));
    return ok;
}

bool ComputeHmacSha256Hex(const std::vector<BYTE>& key, const std::string& message, std::string& outHex) noexcept {
    if (key.empty()) return false;
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    BYTE mac[32]{};
    bool ok = false;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, const_cast<PUCHAR>(key.data()), static_cast<ULONG>(key.size()), 0) == 0) {
            if (BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<char*>(message.data())), static_cast<ULONG>(message.size()), 0) == 0 &&
                BCryptFinishHash(hHash, mac, sizeof(mac), 0) == 0) {
                try {
                    outHex = BytesToLowerHex(mac, sizeof(mac));
                    ok = true;
                } catch (...) {}
            }
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    SecureZeroMemory(mac, sizeof(mac));
    return ok;
}

bool DecodeBase64(const std::wstring& b64, std::vector<BYTE>& out) noexcept {
    out.clear();
    if (b64.empty() || b64.size() > 512) return false;
    DWORD cbOut = 0;
    if (!CryptStringToBinaryW(b64.c_str(), static_cast<DWORD>(b64.size()), CRYPT_STRING_BASE64, nullptr, &cbOut, nullptr, nullptr) || cbOut == 0 || cbOut > 256) {
        return false;
    }
    try {
        out.resize(cbOut);
        if (!CryptStringToBinaryW(b64.c_str(), static_cast<DWORD>(b64.size()), CRYPT_STRING_BASE64, out.data(), &cbOut, nullptr, nullptr)) {
            SecureZeroMemory(out.data(), out.size());
            out.clear();
            return false;
        }
        out.resize(cbOut);
        return true;
    } catch (...) {
        return false;
    }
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

bool GenerateRandomHexNonce(std::string& outHex) noexcept {
    BYTE buf[16]{};
    if (BCryptGenRandom(nullptr, buf, sizeof(buf), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return false;
    }
    bool ok = false;
    try {
        outHex = BytesToLowerHex(buf, sizeof(buf));
        ok = true;
    } catch (...) {}
    SecureZeroMemory(buf, sizeof(buf));
    return ok;
}

bool ConstantTimeEqualsAsciiIgnoreCase(const std::string& a, const std::string& b) noexcept {
    if (a.size() != b.size() || a.empty()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        unsigned char ca = static_cast<unsigned char>(a[i]);
        unsigned char cb = static_cast<unsigned char>(b[i]);
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
        diff |= static_cast<unsigned char>(ca ^ cb);
    }
    return diff == 0;
}

std::string NormalizeHexThumbprint(const std::wstring& raw) {
    std::string out;
    for (wchar_t c : raw) {
        if ((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F')) {
            char ch = static_cast<char>(c);
            if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
            out.push_back(ch);
        }
    }
    return out;
}

bool VerifyServerCertIssuerPin(HINTERNET hRequest, const std::vector<std::wstring>& allowedThumbprints) noexcept {
    if (allowedThumbprints.empty()) return true;
    PCCERT_CONTEXT pServerCert = nullptr;
    DWORD cbCert = sizeof(pServerCert);
    if (!WinHttpQueryOption(hRequest, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &pServerCert, &cbCert) || !pServerCert) {
        return false;
    }

    bool matched = false;
    PCCERT_CHAIN_CONTEXT pChainContext = nullptr;
    CERT_CHAIN_PARA chainPara{};
    chainPara.cbSize = sizeof(chainPara);
    if (CertGetCertificateChain(nullptr, pServerCert, nullptr, pServerCert->hCertStore, &chainPara, 0, nullptr, &pChainContext) && pChainContext) {
        if (pChainContext->cChain > 0 && pChainContext->rgpChain[0]) {
            const CERT_SIMPLE_CHAIN* pChain = pChainContext->rgpChain[0];
            // Check issuing/root CA elements (index >= 1); if self-signed (cElement == 1), allow explicit pin on element 0.
            DWORD startIdx = (pChain->cElement >= 2) ? 1u : 0u;
            for (DWORD i = startIdx; i < pChain->cElement && !matched; ++i) {
                PCCERT_CONTEXT pElem = pChain->rgpElement[i]->pCertContext;
                BYTE sha1[20]{};
                DWORD cbSha1 = sizeof(sha1);
                if (pElem && CertGetCertificateContextProperty(pElem, CERT_HASH_PROP_ID, sha1, &cbSha1) && cbSha1 == sizeof(sha1)) {
                    try {
                        std::string elemHex = BytesToLowerHex(sha1, sizeof(sha1));
                        for (const auto& rawPin : allowedThumbprints) {
                            std::string normPin = NormalizeHexThumbprint(rawPin);
                            if (normPin.size() == 40 && ConstantTimeEqualsAsciiIgnoreCase(elemHex, normPin)) {
                                matched = true;
                                break;
                            }
                        }
                    } catch (...) {}
                }
            }
        }
        CertFreeCertificateChain(pChainContext);
    }

    CertFreeCertificateContext(pServerCert);
    return matched;
}

#ifdef DOMAINGATE_ENABLE_TEST_HOOKS
bool IsLocalhostHost(const std::wstring& host) {
    return _wcsicmp(host.c_str(), L"127.0.0.1") == 0
        || _wcsicmp(host.c_str(), L"localhost") == 0
        || _wcsicmp(host.c_str(), L"::1") == 0;
}
#endif

} // namespace

bool AuthHttpClient::SendJsonRequest(
    const wchar_t* method,
    const std::wstring& path,
    const std::string& jsonBodyUtf8,
    DWORD& outHttpStatus,
    std::string& outResponseUtf8,
    DWORD* outWinHttpError) const noexcept
{
    bool reached = SendJsonRequestToUrl(_cfg.serverUrl, method, path, jsonBodyUtf8, outHttpStatus, outResponseUtf8, outWinHttpError);
    if (reached && outHttpStatus != 503) {
        return true;
    }

    // Fail over to secondary server URLs ONLY on genuine network/TLS transport failure OR HTTP 503 Service Unavailable
    // (e.g. peer node restarting/draining). Auth/policy/server errors (401/403/429/500) are never retried on secondary nodes.
    for (const auto& secondaryUrl : _cfg.secondaryServerUrls) {
        if (secondaryUrl.empty() || _wcsicmp(secondaryUrl.c_str(), _cfg.serverUrl.c_str()) == 0) {
            continue;
        }
        DWORD secStatus = 0;
        std::string secBody;
        DWORD secErr = 0;
        bool secReached = SendJsonRequestToUrl(secondaryUrl, method, path, jsonBodyUtf8, secStatus, secBody, &secErr);
        if (secReached && secStatus != 503) {
            outHttpStatus = secStatus;
            outResponseUtf8 = std::move(secBody);
            if (outWinHttpError) *outWinHttpError = 0;
            return true;
        }
    }
    return reached;
}

bool AuthHttpClient::SendJsonRequestToUrl(
    const std::wstring& baseUrl,
    const wchar_t* method,
    const std::wstring& path,
    const std::string& jsonBodyUtf8,
    DWORD& outHttpStatus,
    std::string& outResponseUtf8,
    DWORD* outWinHttpError) const noexcept
{
    outHttpStatus = 0;
    outResponseUtf8.clear();
    if (outWinHttpError) *outWinHttpError = 0;

    try {
        URL_COMPONENTS uc{};
        uc.dwStructSize = sizeof(uc);
        wchar_t hostBuf[256]{};
        wchar_t pathBuf[512]{};
        uc.lpszHostName = hostBuf;
        uc.dwHostNameLength = _countof(hostBuf);
        uc.lpszUrlPath = pathBuf;
        uc.dwUrlPathLength = _countof(pathBuf);

        if (!WinHttpCrackUrl(baseUrl.c_str(), static_cast<DWORD>(baseUrl.size()), 0, &uc)) {
            if (outWinHttpError) *outWinHttpError = GetLastError();
            return false;
        }

        const bool isHttps = (uc.nScheme == INTERNET_SCHEME_HTTPS);
        const std::wstring host(uc.lpszHostName, uc.dwHostNameLength);
        if (!isHttps) {
#ifdef DOMAINGATE_ENABLE_TEST_HOOKS
            if (!_cfg.allowInsecureLocalhostHttp || !IsLocalhostHost(host)) {
                return false;
            }
#else
            // Production builds strictly reject non-HTTPS URLs unconditionally.
            return false;
#endif
        }

#ifndef DG_AGENT_VER_STR
#define DG_AGENT_VER_STR "2.3.4"
#endif
#define DG_WIDE2(x) L##x
#define DG_WIDE(x) DG_WIDE2(x)
static constexpr const wchar_t* kAgentVersionW = DG_WIDE(DG_AGENT_VER_STR);
static constexpr const wchar_t* kUserAgentW = L"DomainGateCP/" DG_WIDE(DG_AGENT_VER_STR);

        HINTERNET hSession = WinHttpOpen(kUserAgentW, WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!hSession) {
            if (outWinHttpError) *outWinHttpError = GetLastError();
            return false;
        }

        DWORD tlsProtocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
        WinHttpSetOption(hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &tlsProtocols, sizeof(tlsProtocols));
        WinHttpSetTimeouts(hSession, static_cast<int>(_cfg.timeoutMs), static_cast<int>(_cfg.timeoutMs), static_cast<int>(_cfg.timeoutMs), static_cast<int>(_cfg.timeoutMs));

        HINTERNET hConnect = WinHttpConnect(hSession, host.c_str(), uc.nPort, 0);
        if (!hConnect) {
            if (outWinHttpError) *outWinHttpError = GetLastError();
            WinHttpCloseHandle(hSession);
            return false;
        }

        DWORD flags = isHttps ? WINHTTP_FLAG_SECURE : 0;
        HINTERNET hRequest = WinHttpOpenRequest(hConnect, method, path.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
        if (!hRequest) {
            if (outWinHttpError) *outWinHttpError = GetLastError();
            WinHttpCloseHandle(hConnect);
            WinHttpCloseHandle(hSession);
            return false;
        }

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
        if (isHttps && !pCert) {
            // Explicitly inform WinHTTP we are not presenting an mTLS client certificate so servers
            // configured with ClientCertificateMode.AllowCertificate complete the TLS handshake
            // instead of failing WinHttpSendRequest with ERROR_WINHTTP_CLIENT_AUTH_CERT_NEEDED (12044).
            WinHttpSetOption(hRequest, WINHTTP_OPTION_CLIENT_CERT_CONTEXT, WINHTTP_NO_CLIENT_CERT_CONTEXT, 0);
        }

        std::wstring headers = L"Content-Type: application/json\r\nAccept: application/json\r\nX-DomainGate-Agent-Version: ";
        headers += kAgentVersionW;
        headers += L"\r\n";
        std::vector<BYTE> hmacKeyBytes;
        struct HmacKeyScrubber {
            std::vector<BYTE>& k;
            ~HmacKeyScrubber() {
                if (!k.empty()) SecureZeroMemory(k.data(), k.size());
            }
        } hmacScrubber{ hmacKeyBytes };
        std::string requestNonce;

        if (!_cfg.machineApiKey.empty()) {
            headers += L"X-DomainGate-Machine-Key: ";
            headers += _cfg.machineApiKey.str();
            headers += L"\r\n";

            // Mandatory CNG HMAC-SHA256 request signing over timestamp.METHOD.pathAndQuery.sha256(body)
            // + random X-DomainGate-Request-Nonce for cryptographic server response verification.
            if (DecodeBase64(_cfg.machineHmacKeyB64.str(), hmacKeyBytes)) {
                std::string bodyHash;
                if (ComputeSha256Hex(jsonBodyUtf8, bodyHash)) {
                    auto nowSec = std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::system_clock::now().time_since_epoch()).count();
                    std::string tsStr = std::to_string(nowSec);
                    std::string methodUtf8 = WideToUtf8(method);
                    std::string pathUtf8 = WideToUtf8(path);
                    std::string canonical = tsStr + "." + methodUtf8 + "." + pathUtf8 + "." + bodyHash;

                    std::string sigHex;
                    if (ComputeHmacSha256Hex(hmacKeyBytes, canonical, sigHex)) {
                        headers += L"X-DomainGate-Timestamp: " + Utf8ToWide(tsStr) + L"\r\n";
                        headers += L"X-DomainGate-Signature: " + Utf8ToWide(sigHex) + L"\r\n";
                    }
                    if (!GenerateRandomHexNonce(requestNonce)) {
                        // Fail closed: never send an HMAC-authenticated request without a nonce for response verification.
                        outHttpStatus = 498;
                        if (pCert) CertFreeCertificateContext(pCert);
                        if (hStore) CertCloseStore(hStore, 0);
                        WinHttpCloseHandle(hRequest);
                        WinHttpCloseHandle(hConnect);
                        WinHttpCloseHandle(hSession);
                        return true;
                    }
                    headers += L"X-DomainGate-Request-Nonce: " + Utf8ToWide(requestNonce) + L"\r\n";
                }
            }
        }

        // Fail closed for mTLS-only machines (no HMAC key) unless ServerCertIssuerThumbprints CA pinning is configured.
        if (isHttps && hmacKeyBytes.empty() && !_cfg.clientCertThumbprint.empty() && _cfg.serverCertIssuerThumbprints.empty()) {
            outHttpStatus = 495;
            if (pCert) CertFreeCertificateContext(pCert);
            if (hStore) CertCloseStore(hStore, 0);
            WinHttpCloseHandle(hRequest);
            WinHttpCloseHandle(hConnect);
            WinHttpCloseHandle(hSession);
            return true;
        }

        // Attach headers once and scrub immediately so a client-cert retry never duplicates headers.
        BOOL headersAdded = WinHttpAddRequestHeaders(
            hRequest,
            headers.c_str(),
            static_cast<DWORD>(headers.size()),
            WINHTTP_ADDREQ_FLAG_ADD);
        if (!headers.empty()) {
            SecureZeroMemory(headers.data(), headers.size() * sizeof(wchar_t));
        }

        auto sendAndReceive = [&]() -> bool {
            BOOL sent = WinHttpSendRequest(
                hRequest,
                WINHTTP_NO_ADDITIONAL_HEADERS,
                0,
                jsonBodyUtf8.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(jsonBodyUtf8.data()),
                static_cast<DWORD>(jsonBodyUtf8.size()),
                static_cast<DWORD>(jsonBodyUtf8.size()),
                0);
            if (!sent) return false;
            return WinHttpReceiveResponse(hRequest, nullptr) != FALSE;
        };

        bool received = headersAdded && sendAndReceive();
        DWORD lastErr = received ? ERROR_SUCCESS : GetLastError();
        if (!received && headersAdded && isHttps && !pCert && lastErr == ERROR_WINHTTP_CLIENT_AUTH_CERT_NEEDED) {
            WinHttpSetOption(hRequest, WINHTTP_OPTION_CLIENT_CERT_CONTEXT, WINHTTP_NO_CLIENT_CERT_CONTEXT, 0);
            received = sendAndReceive();
            lastErr = received ? ERROR_SUCCESS : GetLastError();
        }

        bool transportReachedServer = false;
        if (received) {
            // Optional GPO Enterprise CA issuer pinning check before trusting any response bytes.
            if (isHttps && !_cfg.serverCertIssuerThumbprints.empty() && !VerifyServerCertIssuerPin(hRequest, _cfg.serverCertIssuerThumbprints)) {
                outHttpStatus = 495; // Fail closed unconditionally (even in pilot fail-open mode)
                outResponseUtf8.clear();
                transportReachedServer = true;
            } else {
                DWORD statusCode = 0;
                DWORD statusSize = sizeof(statusCode);
                if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize, WINHTTP_NO_HEADER_INDEX)) {
                    outHttpStatus = statusCode;
                    transportReachedServer = true;

                    constexpr size_t kMaxResp = 64u * 1024u;
                    DWORD avail = 0;
                    while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
                        if (outResponseUtf8.size() + avail > kMaxResp) {
                            transportReachedServer = false;
                            break;
                        }
                        std::string chunk(avail, '\0');
                        DWORD readBytes = 0;
                        if (!WinHttpReadData(hRequest, chunk.data(), avail, &readBytes)) {
                            lastErr = GetLastError();
                            transportReachedServer = false;
                            break;
                        }
                        outResponseUtf8.append(chunk.data(), readBytes);
                    }

                    // Mandatory cryptographic response signature verification when HMAC key + nonce are present
                    // and the server returned a 2xx logon/policy/decision response.
                    if (transportReachedServer && !hmacKeyBytes.empty() && !requestNonce.empty() && statusCode >= 200 && statusCode < 300) {
                        bool respSigValid = false;
                        wchar_t sigHeaderBuf[256]{};
                        DWORD sigHeaderBytes = sizeof(sigHeaderBuf);
                        if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_CUSTOM, L"X-DomainGate-Response-Signature", sigHeaderBuf, &sigHeaderBytes, WINHTTP_NO_HEADER_INDEX)) {
                            std::string actualSig = WideToUtf8(std::wstring(sigHeaderBuf, sigHeaderBytes / sizeof(wchar_t)));
                            std::string respBodyHash;
                            std::string expectedSig;
                            if (ComputeSha256Hex(outResponseUtf8, respBodyHash)) {
                                std::string canonicalResp = requestNonce + "." + std::to_string(statusCode) + "." + respBodyHash;
                                if (ComputeHmacSha256Hex(hmacKeyBytes, canonicalResp, expectedSig) &&
                                    ConstantTimeEqualsAsciiIgnoreCase(actualSig, expectedSig)) {
                                    respSigValid = true;
                                }
                            }
                        }

                        if (!respSigValid) {
                            // Fail closed unconditionally (never trust unsigned or spoofed "Bypass" / "consumed: true").
                            outResponseUtf8.clear();
                            outHttpStatus = 498;
                        }
                    }
                } else {
                    lastErr = GetLastError();
                }
            }
        }

        if (!transportReachedServer && outWinHttpError) {
            *outWinHttpError = lastErr;
        }

        if (pCert) CertFreeCertificateContext(pCert);
        if (hStore) CertCloseStore(hStore, 0);
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return transportReachedServer;
    } catch (...) {
        return false;
    }
}

PolicyResponse AuthHttpClient::EvaluatePolicy(
    const std::wstring& domain,
    const std::wstring& username,
    const std::wstring& scenario) const noexcept
{
    PolicyResponse resp;
    try {
        std::string body = "{\"domain\":\"" + JsonEscape(WideToUtf8(domain)) +
            "\",\"username\":\"" + JsonEscape(WideToUtf8(username)) +
            "\",\"scenario\":\"" + JsonEscape(WideToUtf8(scenario)) + "\"}";

        DWORD status = 0;
        DWORD winHttpErr = 0;
        std::string raw;
        if (!SendJsonRequest(L"POST", L"/api/v1/auth/policy", body, status, raw, &winHttpErr)) {
            resp.networkUnreachable = true;
            resp.winHttpError = winHttpErr;
            resp.message = winHttpErr != 0
                ? (L"Unable to contact DomainGate Authentication Server (WinHTTP " + std::to_wstring(winHttpErr) + L").")
                : L"Unable to contact DomainGate Authentication Server.";
            return resp;
        }

        // Server responded over network — HTTP 4xx/5xx is NOT a network outage!
        resp.networkUnreachable = false;
        resp.httpStatus = status;
        if (status != 200) {
            resp.message = L"DomainGate server returned HTTP error " + std::to_wstring(status) + L".";
            return resp;
        }

        resp.decision = Utf8ToWide(ExtractJsonString(raw, "decision"));
        resp.message = Utf8ToWide(ExtractJsonString(raw, "message"));
        resp.supportsTotp = (raw.find("\"Totp\"") != std::string::npos);
        resp.supportsPush = (raw.find("\"Push\"") != std::string::npos);
        resp.supportsRecovery = (raw.find("\"RecoveryCode\"") != std::string::npos);
        resp.loginEnrollmentEligible = ExtractJsonBool(raw, "loginEnrollmentEligible");
    } catch (...) {}
    return resp;
}

VerifyResponse AuthHttpClient::VerifyFactor(
    const std::wstring& domain,
    const std::wstring& username,
    const std::wstring& factor,
    const SecureWString& code,
    const std::wstring& scenario) const noexcept
{
    VerifyResponse resp;
    try {
        std::string codeUtf8 = WideToUtf8(code.str());
        std::string body = "{\"domain\":\"" + JsonEscape(WideToUtf8(domain)) +
            "\",\"username\":\"" + JsonEscape(WideToUtf8(username)) +
            "\",\"factor\":\"" + JsonEscape(WideToUtf8(factor)) +
            "\",\"code\":\"" + JsonEscape(codeUtf8) +
            "\",\"scenario\":\"" + JsonEscape(WideToUtf8(scenario)) + "\"}";

        if (!codeUtf8.empty()) SecureZeroMemory(codeUtf8.data(), codeUtf8.size());

        DWORD status = 0;
        std::string raw;
        bool reached = SendJsonRequest(L"POST", L"/api/v1/auth/verify", body, status, raw);
        if (!body.empty()) SecureZeroMemory(body.data(), body.size());
        if (!reached) {
            resp.networkUnreachable = true;
            resp.message = L"Unable to contact DomainGate Authentication Server.";
            return resp;
        }

        resp.networkUnreachable = false;
        resp.httpStatus = status;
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
    const std::wstring& scenario) const noexcept
{
    PushInitResponse resp;
    try {
        std::string body = "{\"domain\":\"" + JsonEscape(WideToUtf8(domain)) +
            "\",\"username\":\"" + JsonEscape(WideToUtf8(username)) +
            "\",\"scenario\":\"" + JsonEscape(WideToUtf8(scenario)) + "\"}";

        DWORD status = 0;
        std::string raw;
        if (!SendJsonRequest(L"POST", L"/api/v1/auth/push/initiate", body, status, raw)) {
            resp.networkUnreachable = true;
            resp.message = L"Unable to contact DomainGate Authentication Server.";
            return resp;
        }

        resp.networkUnreachable = false;
        resp.httpStatus = status;
        resp.succeeded = (status == 200) && ExtractJsonBool(raw, "succeeded");
        resp.challengeId = Utf8ToWide(ExtractJsonString(raw, "challengeId"));
        resp.matchNumber = Utf8ToWide(ExtractJsonString(raw, "matchNumber"));
        resp.message = Utf8ToWide(ExtractJsonString(raw, "message"));
    } catch (...) {}
    return resp;
}

PushPollResponse AuthHttpClient::PollPushStatus(const std::wstring& challengeId) const noexcept {
    PushPollResponse resp;
    try {
        std::wstring path = L"/api/v1/auth/push/" + challengeId + L"/status";
        DWORD status = 0;
        std::string raw;
        if (!SendJsonRequest(L"GET", path, {}, status, raw)) {
            resp.networkUnreachable = true;
            resp.message = L"Unable to query push status.";
            return resp;
        }

        resp.networkUnreachable = false;
        resp.httpStatus = status;
        if (status != 200) {
            resp.message = L"Push status request rejected.";
            return resp;
        }

        resp.status = Utf8ToWide(ExtractJsonString(raw, "status"));
        resp.decisionToken = Utf8ToWide(ExtractJsonString(raw, "decisionToken"));
        resp.message = Utf8ToWide(ExtractJsonString(raw, "message"));
    } catch (...) {}
    return resp;
}

ConsumeDecisionResponse AuthHttpClient::ConsumeDecisionToken(
    const std::wstring& domain,
    const std::wstring& username,
    const std::wstring& scenario,
    const SecureWString& decisionToken) const noexcept
{
    ConsumeDecisionResponse resp;
    try {
        std::string tokUtf8 = WideToUtf8(decisionToken.str());
        std::string body = "{\"domain\":\"" + JsonEscape(WideToUtf8(domain)) +
            "\",\"username\":\"" + JsonEscape(WideToUtf8(username)) +
            "\",\"scenario\":\"" + JsonEscape(WideToUtf8(scenario)) +
            "\",\"decisionToken\":\"" + JsonEscape(tokUtf8) + "\"}";

        if (!tokUtf8.empty()) SecureZeroMemory(tokUtf8.data(), tokUtf8.size());

        DWORD status = 0;
        std::string raw;
        bool reached = SendJsonRequest(L"POST", L"/api/v1/auth/decision/consume", body, status, raw);
        if (!body.empty()) SecureZeroMemory(body.data(), body.size());
        if (!reached) {
            resp.networkUnreachable = true;
            resp.message = L"Unable to verify MFA decision token with server.";
            return resp;
        }

        resp.networkUnreachable = false;
        resp.httpStatus = status;
        resp.consumed = (status == 200) && ExtractJsonBool(raw, "consumed");
        resp.message = Utf8ToWide(ExtractJsonString(raw, "message"));
    } catch (...) {}
    return resp;
}

namespace {
int ExtractJsonPositiveInt(const std::string& json, const char* key) {
    std::string needle = std::string("\"") + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return 0;
    pos = json.find(':', pos + needle.size());
    if (pos == std::string::npos) return 0;
    ++pos;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t')) ++pos;
    int val = 0;
    int digits = 0;
    while (pos < json.size() && json[pos] >= '0' && json[pos] <= '9' && digits < 6) {
        val = val * 10 + (json[pos] - '0');
        ++pos;
        ++digits;
    }
    return digits > 0 ? val : 0;
}
} // namespace

EnrollBeginResponse AuthHttpClient::BeginTotpEnrollment(
    const std::wstring& domain,
    const std::wstring& username,
    const SecureWString& enrollmentCode,
    const std::wstring& scenario) const noexcept
{
    EnrollBeginResponse resp;
    try {
        std::string codeUtf8 = WideToUtf8(enrollmentCode.str());
        std::string body = "{\"domain\":\"" + JsonEscape(WideToUtf8(domain)) +
            "\",\"username\":\"" + JsonEscape(WideToUtf8(username)) +
            "\",\"enrollmentCode\":\"" + JsonEscape(codeUtf8) +
            "\",\"scenario\":\"" + JsonEscape(WideToUtf8(scenario)) + "\"}";

        if (!codeUtf8.empty()) SecureZeroMemory(codeUtf8.data(), codeUtf8.size());

        DWORD status = 0;
        std::string raw;
        bool reached = SendJsonRequest(L"POST", L"/api/v1/auth/enroll/totp/begin", body, status, raw);
        if (!body.empty()) SecureZeroMemory(body.data(), body.size());
        if (!reached) {
            resp.networkUnreachable = true;
            resp.message = L"Unable to contact DomainGate Authentication Server for first-time 2FA setup.";
            return resp;
        }

        resp.networkUnreachable = false;
        resp.httpStatus = status;
        resp.succeeded = (status == 200) && ExtractJsonBool(raw, "succeeded");
        resp.message = Utf8ToWide(ExtractJsonString(raw, "message"));
        if (resp.succeeded) {
            resp.enrollmentId = Utf8ToWide(ExtractJsonString(raw, "enrollmentId"));
            std::string secUtf8 = ExtractJsonString(raw, "base32Secret");
            resp.base32Secret.assign(Utf8ToWide(secUtf8));
            if (!secUtf8.empty()) SecureZeroMemory(secUtf8.data(), secUtf8.size());
            resp.qrSize = ExtractJsonPositiveInt(raw, "qrSize");
            resp.qrModules = ExtractJsonString(raw, "qrModules");
        }
        if (!raw.empty()) SecureZeroMemory(raw.data(), raw.size());
    } catch (...) {}
    return resp;
}

EnrollConfirmResponse AuthHttpClient::ConfirmTotpEnrollment(
    const std::wstring& domain,
    const std::wstring& username,
    const std::wstring& enrollmentId,
    const SecureWString& code,
    const std::wstring& scenario) const noexcept
{
    EnrollConfirmResponse resp;
    try {
        std::string codeUtf8 = WideToUtf8(code.str());
        std::string body = "{\"domain\":\"" + JsonEscape(WideToUtf8(domain)) +
            "\",\"username\":\"" + JsonEscape(WideToUtf8(username)) +
            "\",\"enrollmentId\":\"" + JsonEscape(WideToUtf8(enrollmentId)) +
            "\",\"code\":\"" + JsonEscape(codeUtf8) +
            "\",\"scenario\":\"" + JsonEscape(WideToUtf8(scenario)) + "\"}";

        if (!codeUtf8.empty()) SecureZeroMemory(codeUtf8.data(), codeUtf8.size());

        DWORD status = 0;
        std::string raw;
        bool reached = SendJsonRequest(L"POST", L"/api/v1/auth/enroll/totp/confirm", body, status, raw);
        if (!body.empty()) SecureZeroMemory(body.data(), body.size());
        if (!reached) {
            resp.networkUnreachable = true;
            resp.message = L"Unable to confirm 2FA enrollment with DomainGate server.";
            return resp;
        }

        resp.networkUnreachable = false;
        resp.httpStatus = status;
        resp.succeeded = (status == 200) && ExtractJsonBool(raw, "succeeded");
        resp.decisionToken = Utf8ToWide(ExtractJsonString(raw, "decisionToken"));
        resp.message = Utf8ToWide(ExtractJsonString(raw, "message"));
        if (resp.message.empty()) {
            resp.message = resp.succeeded ? L"2FA enrolled and verified." : L"Invalid 6-digit code. Try again.";
        }
        if (!raw.empty()) SecureZeroMemory(raw.data(), raw.size());
    } catch (...) {}
    return resp;
}

} // namespace DomainGate
