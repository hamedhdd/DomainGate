#include "Config.h"
#include <dpapi.h>
#include <objbase.h>
#include <algorithm>
#include <sstream>
#include <vector>

namespace DomainGate {

namespace {

constexpr wchar_t kPolicyKeyPath[] = L"SOFTWARE\\Policies\\DomainGate";
constexpr wchar_t kLocalKeyPath[]  = L"SOFTWARE\\DomainGate";

bool ReadRegString(HKEY root, const wchar_t* subKey, const wchar_t* valueName, std::wstring& out) noexcept {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }

    DWORD type = 0;
    DWORD cbData = 0;
    LONG rc = RegQueryValueExW(hKey, valueName, nullptr, &type, nullptr, &cbData);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) || cbData == 0 || cbData > 8192) {
        RegCloseKey(hKey);
        return false;
    }

    std::vector<wchar_t> buf(cbData / sizeof(wchar_t) + 1, L'\0');
    rc = RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<BYTE*>(buf.data()), &cbData);
    RegCloseKey(hKey);
    if (rc != ERROR_SUCCESS) {
        return false;
    }

    out.assign(buf.data());
    return true;
}

bool ReadRegDword(HKEY root, const wchar_t* subKey, const wchar_t* valueName, DWORD& out) noexcept {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }

    DWORD type = 0;
    DWORD cbData = sizeof(DWORD);
    DWORD val = 0;
    LONG rc = RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<BYTE*>(&val), &cbData);
    RegCloseKey(hKey);
    if (rc != ERROR_SUCCESS || type != REG_DWORD) {
        return false;
    }

    out = val;
    return true;
}

bool ReadRegProtectedSecret(HKEY root, const wchar_t* subKey, const wchar_t* binValueName, const wchar_t* strValueName, SecureWString& out) noexcept {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }

    DWORD type = 0;
    DWORD cbData = 0;
    if (RegQueryValueExW(hKey, binValueName, nullptr, &type, nullptr, &cbData) == ERROR_SUCCESS &&
        type == REG_BINARY && cbData > 0 && cbData <= 4096) {
        std::vector<BYTE> enc(cbData);
        if (RegQueryValueExW(hKey, binValueName, nullptr, &type, enc.data(), &cbData) == ERROR_SUCCESS) {
            DATA_BLOB inBlob{ cbData, enc.data() };
            DATA_BLOB outBlob{};
            if (CryptUnprotectData(&inBlob, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
                if (outBlob.pbData && outBlob.cbData >= sizeof(wchar_t)) {
                    size_t wchars = outBlob.cbData / sizeof(wchar_t);
                    std::wstring tmp(reinterpret_cast<const wchar_t*>(outBlob.pbData), wchars);
                    while (!tmp.empty() && tmp.back() == L'\0') tmp.pop_back();
                    out.assign(tmp);
                    if (!tmp.empty()) SecureZeroMemory(tmp.data(), tmp.size() * sizeof(wchar_t));
                }
                if (outBlob.pbData) {
                    SecureZeroMemory(outBlob.pbData, outBlob.cbData);
                    LocalFree(outBlob.pbData);
                }
                RegCloseKey(hKey);
                return !out.empty();
            }
        }
    }

    RegCloseKey(hKey);

#ifdef DOMAINGATE_ENABLE_TEST_HOOKS
    // Plaintext REG_SZ fallback is allowed ONLY in test builds; production builds require DPAPI-protected REG_BINARY.
    std::wstring plain;
    if (ReadRegString(root, subKey, strValueName, plain)) {
        out.assign(plain);
        if (!plain.empty()) SecureZeroMemory(plain.data(), plain.size() * sizeof(wchar_t));
        return true;
    }
#else
    (void)strValueName;
#endif
    return false;
}

void ParseUrlList(const std::wstring& raw, std::vector<std::wstring>& out) {
    out.clear();
    std::wstring token;
    auto flush = [&]() {
        while (!token.empty() && (token.front() == L' ' || token.front() == L'\t')) token.erase(token.begin());
        while (!token.empty() && (token.back() == L' ' || token.back() == L'\t')) token.pop_back();
        if (!token.empty()) out.push_back(token);
        token.clear();
    };
    for (wchar_t ch : raw) {
        if (ch == L';' || ch == L',') flush();
        else token.push_back(ch);
    }
    flush();
}

void ParseGuidAllowlist(const std::wstring& csv, std::vector<GUID>& out) {
    out.clear();
    std::wstringstream ss(csv);
    std::wstring token;
    while (std::getline(ss, token, L',')) {
        while (!token.empty() && (token.front() == L' ' || token.front() == L'\t')) token.erase(token.begin());
        while (!token.empty() && (token.back() == L' ' || token.back() == L'\t')) token.pop_back();
        if (token.empty()) continue;
        CLSID guid{};
        if (SUCCEEDED(CLSIDFromString(token.c_str(), &guid))) {
            out.push_back(guid);
        }
    }
}

void ApplyFromKey(const wchar_t* keyPath, ProviderConfig& cfg) noexcept {
    std::wstring strVal;
    DWORD dwVal = 0;

    if (ReadRegString(HKEY_LOCAL_MACHINE, keyPath, L"ServerUrl", strVal) && !strVal.empty())
        cfg.serverUrl = strVal;
    if (ReadRegString(HKEY_LOCAL_MACHINE, keyPath, L"SecondaryServerUrls", strVal))
        ParseUrlList(strVal, cfg.secondaryServerUrls);
    if (ReadRegString(HKEY_LOCAL_MACHINE, keyPath, L"ClientCertThumbprint", strVal))
        cfg.clientCertThumbprint = strVal;
    if (ReadRegString(HKEY_LOCAL_MACHINE, keyPath, L"ServerCertIssuerThumbprints", strVal))
        ParseUrlList(strVal, cfg.serverCertIssuerThumbprints);
    if (ReadRegString(HKEY_LOCAL_MACHINE, keyPath, L"DefaultDomain", strVal))
        cfg.defaultDomain = strVal;
    if (ReadRegString(HKEY_LOCAL_MACHINE, keyPath, L"AllowedExtraProviderGuids", strVal))
        ParseGuidAllowlist(strVal, cfg.allowedExtraProviders);

    if (ReadRegDword(HKEY_LOCAL_MACHINE, keyPath, L"EnableForLogon", dwVal)) cfg.enableForLogon = (dwVal != 0);
    if (ReadRegDword(HKEY_LOCAL_MACHINE, keyPath, L"EnableForUnlock", dwVal)) cfg.enableForUnlock = (dwVal != 0);
    if (ReadRegDword(HKEY_LOCAL_MACHINE, keyPath, L"EnableForRdp", dwVal)) cfg.enableForRdp = (dwVal != 0);
    if (ReadRegDword(HKEY_LOCAL_MACHINE, keyPath, L"EnableForUac", dwVal)) cfg.enableForUac = (dwVal != 0);
    if (ReadRegDword(HKEY_LOCAL_MACHINE, keyPath, L"ApplyCredUiToAllPrompts", dwVal)) cfg.applyCredUiToAllPrompts = (dwVal != 0);
    if (ReadRegDword(HKEY_LOCAL_MACHINE, keyPath, L"FailOpenOnServerError", dwVal)) cfg.failOpenOnServerError = (dwVal != 0);
    if (ReadRegDword(HKEY_LOCAL_MACHINE, keyPath, L"AllowSafeModeBypass", dwVal)) cfg.allowSafeModeBypass = (dwVal != 0);
    if (ReadRegDword(HKEY_LOCAL_MACHINE, keyPath, L"TimeoutMs", dwVal)) {
        cfg.timeoutMs = std::clamp<DWORD>(dwVal, 2000, 30000);
    }
}

} // namespace

ProviderConfig ConfigLoader::Load() noexcept {
    ProviderConfig cfg;
    try {
        // Load local machine config first, then override non-secret settings with Group Policy (GPO wins).
        ApplyFromKey(kLocalKeyPath, cfg);
        ApplyFromKey(kPolicyKeyPath, cfg);

        // SECURITY: Machine API & HMAC secrets are read EXCLUSIVELY from the ACL-locked local machine key
        // (HKLM\SOFTWARE\DomainGate, SYSTEM/Administrators only), NEVER from world-readable GPO keys.
        ReadRegProtectedSecret(HKEY_LOCAL_MACHINE, kLocalKeyPath, L"MachineApiKeyDpapi", L"MachineApiKey", cfg.machineApiKey);
        ReadRegProtectedSecret(HKEY_LOCAL_MACHINE, kLocalKeyPath, L"MachineHmacKeyDpapi", L"MachineHmacKey", cfg.machineHmacKeyB64);

#ifdef DOMAINGATE_ENABLE_TEST_HOOKS
        // Strictly excluded from production Release builds!
        wchar_t envBuf[512]{};
        if (GetEnvironmentVariableW(L"DOMAINGATE_TEST_SERVER_URL", envBuf, _countof(envBuf)) > 0) {
            cfg.serverUrl = envBuf;
            cfg.allowInsecureLocalhostHttp = true;
            cfg.skipPasswordPreCheck = true;
        }
        if (GetEnvironmentVariableW(L"DOMAINGATE_TEST_MACHINE_KEY", envBuf, _countof(envBuf)) > 0) {
            cfg.machineApiKey.assign(envBuf);
            SecureZeroMemory(envBuf, sizeof(envBuf));
        }
        if (GetEnvironmentVariableW(L"DOMAINGATE_TEST_HMAC_KEY", envBuf, _countof(envBuf)) > 0) {
            cfg.machineHmacKeyB64.assign(envBuf);
            SecureZeroMemory(envBuf, sizeof(envBuf));
        }
        if (GetEnvironmentVariableW(L"DOMAINGATE_TEST_FAIL_OPEN", envBuf, _countof(envBuf)) > 0) {
            cfg.failOpenOnServerError = (wcscmp(envBuf, L"1") == 0);
        }
#endif
    } catch (...) {
        // Return default fail-closed config
    }
    return cfg;
}

std::wstring ConfigLoader::GetLocalMachineName() noexcept {
    wchar_t name[MAX_COMPUTERNAME_LENGTH + 1]{};
    DWORD len = _countof(name);
    if (GetComputerNameW(name, &len)) {
        return std::wstring(name, len);
    }
    return L"WORKSTATION";
}

} // namespace DomainGate
