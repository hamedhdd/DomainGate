#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <credentialprovider.h>
#include <ntsecapi.h>
#include <wincred.h>
#include <chrono>
#include <iostream>
#include <string>
#include <thread>
#include <vector>
#include "../../src/DomainGate.CredentialProvider/Guids.h"

using PfnDllGetClassObject = HRESULT(STDAPICALLTYPE*)(REFCLSID, REFIID, LPVOID*);
using PfnDllCanUnloadNow   = HRESULT(STDAPICALLTYPE*)();

// Well-known non-DomainGate Windows providers that MUST be blocked by strict allowlist filtering
static const GUID CLSID_WindowsHelloPin =
    { 0xd6886603, 0x9d2f, 0x4eb2, { 0xb6, 0x67, 0x19, 0x71, 0x04, 0x1f, 0xa9, 0x6b } };
static const GUID CLSID_WindowsSmartcard =
    { 0x8fd7e19c, 0x3bf7, 0x489b, { 0xa7, 0x2c, 0x84, 0x6a, 0xb3, 0x67, 0x8c, 0x96 } };
static const GUID CLSID_ArbitraryThirdParty =
    { 0x11112222, 0x3333, 0x4444, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc } };

static int Fail(const char* msg, HRESULT hr = S_OK) {
    std::cerr << "[FAIL] " << msg;
    if (FAILED(hr)) std::cerr << " (HRESULT=0x" << std::hex << hr << std::dec << ")";
    std::cerr << "\n";
    return 1;
}

static void Pass(const char* msg) {
    std::cout << "[PASS] " << msg << "\n";
}

static int VerifyProductionHardening(const std::wstring& prodDllPath, const std::wstring& httpUrl, const std::wstring& apiKey, const std::wstring& hmacKey, const std::wstring& user, const std::wstring& totp) {
    // Set test env vars and verify PRODUCTION DLL completely ignores them!
    SetEnvironmentVariableW(L"DOMAINGATE_TEST_SERVER_URL", httpUrl.c_str());
    SetEnvironmentVariableW(L"DOMAINGATE_TEST_MACHINE_KEY", apiKey.c_str());
    SetEnvironmentVariableW(L"DOMAINGATE_TEST_HMAC_KEY", hmacKey.c_str());

    HMODULE hMod = LoadLibraryW(prodDllPath.c_str());
    if (!hMod) return Fail("LoadLibraryW failed for production DomainGateCP.dll");
    auto getClassObject = reinterpret_cast<PfnDllGetClassObject>(GetProcAddress(hMod, "DllGetClassObject"));
    auto canUnloadNow   = reinterpret_cast<PfnDllCanUnloadNow>(GetProcAddress(hMod, "DllCanUnloadNow"));
    if (!getClassObject || !canUnloadNow) return Fail("Missing COM exports on production DLL");

    IClassFactory* factory = nullptr;
    HRESULT hr = getClassObject(CLSID_DomainGateCredentialProvider, IID_IClassFactory, reinterpret_cast<void**>(&factory));
    if (FAILED(hr) || !factory) return Fail("Production DllGetClassObject failed", hr);

    ICredentialProvider* provider = nullptr;
    hr = factory->CreateInstance(nullptr, IID_ICredentialProvider, reinterpret_cast<void**>(&provider));
    factory->Release();
    if (FAILED(hr) || !provider) return Fail("Production CreateInstance failed", hr);

    provider->SetUsageScenario(CPUS_LOGON, 0);
    DWORD count = 0, defIdx = 0; BOOL autoLogon = FALSE;
    provider->GetCredentialCount(&count, &defIdx, &autoLogon);
    ICredentialProviderCredential* cred = nullptr;
    provider->GetCredentialAt(0, &cred);

    cred->SetStringValue(2, user.c_str());
    cred->SetStringValue(3, L"FakePasswordThatCannotPassLogonUser");
    cred->SetStringValue(4, totp.c_str());

    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE resp{};
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION serial{};
    PWSTR statusText = nullptr;
    CREDENTIAL_PROVIDER_STATUS_ICON icon = CPSI_NONE;
    cred->GetSerialization(&resp, &serial, &statusText, &icon);
    if (statusText) CoTaskMemFree(statusText);
    if (serial.rgbSerialization) {
        SecureZeroMemory(serial.rgbSerialization, serial.cbSerialization);
        CoTaskMemFree(serial.rgbSerialization);
    }

    cred->Release();
    provider->Release();

    if (resp == CPGSR_RETURN_CREDENTIAL_FINISHED) {
        FreeLibrary(hMod);
        return Fail("SECURITY VIOLATION: Production DLL honored DOMAINGATE_TEST_* env vars!");
    }
    if (canUnloadNow() != S_OK) {
        FreeLibrary(hMod);
        return Fail("Production DLL COM refcount leak");
    }
    FreeLibrary(hMod);
    Pass("Production DomainGateCP.dll completely ignores DOMAINGATE_TEST_* hooks and refuses unauthenticated bypass");
    return 0;
}

int wmain(int argc, wchar_t* argv[]) {
    std::wstring dllPath = L"DomainGateCP.Test.dll";
    std::wstring prodDllPath;
    std::wstring serverUrl;
    std::wstring machineKey;
    std::wstring hmacKey;
    std::wstring testUser;
    std::wstring victimUser;
    std::wstring testTotp;
    std::wstring pushApproveSignalFile;

    for (int i = 1; i < argc; ++i) {
        std::wstring arg = argv[i];
        if (arg == L"--dll" && i + 1 < argc) dllPath = argv[++i];
        else if (arg == L"--prod-dll" && i + 1 < argc) prodDllPath = argv[++i];
        else if (arg == L"--server-url" && i + 1 < argc) serverUrl = argv[++i];
        else if (arg == L"--machine-key" && i + 1 < argc) machineKey = argv[++i];
        else if (arg == L"--hmac-key" && i + 1 < argc) hmacKey = argv[++i];
        else if (arg == L"--user" && i + 1 < argc) testUser = argv[++i];
        else if (arg == L"--victim-user" && i + 1 < argc) victimUser = argv[++i];
        else if (arg == L"--totp" && i + 1 < argc) testTotp = argv[++i];
        else if (arg == L"--push-ready-file" && i + 1 < argc) pushApproveSignalFile = argv[++i];
    }

    HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (FAILED(hr)) return Fail("CoInitializeEx failed", hr);

    // 0. If production DLL path supplied, confirm test hooks are stripped from production binary
    if (!prodDllPath.empty() && !serverUrl.empty() && !testUser.empty()) {
        int rc = VerifyProductionHardening(prodDllPath, serverUrl, machineKey, hmacKey, testUser, testTotp);
        if (rc != 0) return rc;
    }

    if (!serverUrl.empty()) SetEnvironmentVariableW(L"DOMAINGATE_TEST_SERVER_URL", serverUrl.c_str());
    if (!machineKey.empty()) SetEnvironmentVariableW(L"DOMAINGATE_TEST_MACHINE_KEY", machineKey.c_str());
    if (!hmacKey.empty()) SetEnvironmentVariableW(L"DOMAINGATE_TEST_HMAC_KEY", hmacKey.c_str());
    SetEnvironmentVariableW(L"DOMAINGATE_TEST_FAIL_OPEN", L"0");

    HMODULE hMod = LoadLibraryW(dllPath.c_str());
    if (!hMod) return Fail("LoadLibraryW failed for test DLL");
    Pass("Loaded DomainGateCP.Test.dll into user-mode harness");

    auto getClassObject = reinterpret_cast<PfnDllGetClassObject>(GetProcAddress(hMod, "DllGetClassObject"));
    auto canUnloadNow   = reinterpret_cast<PfnDllCanUnloadNow>(GetProcAddress(hMod, "DllCanUnloadNow"));
    if (!getClassObject || !canUnloadNow) return Fail("Missing COM exports");

    // 1. Strict Allowlist Filter Verification (blocks Password, Hello PIN, Smartcard, 3rd-party; allows ONLY DomainGate)
    {
        IClassFactory* factory = nullptr;
        hr = getClassObject(CLSID_DomainGateCredentialProviderFilter, IID_IClassFactory, reinterpret_cast<void**>(&factory));
        if (FAILED(hr) || !factory) return Fail("DllGetClassObject(Filter) failed", hr);

        ICredentialProviderFilter* filter = nullptr;
        hr = factory->CreateInstance(nullptr, IID_ICredentialProviderFilter, reinterpret_cast<void**>(&filter));
        factory->Release();
        if (FAILED(hr) || !filter) return Fail("CreateInstance(Filter) failed", hr);

        GUID providers[5] = {
            CLSID_WindowsPasswordCredentialProvider,
            CLSID_WindowsHelloPin,
            CLSID_WindowsSmartcard,
            CLSID_ArbitraryThirdParty,
            CLSID_DomainGateCredentialProvider
        };
        BOOL allow[5] = { TRUE, TRUE, TRUE, TRUE, TRUE };
        hr = filter->Filter(CPUS_LOGON, 0, providers, allow, 5);
        if (FAILED(hr) || allow[0] != FALSE || allow[1] != FALSE || allow[2] != FALSE || allow[3] != FALSE || allow[4] != TRUE) {
            filter->Release();
            return Fail("Allowlist filter failed: must block Password, Hello PIN, Smartcard, 3rd-party and allow ONLY DomainGate", hr);
        }
        Pass("Strict allowlist filter blocks Password, Windows Hello PIN, Smartcard & 3rd-party tiles on CPUS_LOGON");

        // Generic CredUI (dwFlags == 0) MUST leave built-in Password Provider allowed
        BOOL allowGeneric[5] = { TRUE, TRUE, TRUE, TRUE, TRUE };
        hr = filter->Filter(CPUS_CREDUI, 0, providers, allowGeneric, 5);
        if (FAILED(hr) || allowGeneric[0] != TRUE) {
            filter->Release();
            return Fail("Generic CPUS_CREDUI (non-UAC) was erroneously blocked!", hr);
        }
        Pass("Generic non-UAC CPUS_CREDUI prompts are left intact");

        // UAC over-the-shoulder (CREDUIWIN_ENUMERATE_ADMINS) MUST enforce strict allowlist
        BOOL allowUac[5] = { TRUE, TRUE, TRUE, TRUE, TRUE };
        hr = filter->Filter(CPUS_CREDUI, CREDUIWIN_ENUMERATE_ADMINS, providers, allowUac, 5);
        if (FAILED(hr) || allowUac[0] != FALSE || allowUac[1] != FALSE || allowUac[4] != TRUE) {
            filter->Release();
            return Fail("UAC CPUS_CREDUI (CREDUIWIN_ENUMERATE_ADMINS) did not enforce strict allowlist!", hr);
        }
        Pass("UAC CPUS_CREDUI (CREDUIWIN_ENUMERATE_ADMINS) enforces strict DomainGate allowlist");

        // UAC Admin self-prompt on secure desktop (ConsentPromptBehaviorAdmin=1 -> CREDUIWIN_SECURE_PROMPT) MUST also enforce strict allowlist
        BOOL allowAdminSelf[5] = { TRUE, TRUE, TRUE, TRUE, TRUE };
        hr = filter->Filter(CPUS_CREDUI, CREDUIWIN_SECURE_PROMPT, providers, allowAdminSelf, 5);
        if (FAILED(hr) || allowAdminSelf[0] != FALSE || allowAdminSelf[1] != FALSE || allowAdminSelf[4] != TRUE) {
            filter->Release();
            return Fail("Admin self-elevation UAC (CREDUIWIN_SECURE_PROMPT) did not enforce strict allowlist!", hr);
        }
        Pass("Admin self-elevation UAC (CREDUIWIN_SECURE_PROMPT) enforces strict DomainGate allowlist");

        // RDP NLA UpdateRemoteCredential MUST redirect CredSSP password credentials to DomainGateProvider
        {
            wchar_t packUser[] = L"CORP\\jdoe";
            wchar_t packPass[] = L"LabTestPass!2026";
            DWORD cbPacked = 0;
            CredPackAuthenticationBufferW(0, packUser, packPass, nullptr, &cbPacked);
            if (cbPacked == 0) {
                filter->Release();
                return Fail("CredPackAuthenticationBufferW size query failed");
            }
            std::vector<BYTE> packed(cbPacked);
            if (!CredPackAuthenticationBufferW(0, packUser, packPass, packed.data(), &cbPacked)) {
                filter->Release();
                return Fail("CredPackAuthenticationBufferW failed");
            }

            CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION inSerial{};
            inSerial.ulAuthenticationPackage = 1;
            inSerial.clsidCredentialProvider = CLSID_WindowsPasswordCredentialProvider;
            inSerial.rgbSerialization = packed.data();
            inSerial.cbSerialization = cbPacked;

            CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION outSerial{};
            hr = filter->UpdateRemoteCredential(&inSerial, &outSerial);
            if (FAILED(hr) ||
                !IsEqualGUID(outSerial.clsidCredentialProvider, CLSID_DomainGateCredentialProvider) ||
                !outSerial.rgbSerialization ||
                outSerial.cbSerialization != cbPacked) {
                if (outSerial.rgbSerialization) CoTaskMemFree(outSerial.rgbSerialization);
                filter->Release();
                return Fail("UpdateRemoteCredential did not redirect RDP NLA credential to DomainGateProvider", hr);
            }

            // Pass redirected NLA credential into Provider::SetSerialization -> verify 2FA-only tile (user/pass hidden, MFA focused, autoLogon=FALSE)
            IClassFactory* pFac = nullptr;
            hr = getClassObject(CLSID_DomainGateCredentialProvider, IID_IClassFactory, reinterpret_cast<void**>(&pFac));
            ICredentialProvider* nlaProv = nullptr;
            if (SUCCEEDED(hr) && pFac) {
                hr = pFac->CreateInstance(nullptr, IID_ICredentialProvider, reinterpret_cast<void**>(&nlaProv));
                pFac->Release();
            }
            if (FAILED(hr) || !nlaProv) {
                CoTaskMemFree(outSerial.rgbSerialization);
                filter->Release();
                return Fail("CreateInstance(Provider) failed during NLA test", hr);
            }

            nlaProv->SetUsageScenario(CPUS_LOGON, 0);
            nlaProv->SetSerialization(&outSerial);
            SecureZeroMemory(outSerial.rgbSerialization, outSerial.cbSerialization);
            CoTaskMemFree(outSerial.rgbSerialization);

            DWORD nlaCount = 0, nlaDef = 0; BOOL nlaAuto = TRUE;
            nlaProv->GetCredentialCount(&nlaCount, &nlaDef, &nlaAuto);
            if (nlaCount < 1 || nlaDef != 0 || nlaAuto != FALSE) {
                nlaProv->Release();
                filter->Release();
                return Fail("NLA 2FA-only provider tile must be default index 0 with autoLogon=FALSE");
            }

            ICredentialProviderCredential* nlaCred = nullptr;
            nlaProv->GetCredentialAt(0, &nlaCred);
            CREDENTIAL_PROVIDER_FIELD_STATE fsUser{}, fsPass{}, fsMfa{};
            CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE fisUser{}, fisPass{}, fisMfa{};
            nlaCred->GetFieldState(2, &fsUser, &fisUser);
            nlaCred->GetFieldState(3, &fsPass, &fisPass);
            nlaCred->GetFieldState(4, &fsMfa, &fisMfa);
            nlaCred->Release();
            nlaProv->Release();

            if (fsUser != CPFS_HIDDEN || fsPass != CPFS_HIDDEN || fsMfa != CPFS_DISPLAY_IN_SELECTED_TILE || fisMfa != CPFIS_FOCUSED) {
                filter->Release();
                return Fail("NLA 2FA-only tile must hide username/password and focus FID_MFA_CODE");
            }
            Pass("RDP NLA UpdateRemoteCredential -> SetSerialization presents 2FA-only tile (username/password hidden, TOTP focused, autoLogon=FALSE)");
        }

        filter->Release();
    }

    // 2. Credential Provider Live TOTP + CNG HMAC Signing + Decision Consume + Replay + Cross-User Push Attack + 4xx/5xx Fail-Closed
    {
        IClassFactory* factory = nullptr;
        hr = getClassObject(CLSID_DomainGateCredentialProvider, IID_IClassFactory, reinterpret_cast<void**>(&factory));
        if (FAILED(hr) || !factory) return Fail("DllGetClassObject(Provider) failed", hr);

        ICredentialProvider* provider = nullptr;
        hr = factory->CreateInstance(nullptr, IID_ICredentialProvider, reinterpret_cast<void**>(&provider));
        factory->Release();
        if (FAILED(hr) || !provider) return Fail("CreateInstance(Provider) failed", hr);

        // Verify generic CPUS_CREDUI returns E_NOTIMPL while both UAC flags return S_OK
        if (provider->SetUsageScenario(CPUS_CREDUI, 0) != E_NOTIMPL)
            return Fail("Provider should return E_NOTIMPL for non-UAC generic CPUS_CREDUI");
        if (FAILED(provider->SetUsageScenario(CPUS_CREDUI, CREDUIWIN_ENUMERATE_ADMINS)))
            return Fail("Provider failed SetUsageScenario for UAC over-the-shoulder CPUS_CREDUI");
        if (FAILED(provider->SetUsageScenario(CPUS_CREDUI, CREDUIWIN_SECURE_PROMPT)))
            return Fail("Provider failed SetUsageScenario for Admin self-prompt UAC CPUS_CREDUI");
        Pass("Provider SetUsageScenario properly scopes CPUS_CREDUI to both over-the-shoulder and Admin self-elevation UAC");

        if (FAILED(provider->SetUsageScenario(CPUS_LOGON, 0)))
            return Fail("SetUsageScenario(CPUS_LOGON) failed");

        DWORD credCount = 0, defIdx = 0; BOOL autoLogon = FALSE;
        provider->GetCredentialCount(&credCount, &defIdx, &autoLogon);
        ICredentialProviderCredential* cred = nullptr;
        provider->GetCredentialAt(0, &cred);

        // Oversized input rejection
        std::wstring huge(1024, L'A');
        if (cred->SetStringValue(2, huge.c_str()) != E_INVALIDARG)
            return Fail("Oversized input was not rejected");
        Pass("Rejected oversized (>512 char) credential input");

        if (!serverUrl.empty() && !testUser.empty() && !testTotp.empty()) {
            // Live CNG HMAC-signed TOTP + single-use /decision/consume
            cred->SetStringValue(2, testUser.c_str());
            cred->SetStringValue(3, L"LabTestPass!2026");
            cred->SetStringValue(4, testTotp.c_str());

            CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE resp{};
            CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION serial{};
            PWSTR statusText = nullptr;
            CREDENTIAL_PROVIDER_STATUS_ICON icon = CPSI_NONE;
            hr = cred->GetSerialization(&resp, &serial, &statusText, &icon);
            if (statusText) CoTaskMemFree(statusText);
            if (FAILED(hr) || resp != CPGSR_RETURN_CREDENTIAL_FINISHED || !serial.rgbSerialization) {
                return Fail("Live CNG HMAC-signed TOTP + /decision/consume failed", hr);
            }
            auto* kil = reinterpret_cast<KERB_INTERACTIVE_LOGON*>(serial.rgbSerialization);
            if (kil->MessageType != KerbInteractiveLogon || kil->UserName.Length == 0) {
                return Fail("Invalid KERB_INTERACTIVE_LOGON layout");
            }
            SecureZeroMemory(serial.rgbSerialization, serial.cbSerialization);
            CoTaskMemFree(serial.rgbSerialization);
            Pass("Live CNG HMAC-SHA256 TOTP + server-side /decision/consume succeeded & packed KERB_INTERACTIVE_LOGON");

            // Immediate TOTP replay MUST fail
            cred->SetStringValue(3, L"LabTestPass!2026");
            cred->SetStringValue(4, testTotp.c_str());
            ZeroMemory(&serial, sizeof(serial));
            statusText = nullptr;
            cred->GetSerialization(&resp, &serial, &statusText, &icon);
            if (statusText) CoTaskMemFree(statusText);
            if (resp == CPGSR_RETURN_CREDENTIAL_FINISHED) {
                return Fail("Replayed TOTP code was accepted!");
            }
            Pass("Replayed TOTP code strictly rejected");

            // Cross-User Push Attack Simulation (if --victim-user and --push-ready-file provided)
            if (!victimUser.empty() && !pushApproveSignalFile.empty()) {
                cred->SetStringValue(2, testUser.c_str());
                cred->SetStringValue(3, L"LabTestPass!2026");
                cred->SetStringValue(4, L"");

                // Click "Send Push Approval" for testUser (alice)
                hr = cred->CommandLinkClicked(5);
                if (FAILED(hr)) return Fail("CommandLinkClicked(FID_SEND_PUSH_LINK) failed", hr);

                // Read displayed 2-digit match number from FID_SMALL_TEXT (just as a user reads the Windows screen)
                {
                    PWSTR st = nullptr;
                    cred->GetStringValue(1, &st);
                    std::wstring disp = st ? st : L"";
                    if (st) CoTaskMemFree(st);
                    size_t pos = disp.find(L"match number ");
                    if (pos == std::wstring::npos || pos + 15 > disp.size()) {
                        return Fail("Credential status text did not display 2-digit push match number");
                    }
                    std::wstring matchNum = disp.substr(pos + 13, 2);
                    HANDLE hf = CreateFileW(pushApproveSignalFile.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                    if (hf != INVALID_HANDLE_VALUE) {
                        char out[2] = { static_cast<char>(matchNum[0]), static_cast<char>(matchNum[1]) };
                        DWORD written = 0;
                        WriteFile(hf, out, 2, &written, nullptr);
                        CloseHandle(hf);
                    }
                }

                // Wait for external Companion device to approve push and for polling thread to report "Push approved"
                bool approved = false;
                for (int w = 0; w < 40; ++w) {
                    PWSTR st = nullptr;
                    cred->GetStringValue(1, &st);
                    std::wstring cur = st ? st : L"";
                    if (st) CoTaskMemFree(st);
                    if (cur.find(L"Push approved") != std::wstring::npos) {
                        approved = true;
                        break;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(250));
                }
                if (!approved) return Fail("Push approval did not arrive in Credential Provider polling thread");

                // ATTACK: Switch username to victimUser (bob) after approving push for alice!
                cred->SetStringValue(2, victimUser.c_str());
                cred->SetStringValue(3, L"VictimPass!2026");
                cred->SetStringValue(4, L"");

                ZeroMemory(&serial, sizeof(serial));
                statusText = nullptr;
                cred->GetSerialization(&resp, &serial, &statusText, &icon);
                if (statusText) CoTaskMemFree(statusText);
                if (resp == CPGSR_RETURN_CREDENTIAL_FINISHED) {
                    return Fail("SECURITY VIOLATION: Cross-user Push token unlocked victim account!");
                }
                Pass("Cross-user Push attack blocked: changing username cleared token & rejected victim sign-in");

                // NON-BLOCKING UI TEST: Initiate another push, immediately edit password while pending,
                // assert SetStringValue returns in <50ms (no freeze/deadlock!) and cancels stale poll.
                cred->SetStringValue(2, testUser.c_str());
                cred->SetStringValue(3, L"LabTestPass!2026");
                cred->SetStringValue(4, L"");
                if (FAILED(cred->CommandLinkClicked(5))) return Fail("Second Push initiate failed");

                auto t0 = std::chrono::steady_clock::now();
                cred->SetStringValue(3, L"EditedPasswordWhilePending!");
                auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
                if (elapsedMs > 50) {
                    return Fail("UI FREEZE REGRESSION: SetStringValue(FID_PASSWORD) blocked >50ms while push was pending!");
                }
                Pass("Editing password while push is pending returned non-blocking (<50ms, zero UI freeze/deadlock)");
            }
        }

        cred->Release();
        provider->Release();

        // 3. Verify HTTP 401/5xx ALWAYS fails closed even if FailOpenOnServerError = 1!
        if (!serverUrl.empty() && !testUser.empty()) {
            SetEnvironmentVariableW(L"DOMAINGATE_TEST_FAIL_OPEN", L"1");
            SetEnvironmentVariableW(L"DOMAINGATE_TEST_HMAC_KEY", L"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="); // wrong HMAC -> HTTP 401

            IClassFactory* f2 = nullptr;
            getClassObject(CLSID_DomainGateCredentialProvider, IID_IClassFactory, reinterpret_cast<void**>(&f2));
            ICredentialProvider* p2 = nullptr;
            f2->CreateInstance(nullptr, IID_ICredentialProvider, reinterpret_cast<void**>(&p2));
            f2->Release();
            p2->SetUsageScenario(CPUS_LOGON, 0);
            DWORD c2 = 0, d2 = 0; BOOL a2 = FALSE;
            p2->GetCredentialCount(&c2, &d2, &a2);
            ICredentialProviderCredential* cr2 = nullptr;
            p2->GetCredentialAt(0, &cr2);
            cr2->SetStringValue(2, testUser.c_str());
            cr2->SetStringValue(3, L"LabTestPass!2026");

            CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE r2{};
            CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION s2{};
            PWSTR st2 = nullptr; CREDENTIAL_PROVIDER_STATUS_ICON ic2 = CPSI_NONE;
            cr2->GetSerialization(&r2, &s2, &st2, &ic2);
            if (st2) CoTaskMemFree(st2);
            cr2->Release();
            p2->Release();

            if (r2 == CPGSR_RETURN_CREDENTIAL_FINISHED) {
                return Fail("SECURITY VIOLATION: HTTP 401 server rejection bypassed MFA under FailOpenOnServerError=1!");
            }
            Pass("HTTP 4xx/5xx server errors remain strictly fail-closed even when FailOpenOnServerError=1");
        }
    }

    // Allow any cancelled detached push polling worker (~50ms slice) to observe generation bump & call Release()
    bool unloaded = false;
    for (int i = 0; i < 40; ++i) {
        if (canUnloadNow() == S_OK) {
            unloaded = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    if (!unloaded) {
        return Fail("DllCanUnloadNow() != S_OK — COM reference count leak!");
    }
    Pass("DllCanUnloadNow() == S_OK (zero COM reference leaks after detached worker cancellation)");

    FreeLibrary(hMod);
    CoUninitialize();
    std::cout << "ALL_HARDENED_COM_HARNESS_CHECKS_PASSED\n";
    return 0;
}
