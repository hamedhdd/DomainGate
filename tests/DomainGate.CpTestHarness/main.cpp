#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <credentialprovider.h>
#include <ntsecapi.h>
#include <iostream>
#include <string>
#include <vector>
#include "../../src/DomainGate.CredentialProvider/Guids.h"

using PfnDllGetClassObject = HRESULT(STDAPICALLTYPE*)(REFCLSID, REFIID, LPVOID*);
using PfnDllCanUnloadNow = HRESULT(STDAPICALLTYPE*)();

static int Fail(const char* msg, HRESULT hr = S_OK) {
    std::cerr << "[FAIL] " << msg;
    if (FAILED(hr)) std::cerr << " (HRESULT=0x" << std::hex << hr << std::dec << ")";
    std::cerr << "\n";
    return 1;
}

static void Pass(const char* msg) {
    std::cout << "[PASS] " << msg << "\n";
}

int wmain(int argc, wchar_t* argv[]) {
    std::wstring dllPath = L"DomainGateCP.dll";
    std::wstring serverUrl;
    std::wstring machineKey;
    std::wstring testUser;
    std::wstring testTotp;

    for (int i = 1; i < argc; ++i) {
        std::wstring arg = argv[i];
        if (arg == L"--dll" && i + 1 < argc) dllPath = argv[++i];
        else if (arg == L"--server-url" && i + 1 < argc) serverUrl = argv[++i];
        else if (arg == L"--machine-key" && i + 1 < argc) machineKey = argv[++i];
        else if (arg == L"--user" && i + 1 < argc) testUser = argv[++i];
        else if (arg == L"--totp" && i + 1 < argc) testTotp = argv[++i];
    }

    if (!serverUrl.empty()) SetEnvironmentVariableW(L"DOMAINGATE_TEST_SERVER_URL", serverUrl.c_str());
    if (!machineKey.empty()) SetEnvironmentVariableW(L"DOMAINGATE_TEST_MACHINE_KEY", machineKey.c_str());

    HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (FAILED(hr)) return Fail("CoInitializeEx failed", hr);

    HMODULE hMod = LoadLibraryW(dllPath.c_str());
    if (!hMod) return Fail("LoadLibraryW failed for DomainGateCP.dll");
    Pass("Loaded DomainGateCP.dll into user-mode harness");

    auto getClassObject = reinterpret_cast<PfnDllGetClassObject>(GetProcAddress(hMod, "DllGetClassObject"));
    auto canUnloadNow = reinterpret_cast<PfnDllCanUnloadNow>(GetProcAddress(hMod, "DllCanUnloadNow"));
    if (!getClassObject || !canUnloadNow) return Fail("Missing COM exports");

    // 1. Test ICredentialProviderFilter
    {
        IClassFactory* factory = nullptr;
        hr = getClassObject(CLSID_DomainGateCredentialProviderFilter, IID_IClassFactory, reinterpret_cast<void**>(&factory));
        if (FAILED(hr) || !factory) return Fail("DllGetClassObject(Filter) failed", hr);

        ICredentialProviderFilter* filter = nullptr;
        hr = factory->CreateInstance(nullptr, IID_ICredentialProviderFilter, reinterpret_cast<void**>(&filter));
        factory->Release();
        if (FAILED(hr) || !filter) return Fail("CreateInstance(Filter) failed", hr);

        GUID providers[2] = { CLSID_WindowsPasswordCredentialProvider, CLSID_DomainGateCredentialProvider };
        BOOL allow[2] = { TRUE, TRUE };
        hr = filter->Filter(CPUS_LOGON, 0, providers, allow, 2);
        if (FAILED(hr) || allow[0] != FALSE || allow[1] != TRUE) {
            filter->Release();
            return Fail("Filter did not block Windows Password Provider while preserving DomainGate", hr);
        }
        Pass("ICredentialProviderFilter blocks built-in Password Provider on CPUS_LOGON");

        allow[0] = TRUE; allow[1] = TRUE;
        hr = filter->Filter(CPUS_CREDUI, 0, providers, allow, 2);
        if (FAILED(hr) || allow[0] != FALSE) {
            filter->Release();
            return Fail("Filter did not block built-in Password Provider on CPUS_CREDUI (UAC)", hr);
        }
        Pass("ICredentialProviderFilter blocks built-in Password Provider on CPUS_CREDUI (UAC)");
        filter->Release();
    }

    // 2. Test ICredentialProvider & Credential tile lifecycle + boundary safety
    {
        IClassFactory* factory = nullptr;
        hr = getClassObject(CLSID_DomainGateCredentialProvider, IID_IClassFactory, reinterpret_cast<void**>(&factory));
        if (FAILED(hr) || !factory) return Fail("DllGetClassObject(Provider) failed", hr);

        ICredentialProvider* provider = nullptr;
        hr = factory->CreateInstance(nullptr, IID_ICredentialProvider, reinterpret_cast<void**>(&provider));
        factory->Release();
        if (FAILED(hr) || !provider) return Fail("CreateInstance(Provider) failed", hr);

        hr = provider->SetUsageScenario(CPUS_LOGON, 0);
        if (FAILED(hr)) return Fail("SetUsageScenario(CPUS_LOGON) failed", hr);

        DWORD fieldCount = 0;
        hr = provider->GetFieldDescriptorCount(&fieldCount);
        if (FAILED(hr) || fieldCount != 7) return Fail("Unexpected field descriptor count", hr);

        for (DWORD i = 0; i < fieldCount; ++i) {
            CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR* desc = nullptr;
            hr = provider->GetFieldDescriptorAt(i, &desc);
            if (FAILED(hr) || !desc) return Fail("GetFieldDescriptorAt failed", hr);
            CoTaskMemFree(desc->pszLabel);
            CoTaskMemFree(desc);
        }
        Pass("Enumerated all 7 Credential Provider field descriptors cleanly");

        DWORD credCount = 0, defIdx = 0;
        BOOL autoLogon = FALSE;
        hr = provider->GetCredentialCount(&credCount, &defIdx, &autoLogon);
        if (FAILED(hr) || credCount < 1) return Fail("GetCredentialCount failed", hr);

        ICredentialProviderCredential* cred = nullptr;
        hr = provider->GetCredentialAt(0, &cred);
        if (FAILED(hr) || !cred) return Fail("GetCredentialAt(0) failed", hr);

        // Verify oversized input boundary rejection (>512 chars)
        std::wstring huge(1024, L'A');
        hr = cred->SetStringValue(2, huge.c_str());
        if (hr != E_INVALIDARG) return Fail("Oversized input was not rejected with E_INVALIDARG", hr);
        Pass("Rejected oversized (>512 char) credential field safely");

        // Optional live end-to-end TOTP & Kerberos serialization check against DomainGate.Server
        if (!serverUrl.empty() && !testUser.empty() && !testTotp.empty()) {
            cred->SetStringValue(2, testUser.c_str());         // FID_USERNAME
            cred->SetStringValue(3, L"LabTestPass!2026");      // FID_PASSWORD
            cred->SetStringValue(4, testTotp.c_str());         // FID_MFA_CODE

            CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE resp{};
            CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION serial{};
            PWSTR statusText = nullptr;
            CREDENTIAL_PROVIDER_STATUS_ICON statusIcon = CPSI_NONE;

            hr = cred->GetSerialization(&resp, &serial, &statusText, &statusIcon);
            if (statusText) {
                std::wcout << L"[INFO] StatusText: " << statusText << L"\n";
                CoTaskMemFree(statusText);
            }
            if (FAILED(hr) || resp != CPGSR_RETURN_CREDENTIAL_FINISHED || !serial.rgbSerialization || serial.cbSerialization < sizeof(KERB_INTERACTIVE_LOGON)) {
                cred->Release();
                provider->Release();
                return Fail("Live TOTP GetSerialization did not return CPGSR_RETURN_CREDENTIAL_FINISHED", hr);
            }

            // Validate binary KERB_INTERACTIVE_LOGON header & packed strings
            auto* kil = reinterpret_cast<KERB_INTERACTIVE_LOGON*>(serial.rgbSerialization);
            if (kil->MessageType != KerbInteractiveLogon || kil->UserName.Length == 0 || kil->Password.Length == 0) {
                SecureZeroMemory(serial.rgbSerialization, serial.cbSerialization);
                CoTaskMemFree(serial.rgbSerialization);
                cred->Release();
                provider->Release();
                return Fail("Serialized KERB_INTERACTIVE_LOGON layout invalid");
            }
            SecureZeroMemory(serial.rgbSerialization, serial.cbSerialization);
            CoTaskMemFree(serial.rgbSerialization);
            Pass("Live TOTP verification succeeded and serialized valid KERB_INTERACTIVE_LOGON buffer");

            // Replay same TOTP code immediately -> MUST be rejected by server
            cred->SetStringValue(3, L"LabTestPass!2026");
            cred->SetStringValue(4, testTotp.c_str());
            ZeroMemory(&serial, sizeof(serial));
            statusText = nullptr;
            hr = cred->GetSerialization(&resp, &serial, &statusText, &statusIcon);
            if (statusText) CoTaskMemFree(statusText);
            if (resp == CPGSR_RETURN_CREDENTIAL_FINISHED) {
                if (serial.rgbSerialization) CoTaskMemFree(serial.rgbSerialization);
                cred->Release();
                provider->Release();
                return Fail("Replayed TOTP code was erroneously accepted!");
            }
            Pass("Replayed TOTP code strictly rejected by DomainGate.Server");
        }

        cred->Release();
        provider->Release();
    }

    if (canUnloadNow() != S_OK) {
        return Fail("DllCanUnloadNow() != S_OK — COM reference count leak detected!");
    }
    Pass("DllCanUnloadNow() == S_OK (zero COM reference leaks)");

    FreeLibrary(hMod);
    CoUninitialize();
    std::cout << "ALL_COM_HARNESS_CHECKS_PASSED\n";
    return 0;
}
