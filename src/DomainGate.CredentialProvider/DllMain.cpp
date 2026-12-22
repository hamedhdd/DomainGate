#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <unknwn.h>
#include <atomic>
#include <string>
#include "Guids.h"
#include "DomainGateProvider.h"
#include "DomainGateFilter.h"

namespace DomainGate {

namespace {
std::atomic<LONG> g_dllRefCount{ 0 };
HMODULE g_hModule = nullptr;

class DomainGateClassFactory final : public IClassFactory {
public:
    explicit DomainGateClassFactory(bool isFilter) noexcept : _isFilter(isFilter) {
        DllAddRef();
    }
    ~DomainGateClassFactory() noexcept {
        DllRelease();
    }

    IFACEMETHODIMP_(ULONG) AddRef() noexcept override {
        return static_cast<ULONG>(++_refCount);
    }

    IFACEMETHODIMP_(ULONG) Release() noexcept override {
        LONG c = --_refCount;
        if (c == 0) delete this;
        return static_cast<ULONG>(c);
    }

    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) noexcept override {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IClassFactory)) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppv) noexcept override {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (pUnkOuter != nullptr) return CLASS_E_NOAGGREGATION;

        try {
            if (_isFilter) {
                auto* filter = new DomainGateFilter();
                HRESULT hr = filter->QueryInterface(riid, ppv);
                filter->Release();
                return hr;
            } else {
                auto* prov = new DomainGateProvider();
                HRESULT hr = prov->QueryInterface(riid, ppv);
                prov->Release();
                return hr;
            }
        } catch (...) {
            return E_OUTOFMEMORY;
        }
    }

    IFACEMETHODIMP LockServer(BOOL fLock) noexcept override {
        if (fLock) DllAddRef();
        else DllRelease();
        return S_OK;
    }

private:
    std::atomic<LONG> _refCount{ 1 };
    bool _isFilter;
};

HRESULT WriteRegStr(HKEY root, const std::wstring& subKey, const wchar_t* valueName, const std::wstring& value) noexcept {
    HKEY hKey = nullptr;
    LONG rc = RegCreateKeyExW(root, subKey.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_WRITE, nullptr, &hKey, nullptr);
    if (rc != ERROR_SUCCESS) return HRESULT_FROM_WIN32(rc);
    rc = RegSetValueExW(hKey, valueName, 0, REG_SZ, reinterpret_cast<const BYTE*>(value.c_str()), static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(hKey);
    return HRESULT_FROM_WIN32(rc);
}

} // namespace

void DllAddRef() noexcept { ++g_dllRefCount; }
void DllRelease() noexcept { --g_dllRefCount; }

} // namespace DomainGate

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID /*lpvReserved*/) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DomainGate::g_hModule = hinstDLL;
        DisableThreadLibraryCalls(hinstDLL);
    }
    return TRUE;
}

STDAPI DllCanUnloadNow() {
    return (DomainGate::g_dllRefCount.load() == 0) ? S_OK : S_FALSE;
}

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, LPVOID* ppv) {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;

    bool isFilter = false;
    if (IsEqualCLSID(rclsid, CLSID_DomainGateCredentialProvider)) {
        isFilter = false;
    } else if (IsEqualCLSID(rclsid, CLSID_DomainGateCredentialProviderFilter)) {
        isFilter = true;
    } else {
        return CLASS_E_CLASSNOTAVAILABLE;
    }

    auto* factory = new (std::nothrow) DomainGate::DomainGateClassFactory(isFilter);
    if (!factory) return E_OUTOFMEMORY;

    HRESULT hr = factory->QueryInterface(riid, ppv);
    factory->Release();
    return hr;
}

STDAPI DllRegisterServer() {
    try {
        wchar_t modulePath[MAX_PATH]{};
        DWORD len = GetModuleFileNameW(DomainGate::g_hModule, modulePath, _countof(modulePath));
        if (len == 0 || len >= _countof(modulePath)) return E_FAIL;

        std::wstring dllPath(modulePath, len);

        auto registerClsid = [&](const wchar_t* clsid, const wchar_t* friendlyName) -> HRESULT {
            std::wstring base = std::wstring(L"SOFTWARE\\Classes\\CLSID\\") + clsid;
            HRESULT hr = DomainGate::WriteRegStr(HKEY_LOCAL_MACHINE, base, nullptr, friendlyName);
            if (FAILED(hr)) return hr;
            hr = DomainGate::WriteRegStr(HKEY_LOCAL_MACHINE, base + L"\\InprocServer32", nullptr, dllPath);
            if (FAILED(hr)) return hr;
            return DomainGate::WriteRegStr(HKEY_LOCAL_MACHINE, base + L"\\InprocServer32", L"ThreadingModel", L"Apartment");
        };

        HRESULT hr = registerClsid(kProviderClsidStr, L"DomainGate Credential Provider v2");
        if (FAILED(hr)) return hr;
        hr = registerClsid(kFilterClsidStr, L"DomainGate Credential Provider Filter");
        if (FAILED(hr)) return hr;

        // Register provider BEFORE filter so a partial registration never leaves the filter active without its provider.
        hr = DomainGate::WriteRegStr(
            HKEY_LOCAL_MACHINE,
            std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\") + kProviderClsidStr,
            nullptr,
            L"DomainGate Credential Provider v2");
        if (FAILED(hr)) return hr;

        return DomainGate::WriteRegStr(
            HKEY_LOCAL_MACHINE,
            std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Provider Filters\\") + kFilterClsidStr,
            nullptr,
            L"DomainGate Credential Provider Filter");
    } catch (...) {
        return E_OUTOFMEMORY;
    }
}

STDAPI DllUnregisterServer() {
    try {
        auto deleteTree = [](HKEY root, const std::wstring& subkey) -> HRESULT {
            LSTATUS rc = RegDeleteTreeW(root, subkey.c_str());
            if (rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND) return S_OK;
            return HRESULT_FROM_WIN32(rc);
        };

        // Remove the filter FIRST. If filter removal fails, abort immediately before removing
        // the provider so LogonUI is never left with an active allowlist filter and no provider tile.
        HRESULT hr = deleteTree(
            HKEY_LOCAL_MACHINE,
            std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Provider Filters\\") + kFilterClsidStr);
        if (FAILED(hr)) return hr;

        hr = deleteTree(
            HKEY_LOCAL_MACHINE,
            std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\") + kProviderClsidStr);
        if (FAILED(hr)) return hr;

        hr = deleteTree(HKEY_LOCAL_MACHINE, std::wstring(L"SOFTWARE\\Classes\\CLSID\\") + kFilterClsidStr);
        if (FAILED(hr)) return hr;

        return deleteTree(HKEY_LOCAL_MACHINE, std::wstring(L"SOFTWARE\\Classes\\CLSID\\") + kProviderClsidStr);
    } catch (...) {
        return E_OUTOFMEMORY;
    }
}
