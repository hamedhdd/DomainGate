#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <ntsecapi.h>
#include <objbase.h>
#include <shlwapi.h>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

namespace DomainGate {

/// RAII wide string that unconditionally scrubs its buffer via SecureZeroMemory on clear/destruct.
class SecureWString {
public:
    SecureWString() = default;
    explicit SecureWString(const wchar_t* s) { assign(s); }
    // Deleted: prevents callers from accidentally holding an unscrubbed std::wstring copy of a password.
    explicit SecureWString(const std::wstring&) = delete;

    SecureWString(const SecureWString&) = delete;
    SecureWString& operator=(const SecureWString&) = delete;

    SecureWString(SecureWString&& other) noexcept : _buf(std::move(other._buf)) {
        other.scrub();
    }

    SecureWString& operator=(SecureWString&& other) noexcept {
        if (this != &other) {
            scrub();
            _buf = std::move(other._buf);
            other.scrub();
        }
        return *this;
    }

    ~SecureWString() { scrub(); }

    void assign(const wchar_t* s) {
        scrub();
        if (s != nullptr) {
            _buf.assign(s);
        }
    }

    void assign(const std::wstring& s) {
        scrub();
        _buf = s;
    }

    void scrub() noexcept {
        if (!_buf.empty()) {
            SecureZeroMemory(_buf.data(), _buf.size() * sizeof(wchar_t));
            _buf.clear();
        }
    }

    const wchar_t* c_str() const noexcept { return _buf.c_str(); }
    const std::wstring& str() const noexcept { return _buf; }
    size_t size() const noexcept { return _buf.size(); }
    bool empty() const noexcept { return _buf.empty(); }

private:
    std::wstring _buf;
};

/// RAII owner for CoTaskMemAlloc buffers that scrubs memory before freeing.
class CoTaskMemBuffer {
public:
    CoTaskMemBuffer() = default;
    ~CoTaskMemBuffer() { reset(); }

    CoTaskMemBuffer(const CoTaskMemBuffer&) = delete;
    CoTaskMemBuffer& operator=(const CoTaskMemBuffer&) = delete;

    bool allocate(size_t byteSize) noexcept {
        reset();
        if (byteSize == 0 || byteSize > (64u * 1024u)) {
            return false;
        }
        void* p = CoTaskMemAlloc(byteSize);
        if (!p) {
            return false;
        }
        SecureZeroMemory(p, byteSize);
        _ptr = static_cast<BYTE*>(p);
        _size = byteSize;
        return true;
    }

    BYTE* data() noexcept { return _ptr; }
    size_t size() const noexcept { return _size; }

    BYTE* release() noexcept {
        BYTE* out = _ptr;
        _ptr = nullptr;
        _size = 0;
        return out;
    }

    void reset() noexcept {
        if (_ptr) {
            SecureZeroMemory(_ptr, _size);
            CoTaskMemFree(_ptr);
            _ptr = nullptr;
            _size = 0;
        }
    }

private:
    BYTE* _ptr = nullptr;
    size_t _size = 0;
};

inline HRESULT AllocCoTaskString(const std::wstring& src, PWSTR* outStr) noexcept {
    if (!outStr) return E_POINTER;
    *outStr = nullptr;
    if (src.size() > 4096) return E_INVALIDARG;
    return SHStrDupW(src.c_str(), outStr);
}

/// Checked serializer for KERB_INTERACTIVE_UNLOCK_LOGON (and KERB_INTERACTIVE_LOGON).
/// Performs overflow-checked size arithmetic and zeroes intermediate buffer on any error.
inline HRESULT SerializeKerberosLogon(
    const std::wstring& domain,
    const std::wstring& username,
    const SecureWString& password,
    bool isUnlockScenario,
    BYTE** ppOutBuffer,
    DWORD* pcbOutBuffer) noexcept
{
    if (!ppOutBuffer || !pcbOutBuffer) return E_POINTER;
    *ppOutBuffer = nullptr;
    *pcbOutBuffer = 0;

    // Enforce safe upper bounds (Unicode LSA strings max 32766 bytes; allow up to 2048 chars for CredProtect blobs).
    if (domain.size() > 256 || username.size() > 256 || password.size() > 2048) {
        return E_INVALIDARG;
    }

    const size_t cbDomain = domain.size() * sizeof(wchar_t);
    const size_t cbUser   = username.size() * sizeof(wchar_t);
    const size_t cbPass   = password.size() * sizeof(wchar_t);

    if (cbDomain > 65534 || cbUser > 65534 || cbPass > 65534) {
        return HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW);
    }

    const size_t headerSize = isUnlockScenario
        ? sizeof(KERB_INTERACTIVE_UNLOCK_LOGON)
        : sizeof(KERB_INTERACTIVE_LOGON);

    // Checked addition against 64 KB cap
    constexpr size_t kMaxSerializedBytes = 64u * 1024u;
    if (headerSize > kMaxSerializedBytes ||
        cbDomain > kMaxSerializedBytes - headerSize ||
        cbUser > kMaxSerializedBytes - headerSize - cbDomain ||
        cbPass > kMaxSerializedBytes - headerSize - cbDomain - cbUser) {
        return HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW);
    }

    const size_t totalBytes = headerSize + cbDomain + cbUser + cbPass;
    CoTaskMemBuffer buf;
    if (!buf.allocate(totalBytes)) {
        return E_OUTOFMEMORY;
    }

    BYTE* base = buf.data();
    KERB_INTERACTIVE_LOGON* kil = nullptr;
    if (isUnlockScenario) {
        auto* unlock = reinterpret_cast<KERB_INTERACTIVE_UNLOCK_LOGON*>(base);
        unlock->Logon.MessageType = KerbWorkstationUnlockLogon;
        kil = &unlock->Logon;
    } else {
        kil = reinterpret_cast<KERB_INTERACTIVE_LOGON*>(base);
        kil->MessageType = KerbInteractiveLogon;
    }

    size_t cursor = headerSize;

    auto writeUnicodeString = [&](UNICODE_STRING& target, const wchar_t* src, size_t byteLen) {
        target.Length = static_cast<USHORT>(byteLen);
        target.MaximumLength = static_cast<USHORT>(byteLen);
        if (byteLen > 0) {
            // Packed serialization uses offset relative to start of buffer (MSDN CredPackAuthenticationBuffer / Kerb serialization convention).
            std::memcpy(base + cursor, src, byteLen);
            target.Buffer = reinterpret_cast<PWSTR>(static_cast<ULONG_PTR>(cursor));
            cursor += byteLen;
        } else {
            target.Buffer = nullptr;
        }
    };

    writeUnicodeString(kil->LogonDomainName, domain.c_str(), cbDomain);
    writeUnicodeString(kil->UserName, username.c_str(), cbUser);
    writeUnicodeString(kil->Password, password.c_str(), cbPass);

    *pcbOutBuffer = static_cast<DWORD>(totalBytes);
    *ppOutBuffer = buf.release();
    return S_OK;
}

/// Look up Negotiate / Kerberos authentication package ID cleanly.
inline HRESULT ResolveNegotiateAuthPackage(DWORD* pdwAuthPackage) noexcept {
    if (!pdwAuthPackage) return E_POINTER;
    *pdwAuthPackage = 0;

    HANDLE hLsa = nullptr;
    NTSTATUS st = LsaConnectUntrusted(&hLsa);
    if (st != 0) {
        return HRESULT_FROM_WIN32(LsaNtStatusToWinError(st));
    }

    LSA_STRING pkgName{};
    char nameBuf[] = "Negotiate";
    pkgName.Buffer = nameBuf;
    pkgName.Length = static_cast<USHORT>(sizeof(nameBuf) - 1);
    pkgName.MaximumLength = static_cast<USHORT>(sizeof(nameBuf));

    ULONG authPkg = 0;
    st = LsaLookupAuthenticationPackage(hLsa, &pkgName, &authPkg);
    LsaDeregisterLogonProcess(hLsa);

    if (st != 0) {
        return HRESULT_FROM_WIN32(LsaNtStatusToWinError(st));
    }

    *pdwAuthPackage = authPkg;
    return S_OK;
}

} // namespace DomainGate
