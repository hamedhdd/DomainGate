#pragma once

#include <guiddef.h>

// {7D4E91A2-8C3B-4F61-B912-3A5E7C8D2E10}
static const GUID CLSID_DomainGateCredentialProvider =
    { 0x7d4e91a2, 0x8c3b, 0x4f61, { 0xb9, 0x12, 0x3a, 0x5e, 0x7c, 0x8d, 0x2e, 0x10 } };

// {7D4E91A2-8C3B-4F61-B912-3A5E7C8D2E11}
static const GUID CLSID_DomainGateCredentialProviderFilter =
    { 0x7d4e91a2, 0x8c3b, 0x4f61, { 0xb9, 0x12, 0x3a, 0x5e, 0x7c, 0x8d, 0x2e, 0x11 } };

// Built-in Windows Password Credential Provider {60b78e88-ead8-445c-9cfd-0b87f74ea6cd}
static const GUID CLSID_WindowsPasswordCredentialProvider =
    { 0x60b78e88, 0xead8, 0x445c, { 0x9c, 0xfd, 0x0b, 0x87, 0xf7, 0x4e, 0xa6, 0xcd } };

inline constexpr wchar_t kProviderClsidStr[] = L"{7D4E91A2-8C3B-4F61-B912-3A5E7C8D2E10}";
inline constexpr wchar_t kFilterClsidStr[]   = L"{7D4E91A2-8C3B-4F61-B912-3A5E7C8D2E11}";
