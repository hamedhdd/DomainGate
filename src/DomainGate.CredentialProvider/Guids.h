#pragma once

#include <guiddef.h>

// {7D4E91A2-8C3B-4F61-B912-3A5E7C8D2E10}
static const GUID CLSID_DomainGateCredentialProvider =
    { 0x7d4e91a2, 0x8c3b, 0x4f61, { 0xb9, 0x12, 0x3a, 0x5e, 0x7c, 0x8d, 0x2e, 0x10 } };

// {7D4E91A2-8C3B-4F61-B912-3A5E7C8D2E11}
static const GUID CLSID_DomainGateCredentialProviderFilter =
    { 0x7d4e91a2, 0x8c3b, 0x4f61, { 0xb9, 0x12, 0x3a, 0x5e, 0x7c, 0x8d, 0x2e, 0x11 } };

inline constexpr wchar_t kProviderClsidStr[] = L"{7D4E91A2-8C3B-4F61-B912-3A5E7C8D2E10}";
inline constexpr wchar_t kFilterClsidStr[]   = L"{7D4E91A2-8C3B-4F61-B912-3A5E7C8D2E11}";
