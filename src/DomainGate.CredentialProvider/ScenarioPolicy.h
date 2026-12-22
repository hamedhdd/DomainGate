#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <credentialprovider.h>
#include <wincred.h>
#include <cwchar>
#include "Config.h"

namespace DomainGate {

/// Returns true when hosted inside Windows UAC consent UI (%SystemRoot%\System32\consent.exe).
inline bool IsRunningInConsentExe() noexcept {
    wchar_t exePath[MAX_PATH]{};
    DWORD len = GetModuleFileNameW(nullptr, exePath, _countof(exePath));
    if (len == 0 || len >= _countof(exePath)) {
        return false;
    }

    constexpr wchar_t kConsentSuffix[] = L"\\system32\\consent.exe";
    constexpr size_t kSuffixLen = (sizeof(kConsentSuffix) / sizeof(wchar_t)) - 1;
    if (len < kSuffixLen) {
        return false;
    }

    return _wcsicmp(exePath + (len - kSuffixLen), kConsentSuffix) == 0;
}

/// Single source of truth shared by DomainGateFilter::Filter and DomainGateProvider::SetUsageScenario
/// so the filter can never hide built-in providers in a scenario where DomainGate declines to show its tile.
inline bool ShouldEnforceForScenario(
    const ProviderConfig& cfg,
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
    DWORD dwFlags) noexcept
{
    switch (cpus) {
        case CPUS_LOGON: {
            const bool isRdp = (GetSystemMetrics(SM_REMOTESESSION) != 0);
            return isRdp ? cfg.enableForRdp : cfg.enableForLogon;
        }
        case CPUS_UNLOCK_WORKSTATION: {
            const bool isRdp = (GetSystemMetrics(SM_REMOTESESSION) != 0);
            // Enforce RDP reconnects (CPUS_UNLOCK_WORKSTATION over remote session) whenever RDP OR Unlock is enabled
            // so a disconnected session cannot bypass RDP MFA when EnableForUnlock=0.
            return isRdp ? (cfg.enableForRdp || cfg.enableForUnlock) : cfg.enableForUnlock;
        }
        case CPUS_CREDUI: {
            if (!cfg.enableForUac) return false;
            // Covers over-the-shoulder UAC (CREDUIWIN_ENUMERATE_ADMINS) AND admin self-elevation
            // (ConsentPromptBehaviorAdmin=1 via CREDUIWIN_SECURE_PROMPT / consent.exe) without
            // hijacking ordinary non-UAC application CredUI dialogs.
            // Checked BEFORE CREDUIWIN_PACK_32_WOW so real UAC prompts (consent.exe, always 64-bit)
            // can never be declined by the 32-bit app CredUI guard.
            constexpr DWORD kUacFlags = CREDUIWIN_ENUMERATE_ADMINS | CREDUIWIN_SECURE_PROMPT;
            if (((dwFlags & kUacFlags) != 0) || IsRunningInConsentExe()) {
                return true;
            }
            // Decline 32-bit WOW64 non-UAC CredUI callers (CREDUIWIN_PACK_32_WOW) since this 64-bit provider packs 64-bit structs.
            if ((dwFlags & CREDUIWIN_PACK_32_WOW) != 0) return false;
            return cfg.applyCredUiToAllPrompts;
        }
        default:
            return false;
    }
}

} // namespace DomainGate
