#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <atomic>
#include <memory>
#include <string>

namespace DomainGate {

/// Thread-safe, non-blocking handle to an active modeless QR enrollment window.
/// Holds zero raw pointers to DomainGateCredential so credential teardown (Ctrl+Alt+Del,
/// RDP disconnect, timeout, session switch, or UnAdvise) can never cause a use-after-free.
struct QrWindowHandle {
    std::atomic<HWND> hwnd{ nullptr };
    std::atomic<bool> closeRequested{ false };

    void Close() noexcept {
        closeRequested.store(true, std::memory_order_release);
        HWND h = hwnd.load(std::memory_order_acquire);
        if (h && IsWindow(h)) {
            PostMessageW(h, WM_CLOSE, 0, 0);
        }
    }
};

/// Returns true when the calling thread is attached to Windows' secure Winlogon desktop.
bool IsRunningOnSecureWinlogonDesktop() noexcept;

/// Resolves the best owner HWND for displaying a QR enrollment window above LogonUI / CredUI.
/// Prefers the HWND from ICredentialProviderCredentialEvents::OnCreatingWindow when non-null;
/// on Windows 10/11/Server 2025 XAML LogonUI (where OnCreatingWindow often returns E_NOTIMPL or NULL),
/// locates the visible top-level window belonging to the current LogonUI/CredUI host process.
/// Returns nullptr in headless/test hosts so automated COM tests never spawn UI windows.
HWND ResolveLogonOwnerWindow(HWND hwndFromEvents) noexcept;

/// Launches a modeless, DPI-aware native Win32 QR code window on a dedicated detached UI thread
/// (holding its own HMODULE reference released via FreeLibraryAndExitThread).
/// Returns immediately without blocking GetSerialization or running a nested message loop on
/// LogonUI's thread. Caller closes the window via QrWindowHandle::Close() on UnAdvise,
/// SetDeselected, credential destruction, or successful logon.
///
/// Returns a non-null handle if the window thread was launched; nullptr in headless/test hosts
/// or if QR validation failed.
std::shared_ptr<QrWindowHandle> ShowQrEnrollmentModeless(
    HWND hwndOwner,
    const std::wstring& accountLabel,
    int qrSize,
    const std::string& qrModules,
    const std::wstring& groupedManualKey) noexcept;

} // namespace DomainGate
