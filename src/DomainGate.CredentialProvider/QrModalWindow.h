#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <string>

namespace DomainGate {

/// Displays a crisp, uncropped, DPI-aware native Win32 QR code enrollment dialog owned by LogonUI's
/// hwndOwner (obtained from ICredentialProviderCredentialEvents::OnCreatingWindow).
///
/// Why a native owned window instead of relying solely on CPFT_TILE_IMAGE:
/// On Windows 10, Windows 11, and Windows Server 2022/2025, XAML LogonUI ignores CPFT_TILE_IMAGE
/// on user-bound credential tiles (ICredentialProviderCredential2::GetUserSid) and always displays
/// the user's circular account silhouette. An owned window created after OnCreatingWindow inherits
/// LogonUI's secure Winlogon Z-order band and renders a 100% square, high-contrast scannable QR code.
///
/// Returns true if the modal window was created and shown to the user; false if hwndOwner is null
/// or window creation failed (caller should fall back to text-only status prompt).
/// Resolves the best owner HWND for displaying a QR enrollment dialog above LogonUI / CredUI.
/// Prefers the HWND from ICredentialProviderCredentialEvents::OnCreatingWindow when non-null;
/// on Windows 10/11/Server 2025 XAML LogonUI (where OnCreatingWindow often returns E_NOTIMPL or NULL),
/// locates the visible top-level window belonging to the current LogonUI/CredUI host process so the
/// owned popup inherits LogonUI's secure Winlogon Z-order band.
/// Returns nullptr in headless/test hosts so automated COM tests never block on UI.
HWND ResolveLogonOwnerWindow(HWND hwndFromEvents) noexcept;

bool ShowQrEnrollmentModal(
    HWND hwndOwner,
    const std::wstring& accountLabel,
    int qrSize,
    const std::string& qrModules,
    const std::wstring& groupedManualKey) noexcept;

} // namespace DomainGate
