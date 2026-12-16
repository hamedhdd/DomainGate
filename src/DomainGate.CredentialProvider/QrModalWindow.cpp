#include "QrModalWindow.h"
#include <algorithm>
#include <cstdint>

namespace DomainGate {

namespace {

constexpr wchar_t kQrWindowClassName[] = L"DomainGateQrEnrollmentModalClass";
constexpr int kContinueButtonId = 1001;
constexpr UINT_PTR kTimeoutTimerId = 1;
constexpr UINT_PTR kOwnerWatchdogTimerId = 2;
constexpr UINT kAutoCloseMs = 300000; // 5 minutes (matches server enrollment TTL)
constexpr UINT kWatchdogMs = 500;

struct QrModalState {
    HWND hwndOwner = nullptr;
    HWND hwndButton = nullptr;
    HFONT hTitleFont = nullptr;
    HFONT hSubFont = nullptr;
    HFONT hBodyFont = nullptr;
    HFONT hMonoFont = nullptr;
    HFONT hBtnFont = nullptr;
    HBRUSH hBgBrush = nullptr;
    HBRUSH hKeyBgBrush = nullptr;
    HBRUSH hBorderBrush = nullptr;
    HBRUSH hWhiteBrush = nullptr;
    HBRUSH hBlackBrush = nullptr;

    std::wstring accountLabel;
    std::wstring groupedManualKey;
    int qrSize = 0;
    std::string qrModules;
    int dpi = 96;
    bool done = false;

    int Scale(int px) const noexcept {
        return MulDiv(px, dpi, 96);
    }

    ~QrModalState() noexcept {
        if (hTitleFont) DeleteObject(hTitleFont);
        if (hSubFont) DeleteObject(hSubFont);
        if (hBodyFont) DeleteObject(hBodyFont);
        if (hMonoFont) DeleteObject(hMonoFont);
        if (hBtnFont) DeleteObject(hBtnFont);
        if (hBgBrush) DeleteObject(hBgBrush);
        if (hKeyBgBrush) DeleteObject(hKeyBgBrush);
        if (hBorderBrush) DeleteObject(hBorderBrush);
        if (hWhiteBrush) DeleteObject(hWhiteBrush);
        if (hBlackBrush) DeleteObject(hBlackBrush);
        if (!groupedManualKey.empty()) {
            SecureZeroMemory(groupedManualKey.data(), groupedManualKey.size() * sizeof(wchar_t));
        }
        if (!qrModules.empty()) {
            SecureZeroMemory(qrModules.data(), qrModules.size());
        }
    }
};

int QueryEffectiveDpi(HWND hwnd) noexcept {
    // Dynamically resolve GetDpiForWindow if available (Windows 10 1607+ / Server 2016+)
    using GetDpiForWindowFn = UINT(WINAPI*)(HWND);
    HMODULE hUser32 = GetModuleHandleW(L"user32.dll");
    if (hUser32) {
        auto fn = reinterpret_cast<GetDpiForWindowFn>(GetProcAddress(hUser32, "GetDpiForWindow"));
        if (fn && hwnd) {
            UINT d = fn(hwnd);
            if (d >= 96 && d <= 480) {
                return static_cast<int>(d);
            }
        }
    }
    HDC hdc = GetDC(nullptr);
    int dpi = 96;
    if (hdc) {
        int px = GetDeviceCaps(hdc, LOGPIXELSX);
        if (px >= 96 && px <= 480) dpi = px;
        ReleaseDC(nullptr, hdc);
    }
    return dpi;
}

bool IsInteractiveLogonHostProcess() noexcept {
    wchar_t path[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return false;
    const wchar_t* base = wcsrchr(path, L'\\');
    base = base ? (base + 1) : path;
    return _wcsicmp(base, L"LogonUI.exe") == 0
        || _wcsicmp(base, L"CredentialUIBroker.exe") == 0
        || _wcsicmp(base, L"consent.exe") == 0;
}

struct EnumOwnerSearch {
    DWORD pid = 0;
    HWND bestVisible = nullptr;
    HWND bestAny = nullptr;
};

BOOL CALLBACK EnumProcessWindowsProc(HWND hwnd, LPARAM lParam) {
    auto* ctx = reinterpret_cast<EnumOwnerSearch*>(lParam);
    if (!ctx) return FALSE;
    DWORD wpid = 0;
    GetWindowThreadProcessId(hwnd, &wpid);
    if (wpid != ctx->pid) return TRUE;

    RECT rc{};
    const bool hasSize = GetWindowRect(hwnd, &rc) && ((rc.right - rc.left) >= 200) && ((rc.bottom - rc.top) >= 200);
    if (IsWindowVisible(hwnd) && hasSize) {
        ctx->bestVisible = hwnd;
        return FALSE; // Found primary LogonUI/CoreWindow
    }
    if (!ctx->bestAny && hasSize) {
        ctx->bestAny = hwnd;
    }
    return TRUE;
}

bool ValidateQrMatrix(int qrSize, const std::string& qrModules) noexcept {
    if (qrSize < 21 || qrSize > 177) return false;
    const size_t expected = static_cast<size_t>(qrSize) * static_cast<size_t>(qrSize);
    if (qrModules.size() != expected) return false;
    for (char c : qrModules) {
        if (c != '0' && c != '1') return false;
    }
    return true;
}

void PaintQrModal(HWND hwnd, const QrModalState& st) noexcept {
    PAINTSTRUCT ps{};
    HDC hdc = BeginPaint(hwnd, &ps);
    if (!hdc) return;

    RECT rcClient{};
    GetClientRect(hwnd, &rcClient);
    const int width = rcClient.right - rcClient.left;
    const int pad = st.Scale(28);

    // Dark graphite card background
    FillRect(hdc, &rcClient, st.hBgBrush);
    FrameRect(hdc, &rcClient, st.hBorderBrush);

    SetBkMode(hdc, TRANSPARENT);

    // Title
    int y = st.Scale(24);
    HGDIOBJ oldFont = SelectObject(hdc, st.hTitleFont);
    SetTextColor(hdc, RGB(244, 244, 245));
    RECT rcTitle{ pad, y, width - pad, y + st.Scale(30) };
    DrawTextW(hdc, L"Set up two-factor authentication", -1, &rcTitle, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
    y += st.Scale(32);

    // Account subtitle
    SelectObject(hdc, st.hSubFont);
    SetTextColor(hdc, RGB(161, 161, 170));
    std::wstring acctLine = L"Account: " + st.accountLabel;
    RECT rcSub{ pad, y, width - pad, y + st.Scale(22) };
    DrawTextW(hdc, acctLine.c_str(), -1, &rcSub, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
    y += st.Scale(28);

    // Short instruction
    SelectObject(hdc, st.hBodyFont);
    SetTextColor(hdc, RGB(212, 212, 216));
    RECT rcInst{ pad, y, width - pad, y + st.Scale(40) };
    DrawTextW(
        hdc,
        L"Scan this QR code with your authenticator app, then click Continue and enter the 6-digit code.",
        -1,
        &rcInst,
        DT_LEFT | DT_WORDBREAK);
    y += st.Scale(46);

    // Crisp pure-white square QR card centered horizontally
    const int cardSize = st.Scale(280);
    const int cardLeft = (width - cardSize) / 2;
    RECT rcQrCard{ cardLeft, y, cardLeft + cardSize, y + cardSize };
    FillRect(hdc, &rcQrCard, st.hWhiteBrush);

    // Draw razor-sharp integer-scaled QR modules (QRCoder ModuleMatrix already includes a 4-module quiet zone)
    constexpr int kExtraPaddingModules = 1;
    const int totalModules = st.qrSize + (kExtraPaddingModules * 2);
    const int cellPx = (std::max)(2, cardSize / totalModules);
    const int qrPx = cellPx * st.qrSize;
    const int qrLeft = cardLeft + (cardSize - qrPx) / 2;
    const int qrTop = y + (cardSize - qrPx) / 2;

    for (int my = 0; my < st.qrSize; ++my) {
        const size_t rowOffset = static_cast<size_t>(my) * static_cast<size_t>(st.qrSize);
        const int py = qrTop + (my * cellPx);
        for (int mx = 0; mx < st.qrSize; ++mx) {
            if (st.qrModules[rowOffset + static_cast<size_t>(mx)] != '1') {
                continue;
            }
            const int px = qrLeft + (mx * cellPx);
            RECT rCell{ px, py, px + cellPx, py + cellPx };
            FillRect(hdc, &rCell, st.hBlackBrush);
        }
    }
    y += cardSize + st.Scale(18);

    // Manual Base32 key box
    if (!st.groupedManualKey.empty()) {
        RECT rcKeyBox{ pad, y, width - pad, y + st.Scale(52) };
        FillRect(hdc, &rcKeyBox, st.hKeyBgBrush);
        FrameRect(hdc, &rcKeyBox, st.hBorderBrush);

        SelectObject(hdc, st.hSubFont);
        SetTextColor(hdc, RGB(161, 161, 170));
        RECT rcKeyLabel{ pad + st.Scale(10), y + st.Scale(6), width - pad - st.Scale(10), y + st.Scale(22) };
        DrawTextW(hdc, L"Manual setup key (if camera scan is unavailable):", -1, &rcKeyLabel, DT_LEFT | DT_SINGLELINE);

        SelectObject(hdc, st.hMonoFont);
        SetTextColor(hdc, RGB(244, 244, 245));
        RECT rcKeyVal{ pad + st.Scale(10), y + st.Scale(24), width - pad - st.Scale(10), y + st.Scale(46) };
        DrawTextW(hdc, st.groupedManualKey.c_str(), -1, &rcKeyVal, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
    }

    SelectObject(hdc, oldFont);
    EndPaint(hwnd, &ps);
}

LRESULT CALLBACK QrModalWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* st = reinterpret_cast<QrModalState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    switch (msg) {
        case WM_NCCREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            if (cs && cs->lpCreateParams) {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
            }
            return TRUE;
        }
        case WM_PAINT:
            if (st) {
                PaintQrModal(hwnd, *st);
                return 0;
            }
            break;
        case WM_COMMAND:
            if (LOWORD(wParam) == kContinueButtonId || LOWORD(wParam) == IDOK || LOWORD(wParam) == IDCANCEL) {
                if (st) st->done = true;
                DestroyWindow(hwnd);
                return 0;
            }
            break;
        case WM_KEYDOWN:
            if (wParam == VK_RETURN || wParam == VK_ESCAPE || wParam == VK_SPACE) {
                if (st) st->done = true;
                DestroyWindow(hwnd);
                return 0;
            }
            break;
        case WM_TIMER:
            if (wParam == kTimeoutTimerId) {
                if (st) st->done = true;
                DestroyWindow(hwnd);
                return 0;
            }
            if (wParam == kOwnerWatchdogTimerId && st && st->hwndOwner && !IsWindow(st->hwndOwner)) {
                st->done = true;
                DestroyWindow(hwnd);
                return 0;
            }
            return 0;
        case WM_CLOSE:
            if (st) st->done = true;
            DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            KillTimer(hwnd, kTimeoutTimerId);
            KillTimer(hwnd, kOwnerWatchdogTimerId);
            if (st) st->done = true;
            return 0;
        default:
            break;
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace

HWND ResolveLogonOwnerWindow(HWND hwndFromEvents) noexcept {
    if (hwndFromEvents && IsWindow(hwndFromEvents)) {
        return hwndFromEvents;
    }
    if (!IsInteractiveLogonHostProcess()) {
        return nullptr;
    }
    EnumOwnerSearch search{};
    search.pid = GetCurrentProcessId();
    EnumWindows(EnumProcessWindowsProc, reinterpret_cast<LPARAM>(&search));
    if (search.bestVisible && IsWindow(search.bestVisible)) {
        return search.bestVisible;
    }
    if (search.bestAny && IsWindow(search.bestAny)) {
        return search.bestAny;
    }
    HWND fg = GetForegroundWindow();
    if (fg && IsWindow(fg)) {
        return fg;
    }
    return nullptr;
}

bool ShowQrEnrollmentModal(
    HWND hwndOwner,
    const std::wstring& accountLabel,
    int qrSize,
    const std::string& qrModules,
    const std::wstring& groupedManualKey) noexcept
{
    if (!ValidateQrMatrix(qrSize, qrModules)) {
        return false;
    }
    hwndOwner = ResolveLogonOwnerWindow(hwndOwner);
    if (!hwndOwner && !IsInteractiveLogonHostProcess()) {
        return false;
    }

    try {
        HMODULE hMod = nullptr;
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&ShowQrEnrollmentModal),
            &hMod);

        WNDCLASSEXW existing{};
        existing.cbSize = sizeof(existing);
        if (!GetClassInfoExW(hMod, kQrWindowClassName, &existing)) {
            WNDCLASSEXW wc{};
            wc.cbSize = sizeof(wc);
            wc.style = CS_HREDRAW | CS_VREDRAW;
            wc.lpfnWndProc = QrModalWndProc;
            wc.hInstance = hMod;
            wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
            wc.hbrBackground = nullptr;
            wc.lpszClassName = kQrWindowClassName;
            if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
                return false;
            }
        }

        QrModalState st;
        st.hwndOwner = hwndOwner;
        st.accountLabel = accountLabel;
        st.groupedManualKey = groupedManualKey;
        st.qrSize = qrSize;
        st.qrModules = qrModules;
        st.dpi = QueryEffectiveDpi(hwndOwner);

        st.hBgBrush = CreateSolidBrush(RGB(24, 24, 27));
        st.hKeyBgBrush = CreateSolidBrush(RGB(39, 39, 42));
        st.hBorderBrush = CreateSolidBrush(RGB(63, 63, 70));
        st.hWhiteBrush = CreateSolidBrush(RGB(255, 255, 255));
        st.hBlackBrush = CreateSolidBrush(RGB(0, 0, 0));

        st.hTitleFont = CreateFontW(-st.Scale(19), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
        st.hSubFont = CreateFontW(-st.Scale(13), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
        st.hBodyFont = CreateFontW(-st.Scale(13), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
        st.hMonoFont = CreateFontW(-st.Scale(13), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");
        st.hBtnFont = CreateFontW(-st.Scale(14), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");

        const int winW = st.Scale(428);
        const int winH = st.Scale(558);

        // Center on the monitor hosting LogonUI
        RECT workArea{ 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN) };
        HMONITOR hMon = MonitorFromWindow(hwndOwner, MONITOR_DEFAULTTONEAREST);
        if (hMon) {
            MONITORINFO mi{};
            mi.cbSize = sizeof(mi);
            if (GetMonitorInfoW(hMon, &mi)) {
                workArea = mi.rcMonitor;
            }
        }
        const int posX = workArea.left + ((workArea.right - workArea.left) - winW) / 2;
        const int posY = workArea.top + ((workArea.bottom - workArea.top) - winH) / 2;

        using GetWindowBandFn = BOOL(WINAPI*)(HWND, PDWORD);
        using CreateWindowInBandFn = HWND(WINAPI*)(
            DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int,
            HWND, HMENU, HINSTANCE, LPVOID, DWORD);

        HMODULE hUser32 = GetModuleHandleW(L"user32.dll");
        auto pGetWindowBand = hUser32 ? reinterpret_cast<GetWindowBandFn>(GetProcAddress(hUser32, "GetWindowBand")) : nullptr;
        auto pCreateWindowInBand = hUser32 ? reinterpret_cast<CreateWindowInBandFn>(GetProcAddress(hUser32, "CreateWindowInBand")) : nullptr;

        DWORD targetBand = 0;
        if (pGetWindowBand && hwndOwner && IsWindow(hwndOwner)) {
            (void)pGetWindowBand(hwndOwner, &targetBand);
        }

        const DWORD exStyle = WS_EX_TOPMOST | WS_EX_DLGMODALFRAME;
        const DWORD style = WS_POPUP | WS_BORDER | WS_CLIPCHILDREN;
        HWND hwnd = nullptr;

        // On Windows 10/11/Server 2025, LogonUI.exe runs its XAML CoreWindow in a restricted Z-order band
        // (ZBID_LOCK / ZBID_ABOVELOCK_UX). Standard CreateWindowExW creates in ZBID_DESKTOP (1), which
        // either fails with ERROR_ACCESS_DENIED when owned by a higher-band CoreWindow or renders behind it.
        // Because DomainGateCP.dll runs in-process inside LogonUI.exe, CreateWindowInBand places the QR
        // dialog in LogonUI's exact Z-order band so it renders crisply above the logon screen.
        if (pCreateWindowInBand && targetBand > 1) {
            hwnd = pCreateWindowInBand(
                exStyle, kQrWindowClassName, L"DomainGate 2FA Setup", style,
                posX, posY, winW, winH, hwndOwner, nullptr, hMod, &st, targetBand);
            if (!hwnd) {
                hwnd = pCreateWindowInBand(
                    exStyle, kQrWindowClassName, L"DomainGate 2FA Setup", style,
                    posX, posY, winW, winH, nullptr, nullptr, hMod, &st, targetBand);
            }
        }
        if (!hwnd && pCreateWindowInBand && IsInteractiveLogonHostProcess()) {
            // Fallback bands for Windows 10/11/Server 2025 LogonUI when owner band wasn't resolved
            constexpr DWORD kLogonBands[] = { 18 /*ZBID_ABOVELOCK_UX*/, 17 /*ZBID_LOCK*/, 16 /*ZBID_SYSTEM_TOOLS*/, 2 /*ZBID_UIACCESS*/ };
            for (DWORD b : kLogonBands) {
                hwnd = pCreateWindowInBand(
                    exStyle, kQrWindowClassName, L"DomainGate 2FA Setup", style,
                    posX, posY, winW, winH, nullptr, nullptr, hMod, &st, b);
                if (hwnd) break;
            }
        }
        if (!hwnd) {
            hwnd = CreateWindowExW(
                exStyle, kQrWindowClassName, L"DomainGate 2FA Setup", style,
                posX, posY, winW, winH, hwndOwner, nullptr, hMod, &st);
        }
        if (!hwnd && hwndOwner) {
            hwnd = CreateWindowExW(
                exStyle, kQrWindowClassName, L"DomainGate 2FA Setup", style,
                posX, posY, winW, winH, nullptr, nullptr, hMod, &st);
        }

        if (!hwnd) {
            return false;
        }

        const int pad = st.Scale(28);
        const int btnH = st.Scale(38);
        const int btnY = winH - pad - btnH;
        st.hwndButton = CreateWindowExW(
            0,
            L"BUTTON",
            L"I've scanned the QR code — Continue",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
            pad,
            btnY,
            winW - (pad * 2),
            btnH,
            hwnd,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(kContinueButtonId)),
            hMod,
            nullptr);

        if (st.hwndButton && st.hBtnFont) {
            SendMessageW(st.hwndButton, WM_SETFONT, reinterpret_cast<WPARAM>(st.hBtnFont), TRUE);
        }

        SetTimer(hwnd, kTimeoutTimerId, kAutoCloseMs, nullptr);
        SetTimer(hwnd, kOwnerWatchdogTimerId, kWatchdogMs, nullptr);

        SetWindowPos(hwnd, HWND_TOPMOST, posX, posY, winW, winH, SWP_SHOWWINDOW);
        ShowWindow(hwnd, SW_SHOWNORMAL);
        UpdateWindow(hwnd);
        SetForegroundWindow(hwnd);
        if (st.hwndButton) {
            SetFocus(st.hwndButton);
        }

        // Modal message pump on the calling thread; terminates immediately on button click, Enter, Esc, timeout, or owner exit.
        MSG msg{};
        while (!st.done && IsWindow(hwnd)) {
            BOOL gm = GetMessageW(&msg, nullptr, 0, 0);
            if (gm <= 0) {
                if (gm == 0) {
                    // Re-post WM_QUIT so LogonUI's outer loop sees it cleanly
                    PostQuitMessage(static_cast<int>(msg.wParam));
                }
                break;
            }
            if (msg.message == WM_KEYDOWN && (msg.wParam == VK_RETURN || msg.wParam == VK_ESCAPE)) {
                st.done = true;
                DestroyWindow(hwnd);
                break;
            }
            if (!IsDialogMessageW(hwnd, &msg)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        if (IsWindow(hwnd)) {
            DestroyWindow(hwnd);
        }

        return true;
    } catch (...) {
        return false;
    }
}

} // namespace DomainGate
