#include "QrModalWindow.h"
#include <algorithm>
#include <cstdint>
#include <new>

namespace DomainGate {

namespace {

constexpr wchar_t kQrWindowClassName[] = L"DomainGateQrEnrollmentModalClass";
constexpr int kCloseButtonId = 1001;
constexpr UINT_PTR kTimeoutTimerId = 1;
constexpr UINT_PTR kOwnerWatchdogTimerId = 2;
constexpr UINT kAutoCloseMs = 300000; // 5 minutes (matches server enrollment TTL)
constexpr UINT kWatchdogMs = 500;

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
        return FALSE;
    }
    if (!ctx->bestAny && hasSize) {
        ctx->bestAny = hwnd;
    }
    return TRUE;
}

bool ValidateQrMatrix(int qrSize, const std::string& qrModules) noexcept {
    // TOTP otpauth:// URIs are QR versions 3-7 (~29-45 modules + 8-module quiet zone).
    // Cap at 101 so cellPx >= 2 never overflows the 268px white QR card at 96 DPI ((101+2)*2 = 206 <= 268).
    if (qrSize < 21 || qrSize > 101) return false;
    const size_t expected = static_cast<size_t>(qrSize) * static_cast<size_t>(qrSize);
    if (qrModules.size() != expected) return false;
    for (char c : qrModules) {
        if (c != '0' && c != '1') return false;
    }
    return true;
}

int QueryEffectiveDpi(HWND hwnd) noexcept {
    using GetDpiForWindowFn = UINT(WINAPI*)(HWND);
    HMODULE hUser32 = GetModuleHandleW(L"user32.dll");
    if (hUser32) {
        auto fn = reinterpret_cast<GetDpiForWindowFn>(GetProcAddress(hUser32, "GetDpiForWindow"));
        if (fn && hwnd) {
            UINT d = fn(hwnd);
            if (d >= 96 && d <= 480) return static_cast<int>(d);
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

struct QrWindowState {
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

    std::shared_ptr<QrWindowHandle> handle;
    std::wstring accountLabel;
    std::wstring groupedManualKey;
    int qrSize = 0;
    std::string qrModules;
    int dpi = 96;

    int Scale(int px) const noexcept {
        return MulDiv(px, dpi, 96);
    }

    ~QrWindowState() noexcept {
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

struct QrThreadContext {
    HMODULE selfModule = nullptr;
    HDESK hDesktop = nullptr;
    HWND hwndOwner = nullptr;
    std::shared_ptr<QrWindowHandle> handle;
    std::wstring accountLabel;
    std::wstring groupedManualKey;
    int qrSize = 0;
    std::string qrModules;

    ~QrThreadContext() noexcept {
        if (!groupedManualKey.empty()) {
            SecureZeroMemory(groupedManualKey.data(), groupedManualKey.size() * sizeof(wchar_t));
        }
        if (!qrModules.empty()) {
            SecureZeroMemory(qrModules.data(), qrModules.size());
        }
        if (hDesktop) {
            CloseDesktop(hDesktop);
            hDesktop = nullptr;
        }
    }
};

void PaintQrWindow(HWND hwnd, const QrWindowState& st) noexcept {
    PAINTSTRUCT ps{};
    HDC hdc = BeginPaint(hwnd, &ps);
    if (!hdc) return;

    RECT rcClient{};
    GetClientRect(hwnd, &rcClient);
    const int width = rcClient.right - rcClient.left;
    const int pad = st.Scale(24);

    FillRect(hdc, &rcClient, st.hBgBrush);
    FrameRect(hdc, &rcClient, st.hBorderBrush);
    SetBkMode(hdc, TRANSPARENT);

    int y = st.Scale(20);
    HGDIOBJ oldFont = SelectObject(hdc, st.hTitleFont);
    SetTextColor(hdc, RGB(244, 244, 245));
    RECT rcTitle{ pad, y, width - pad, y + st.Scale(28) };
    DrawTextW(hdc, L"Set up two-factor authentication", -1, &rcTitle, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
    y += st.Scale(30);

    SelectObject(hdc, st.hSubFont);
    SetTextColor(hdc, RGB(161, 161, 170));
    std::wstring acctLine = L"Account: " + st.accountLabel;
    RECT rcSub{ pad, y, width - pad, y + st.Scale(20) };
    DrawTextW(hdc, acctLine.c_str(), -1, &rcSub, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
    y += st.Scale(24);

    SelectObject(hdc, st.hBodyFont);
    SetTextColor(hdc, RGB(212, 212, 216));
    RECT rcInst{ pad, y, width - pad, y + st.Scale(38) };
    DrawTextW(
        hdc,
        L"Scan this QR code with your authenticator app, then type the 6-digit code into the sign-in box.",
        -1,
        &rcInst,
        DT_LEFT | DT_WORDBREAK);
    y += st.Scale(44);

    const int cardSize = st.Scale(268);
    const int cardLeft = (width - cardSize) / 2;
    RECT rcQrCard{ cardLeft, y, cardLeft + cardSize, y + cardSize };
    FillRect(hdc, &rcQrCard, st.hWhiteBrush);

    // QRCoder ModuleMatrix already includes a 4-module quiet zone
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
            if (st.qrModules[rowOffset + static_cast<size_t>(mx)] != '1') continue;
            const int px = qrLeft + (mx * cellPx);
            RECT rCell{ px, py, px + cellPx, py + cellPx };
            FillRect(hdc, &rCell, st.hBlackBrush);
        }
    }
    y += cardSize + st.Scale(16);

    if (!st.groupedManualKey.empty()) {
        RECT rcKeyBox{ pad, y, width - pad, y + st.Scale(50) };
        FillRect(hdc, &rcKeyBox, st.hKeyBgBrush);
        FrameRect(hdc, &rcKeyBox, st.hBorderBrush);

        SelectObject(hdc, st.hSubFont);
        SetTextColor(hdc, RGB(161, 161, 170));
        RECT rcKeyLabel{ pad + st.Scale(10), y + st.Scale(6), width - pad - st.Scale(10), y + st.Scale(20) };
        DrawTextW(hdc, L"Manual setup key:", -1, &rcKeyLabel, DT_LEFT | DT_SINGLELINE);

        SelectObject(hdc, st.hMonoFont);
        SetTextColor(hdc, RGB(244, 244, 245));
        RECT rcKeyVal{ pad + st.Scale(10), y + st.Scale(24), width - pad - st.Scale(10), y + st.Scale(44) };
        DrawTextW(hdc, st.groupedManualKey.c_str(), -1, &rcKeyVal, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
    }

    SelectObject(hdc, oldFont);
    EndPaint(hwnd, &ps);
}

LRESULT CALLBACK QrModelessWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* st = reinterpret_cast<QrWindowState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    switch (msg) {
        case WM_NCCREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            if (cs && cs->lpCreateParams) {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
            }
            break;
        }
        case WM_PAINT:
            if (st) {
                PaintQrWindow(hwnd, *st);
                return 0;
            }
            break;
        case WM_COMMAND:
            if (LOWORD(wParam) == kCloseButtonId || LOWORD(wParam) == IDOK || LOWORD(wParam) == IDCANCEL) {
                DestroyWindow(hwnd);
                return 0;
            }
            break;
        case WM_TIMER:
            if (wParam == kTimeoutTimerId) {
                DestroyWindow(hwnd);
                return 0;
            }
            if (wParam == kOwnerWatchdogTimerId && st) {
                if ((st->handle && st->handle->closeRequested.load(std::memory_order_acquire)) ||
                    (st->hwndOwner && !IsWindow(st->hwndOwner))) {
                    DestroyWindow(hwnd);
                }
                return 0;
            }
            return 0;
        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            KillTimer(hwnd, kTimeoutTimerId);
            KillTimer(hwnd, kOwnerWatchdogTimerId);
            if (st && st->handle) {
                st->handle->hwnd.store(nullptr, std::memory_order_release);
            }
            PostQuitMessage(0);
            return 0;
        case WM_NCDESTROY:
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            break;
        default:
            break;
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

DWORD WINAPI QrWindowThreadProc(LPVOID param) noexcept {
    auto* ctx = static_cast<QrThreadContext*>(param);
    HMODULE hSelfMod = ctx ? ctx->selfModule : nullptr;

    try {
        if (ctx && ctx->handle && !ctx->handle->closeRequested.load(std::memory_order_acquire)) {
            if (ctx->hDesktop) {
                (void)SetThreadDesktop(ctx->hDesktop);
            }

            WNDCLASSEXW existing{};
            existing.cbSize = sizeof(existing);
            bool classReady = GetClassInfoExW(hSelfMod, kQrWindowClassName, &existing) != 0;
            if (!classReady) {
                WNDCLASSEXW wc{};
                wc.cbSize = sizeof(wc);
                wc.style = CS_HREDRAW | CS_VREDRAW;
                wc.lpfnWndProc = QrModelessWndProc;
                wc.hInstance = hSelfMod;
                wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
                wc.hbrBackground = nullptr;
                wc.lpszClassName = kQrWindowClassName;
                classReady = (RegisterClassExW(&wc) != 0) || (GetLastError() == ERROR_CLASS_ALREADY_EXISTS);
            }

            if (classReady) {
                QrWindowState st;
                st.hwndOwner = ctx->hwndOwner;
                st.handle = ctx->handle;
                st.accountLabel = ctx->accountLabel;
                st.groupedManualKey = ctx->groupedManualKey;
                st.qrSize = ctx->qrSize;
                st.qrModules = ctx->qrModules;
                st.dpi = QueryEffectiveDpi(ctx->hwndOwner);

                st.hBgBrush = CreateSolidBrush(RGB(24, 24, 27));
                st.hKeyBgBrush = CreateSolidBrush(RGB(39, 39, 42));
                st.hBorderBrush = CreateSolidBrush(RGB(63, 63, 70));
                st.hWhiteBrush = CreateSolidBrush(RGB(255, 255, 255));
                st.hBlackBrush = CreateSolidBrush(RGB(0, 0, 0));

                if (!st.hBgBrush || !st.hKeyBgBrush || !st.hBorderBrush || !st.hWhiteBrush || !st.hBlackBrush) {
                    throw std::bad_alloc();
                }

                st.hTitleFont = CreateFontW(-st.Scale(18), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
                st.hSubFont = CreateFontW(-st.Scale(13), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
                st.hBodyFont = CreateFontW(-st.Scale(13), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
                st.hMonoFont = CreateFontW(-st.Scale(13), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");
                st.hBtnFont = CreateFontW(-st.Scale(13), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");

                const int winW = st.Scale(396);
                const int winH = st.Scale(524);

                // Position cleanly to the right of the center logon tile so the user can view the QR
                // and type the 6-digit code simultaneously without moving or closing the window.
                RECT monRect{ 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN) };
                HMONITOR hMon = ctx->hwndOwner ? MonitorFromWindow(ctx->hwndOwner, MONITOR_DEFAULTTONEAREST) : nullptr;
                if (hMon) {
                    MONITORINFO mi{};
                    mi.cbSize = sizeof(mi);
                    if (GetMonitorInfoW(hMon, &mi)) monRect = mi.rcMonitor;
                }
                const int monW = monRect.right - monRect.left;
                const int monH = monRect.bottom - monRect.top;
                int posX = monRect.left + (monW / 2) + st.Scale(210);
                if (posX + winW + st.Scale(16) > monRect.right) {
                    posX = monRect.right - winW - st.Scale(24);
                }
                if (posX < monRect.left + st.Scale(16)) {
                    posX = monRect.left + (monW - winW) / 2;
                }
                const int posY = monRect.top + (std::max)(st.Scale(24), (monH - winH) / 2);

                using GetWindowBandFn = BOOL(WINAPI*)(HWND, PDWORD);
                using CreateWindowInBandFn = HWND(WINAPI*)(
                    DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int,
                    HWND, HMENU, HINSTANCE, LPVOID, DWORD);

                HMODULE hUser32 = GetModuleHandleW(L"user32.dll");
                auto pGetWindowBand = hUser32 ? reinterpret_cast<GetWindowBandFn>(GetProcAddress(hUser32, "GetWindowBand")) : nullptr;
                auto pCreateWindowInBand = hUser32 ? reinterpret_cast<CreateWindowInBandFn>(GetProcAddress(hUser32, "CreateWindowInBand")) : nullptr;

                DWORD targetBand = 0;
                if (pGetWindowBand && ctx->hwndOwner && IsWindow(ctx->hwndOwner)) {
                    (void)pGetWindowBand(ctx->hwndOwner, &targetBand);
                }

                // WS_EX_NOACTIVATE keeps keyboard focus on LogonUI's 6-digit TOTP input box.
                // Never pass cross-thread hwndOwner into CreateWindowInBand/CreateWindowExW to avoid AttachThreadInput deadlocks.
                const DWORD exStyle = WS_EX_TOPMOST | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW | WS_EX_DLGMODALFRAME;
                const DWORD style = WS_POPUP | WS_BORDER | WS_CLIPCHILDREN;
                HWND hwnd = nullptr;

                if (pCreateWindowInBand && targetBand > 1) {
                    hwnd = pCreateWindowInBand(
                        exStyle, kQrWindowClassName, L"DomainGate 2FA Setup", style,
                        posX, posY, winW, winH, nullptr, nullptr, hSelfMod, &st, targetBand);
                }
                if (!hwnd && pCreateWindowInBand && IsInteractiveLogonHostProcess()) {
                    constexpr DWORD kLogonBands[] = { 18 /*ZBID_ABOVELOCK_UX*/, 17 /*ZBID_LOCK*/, 16 /*ZBID_SYSTEM_TOOLS*/, 2 /*ZBID_UIACCESS*/ };
                    for (DWORD b : kLogonBands) {
                        hwnd = pCreateWindowInBand(
                            exStyle, kQrWindowClassName, L"DomainGate 2FA Setup", style,
                            posX, posY, winW, winH, nullptr, nullptr, hSelfMod, &st, b);
                        if (hwnd) break;
                    }
                }
                if (!hwnd) {
                    hwnd = CreateWindowExW(
                        exStyle, kQrWindowClassName, L"DomainGate 2FA Setup", style,
                        posX, posY, winW, winH, nullptr, nullptr, hSelfMod, &st);
                }

                if (hwnd) {
                    ctx->handle->hwnd.store(hwnd, std::memory_order_release);

                    // Prevent screen-capture tools from reading the TOTP QR / setup key on local sessions.
                    // Skipped over RDP (SM_REMOTESESSION != 0) where WDA_EXCLUDEFROMCAPTURE renders a black window.
                    if (GetSystemMetrics(SM_REMOTESESSION) == 0) {
                        constexpr DWORD kWdaExcludeFromCapture = 0x00000011; // Win10 2004+
                        if (!SetWindowDisplayAffinity(hwnd, kWdaExcludeFromCapture)) {
                            (void)SetWindowDisplayAffinity(hwnd, WDA_MONITOR);
                        }
                    }

                    const int pad = st.Scale(24);
                    const int btnH = st.Scale(34);
                    const int btnY = winH - pad - btnH;
                    st.hwndButton = CreateWindowExW(
                        0,
                        L"BUTTON",
                        L"Hide QR window",
                        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                        pad, btnY, winW - (pad * 2), btnH,
                        hwnd,
                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kCloseButtonId)),
                        hSelfMod,
                        nullptr);
                    if (st.hwndButton && st.hBtnFont) {
                        SendMessageW(st.hwndButton, WM_SETFONT, reinterpret_cast<WPARAM>(st.hBtnFont), TRUE);
                    }

                    SetTimer(hwnd, kTimeoutTimerId, kAutoCloseMs, nullptr);
                    SetTimer(hwnd, kOwnerWatchdogTimerId, kWatchdogMs, nullptr);

                    if (ctx->handle->closeRequested.load(std::memory_order_acquire)) {
                        DestroyWindow(hwnd);
                    } else {
                        SetWindowPos(hwnd, HWND_TOPMOST, posX, posY, winW, winH, SWP_NOACTIVATE | SWP_SHOWWINDOW);
                        ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                        UpdateWindow(hwnd);

                        MSG msg{};
                        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
                            TranslateMessage(&msg);
                            DispatchMessageW(&msg);
                        }
                        if (IsWindow(hwnd)) {
                            DestroyWindow(hwnd);
                        }
                    }

                    ctx->handle->hwnd.store(nullptr, std::memory_order_release);
                }
            }
        }
    } catch (...) {}

    delete ctx;
    if (hSelfMod) {
        (void)UnregisterClassW(kQrWindowClassName, hSelfMod);
        FreeLibraryAndExitThread(hSelfMod, 0);
    }
    return 0;
}

} // namespace

bool IsRunningOnSecureWinlogonDesktop() noexcept {
    HDESK callerDesk = GetThreadDesktop(GetCurrentThreadId());
    if (!callerDesk) return false;
    wchar_t deskName[128]{};
    DWORD needed = 0;
    if (!GetUserObjectInformationW(callerDesk, UOI_NAME, deskName, sizeof(deskName), &needed) || deskName[0] == L'\0') {
        return false;
    }
    return _wcsicmp(deskName, L"Winlogon") == 0;
}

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
        DWORD fgPid = 0;
        GetWindowThreadProcessId(fg, &fgPid);
        if (fgPid == GetCurrentProcessId()) {
            return fg;
        }
    }
    return nullptr;
}

std::shared_ptr<QrWindowHandle> ShowQrEnrollmentModeless(
    HWND hwndOwner,
    const std::wstring& accountLabel,
    int qrSize,
    const std::string& qrModules,
    const std::wstring& groupedManualKey) noexcept
{
    if (!ValidateQrMatrix(qrSize, qrModules)) {
        return nullptr;
    }
    hwndOwner = ResolveLogonOwnerWindow(hwndOwner);
    if (!hwndOwner && !IsInteractiveLogonHostProcess()) {
        return nullptr;
    }

    try {
        auto handle = std::make_shared<QrWindowHandle>();

        // Allocate context BEFORE taking HMODULE reference so OOM cannot leak module refcount
        auto* ctx = new (std::nothrow) QrThreadContext();
        if (!ctx) return nullptr;

        ctx->hwndOwner = hwndOwner;
        ctx->handle = handle;
        ctx->accountLabel = accountLabel;
        ctx->groupedManualKey = groupedManualKey;
        ctx->qrSize = qrSize;
        ctx->qrModules = qrModules;

        // Capture calling thread's desktop name (e.g., Winlogon) so the detached QR thread attaches to it.
        // Never open the QR window on a non-secure local user desktop (e.g. non-secure UAC / CredUI).
        HDESK callerDesk = GetThreadDesktop(GetCurrentThreadId());
        if (callerDesk) {
            wchar_t deskName[128]{};
            DWORD needed = 0;
            if (GetUserObjectInformationW(callerDesk, UOI_NAME, deskName, sizeof(deskName), &needed) && deskName[0] != L'\0') {
                if (_wcsicmp(deskName, L"Winlogon") != 0 && GetSystemMetrics(SM_REMOTESESSION) == 0) {
                    delete ctx;
                    return nullptr;
                }
                ctx->hDesktop = OpenDesktopW(deskName, 0, FALSE, DESKTOP_CREATEWINDOW | DESKTOP_WRITEOBJECTS | DESKTOP_READOBJECTS);
            }
        }

        HMODULE hSelfMod = nullptr;
        if (!GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                reinterpret_cast<LPCWSTR>(&QrWindowThreadProc),
                &hSelfMod)) {
            delete ctx;
            return nullptr;
        }
        ctx->selfModule = hSelfMod;

        HANDLE hThread = CreateThread(nullptr, 0, &QrWindowThreadProc, ctx, 0, nullptr);
        if (!hThread) {
            delete ctx;
            FreeLibrary(hSelfMod);
            return nullptr;
        }
        CloseHandle(hThread);
        return handle;
    } catch (...) {
        return nullptr;
    }
}

} // namespace DomainGate
