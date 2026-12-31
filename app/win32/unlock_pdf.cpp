// Unlock PDF - native Win32 front-end for the pdf_password_retriever engine.
//
// Design constraint (AGENTS.md): the UI must never slow the cracking core.
// The engine runs as a separate hidden child process at full native speed;
// this GUI only reads its stdout pipe on a worker thread and posts updates to
// the UI thread. Nothing here touches the engine's search loop.

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WINVER
#define WINVER 0x0A00
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <uxtheme.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwctype>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "resource.h"

// ---- Brand palette -------------------------------------------------------
#define C_INK     RGB(0x0E, 0x0F, 0x12)
#define C_SURF    RGB(0x16, 0x18, 0x1D)
#define C_SURF2   RGB(0x1E, 0x21, 0x28)
#define C_LINE    RGB(0x2A, 0x2E, 0x37)
#define C_PAPER   RGB(0xF6, 0xF6, 0xF3)
#define C_MUTED   RGB(0x8A, 0x8F, 0x98)
#define C_AMBER   RGB(0xF5, 0xA5, 0x24)
#define C_AMBERB  RGB(0xFF, 0xB8, 0x38)
#define C_AMBERD  RGB(0xB9, 0x77, 0x0F)
#define C_OK      RGB(0x4A, 0xDE, 0x80)
#define C_DANGER  RGB(0xF8, 0x71, 0x71)

#define WM_APP_LINE  (WM_APP + 1)   // lParam = std::wstring* to log
#define WM_APP_DONE  (WM_APP + 2)
#define TIMER_STATS  1

static const wchar_t* APP_TITLE   = L"Unlock PDF";
static const wchar_t* APP_VERSION = L"0.2.0";

// ---- Globals -------------------------------------------------------------
static HINSTANCE g_inst = nullptr;
static HWND g_hwnd = nullptr;
static int  g_dpi = 96;

static HWND hPdfEdit, hPdfBrowse, hWordEdit, hWordBrowse;
static HWND hPdfLbl, hWordLbl, hOptLbl, hThreadsLbl, hMinLbl, hMaxLbl;
static HWND hThreads, hMinLen, hMaxLen;
static HWND hUpper, hLower, hDigits, hSpecial;
static HWND hRun, hCancel, hInfo, hClear;
static HWND hDevLbl, hDevCpu, hDevGpu, hDevBoth, hGpuPick;
static HWND hProgress;

// Device selection: 0 = CPU, 1 = GPU, 2 = Both. g_gpus holds detected GPU
// names; g_gpuIndex is the ordinal passed to the engine as --gpu-index.
static int g_deviceMode = 0;
static int g_gpuIndex = 0;
static std::vector<std::wstring> g_gpus;
static HWND hStatAttempts, hStatRate, hStatElapsed, hStatCandidate;
static HWND hFoundLabel, hFoundEdit, hCopy;
static HWND hLog;

static HFONT fBody, fSemi, fTitle, fMono, fFound, fSmall;
static HICON g_icon = nullptr;

// Child-process / streaming state.
static std::thread g_reader;
static HANDLE g_child = nullptr;
static std::atomic<bool> g_running{false};
static std::atomic<bool> g_cancel{false};
static bool g_modeInfo = false;

static std::mutex g_mu;
static unsigned long long g_tried = 0;
static std::string g_candidate;
static std::string g_activity;
static bool g_found = false;
static std::string g_foundPw, g_foundVariant;

static ULONGLONG g_startTick = 0, g_lastRateTick = 0;
static unsigned long long g_lastTried = 0;
static double g_rateEMA = 0;
static bool g_showFound = false;

// ---- Small helpers -------------------------------------------------------
static int S(int v) { return MulDiv(v, g_dpi, 96); }

static std::wstring widen(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

static std::wstring getText(HWND h) {
    int n = GetWindowTextLengthW(h);
    std::wstring s(n, L'\0');
    GetWindowTextW(h, s.data(), n + 1);
    return s;
}

static bool fileExists(const std::wstring& p) {
    if (p.empty()) return false;
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static std::wstring exeDir() {
    wchar_t buf[MAX_PATH];
    GetModuleFileNameW(nullptr, buf, MAX_PATH);
    std::wstring p(buf);
    size_t slash = p.find_last_of(L"\\/");
    return slash == std::wstring::npos ? L"." : p.substr(0, slash);
}

static std::wstring enginePath() {
    std::wstring dir = exeDir();
    std::wstring cand = dir + L"\\pdf_password_retriever.exe";
    if (fileExists(cand)) return cand;
    std::wstring alt = dir + L"\\build\\pdf_password_retriever.exe";  // dev layout
    if (fileExists(alt)) return alt;
    return cand;
}

static std::wstring commas(unsigned long long v) {
    std::wstring s = std::to_wstring(v);
    int n = (int)s.size() - 3;
    while (n > 0) { s.insert(n, L","); n -= 3; }
    return s;
}

static void appendLog(const std::wstring& text) {
    int len = GetWindowTextLengthW(hLog);
    SendMessageW(hLog, EM_SETSEL, len, len);
    SendMessageW(hLog, EM_REPLACESEL, FALSE, (LPARAM)text.c_str());
}

// ---- Owner-drawn buttons -------------------------------------------------
enum BtnKind { BK_SECONDARY = 0, BK_PRIMARY = 1, BK_DANGER = 2, BK_SEG = 3 };
struct BtnState { int kind; bool hot; bool selected; };

static LRESULT CALLBACK BtnProc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR, DWORD_PTR ref) {
    BtnState* st = (BtnState*)ref;
    switch (m) {
        case WM_MOUSEMOVE:
            if (!st->hot) {
                st->hot = true;
                TRACKMOUSEEVENT t{sizeof(t), TME_LEAVE, h, 0};
                TrackMouseEvent(&t);
                InvalidateRect(h, nullptr, FALSE);
            }
            break;
        case WM_MOUSELEAVE:
            st->hot = false;
            InvalidateRect(h, nullptr, FALSE);
            break;
    }
    return DefSubclassProc(h, m, w, l);
}

static HWND makeButton(HWND parent, const wchar_t* text, int id, int kind) {
    HWND b = CreateWindowExW(0, L"BUTTON", text,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        0, 0, 10, 10, parent, (HMENU)(INT_PTR)id, g_inst, nullptr);
    BtnState* st = new BtnState{kind, false, false};
    SetWindowSubclass(b, BtnProc, 1, (DWORD_PTR)st);
    return b;
}

static void drawButton(LPDRAWITEMSTRUCT d) {
    DWORD_PTR ref = 0;
    GetWindowSubclass(d->hwndItem, BtnProc, 1, &ref);
    BtnState* st = (BtnState*)ref;
    int kind = st ? st->kind : BK_SECONDARY;
    bool hot = st && st->hot;
    bool disabled = (d->itemState & ODS_DISABLED) != 0;
    bool pressed = (d->itemState & ODS_SELECTED) != 0;
    bool focus = (d->itemState & ODS_FOCUS) != 0;

    COLORREF fill, text, border;
    if (disabled) {
        fill = C_SURF; text = C_MUTED; border = C_LINE;
    } else if (kind == BK_PRIMARY) {
        fill = pressed ? C_AMBERD : (hot ? C_AMBERB : C_AMBER);
        text = C_INK; border = fill;
    } else if (kind == BK_DANGER) {
        fill = pressed ? C_INK : C_SURF2; text = C_DANGER;
        border = hot ? C_DANGER : C_LINE;
    } else if (kind == BK_SEG) {
        bool sel = st && st->selected;
        fill = sel ? C_AMBER : (hot ? C_SURF2 : C_SURF);
        text = sel ? C_INK : C_PAPER;
        border = sel ? C_AMBER : (hot ? C_AMBER : C_LINE);
    } else {
        fill = pressed ? C_SURF : (hot ? C_SURF2 : C_SURF2);
        text = C_PAPER; border = hot ? C_AMBER : C_LINE;
    }

    HDC dc = d->hDC;
    RECT rc = d->rcItem;
    HBRUSH bg = CreateSolidBrush(C_SURF);
    FillRect(dc, &rc, bg);
    DeleteObject(bg);
    HBRUSH b = CreateSolidBrush(fill);
    HPEN p = CreatePen(PS_SOLID, S(1), border);
    HGDIOBJ ob = SelectObject(dc, b), op = SelectObject(dc, p);
    RoundRect(dc, rc.left, rc.top, rc.right, rc.bottom, S(9), S(9));
    SelectObject(dc, ob); SelectObject(dc, op);
    DeleteObject(b); DeleteObject(p);

    wchar_t txt[128];
    GetWindowTextW(d->hwndItem, txt, 128);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, text);
    SelectObject(dc, fSemi);
    DrawTextW(dc, txt, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    if (focus && !disabled) {
        RECT fr = rc; InflateRect(&fr, -S(3), -S(3));
        SetTextColor(dc, text);
        DrawFocusRect(dc, &fr);
    }
}

// ---- Static labels -------------------------------------------------------
static HWND makeLabel(HWND parent, const wchar_t* text, HFONT font, DWORD extra = 0) {
    HWND h = CreateWindowExW(0, L"STATIC", text, WS_CHILD | WS_VISIBLE | extra,
                             0, 0, 10, 10, parent, nullptr, g_inst, nullptr);
    SendMessageW(h, WM_SETFONT, (WPARAM)font, TRUE);
    return h;
}

static HWND makeEdit(HWND parent, int id, const wchar_t* text, DWORD extra = 0) {
    HWND h = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", text,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | extra,
        0, 0, 10, 10, parent, (HMENU)(INT_PTR)id, g_inst, nullptr);
    SendMessageW(h, WM_SETFONT, (WPARAM)fBody, TRUE);
    return h;
}

static HWND makeCheck(HWND parent, const wchar_t* text, int id, bool checked) {
    HWND h = CreateWindowExW(0, L"BUTTON", text,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
        0, 0, 10, 10, parent, (HMENU)(INT_PTR)id, g_inst, nullptr);
    SendMessageW(h, WM_SETFONT, (WPARAM)fBody, TRUE);
    SetWindowTheme(h, L"", L"");  // classic => we can color text via WM_CTLCOLORBTN
    SendMessageW(h, BM_SETCHECK, checked ? BST_CHECKED : BST_UNCHECKED, 0);
    return h;
}

// ---- Fonts ---------------------------------------------------------------
static HFONT mkFont(int px, int weight, const wchar_t* face) {
    return CreateFontW(-S(px), 0, 0, 0, weight, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
        DEFAULT_PITCH | FF_DONTCARE, face);
}
static void makeFonts() {
    fBody  = mkFont(15, FW_NORMAL,   L"Segoe UI");
    fSemi  = mkFont(15, FW_SEMIBOLD, L"Segoe UI");
    fTitle = mkFont(24, FW_BOLD,     L"Segoe UI");
    fSmall = mkFont(13, FW_NORMAL,   L"Segoe UI");
    fMono  = mkFont(14, FW_NORMAL,   L"Consolas");
    fFound = mkFont(22, FW_BOLD,     L"Consolas");
}
static void freeFonts() {
    for (HFONT f : {fBody, fSemi, fTitle, fSmall, fMono, fFound})
        if (f) DeleteObject(f);
}

// ---- Layout --------------------------------------------------------------
static int g_headerBottom = 0;   // for WM_PAINT separators
static int g_actionsBottom = 0;
static RECT g_foundCard{};

static void layout() {
    RECT cr; GetClientRect(g_hwnd, &cr);
    int W = cr.right, M = S(18);
    int x = M, y = M, cw = W - 2 * M;
    int LW = S(132), BW = S(96), RH = S(30), GAP = S(10);

    // Header (icon + title drawn in WM_PAINT; reserve height)
    y += S(44);
    g_headerBottom = y + S(4);
    y = g_headerBottom + S(12);

    // PDF row
    MoveWindow(hPdfEdit, x + LW, y, cw - LW - BW - GAP, RH, TRUE);
    MoveWindow(hPdfBrowse, x + cw - BW, y, BW, RH, TRUE);
    MoveWindow(hPdfLbl, x, y + S(5), LW, S(20), TRUE);
    y += RH + GAP;
    // Wordlist row
    MoveWindow(hWordEdit, x + LW, y, cw - LW - BW - GAP, RH, TRUE);
    MoveWindow(hWordBrowse, x + cw - BW, y, BW, RH, TRUE);
    MoveWindow(hWordLbl, x, y + S(5), LW, S(20), TRUE);
    y += RH + GAP + S(4);

    // Device row (applies to both wordlist and brute modes)
    int devLblW = S(64);
    MoveWindow(hDevLbl, x, y + S(6), devLblW, S(20), TRUE);
    int segW = S(74), dx = x + devLblW;
    MoveWindow(hDevCpu,  dx, y, segW, RH, TRUE); dx += segW + S(6);
    MoveWindow(hDevGpu,  dx, y, segW, RH, TRUE); dx += segW + S(6);
    MoveWindow(hDevBoth, dx, y, segW, RH, TRUE); dx += segW + S(14);
    MoveWindow(hGpuPick, dx, y, x + cw - dx, RH, TRUE);
    y += RH + GAP + S(4);

    // Options header
    MoveWindow(hOptLbl, x, y, cw, S(18), TRUE);
    y += S(24);
    // Threads + min/max
    int smallW = S(70), lblW = S(64);
    MoveWindow(hThreadsLbl, x, y + S(5), lblW, S(20), TRUE);
    MoveWindow(hThreads, x + lblW, y, smallW, RH, TRUE);
    int x2 = x + lblW + smallW + S(18);
    MoveWindow(hMinLbl, x2, y + S(5), S(60), S(20), TRUE);
    MoveWindow(hMinLen, x2 + S(60), y, smallW, RH, TRUE);
    int x3 = x2 + S(60) + smallW + S(18);
    MoveWindow(hMaxLbl, x3, y + S(5), S(60), S(20), TRUE);
    MoveWindow(hMaxLen, x3 + S(60), y, smallW, RH, TRUE);
    y += RH + GAP;
    // Charset checks
    int ckW = S(104);
    MoveWindow(hUpper,   x + S(0),       y, ckW, S(22), TRUE);
    MoveWindow(hLower,   x + ckW,        y, ckW, S(22), TRUE);
    MoveWindow(hDigits,  x + ckW * 2,    y, ckW, S(22), TRUE);
    MoveWindow(hSpecial, x + ckW * 3,    y, ckW, S(22), TRUE);
    y += S(22) + GAP + S(6);

    // Actions
    int ah = S(38);
    int runW = S(150), btnW = S(112);
    MoveWindow(hRun,    x,                         y, runW, ah, TRUE);
    MoveWindow(hCancel, x + runW + GAP,            y, btnW, ah, TRUE);
    MoveWindow(hInfo,   x + runW + btnW + GAP * 2, y, btnW, ah, TRUE);
    MoveWindow(hClear,  x + cw - btnW,             y, btnW, ah, TRUE);
    y += ah + GAP;
    g_actionsBottom = y + S(2);
    y = g_actionsBottom + S(12);

    // Progress + stats
    MoveWindow(hProgress, x, y, cw, S(10), TRUE);
    y += S(10) + S(10);
    int statW = cw / 3;
    MoveWindow(hStatAttempts, x,             y, statW, S(20), TRUE);
    MoveWindow(hStatRate,     x + statW,     y, statW, S(20), TRUE);
    MoveWindow(hStatElapsed,  x + statW * 2, y, statW, S(20), TRUE);
    y += S(24);
    MoveWindow(hStatCandidate, x, y, cw, S(20), TRUE);
    y += S(26);

    // Found card
    if (g_showFound) {
        int fh = S(58);
        g_foundCard = {x, y, x + cw, y + fh};
        MoveWindow(hFoundLabel, x + S(14), y + S(8), cw - S(140), S(18), TRUE);
        MoveWindow(hFoundEdit, x + S(14), y + S(26), cw - S(130), S(26), TRUE);
        MoveWindow(hCopy, x + cw - S(100), y + S(15), S(86), S(30), TRUE);
        y += fh + S(12);
    } else {
        g_foundCard = {0, 0, 0, 0};
    }

    // Log fills the rest
    int logTop = y;
    int logH = cr.bottom - M - logTop;
    if (logH < S(80)) logH = S(80);
    MoveWindow(hLog, x, logTop, cw, logH, TRUE);
    InvalidateRect(g_hwnd, nullptr, TRUE);
}

// ---- Engine output parsing ----------------------------------------------
static bool starts(const std::string& s, const char* p) {
    return s.compare(0, strlen(p), p) == 0;
}

// Called on the reader thread for each \r- or \n-delimited segment.
static void handleSegment(const std::string& seg) {
    if (seg.empty()) return;
    if (starts(seg, "CANDIDATE:")) {
        std::lock_guard<std::mutex> lk(g_mu);
        g_candidate = seg.substr(10);
        return;
    }
    if (starts(seg, "Trying passwords") || starts(seg, "Passwords tried")) {
        unsigned long long n = 0;
        // "...(tried/total)" or "...: N"
        size_t lp = seg.find('(');
        if (lp != std::string::npos) {
            n = strtoull(seg.c_str() + lp + 1, nullptr, 10);
        } else {
            size_t c = seg.find(':');
            if (c != std::string::npos) n = strtoull(seg.c_str() + c + 1, nullptr, 10);
        }
        std::lock_guard<std::mutex> lk(g_mu);
        if (n) g_tried = n;
        g_activity = seg;
        return;
    }
    // Milestone / informational line -> parse + log.
    if (seg.find("PASSWORD FOUND [") != std::string::npos) {
        size_t lb = seg.find('['), rb = seg.find(']');
        size_t col = seg.find("]: ");
        std::lock_guard<std::mutex> lk(g_mu);
        g_found = true;
        if (lb != std::string::npos && rb != std::string::npos && rb > lb)
            g_foundVariant = seg.substr(lb + 1, rb - lb - 1);
        if (col != std::string::npos) g_foundPw = seg.substr(col + 3);
    } else if (starts(seg, "Password found: ")) {
        std::lock_guard<std::mutex> lk(g_mu);
        g_found = true;
        g_foundPw = seg.substr(16);
    }
    std::wstring* w = new std::wstring(widen(seg) + L"\r\n");
    PostMessageW(g_hwnd, WM_APP_LINE, 0, (LPARAM)w);
}

static void readerThread(HANDLE hRead) {
    char buf[4096];
    std::string acc;
    DWORD got = 0;
    while (ReadFile(hRead, buf, sizeof(buf), &got, nullptr) && got > 0) {
        for (DWORD i = 0; i < got; ++i) {
            char c = buf[i];
            if (c == '\n' || c == '\r') {
                if (!acc.empty()) { handleSegment(acc); acc.clear(); }
            } else {
                acc.push_back(c);
            }
        }
    }
    if (!acc.empty()) handleSegment(acc);
    CloseHandle(hRead);
    PostMessageW(g_hwnd, WM_APP_DONE, 0, 0);
}

// ---- Launch the engine child process ------------------------------------
static bool launch(const std::wstring& cmdline, bool showCandidate) {
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE hRead = nullptr, hWrite = nullptr;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) return false;
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    // Opt into live candidate sampling only for cracking runs.
    SetEnvironmentVariableW(L"UNLOCK_PDF_SHOW_CANDIDATE", showCandidate ? L"1" : nullptr);

    std::vector<wchar_t> mutableCmd(cmdline.begin(), cmdline.end());
    mutableCmd.push_back(L'\0');

    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, TRUE,
                             CREATE_NO_WINDOW, nullptr, exeDir().c_str(), &si, &pi);
    CloseHandle(hWrite);  // parent keeps only the read end -> EOF when child exits
    if (!ok) {
        CloseHandle(hRead);
        return false;
    }
    CloseHandle(pi.hThread);
    g_child = pi.hProcess;
    g_reader = std::thread(readerThread, hRead);
    return true;
}

static std::wstring quote(const std::wstring& s) { return L"\"" + s + L"\""; }

// Run a short engine command to completion and return its stdout (UTF-8).
// Used only for device probing at startup, never for the cracking loop.
static std::string runCapture(const std::wstring& cmdline) {
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE hRead = nullptr, hWrite = nullptr;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) return "";
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;
    std::vector<wchar_t> mutableCmd(cmdline.begin(), cmdline.end());
    mutableCmd.push_back(L'\0');
    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, TRUE,
                             CREATE_NO_WINDOW, nullptr, exeDir().c_str(), &si, &pi);
    CloseHandle(hWrite);
    if (!ok) { CloseHandle(hRead); return ""; }
    CloseHandle(pi.hThread);
    std::string out;
    char buf[1024];
    DWORD got = 0;
    while (ReadFile(hRead, buf, sizeof(buf), &got, nullptr) && got > 0) out.append(buf, got);
    CloseHandle(hRead);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hProcess);
    return out;
}

// Probe GPUs once via `engine --list-devices`. Parses lines of the form
// "  [N] name  (16 CU, 16384 MB)" into display names, ordinal order.
static void populateGpus() {
    g_gpus.clear();
    std::wstring eng = enginePath();
    if (!fileExists(eng)) return;
    std::string out = runCapture(quote(eng) + L" --list-devices");
    size_t pos = 0;
    while (pos < out.size()) {
        size_t eol = out.find('\n', pos);
        std::string line = out.substr(pos, eol == std::string::npos ? std::string::npos : eol - pos);
        pos = eol == std::string::npos ? out.size() : eol + 1;
        size_t lb = line.find('[');
        size_t rb = line.find(']');
        if (lb == std::string::npos || rb == std::string::npos || rb < lb) continue;
        std::string rest = line.substr(rb + 1);
        size_t a = rest.find_first_not_of(" \t");
        if (a == std::string::npos) continue;
        size_t paren = rest.rfind("  (");
        std::string name = rest.substr(a, paren == std::string::npos ? std::string::npos : paren - a);
        while (!name.empty() && (name.back() == ' ' || name.back() == '\r')) name.pop_back();
        if (!name.empty()) g_gpus.push_back(widen(name));
    }
}

static void setSelected(HWND btn, bool sel) {
    DWORD_PTR ref = 0;
    GetWindowSubclass(btn, BtnProc, 1, &ref);
    if (ref) ((BtnState*)ref)->selected = sel;
    InvalidateRect(btn, nullptr, FALSE);
}

static void updateGpuPick() {
    bool gpu = (g_deviceMode != 0) && !g_gpus.empty();
    if (gpu) {
        std::wstring t = g_gpus[g_gpuIndex] + (g_gpus.size() > 1 ? L"  \x25BE" : L"");
        SetWindowTextW(hGpuPick, t.c_str());
    }
    ShowWindow(hGpuPick, gpu ? SW_SHOW : SW_HIDE);
    EnableWindow(hGpuPick, gpu && g_gpus.size() > 1);
}

static void selectMode(int mode) {
    if (mode != 0 && g_gpus.empty()) return;  // no GPU -> GPU/Both unavailable
    g_deviceMode = mode;
    setSelected(hDevCpu, mode == 0);
    setSelected(hDevGpu, mode == 1);
    setSelected(hDevBoth, mode == 2);
    updateGpuPick();
}

// Popup menu to choose among multiple GPUs.
static void pickGpu() {
    if (g_gpus.size() < 2) return;
    HMENU menu = CreatePopupMenu();
    for (size_t i = 0; i < g_gpus.size(); ++i)
        AppendMenuW(menu, MF_STRING | (i == (size_t)g_gpuIndex ? MF_CHECKED : 0),
                    1000 + i, g_gpus[i].c_str());
    RECT rc; GetWindowRect(hGpuPick, &rc);
    int cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN,
                             rc.left, rc.bottom, 0, g_hwnd, nullptr);
    DestroyMenu(menu);
    if (cmd >= 1000 && cmd - 1000 < (int)g_gpus.size()) {
        g_gpuIndex = cmd - 1000;
        updateGpuPick();
    }
}

// ---- UI state toggles ----------------------------------------------------
static void setRunning(bool run) {
    g_running = run;
    EnableWindow(hRun, !run);
    EnableWindow(hInfo, !run);
    EnableWindow(hCancel, run);
    for (HWND h : {hPdfEdit, hPdfBrowse, hWordEdit, hWordBrowse, hThreads,
                   hMinLen, hMaxLen, hUpper, hLower, hDigits, hSpecial,
                   hDevCpu, hDevGpu, hDevBoth})
        EnableWindow(h, !run);
    EnableWindow(hGpuPick, !run && g_deviceMode != 0 && g_gpus.size() > 1);
    SendMessageW(hProgress, PBM_SETMARQUEE, run ? TRUE : FALSE, 30);
}

static void refreshStats() {
    unsigned long long tried;
    std::string cand, act;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        tried = g_tried; cand = g_candidate; act = g_activity;
    }
    ULONGLONG now = GetTickCount64();
    double elapsed = (now - g_startTick) / 1000.0;
    double dt = (now - g_lastRateTick) / 1000.0;
    if (dt >= 0.25) {
        double inst = dt > 0 ? (double)(tried - g_lastTried) / dt : 0;
        g_rateEMA = g_rateEMA <= 0 ? inst : g_rateEMA * 0.65 + inst * 0.35;
        g_lastTried = tried; g_lastRateTick = now;
    }
    wchar_t b[160];
    swprintf(b, 160, L"Attempts:  %s", commas(tried).c_str());
    SetWindowTextW(hStatAttempts, b);
    swprintf(b, 160, L"Rate:  %s /s", commas((unsigned long long)(g_rateEMA + 0.5)).c_str());
    SetWindowTextW(hStatRate, b);
    int secs = (int)elapsed;
    if (secs >= 3600)
        swprintf(b, 160, L"Elapsed:  %d:%02d:%02d", secs / 3600, (secs % 3600) / 60, secs % 60);
    else
        swprintf(b, 160, L"Elapsed:  %02d:%02d", secs / 60, secs % 60);
    SetWindowTextW(hStatElapsed, b);
    std::wstring c = cand.empty() ? (act.empty() ? std::wstring(L"Working...") : widen(act))
                                  : (L"Trying:  " + widen(cand));
    SetWindowTextW(hStatCandidate, c.c_str());
}

static void resetLiveState() {
    std::lock_guard<std::mutex> lk(g_mu);
    g_tried = 0; g_candidate.clear(); g_activity.clear();
    g_found = false; g_foundPw.clear(); g_foundVariant.clear();
}

// ---- Actions -------------------------------------------------------------
static void doRun() {
    if (g_running) return;
    std::wstring pdf = getText(hPdfEdit);
    if (!fileExists(pdf)) {
        MessageBoxW(g_hwnd, L"Select a locked PDF file first.", APP_TITLE, MB_ICONWARNING);
        return;
    }
    std::wstring eng = enginePath();
    if (!fileExists(eng)) {
        MessageBoxW(g_hwnd,
            L"pdf_password_retriever.exe was not found next to this app.\n"
            L"Build it with scripts\\build-windows.ps1.", APP_TITLE, MB_ICONERROR);
        return;
    }
    std::wstring wl = getText(hWordEdit);
    std::wstring threads = getText(hThreads);
    std::wstring cmd = quote(eng) + L" --pdf " + quote(pdf);
    if (!threads.empty()) cmd += L" --threads " + threads;

    if (!wl.empty()) {
        if (!fileExists(wl)) {
            MessageBoxW(g_hwnd, L"The selected wordlist does not exist.", APP_TITLE, MB_ICONWARNING);
            return;
        }
        cmd += L" --wordlist " + quote(wl);
    } else {
        // Brute force: lengths + character classes.
        std::wstring mn = getText(hMinLen), mx = getText(hMaxLen);
        if (!mn.empty()) cmd += L" --min-length " + mn;
        if (!mx.empty()) cmd += L" --max-length " + mx;
        bool u = SendMessageW(hUpper, BM_GETCHECK, 0, 0) == BST_CHECKED;
        bool l = SendMessageW(hLower, BM_GETCHECK, 0, 0) == BST_CHECKED;
        bool d = SendMessageW(hDigits, BM_GETCHECK, 0, 0) == BST_CHECKED;
        bool s = SendMessageW(hSpecial, BM_GETCHECK, 0, 0) == BST_CHECKED;
        if (!(u || l || d || s)) {
            MessageBoxW(g_hwnd,
                L"Pick a wordlist, or enable at least one character class for brute force.",
                APP_TITLE, MB_ICONWARNING);
            return;
        }
        cmd += u ? L" --include-uppercase" : L" --exclude-uppercase";
        cmd += l ? L" --include-lowercase" : L" --exclude-lowercase";
        cmd += d ? L" --include-digits" : L" --exclude-digits";
        cmd += s ? L" --include-special" : L" --exclude-special";
    }

    const wchar_t* dev = g_deviceMode == 1 ? L"gpu" : g_deviceMode == 2 ? L"both" : L"cpu";
    cmd += std::wstring(L" --device ") + dev;
    if (g_deviceMode != 0) cmd += L" --gpu-index " + std::to_wstring(g_gpuIndex);

    SetWindowTextW(hLog, L"");
    appendLog(L"$ " + cmd + L"\r\n\r\n");
    resetLiveState();
    g_showFound = false;
    ShowWindow(hFoundLabel, SW_HIDE); ShowWindow(hFoundEdit, SW_HIDE); ShowWindow(hCopy, SW_HIDE);
    layout();
    g_modeInfo = false;
    g_cancel = false;
    g_startTick = g_lastRateTick = GetTickCount64();
    g_lastTried = 0; g_rateEMA = 0;
    if (!launch(cmd, true)) {
        appendLog(L"Failed to start the engine process.\r\n");
        return;
    }
    setRunning(true);
    SetTimer(g_hwnd, TIMER_STATS, 250, nullptr);
    SetWindowTextW(hStatCandidate, L"Starting...");
}

static void doInfo() {
    if (g_running) return;
    std::wstring pdf = getText(hPdfEdit);
    if (!fileExists(pdf)) {
        MessageBoxW(g_hwnd, L"Select a PDF file first.", APP_TITLE, MB_ICONWARNING);
        return;
    }
    std::wstring eng = enginePath();
    if (!fileExists(eng)) {
        MessageBoxW(g_hwnd, L"pdf_password_retriever.exe was not found.", APP_TITLE, MB_ICONERROR);
        return;
    }
    std::wstring cmd = quote(eng) + L" --info " + quote(pdf);
    SetWindowTextW(hLog, L"");
    appendLog(L"$ " + cmd + L"\r\n\r\n");
    resetLiveState();
    g_modeInfo = true;
    g_cancel = false;
    g_startTick = g_lastRateTick = GetTickCount64();
    if (!launch(cmd, false)) {
        appendLog(L"Failed to start the engine process.\r\n");
        return;
    }
    setRunning(true);
}

static void doCancel() {
    if (!g_running || !g_child) return;
    g_cancel = true;
    SetWindowTextW(hStatCandidate, L"Cancelling...");
    TerminateProcess(g_child, 1);  // reader hits EOF -> WM_APP_DONE cleans up
}

static void doFinish() {
    KillTimer(g_hwnd, TIMER_STATS);
    if (g_reader.joinable()) g_reader.join();
    DWORD code = 0;
    if (g_child) {
        GetExitCodeProcess(g_child, &code);
        CloseHandle(g_child);
        g_child = nullptr;
    }
    if (!g_modeInfo) refreshStats();
    setRunning(false);

    bool found; std::string pw, variant;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        found = g_found; pw = g_foundPw; variant = g_foundVariant;
    }
    if (found) {
        g_showFound = true;
        SetWindowTextW(hFoundEdit, widen(pw).c_str());
        std::wstring lbl = L"Password found";
        if (!variant.empty()) lbl += L"  \x2022  " + widen(variant);
        SetWindowTextW(hFoundLabel, lbl.c_str());
        ShowWindow(hFoundLabel, SW_SHOW); ShowWindow(hFoundEdit, SW_SHOW); ShowWindow(hCopy, SW_SHOW);
        layout();
        SetWindowTextW(hStatCandidate, (L"Password: " + widen(pw)).c_str());
    } else if (g_cancel) {
        SetWindowTextW(hStatCandidate, L"Cancelled.");
    } else if (g_modeInfo) {
        SetWindowTextW(hStatCandidate, L"PDF info shown above.");
    } else if (code == 2) {
        SetWindowTextW(hStatCandidate, L"Password not found in this run.");
    } else {
        SetWindowTextW(hStatCandidate, L"Finished.");
    }
}

static void doCopy() {
    std::wstring pw = getText(hFoundEdit);
    if (pw.empty() || !OpenClipboard(g_hwnd)) return;
    EmptyClipboard();
    size_t bytes = (pw.size() + 1) * sizeof(wchar_t);
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (h) {
        memcpy(GlobalLock(h), pw.c_str(), bytes);
        GlobalUnlock(h);
        SetClipboardData(CF_UNICODETEXT, h);
    }
    CloseClipboard();
    SetWindowTextW(hCopy, L"Copied");
    SetTimer(g_hwnd, 9, 1200, nullptr);
}

static void browseFor(HWND edit, const wchar_t* title, const wchar_t* filter) {
    wchar_t file[MAX_PATH] = L"";
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hwnd;
    ofn.lpstrFile = file;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrFilter = filter;
    ofn.lpstrTitle = title;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_EXPLORER;
    if (GetOpenFileNameW(&ofn)) SetWindowTextW(edit, file);
}

// ---- About dialog --------------------------------------------------------
static INT_PTR CALLBACK AboutProc(HWND dlg, UINT m, WPARAM w, LPARAM) {
    switch (m) {
        case WM_INITDIALOG: return TRUE;
        case WM_COMMAND:
            if (LOWORD(w) == IDOK || LOWORD(w) == IDCANCEL) {
                EndDialog(dlg, 0);
                return TRUE;
            }
            break;
    }
    return FALSE;
}

static void showAbout() {
    std::wstring msg =
        std::wstring(L"Unlock PDF  ") + APP_VERSION + L"\n"
        L"PDF password recovery for documents you own.\n\n"
        L"Native Win32 front-end for the pdf_password_retriever engine.\n"
        L"The engine runs as a separate process at full native speed.\n\n"
        L"\x00A9 Ashraf Ali Hussain Al-Saloul\n\n"
        L"Shortcuts:\n"
        L"  Enter / Ctrl+R   Unlock\n"
        L"  Esc              Cancel\n"
        L"  Ctrl+I           PDF Info\n"
        L"  Ctrl+Shift+C     Copy password\n"
        L"  Ctrl+L           Clear log\n"
        L"  F1               About";
    MessageBoxW(g_hwnd, msg.c_str(), L"About Unlock PDF", MB_ICONINFORMATION | MB_OK);
}

// ---- Painting ------------------------------------------------------------
static void onPaint() {
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(g_hwnd, &ps);
    RECT cr; GetClientRect(g_hwnd, &cr);
    HBRUSH bg = CreateSolidBrush(C_SURF);
    FillRect(dc, &cr, bg);
    DeleteObject(bg);

    int M = S(18);
    // Header: icon + title + version
    if (g_icon) DrawIconEx(dc, M, M, g_icon, S(34), S(34), 0, nullptr, DI_NORMAL);
    SetBkMode(dc, TRANSPARENT);
    SelectObject(dc, fTitle);
    SetTextColor(dc, C_PAPER);
    RECT tr{M + S(46), M, cr.right - M, M + S(38)};
    DrawTextW(dc, L"Unlock", -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    SIZE sz;
    GetTextExtentPoint32W(dc, L"Unlock ", 7, &sz);
    RECT tr2 = tr; tr2.left += sz.cx;
    SetTextColor(dc, C_AMBER);
    DrawTextW(dc, L"PDF", -1, &tr2, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    SelectObject(dc, fSmall);
    SetTextColor(dc, C_MUTED);
    RECT vr{cr.right - M - S(160), M + S(6), cr.right - M, M + S(30)};
    DrawTextW(dc, (std::wstring(L"v") + APP_VERSION).c_str(), -1, &vr,
              DT_RIGHT | DT_VCENTER | DT_SINGLELINE);

    // Separators
    HPEN pen = CreatePen(PS_SOLID, 1, C_LINE);
    HGDIOBJ op = SelectObject(dc, pen);
    MoveToEx(dc, M, g_headerBottom, nullptr); LineTo(dc, cr.right - M, g_headerBottom);
    MoveToEx(dc, M, g_actionsBottom, nullptr); LineTo(dc, cr.right - M, g_actionsBottom);
    SelectObject(dc, op);
    DeleteObject(pen);

    // Found card
    if (g_showFound && g_foundCard.right > g_foundCard.left) {
        HBRUSH cb = CreateSolidBrush(C_SURF2);
        HPEN cp = CreatePen(PS_SOLID, S(1), C_OK);
        HGDIOBJ ob = SelectObject(dc, cb), cop = SelectObject(dc, cp);
        RoundRect(dc, g_foundCard.left, g_foundCard.top, g_foundCard.right, g_foundCard.bottom, S(10), S(10));
        SelectObject(dc, ob); SelectObject(dc, cop);
        DeleteObject(cb); DeleteObject(cp);
    }
    EndPaint(g_hwnd, &ps);
}

// ---- Window procedure ----------------------------------------------------
static void createControls();

static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
        case WM_CREATE:
            g_hwnd = h;
            g_dpi = GetDpiForWindow(h);
            makeFonts();
            createControls();
            DragAcceptFiles(h, TRUE);
            return 0;

        case WM_PAINT:
            onPaint();
            return 0;

        case WM_SIZE:
            layout();
            return 0;

        case WM_GETMINMAXINFO: {
            MINMAXINFO* mmi = (MINMAXINFO*)l;
            mmi->ptMinTrackSize.x = S(720);
            mmi->ptMinTrackSize.y = S(672);
            return 0;
        }

        case WM_DPICHANGED: {
            g_dpi = HIWORD(w);
            RECT* r = (RECT*)l;
            SetWindowPos(h, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top,
                         SWP_NOZORDER | SWP_NOACTIVATE);
            freeFonts();
            makeFonts();
            for (HWND c : {hPdfEdit, hWordEdit, hThreads, hMinLen, hMaxLen,
                           hUpper, hLower, hDigits, hSpecial, hFoundEdit})
                SendMessageW(c, WM_SETFONT, (WPARAM)fBody, TRUE);
            for (HWND c : {hPdfLbl, hWordLbl, hThreadsLbl, hMinLbl, hMaxLbl, hDevLbl})
                SendMessageW(c, WM_SETFONT, (WPARAM)fBody, TRUE);
            SendMessageW(hOptLbl, WM_SETFONT, (WPARAM)fSemi, TRUE);
            SendMessageW(hFoundEdit, WM_SETFONT, (WPARAM)fFound, TRUE);
            SendMessageW(hLog, WM_SETFONT, (WPARAM)fMono, TRUE);
            for (HWND c : {hStatAttempts, hStatRate, hStatElapsed, hStatCandidate})
                SendMessageW(c, WM_SETFONT, (WPARAM)fBody, TRUE);
            SendMessageW(hFoundLabel, WM_SETFONT, (WPARAM)fSemi, TRUE);
            layout();
            return 0;
        }

        case WM_DROPFILES: {
            HDROP drop = (HDROP)w;
            UINT n = DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
            for (UINT i = 0; i < n; ++i) {
                wchar_t path[MAX_PATH];
                DragQueryFileW(drop, i, path, MAX_PATH);
                std::wstring p = path;
                std::wstring ext;
                size_t dot = p.find_last_of(L'.');
                if (dot != std::wstring::npos) ext = p.substr(dot);
                for (auto& ch : ext) ch = (wchar_t)towlower(ch);
                if (ext == L".pdf") SetWindowTextW(hPdfEdit, p.c_str());
                else SetWindowTextW(hWordEdit, p.c_str());
            }
            DragFinish(drop);
            return 0;
        }

        case WM_CTLCOLOREDIT: {
            HDC dc = (HDC)w;
            SetBkColor(dc, (HWND)l == hFoundEdit ? C_SURF2 : C_SURF2);
            SetTextColor(dc, (HWND)l == hFoundEdit ? C_OK : C_PAPER);
            static HBRUSH br = CreateSolidBrush(C_SURF2);
            return (LRESULT)br;
        }
        case WM_CTLCOLORSTATIC: {
            HDC dc = (HDC)w;
            HWND ctl = (HWND)l;
            static HBRUSH logbr = CreateSolidBrush(C_INK);
            static HBRUSH surfbr = CreateSolidBrush(C_SURF);
            static HBRUSH surf2br = CreateSolidBrush(C_SURF2);
            if (ctl == hFoundEdit) {  // read-only edit -> arrives here
                SetBkColor(dc, C_SURF2);
                SetTextColor(dc, C_OK);
                return (LRESULT)surf2br;
            }
            SetBkColor(dc, ctl == hLog ? C_INK : C_SURF);
            COLORREF tc = C_PAPER;
            if (ctl == hPdfLbl || ctl == hWordLbl || ctl == hThreadsLbl ||
                ctl == hMinLbl || ctl == hMaxLbl || ctl == hDevLbl) tc = C_MUTED;
            else if (ctl == hOptLbl) tc = C_AMBER;
            else if (ctl == hFoundLabel) tc = C_OK;
            else if (ctl == hStatCandidate) tc = C_AMBER;
            SetTextColor(dc, tc);
            return (LRESULT)(ctl == hLog ? logbr : surfbr);
        }
        case WM_CTLCOLORBTN: {  // classic checkboxes
            HDC dc = (HDC)w;
            SetBkColor(dc, C_SURF);
            SetTextColor(dc, C_PAPER);
            static HBRUSH br = CreateSolidBrush(C_SURF);
            return (LRESULT)br;
        }

        case WM_DRAWITEM:
            drawButton((LPDRAWITEMSTRUCT)l);
            return TRUE;

        case WM_TIMER:
            if (w == TIMER_STATS) { if (g_running && !g_modeInfo) refreshStats(); }
            else if (w == 9) { KillTimer(h, 9); SetWindowTextW(hCopy, L"Copy"); }
            return 0;

        case WM_APP_LINE: {
            std::wstring* s = (std::wstring*)l;
            appendLog(*s);
            delete s;
            return 0;
        }
        case WM_APP_DONE:
            doFinish();
            return 0;

        case WM_COMMAND:
            switch (LOWORD(w)) {
                case IDC_RUN:    doRun(); return 0;
                case IDC_CANCEL: doCancel(); return 0;
                case IDC_INFO:   doInfo(); return 0;
                case IDC_DEV_CPU:  selectMode(0); return 0;
                case IDC_DEV_GPU:  selectMode(1); return 0;
                case IDC_DEV_BOTH: selectMode(2); return 0;
                case IDC_GPUPICK:  pickGpu(); return 0;
                case IDC_CLEAR:  SetWindowTextW(hLog, L""); return 0;
                case IDC_COPY:   doCopy(); return 0;
                case IDC_PDF_BROWSE:
                    browseFor(hPdfEdit, L"Select a locked PDF",
                              L"PDF files\0*.pdf\0All files\0*.*\0"); return 0;
                case IDC_WORD_BROWSE:
                    browseFor(hWordEdit, L"Select a wordlist",
                              L"Text files\0*.txt\0All files\0*.*\0"); return 0;
                case IDM_ABOUT:  showAbout(); return 0;
                case IDM_EXIT:   PostMessageW(h, WM_CLOSE, 0, 0); return 0;
            }
            return 0;

        case WM_CLOSE:
            if (g_running && g_child) { g_cancel = true; TerminateProcess(g_child, 1); }
            if (g_reader.joinable()) g_reader.join();
            DestroyWindow(h);
            return 0;

        case WM_DESTROY:
            freeFonts();
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

// ---- Control creation ----------------------------------------------------
static void createControls() {
    hPdfLbl  = makeLabel(g_hwnd, L"Locked PDF", fBody);
    hPdfEdit = makeEdit(g_hwnd, IDC_PDF_EDIT, L"");
    hPdfBrowse = makeButton(g_hwnd, L"Browse", IDC_PDF_BROWSE, BK_SECONDARY);
    hWordLbl = makeLabel(g_hwnd, L"Wordlist (optional)", fBody);
    hWordEdit = makeEdit(g_hwnd, IDC_WORD_EDIT, L"");
    hWordBrowse = makeButton(g_hwnd, L"Browse", IDC_WORD_BROWSE, BK_SECONDARY);

    hOptLbl = makeLabel(g_hwnd, L"BRUTE FORCE  (used when no wordlist is set)", fSemi);
    hThreadsLbl = makeLabel(g_hwnd, L"Threads", fBody);
    wchar_t tn[16]; swprintf(tn, 16, L"%u", std::thread::hardware_concurrency());
    hThreads = makeEdit(g_hwnd, IDC_THREADS, tn);
    hMinLbl = makeLabel(g_hwnd, L"Min len", fBody);
    hMinLen = makeEdit(g_hwnd, IDC_MINLEN, L"6");
    hMaxLbl = makeLabel(g_hwnd, L"Max len", fBody);
    hMaxLen = makeEdit(g_hwnd, IDC_MAXLEN, L"32");
    hUpper   = makeCheck(g_hwnd, L"A-Z", IDC_UPPER, true);
    hLower   = makeCheck(g_hwnd, L"a-z", IDC_LOWER, true);
    hDigits  = makeCheck(g_hwnd, L"0-9", IDC_DIGITS, true);
    hSpecial = makeCheck(g_hwnd, L"Symbols", IDC_SPECIAL, true);

    hDevLbl  = makeLabel(g_hwnd, L"Device", fBody);
    hDevCpu  = makeButton(g_hwnd, L"CPU", IDC_DEV_CPU, BK_SEG);
    hDevGpu  = makeButton(g_hwnd, L"GPU", IDC_DEV_GPU, BK_SEG);
    hDevBoth = makeButton(g_hwnd, L"Both", IDC_DEV_BOTH, BK_SEG);
    hGpuPick = makeButton(g_hwnd, L"", IDC_GPUPICK, BK_SECONDARY);

    hRun    = makeButton(g_hwnd, L"Unlock", IDC_RUN, BK_PRIMARY);
    hCancel = makeButton(g_hwnd, L"Cancel", IDC_CANCEL, BK_DANGER);
    hInfo   = makeButton(g_hwnd, L"PDF Info", IDC_INFO, BK_SECONDARY);
    hClear  = makeButton(g_hwnd, L"Clear log", IDC_CLEAR, BK_SECONDARY);
    EnableWindow(hCancel, FALSE);

    populateGpus();
    EnableWindow(hDevGpu, !g_gpus.empty());
    EnableWindow(hDevBoth, !g_gpus.empty());
    selectMode(0);

    hProgress = CreateWindowExW(0, PROGRESS_CLASSW, nullptr,
        WS_CHILD | WS_VISIBLE | PBS_MARQUEE | PBS_SMOOTH,
        0, 0, 10, 10, g_hwnd, (HMENU)IDC_PROGRESS, g_inst, nullptr);

    hStatAttempts  = makeLabel(g_hwnd, L"Attempts:  0", fBody);
    hStatRate      = makeLabel(g_hwnd, L"Rate:  0 /s", fBody);
    hStatElapsed   = makeLabel(g_hwnd, L"Elapsed:  00:00", fBody);
    hStatCandidate = makeLabel(g_hwnd, L"Idle. Drag a locked PDF onto the window, then press Unlock.",
                               fBody, SS_ENDELLIPSIS);

    hFoundLabel = makeLabel(g_hwnd, L"Password found", fSemi);
    hFoundEdit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | ES_READONLY | ES_AUTOHSCROLL,
        0, 0, 10, 10, g_hwnd, (HMENU)0, g_inst, nullptr);
    SendMessageW(hFoundEdit, WM_SETFONT, (WPARAM)fFound, TRUE);
    hCopy = makeButton(g_hwnd, L"Copy", IDC_COPY, BK_PRIMARY);
    ShowWindow(hFoundLabel, SW_HIDE); ShowWindow(hFoundEdit, SW_HIDE); ShowWindow(hCopy, SW_HIDE);

    hLog = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
        0, 0, 10, 10, g_hwnd, (HMENU)IDC_LOG, g_inst, nullptr);
    SendMessageW(hLog, WM_SETFONT, (WPARAM)fMono, TRUE);
}

// ---- Entry point ---------------------------------------------------------
int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int show) {
    g_inst = inst;
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);

    g_icon = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(IDI_APPICON), IMAGE_ICON, 0, 0, LR_DEFAULTSIZE);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = inst;
    wc.hIcon = g_icon;
    wc.hIconSm = g_icon;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = CreateSolidBrush(C_SURF);
    wc.lpszClassName = L"UnlockPdfWindow";
    RegisterClassExW(&wc);

    int w = MulDiv(820, 96, 96), h = MulDiv(808, 96, 96);
    HWND win = CreateWindowExW(0, wc.lpszClassName, APP_TITLE,
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, w, h,
        nullptr, nullptr, inst, nullptr);
    if (!win) return 1;

    // Resize to DPI now that the window (and its DPI) exist.
    int dw = MulDiv(820, g_dpi, 96), dh = MulDiv(808, g_dpi, 96);
    SetWindowPos(win, nullptr, 0, 0, dw, dh, SWP_NOMOVE | SWP_NOZORDER);

    ShowWindow(win, show);
    UpdateWindow(win);

    HACCEL accel = LoadAcceleratorsW(inst, MAKEINTRESOURCEW(IDR_ACCEL));
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!TranslateAcceleratorW(win, accel, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    return (int)msg.wParam;
}

