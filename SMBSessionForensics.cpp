// SMBSessionForensics.cpp - Analyse sessions SMB et détection lateral movement
// Parse sessions SMB, fichiers ouverts, named pipes, détection PsExec
// Partie de WinToolsSuite - forensics.malware-analysis.windows-internals
// Unicode, Win32 GUI, Threading, UI Français, RAII, CSV UTF-8, Logging

#define UNICODE
#define _UNICODE
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <commctrl.h>
#include <lm.h>
#include <vector>
#include <string>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <set>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "netapi32.lib")
#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publickeytoken='6595b64144ccf1df' language='*'\"")

// === RAII Wrappers ===
class NetApiBuffer {
    LPBYTE buf = nullptr;
public:
    explicit NetApiBuffer(LPBYTE buffer) : buf(buffer) {}
    ~NetApiBuffer() { if (buf) NetApiBufferFree(buf); }
    LPBYTE Get() const { return buf; }
};

class FileHandle {
    HANDLE h = INVALID_HANDLE_VALUE;
public:
    explicit FileHandle(HANDLE handle) : h(handle) {}
    ~FileHandle() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    HANDLE Get() const { return h; }
    bool IsValid() const { return h != INVALID_HANDLE_VALUE; }
};

// === Structures ===
struct SMBSessionInfo {
    std::wstring clientIP;
    std::wstring username;
    std::wstring share;
    std::wstring openFile;
    std::wstring namedPipe;
    DWORD duration;
    bool suspect;
    std::wstring reason;
};

// === Globals ===
HWND g_hMainWnd = nullptr;
HWND g_hListView = nullptr;
HWND g_hStatusBar = nullptr;
HWND g_hBtnScan = nullptr;
HWND g_hBtnRefresh = nullptr;
HWND g_hBtnDisconnect = nullptr;
HWND g_hBtnExport = nullptr;
HINSTANCE g_hInst = nullptr;
std::vector<SMBSessionInfo> g_Sessions;
HANDLE g_hScanThread = nullptr;
std::wstring g_LogFile = L"SMBSessionForensics_log.txt";

// === Logging ===
void Log(const std::wstring& msg) {
    SYSTEMTIME st;
    GetLocalTime(&st);

    std::wofstream log(g_LogFile, std::ios::app);
    if (log.is_open()) {
        log << L"[" << st.wYear << L"-"
            << std::setw(2) << std::setfill(L'0') << st.wMonth << L"-"
            << std::setw(2) << std::setfill(L'0') << st.wDay << L" "
            << std::setw(2) << std::setfill(L'0') << st.wHour << L":"
            << std::setw(2) << std::setfill(L'0') << st.wMinute << L":"
            << std::setw(2) << std::setfill(L'0') << st.wSecond << L"] "
            << msg << L"\n";
    }
}

void StatusBar(const std::wstring& msg) {
    if (g_hStatusBar) {
        SendMessageW(g_hStatusBar, SB_SETTEXTW, 0, (LPARAM)msg.c_str());
    }
    Log(msg);
}

// === Helper Functions ===
std::wstring GetDurationString(DWORD seconds) {
    DWORD hours = seconds / 3600;
    DWORD mins = (seconds % 3600) / 60;
    DWORD secs = seconds % 60;

    std::wstringstream ss;
    if (hours > 0) ss << hours << L"h ";
    if (mins > 0) ss << mins << L"m ";
    ss << secs << L"s";
    return ss.str();
}

bool IsAdminShare(const std::wstring& share) {
    return share == L"C$" || share == L"ADMIN$" || share == L"IPC$" ||
           (share.length() == 2 && share[1] == L'$');
}

bool IsSuspectFile(const std::wstring& filename) {
    std::wstring lower = filename;
    for (auto& c : lower) c = towlower(c);

    return lower.find(L".exe") != std::wstring::npos ||
           lower.find(L".dll") != std::wstring::npos ||
           lower.find(L".ps1") != std::wstring::npos ||
           lower.find(L".bat") != std::wstring::npos ||
           lower.find(L".cmd") != std::wstring::npos ||
           lower.find(L".vbs") != std::wstring::npos;
}

bool IsSuspectPipe(const std::wstring& pipe) {
    std::wstring lower = pipe;
    for (auto& c : lower) c = towlower(c);

    // PsExec pipes
    if (lower.find(L"psexec") != std::wstring::npos) return true;
    if (lower.find(L"paexec") != std::wstring::npos) return true;

    // Other lateral movement tools
    if (lower.find(L"remcom") != std::wstring::npos) return true;
    if (lower.find(L"csexec") != std::wstring::npos) return true;
    if (lower.find(L"winexe") != std::wstring::npos) return true;

    // Cobalt Strike / Metasploit
    if (lower.find(L"msagent") != std::wstring::npos) return true;
    if (lower.find(L"msse-") != std::wstring::npos) return true;
    if (lower.find(L"status_") != std::wstring::npos) return true;

    return false;
}

std::wstring ExtractShareName(const std::wstring& path) {
    if (path.empty()) return L"";

    // Format: \\computername\sharename\path
    size_t pos = path.find(L'\\', 2);
    if (pos == std::wstring::npos) return L"";

    size_t pos2 = path.find(L'\\', pos + 1);
    if (pos2 == std::wstring::npos) return path.substr(pos + 1);

    return path.substr(pos + 1, pos2 - pos - 1);
}

// === SMB Enumeration ===
void EnumerateSMBSessions() {
    g_Sessions.clear();

    // 1. Énumérer sessions SMB actives
    PSESSION_INFO_10 sessions = nullptr;
    DWORD entriesRead = 0, totalEntries = 0;

    NET_API_STATUS status = NetSessionEnum(
        nullptr,  // Local server
        nullptr,  // All clients
        nullptr,  // All users
        10,       // Level 10 (detailed)
        (LPBYTE*)&sessions,
        MAX_PREFERRED_LENGTH,
        &entriesRead,
        &totalEntries,
        nullptr
    );

    if (status == NERR_Success && sessions) {
        NetApiBuffer sessionBuf((LPBYTE)sessions);

        for (DWORD i = 0; i < entriesRead; i++) {
            SMBSessionInfo info;
            info.clientIP = sessions[i].sesi10_cname ? sessions[i].sesi10_cname : L"";
            info.username = sessions[i].sesi10_username ? sessions[i].sesi10_username : L"";
            info.duration = sessions[i].sesi10_time;
            info.suspect = false;

            // Admin shares = suspect
            if (IsAdminShare(L"IPC$")) {
                info.suspect = true;
                info.reason = L"Session sur admin share";
            }

            g_Sessions.push_back(info);
        }
    }

    // 2. Énumérer fichiers ouverts via SMB
    PFILE_INFO_3 files = nullptr;
    entriesRead = 0;
    totalEntries = 0;

    status = NetFileEnum(
        nullptr,  // Local server
        nullptr,  // All paths
        nullptr,  // All users
        3,        // Level 3 (detailed)
        (LPBYTE*)&files,
        MAX_PREFERRED_LENGTH,
        &entriesRead,
        &totalEntries,
        nullptr
    );

    if (status == NERR_Success && files) {
        NetApiBuffer fileBuf((LPBYTE)files);

        for (DWORD i = 0; i < entriesRead; i++) {
            std::wstring path = files[i].fi3_pathname ? files[i].fi3_pathname : L"";
            std::wstring username = files[i].fi3_username ? files[i].fi3_username : L"";

            if (!path.empty()) {
                SMBSessionInfo info;
                info.clientIP = L"(via fichier)";
                info.username = username;
                info.share = ExtractShareName(path);
                info.openFile = path;
                info.duration = 0;
                info.suspect = false;

                // Fichiers suspects
                if (IsSuspectFile(path)) {
                    info.suspect = true;
                    info.reason = L"Fichier exécutable ouvert via SMB";
                }

                // Admin shares
                if (IsAdminShare(info.share)) {
                    info.suspect = true;
                    if (!info.reason.empty()) info.reason += L" | ";
                    info.reason += L"Admin share (" + info.share + L")";
                }

                g_Sessions.push_back(info);
            }
        }
    }

    // 3. Énumérer named pipes (requiert accès au système de fichiers)
    WIN32_FIND_DATAW ffd;
    HANDLE hFind = FindFirstFileW(L"\\\\.\\pipe\\*", &ffd);

    if (hFind != INVALID_HANDLE_VALUE) {
        FileHandle findHandle(hFind);

        do {
            std::wstring pipeName = ffd.cFileName;

            // Tenter d'ouvrir le pipe pour vérifier accessibilité réseau
            std::wstring pipePath = L"\\\\.\\pipe\\" + pipeName;
            HANDLE hPipe = CreateFileW(
                pipePath.c_str(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                nullptr,
                OPEN_EXISTING,
                0,
                nullptr
            );

            if (hPipe != INVALID_HANDLE_VALUE) {
                CloseHandle(hPipe);

                SMBSessionInfo info;
                info.clientIP = L"(local/remote)";
                info.username = L"(inconnu)";
                info.namedPipe = pipeName;
                info.duration = 0;
                info.suspect = false;

                // Pipes suspects (lateral movement)
                if (IsSuspectPipe(pipeName)) {
                    info.suspect = true;
                    info.reason = L"Named pipe lateral movement détecté";
                }

                g_Sessions.push_back(info);
            }
        } while (FindNextFileW(hFind, &ffd) != 0);
    }
}

// === ListView Functions ===
void InitListView() {
    LVCOLUMNW lvc = {0};
    lvc.mask = LVCF_TEXT | LVCF_WIDTH;

    lvc.cx = 140; lvc.pszText = (LPWSTR)L"Client IP"; ListView_InsertColumn(g_hListView, 0, &lvc);
    lvc.cx = 120; lvc.pszText = (LPWSTR)L"Utilisateur"; ListView_InsertColumn(g_hListView, 1, &lvc);
    lvc.cx = 100; lvc.pszText = (LPWSTR)L"Share"; ListView_InsertColumn(g_hListView, 2, &lvc);
    lvc.cx = 280; lvc.pszText = (LPWSTR)L"Fichier Ouvert"; ListView_InsertColumn(g_hListView, 3, &lvc);
    lvc.cx = 180; lvc.pszText = (LPWSTR)L"Named Pipe"; ListView_InsertColumn(g_hListView, 4, &lvc);
    lvc.cx = 100; lvc.pszText = (LPWSTR)L"Durée"; ListView_InsertColumn(g_hListView, 5, &lvc);
    lvc.cx = 80; lvc.pszText = (LPWSTR)L"Suspect"; ListView_InsertColumn(g_hListView, 6, &lvc);
    lvc.cx = 240; lvc.pszText = (LPWSTR)L"Raison"; ListView_InsertColumn(g_hListView, 7, &lvc);

    ListView_SetExtendedListViewStyle(g_hListView, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
}

void PopulateListView() {
    ListView_DeleteAllItems(g_hListView);

    LVITEMW lvi = {0};
    lvi.mask = LVIF_TEXT;

    for (size_t i = 0; i < g_Sessions.size(); i++) {
        const auto& s = g_Sessions[i];

        lvi.iItem = (int)i;
        lvi.iSubItem = 0; lvi.pszText = (LPWSTR)s.clientIP.c_str(); ListView_InsertItem(g_hListView, &lvi);
        lvi.iSubItem = 1; lvi.pszText = (LPWSTR)s.username.c_str(); ListView_SetItem(g_hListView, &lvi);
        lvi.iSubItem = 2; lvi.pszText = (LPWSTR)s.share.c_str(); ListView_SetItem(g_hListView, &lvi);
        lvi.iSubItem = 3; lvi.pszText = (LPWSTR)s.openFile.c_str(); ListView_SetItem(g_hListView, &lvi);
        lvi.iSubItem = 4; lvi.pszText = (LPWSTR)s.namedPipe.c_str(); ListView_SetItem(g_hListView, &lvi);

        std::wstring durStr = GetDurationString(s.duration);
        lvi.iSubItem = 5; lvi.pszText = (LPWSTR)durStr.c_str(); ListView_SetItem(g_hListView, &lvi);

        lvi.iSubItem = 6; lvi.pszText = (LPWSTR)(s.suspect ? L"OUI" : L""); ListView_SetItem(g_hListView, &lvi);
        lvi.iSubItem = 7; lvi.pszText = (LPWSTR)s.reason.c_str(); ListView_SetItem(g_hListView, &lvi);
    }
}

// === CSV Export ===
void ExportToCSV(const std::wstring& filename) {
    FileHandle hFile(CreateFileW(filename.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!hFile.IsValid()) {
        StatusBar(L"Erreur: Impossible de créer le fichier CSV");
        return;
    }

    // BOM UTF-8
    const unsigned char bom[] = {0xEF, 0xBB, 0xBF};
    DWORD written;
    WriteFile(hFile.Get(), bom, 3, &written, nullptr);

    std::wstringstream ss;
    ss << L"ClientIP,Utilisateur,Share,FichierOuvert,NamedPipe,Durée,Suspect,Raison\n";

    for (const auto& s : g_Sessions) {
        ss << L"\"" << s.clientIP << L"\",";
        ss << L"\"" << s.username << L"\",";
        ss << L"\"" << s.share << L"\",";
        ss << L"\"" << s.openFile << L"\",";
        ss << L"\"" << s.namedPipe << L"\",";
        ss << L"\"" << GetDurationString(s.duration) << L"\",";
        ss << (s.suspect ? L"OUI" : L"NON") << L",";
        ss << L"\"" << s.reason << L"\"\n";
    }

    std::wstring data = ss.str();
    int len = WideCharToMultiByte(CP_UTF8, 0, data.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (len > 0) {
        std::vector<char> utf8(len);
        WideCharToMultiByte(CP_UTF8, 0, data.c_str(), -1, utf8.data(), len, nullptr, nullptr);
        WriteFile(hFile.Get(), utf8.data(), len - 1, &written, nullptr);
    }

    StatusBar(L"Sessions SMB exportées: " + filename);
}

// === Thread Scan ===
DWORD WINAPI ScanThread(LPVOID param) {
    StatusBar(L"Scan sessions SMB en cours...");
    EnableWindow(g_hBtnScan, FALSE);
    EnableWindow(g_hBtnRefresh, FALSE);

    EnumerateSMBSessions();
    PopulateListView();

    int suspects = 0;
    for (const auto& s : g_Sessions) {
        if (s.suspect) suspects++;
    }

    std::wstringstream ss;
    ss << g_Sessions.size() << L" sessions/fichiers/pipes analysés, " << suspects << L" suspects";
    StatusBar(ss.str());

    EnableWindow(g_hBtnScan, TRUE);
    EnableWindow(g_hBtnRefresh, TRUE);
    return 0;
}

// === Window Procedure ===
LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            // ListView
            g_hListView = CreateWindowExW(0, WC_LISTVIEWW, nullptr,
                WS_CHILD | WS_VISIBLE | WS_BORDER | LVS_REPORT | LVS_SINGLESEL,
                10, 10, 1180, 500, hwnd, (HMENU)1, g_hInst, nullptr);
            InitListView();

            // Buttons
            g_hBtnScan = CreateWindowW(L"BUTTON", L"Scanner Sessions",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                10, 520, 140, 30, hwnd, (HMENU)2, g_hInst, nullptr);

            g_hBtnRefresh = CreateWindowW(L"BUTTON", L"Rafraîchir",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                160, 520, 140, 30, hwnd, (HMENU)3, g_hInst, nullptr);

            g_hBtnDisconnect = CreateWindowW(L"BUTTON", L"Déconnecter Session",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                310, 520, 160, 30, hwnd, (HMENU)4, g_hInst, nullptr);

            g_hBtnExport = CreateWindowW(L"BUTTON", L"Exporter CSV",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                480, 520, 120, 30, hwnd, (HMENU)5, g_hInst, nullptr);

            // StatusBar
            g_hStatusBar = CreateWindowExW(0, STATUSCLASSNAMEW, nullptr,
                WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP,
                0, 0, 0, 0, hwnd, nullptr, g_hInst, nullptr);

            StatusBar(L"SMBSessionForensics v1.0 - Prêt (droits admin requis)");
            break;
        }

        case WM_COMMAND: {
            int id = LOWORD(wParam);

            if (id == 2 || id == 3) { // Scanner / Rafraîchir
                if (g_hScanThread) CloseHandle(g_hScanThread);
                g_hScanThread = CreateThread(nullptr, 0, ScanThread, nullptr, 0, nullptr);
            }
            else if (id == 4) { // Déconnecter session
                int sel = ListView_GetNextItem(g_hListView, -1, LVNI_SELECTED);
                if (sel == -1) {
                    StatusBar(L"Sélectionnez une session à déconnecter");
                    break;
                }

                MessageBoxW(hwnd,
                    L"Fonctionnalité 'Déconnecter Session' requiert NetSessionDel.\n"
                    L"ATTENTION: Peut interrompre travail utilisateurs légitimes!\n"
                    L"Implémentation future avec confirmation stricte.",
                    L"Avertissement", MB_ICONWARNING);
            }
            else if (id == 5) { // Exporter CSV
                if (g_Sessions.empty()) {
                    StatusBar(L"Aucune session à exporter");
                    break;
                }

                wchar_t path[MAX_PATH];
                GetModuleFileNameW(nullptr, path, MAX_PATH);
                wcsrchr(path, L'\\')[1] = 0;
                wcscat_s(path, L"smb_sessions.csv");

                ExportToCSV(path);
            }
            break;
        }

        case WM_SIZE: {
            int width = LOWORD(lParam);
            int height = HIWORD(lParam);

            MoveWindow(g_hListView, 10, 10, width - 20, height - 100, TRUE);
            MoveWindow(g_hBtnScan, 10, height - 80, 140, 30, TRUE);
            MoveWindow(g_hBtnRefresh, 160, height - 80, 140, 30, TRUE);
            MoveWindow(g_hBtnDisconnect, 310, height - 80, 160, 30, TRUE);
            MoveWindow(g_hBtnExport, 480, height - 80, 120, 30, TRUE);
            SendMessage(g_hStatusBar, WM_SIZE, 0, 0);
            break;
        }

        case WM_DESTROY:
            if (g_hScanThread) {
                WaitForSingleObject(g_hScanThread, 2000);
                CloseHandle(g_hScanThread);
            }
            PostQuitMessage(0);
            break;

        default:
            return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
    return 0;
}

// === Entry Point ===
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int nCmdShow) {
    g_hInst = hInstance;

    INITCOMMONCONTROLSEX icex = {0};
    icex.dwSize = sizeof(INITCOMMONCONTROLSEX);
    icex.dwICC = ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES;
    InitCommonControlsEx(&icex);

    WNDCLASSEXW wc = {0};
    wc.cbSize = sizeof(WNDCLASSEXW);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"SMBSessionForensicsClass";
    wc.hIcon = LoadIcon(nullptr, IDI_SHIELD);
    wc.hIconSm = LoadIcon(nullptr, IDI_SHIELD);

    RegisterClassExW(&wc);

    g_hMainWnd = CreateWindowExW(0, L"SMBSessionForensicsClass",
        L"SMBSessionForensics v1.0 - Analyse Sessions SMB & Lateral Movement | WinToolsSuite",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1220, 640,
        nullptr, nullptr, hInstance, nullptr);

    ShowWindow(g_hMainWnd, nCmdShow);
    UpdateWindow(g_hMainWnd);

    MSG msg;
    while (GetMessage(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    return (int)msg.wParam;
}
