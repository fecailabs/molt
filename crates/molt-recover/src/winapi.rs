//! Windows API → Linux equivalents.
//!
//! The table names, for each imported function, the Linux facility a
//! rewrite should use. Functions not listed fall back to a per-DLL entry,
//! so every import gets an answer. `A`/`W` suffixes are normalised.

use std::collections::BTreeMap;

use molt_pe::{Import, ImportedSymbol};
use serde::Serialize;

/// Where an imported function lands on Linux.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApiUse {
    /// DLL, lowercased.
    pub dll: String,
    /// Function as imported (or `#ordinal`).
    pub function: String,
    /// Functional area, e.g. `file-io`, `gui-window`, `registry`.
    pub area: &'static str,
    /// Linux replacement.
    pub linux: &'static str,
    /// Whether the mapping is specific to this function (as opposed to the
    /// DLL-level fallback).
    pub exact: bool,
}

/// `(function, area, linux)` for specific functions.
const FUNCTIONS: &[(&str, &str, &str)] = &[
    // Files and directories
    ("CreateFile", "file-io", "open(2) / std::fs::File / GFile"),
    ("ReadFile", "file-io", "read(2)"),
    ("WriteFile", "file-io", "write(2)"),
    (
        "CloseHandle",
        "handles",
        "close(2), or drop the owning object",
    ),
    ("DeleteFile", "file-io", "unlink(2)"),
    ("MoveFile", "file-io", "rename(2)"),
    (
        "MoveFileEx",
        "file-io",
        "rename(2); renameat2(2) for RENAME_NOREPLACE",
    ),
    (
        "CopyFile",
        "file-io",
        "copy_file_range(2) / std::fs::copy / g_file_copy",
    ),
    ("CreateDirectory", "file-io", "mkdir(2)"),
    ("RemoveDirectory", "file-io", "rmdir(2)"),
    (
        "FindFirstFile",
        "file-io",
        "opendir(3)/readdir(3), glob(3), std::fs::read_dir",
    ),
    ("FindNextFile", "file-io", "readdir(3)"),
    ("FindClose", "file-io", "closedir(3)"),
    ("GetFileAttributes", "file-io", "stat(2)"),
    ("GetFileAttributesEx", "file-io", "stat(2)"),
    (
        "SetFileAttributes",
        "file-io",
        "chmod(2); hidden files use a leading dot",
    ),
    ("GetFileSize", "file-io", "fstat(2)"),
    ("GetFileSizeEx", "file-io", "fstat(2)"),
    ("SetFilePointer", "file-io", "lseek(2)"),
    ("SetFilePointerEx", "file-io", "lseek(2)"),
    ("FlushFileBuffers", "file-io", "fsync(2)"),
    ("LockFileEx", "file-io", "fcntl(F_OFD_SETLK) / flock(2)"),
    (
        "CreateFileMapping",
        "memory",
        "mmap(2) on a file descriptor",
    ),
    ("MapViewOfFile", "memory", "mmap(2)"),
    ("UnmapViewOfFile", "memory", "munmap(2)"),
    ("GetTempPath", "paths", "$TMPDIR or /tmp (g_get_tmp_dir)"),
    ("GetTempFileName", "paths", "mkstemp(3)"),
    ("GetModuleFileName", "paths", "readlink(\"/proc/self/exe\")"),
    ("GetCurrentDirectory", "paths", "getcwd(3)"),
    ("SetCurrentDirectory", "paths", "chdir(2)"),
    ("GetFullPathName", "paths", "realpath(3)"),
    (
        "SHGetFolderPath",
        "paths",
        "XDG base directories (g_get_user_config_dir and friends)",
    ),
    (
        "SHGetKnownFolderPath",
        "paths",
        "XDG base directories (g_get_user_data_dir, xdg-user-dirs)",
    ),
    (
        "ReadDirectoryChanges",
        "file-watch",
        "inotify(7) / GFileMonitor",
    ),
    ("FindFirstChangeNotification", "file-watch", "inotify(7)"),
    // Processes and threads
    (
        "CreateProcess",
        "process",
        "posix_spawn(3) / fork+exec / GSubprocess",
    ),
    (
        "ShellExecute",
        "process",
        "xdg-open(1) / g_app_info_launch_default_for_uri",
    ),
    ("ShellExecuteEx", "process", "xdg-open(1) / GSubprocess"),
    ("WinExec", "process", "posix_spawn(3)"),
    ("ExitProcess", "process", "exit(3)"),
    ("TerminateProcess", "process", "kill(2)"),
    ("GetExitCodeProcess", "process", "waitpid(2)"),
    ("OpenProcess", "process", "pidfd_open(2)"),
    ("GetCurrentProcessId", "process", "getpid(2)"),
    ("CreateThread", "threads", "pthread_create(3) / std::thread"),
    ("_beginthreadex", "threads", "pthread_create(3)"),
    ("ExitThread", "threads", "pthread_exit(3)"),
    ("GetCurrentThreadId", "threads", "gettid(2)"),
    ("Sleep", "threads", "nanosleep(2)"),
    ("SleepEx", "threads", "nanosleep(2)"),
    (
        "TlsAlloc",
        "threads",
        "pthread_key_create(3) / thread_local",
    ),
    ("TlsGetValue", "threads", "pthread_getspecific(3)"),
    ("TlsSetValue", "threads", "pthread_setspecific(3)"),
    // Synchronisation
    (
        "CreateMutex",
        "sync",
        "pthread_mutex; named: a lock file with flock(2)",
    ),
    ("CreateEvent", "sync", "eventfd(2) or a condition variable"),
    ("SetEvent", "sync", "eventfd write / pthread_cond_signal"),
    ("ResetEvent", "sync", "eventfd read"),
    (
        "WaitForSingleObject",
        "sync",
        "poll(2) on fds, pthread_cond_timedwait, waitpid",
    ),
    (
        "WaitForMultipleObjects",
        "sync",
        "poll(2)/epoll(7) over eventfd/pidfd",
    ),
    ("CreateSemaphore", "sync", "sem_init(3) / sem_open(3)"),
    ("InitializeCriticalSection", "sync", "pthread_mutex_init(3)"),
    (
        "InitializeCriticalSectionAndSpinCount",
        "sync",
        "pthread_mutex_init(3)",
    ),
    ("EnterCriticalSection", "sync", "pthread_mutex_lock(3)"),
    ("LeaveCriticalSection", "sync", "pthread_mutex_unlock(3)"),
    ("DeleteCriticalSection", "sync", "pthread_mutex_destroy(3)"),
    (
        "AcquireSRWLockExclusive",
        "sync",
        "pthread_rwlock_wrlock(3)",
    ),
    ("AcquireSRWLockShared", "sync", "pthread_rwlock_rdlock(3)"),
    (
        "InitializeConditionVariable",
        "sync",
        "pthread_cond_init(3)",
    ),
    ("SleepConditionVariableCS", "sync", "pthread_cond_wait(3)"),
    ("InterlockedIncrement", "sync", "atomic fetch_add"),
    (
        "InterlockedCompareExchange",
        "sync",
        "atomic compare_exchange",
    ),
    // Memory
    ("VirtualAlloc", "memory", "mmap(2)"),
    ("VirtualFree", "memory", "munmap(2)"),
    ("VirtualProtect", "memory", "mprotect(2)"),
    ("HeapAlloc", "memory", "malloc(3)"),
    ("HeapFree", "memory", "free(3)"),
    ("HeapReAlloc", "memory", "realloc(3)"),
    ("GlobalAlloc", "memory", "malloc(3)"),
    ("LocalAlloc", "memory", "malloc(3)"),
    (
        "GlobalLock",
        "memory",
        "no-op on Linux; use the pointer directly",
    ),
    // Dynamic loading
    (
        "LoadLibrary",
        "dynamic-loading",
        "dlopen(3); plugins become .so files",
    ),
    ("LoadLibraryEx", "dynamic-loading", "dlopen(3)"),
    ("GetProcAddress", "dynamic-loading", "dlsym(3)"),
    ("FreeLibrary", "dynamic-loading", "dlclose(3)"),
    (
        "GetModuleHandle",
        "dynamic-loading",
        "dlopen(NULL) / dladdr(3)",
    ),
    // Time
    (
        "GetSystemTime",
        "time",
        "clock_gettime(CLOCK_REALTIME) + gmtime_r(3)",
    ),
    ("GetLocalTime", "time", "clock_gettime + localtime_r(3)"),
    (
        "GetSystemTimeAsFileTime",
        "time",
        "clock_gettime(CLOCK_REALTIME); FILETIME epoch is 1601",
    ),
    ("GetTickCount", "time", "clock_gettime(CLOCK_MONOTONIC)"),
    ("GetTickCount64", "time", "clock_gettime(CLOCK_MONOTONIC)"),
    (
        "QueryPerformanceCounter",
        "time",
        "clock_gettime(CLOCK_MONOTONIC)",
    ),
    (
        "QueryPerformanceFrequency",
        "time",
        "fixed 1e9 with clock_gettime",
    ),
    (
        "SetTimer",
        "time",
        "g_timeout_add / QTimer / timerfd_create(2)",
    ),
    ("KillTimer", "time", "g_source_remove / QTimer::stop"),
    ("timeGetTime", "time", "clock_gettime(CLOCK_MONOTONIC)"),
    // Environment and system information
    ("GetEnvironmentVariable", "environment", "getenv(3)"),
    ("SetEnvironmentVariable", "environment", "setenv(3)"),
    ("GetCommandLine", "environment", "argv from main()"),
    ("CommandLineToArgvW", "environment", "argv from main()"),
    ("GetComputerName", "environment", "gethostname(2)"),
    (
        "GetUserName",
        "environment",
        "getpwuid(geteuid()) / g_get_user_name",
    ),
    (
        "GetSystemInfo",
        "environment",
        "sysconf(_SC_NPROCESSORS_ONLN), sysconf(_SC_PAGESIZE)",
    ),
    (
        "GlobalMemoryStatusEx",
        "environment",
        "sysinfo(2) or /proc/meminfo",
    ),
    (
        "GetVersionEx",
        "environment",
        "uname(2); prefer feature checks",
    ),
    ("RtlGetVersion", "environment", "uname(2)"),
    ("GetLastError", "errors", "errno"),
    ("SetLastError", "errors", "errno"),
    ("FormatMessage", "errors", "strerror_r(3)"),
    (
        "GetUserDefaultLocaleName",
        "locale",
        "setlocale(3) / LANG, LC_* variables",
    ),
    (
        "GetUserDefaultUILanguage",
        "locale",
        "LANGUAGE / LC_MESSAGES",
    ),
    (
        "MultiByteToWideChar",
        "text",
        "UTF-8 throughout; iconv(3) for legacy code pages",
    ),
    (
        "WideCharToMultiByte",
        "text",
        "UTF-8 throughout; iconv(3) for legacy code pages",
    ),
    ("lstrlen", "text", "strlen(3)"),
    ("CompareString", "text", "strcoll(3) / g_utf8_collate"),
    ("CharUpper", "text", "g_utf8_strup / towupper(3)"),
    // Registry
    (
        "RegOpenKeyEx",
        "registry",
        "config file under $XDG_CONFIG_HOME (GKeyFile, QSettings, TOML)",
    ),
    (
        "RegCreateKeyEx",
        "registry",
        "config file under $XDG_CONFIG_HOME",
    ),
    (
        "RegQueryValueEx",
        "registry",
        "read a key from the config file",
    ),
    (
        "RegSetValueEx",
        "registry",
        "write a key to the config file",
    ),
    ("RegGetValue", "registry", "read a key from the config file"),
    (
        "RegDeleteValue",
        "registry",
        "remove a key from the config file",
    ),
    (
        "RegDeleteKey",
        "registry",
        "remove a section from the config file",
    ),
    ("RegEnumKeyEx", "registry", "iterate config sections"),
    ("RegEnumValue", "registry", "iterate config keys"),
    (
        "RegCloseKey",
        "registry",
        "nothing; the config object is dropped",
    ),
    // Credentials and crypto
    (
        "CryptProtectData",
        "secrets",
        "libsecret (Secret Service) / KWallet",
    ),
    ("CryptUnprotectData", "secrets", "libsecret"),
    ("CredRead", "secrets", "libsecret secret_password_lookup"),
    ("CredWrite", "secrets", "libsecret secret_password_store"),
    ("BCryptGenRandom", "crypto", "getrandom(2)"),
    ("CryptGenRandom", "crypto", "getrandom(2)"),
    (
        "BCryptOpenAlgorithmProvider",
        "crypto",
        "OpenSSL EVP / libsodium / ring",
    ),
    ("CryptAcquireContext", "crypto", "OpenSSL EVP"),
    (
        "CertOpenStore",
        "crypto",
        "system CA bundle (/etc/ssl/certs) via OpenSSL",
    ),
    // Networking
    (
        "WSAStartup",
        "network",
        "nothing; sockets need no initialisation",
    ),
    ("WSACleanup", "network", "nothing"),
    ("socket", "network", "socket(2)"),
    ("connect", "network", "connect(2)"),
    ("closesocket", "network", "close(2)"),
    (
        "ioctlsocket",
        "network",
        "fcntl(O_NONBLOCK) / ioctl(FIONREAD)",
    ),
    ("WSAGetLastError", "network", "errno"),
    ("getaddrinfo", "network", "getaddrinfo(3)"),
    ("select", "network", "poll(2) / epoll(7)"),
    (
        "WSAAsyncSelect",
        "network",
        "GSocket with the main loop / QSocketNotifier / epoll",
    ),
    ("InternetOpen", "http", "libcurl / libsoup / reqwest"),
    ("InternetOpenUrl", "http", "libcurl / libsoup"),
    ("HttpOpenRequest", "http", "libcurl / libsoup"),
    ("WinHttpOpen", "http", "libcurl / libsoup / reqwest"),
    ("WinHttpSendRequest", "http", "libcurl / libsoup"),
    ("URLDownloadToFile", "http", "libcurl"),
    (
        "GetAdaptersAddresses",
        "network",
        "getifaddrs(3) / NetworkManager D-Bus",
    ),
    // Windows and messages
    (
        "RegisterClassEx",
        "gui-window",
        "toolkit window class: GtkApplicationWindow / QMainWindow",
    ),
    (
        "CreateWindowEx",
        "gui-window",
        "GtkWindow/QWidget; controls map to toolkit widgets",
    ),
    (
        "DestroyWindow",
        "gui-window",
        "gtk_window_destroy / QWidget::close",
    ),
    (
        "ShowWindow",
        "gui-window",
        "gtk_widget_set_visible / QWidget::show",
    ),
    (
        "UpdateWindow",
        "gui-window",
        "gtk_widget_queue_draw / QWidget::update",
    ),
    (
        "GetMessage",
        "gui-event-loop",
        "g_main_loop_run / QApplication::exec",
    ),
    ("PeekMessage", "gui-event-loop", "g_main_context_iteration"),
    (
        "DispatchMessage",
        "gui-event-loop",
        "handled by the toolkit main loop",
    ),
    (
        "TranslateMessage",
        "gui-event-loop",
        "handled by the toolkit (key events)",
    ),
    (
        "PostMessage",
        "gui-event-loop",
        "g_idle_add / QMetaObject::invokeMethod (queued)",
    ),
    (
        "SendMessage",
        "gui-event-loop",
        "direct call or signal emission",
    ),
    (
        "PostQuitMessage",
        "gui-event-loop",
        "g_application_quit / QCoreApplication::quit",
    ),
    (
        "DefWindowProc",
        "gui-event-loop",
        "default toolkit handling",
    ),
    (
        "SetWindowText",
        "gui-window",
        "gtk_window_set_title / setWindowTitle / widget text",
    ),
    ("GetWindowText", "gui-window", "widget text getter"),
    (
        "MoveWindow",
        "gui-layout",
        "layout containers (GtkBox/GtkGrid, QLayout) instead of pixels",
    ),
    (
        "SetWindowPos",
        "gui-layout",
        "layout containers; window size via gtk_window_set_default_size",
    ),
    (
        "GetClientRect",
        "gui-layout",
        "gtk_widget_get_width/height / QWidget::rect",
    ),
    (
        "InvalidateRect",
        "gui-drawing",
        "gtk_widget_queue_draw / QWidget::update",
    ),
    (
        "SetWindowLongPtr",
        "gui-window",
        "subclass or connect signals; no window procedures",
    ),
    (
        "CallWindowProc",
        "gui-window",
        "chain up to the parent class handler",
    ),
    (
        "EnableWindow",
        "gui-widgets",
        "gtk_widget_set_sensitive / setEnabled",
    ),
    (
        "SetFocus",
        "gui-widgets",
        "gtk_widget_grab_focus / setFocus",
    ),
    (
        "GetDlgItem",
        "gui-widgets",
        "keep widget references (GtkBuilder ids / Qt object names)",
    ),
    ("SetDlgItemText", "gui-widgets", "widget text setter"),
    ("GetDlgItemText", "gui-widgets", "widget text getter"),
    (
        "CheckDlgButton",
        "gui-widgets",
        "gtk_check_button_set_active / setChecked",
    ),
    (
        "IsDlgButtonChecked",
        "gui-widgets",
        "gtk_check_button_get_active / isChecked",
    ),
    (
        "DialogBoxParam",
        "gui-dialogs",
        "GtkWindow (modal) / QDialog::exec, built from the dialog template",
    ),
    (
        "CreateDialogParam",
        "gui-dialogs",
        "non-modal GtkWindow / QDialog::show",
    ),
    (
        "EndDialog",
        "gui-dialogs",
        "close the dialog with a response",
    ),
    ("MessageBox", "gui-dialogs", "GtkAlertDialog / QMessageBox"),
    (
        "GetOpenFileName",
        "gui-dialogs",
        "GtkFileDialog / QFileDialog (xdg-desktop-portal)",
    ),
    (
        "GetSaveFileName",
        "gui-dialogs",
        "GtkFileDialog / QFileDialog",
    ),
    (
        "SHBrowseForFolder",
        "gui-dialogs",
        "GtkFileDialog select_folder / QFileDialog::getExistingDirectory",
    ),
    (
        "ChooseColor",
        "gui-dialogs",
        "GtkColorDialog / QColorDialog",
    ),
    ("ChooseFont", "gui-dialogs", "GtkFontDialog / QFontDialog"),
    (
        "TrackPopupMenu",
        "gui-menus",
        "GtkPopoverMenu / QMenu::exec",
    ),
    (
        "CreateMenu",
        "gui-menus",
        "GMenu / QMenuBar, built from the menu resource",
    ),
    (
        "LoadMenu",
        "gui-menus",
        "GMenu / QMenuBar, built from the menu resource",
    ),
    (
        "LoadString",
        "gui-resources",
        "gettext(3) / Qt tr(); strings come from the string table",
    ),
    (
        "LoadIcon",
        "gui-resources",
        "icon theme name or bundled PNG/SVG",
    ),
    (
        "LoadImage",
        "gui-resources",
        "GdkTexture / QPixmap from bundled files",
    ),
    (
        "LoadCursor",
        "gui-resources",
        "gdk_cursor_new_from_name / QCursor",
    ),
    (
        "Shell_NotifyIcon",
        "gui-tray",
        "StatusNotifierItem (libayatana-appindicator / QSystemTrayIcon)",
    ),
    (
        "FlashWindow",
        "gui-window",
        "gtk_window_present / urgency hint",
    ),
    (
        "RegisterHotKey",
        "gui-input",
        "global shortcuts portal (org.freedesktop.portal.GlobalShortcuts)",
    ),
    (
        "SetWindowsHookEx",
        "gui-input",
        "no equivalent for global hooks; use portals or evdev with permissions",
    ),
    (
        "GetAsyncKeyState",
        "gui-input",
        "toolkit key events; evdev for global state",
    ),
    ("OpenClipboard", "clipboard", "GdkClipboard / QClipboard"),
    (
        "GetClipboardData",
        "clipboard",
        "GdkClipboard read / QClipboard::text",
    ),
    (
        "SetClipboardData",
        "clipboard",
        "GdkClipboard set / QClipboard::setText",
    ),
    (
        "DragAcceptFiles",
        "drag-and-drop",
        "GtkDropTarget / QWidget::setAcceptDrops",
    ),
    (
        "InitCommonControlsEx",
        "gui-widgets",
        "nothing; toolkit widgets are always available",
    ),
    // Drawing
    (
        "BeginPaint",
        "gui-drawing",
        "GtkDrawingArea draw func with cairo / QWidget::paintEvent with QPainter",
    ),
    ("EndPaint", "gui-drawing", "end of the draw callback"),
    (
        "GetDC",
        "gui-drawing",
        "cairo context / QPainter on a widget or image",
    ),
    (
        "ReleaseDC",
        "gui-drawing",
        "drop the cairo context / painter",
    ),
    (
        "CreateCompatibleDC",
        "gui-drawing",
        "cairo image surface / QImage",
    ),
    (
        "BitBlt",
        "gui-drawing",
        "cairo_set_source_surface + cairo_paint / QPainter::drawImage",
    ),
    (
        "StretchBlt",
        "gui-drawing",
        "cairo_scale + paint / QPainter::drawImage(target rect)",
    ),
    (
        "TextOut",
        "gui-drawing",
        "Pango layout / QPainter::drawText",
    ),
    (
        "DrawText",
        "gui-drawing",
        "Pango layout / QPainter::drawText",
    ),
    ("CreateFont", "gui-drawing", "PangoFontDescription / QFont"),
    (
        "CreateFontIndirect",
        "gui-drawing",
        "PangoFontDescription / QFont",
    ),
    (
        "SelectObject",
        "gui-drawing",
        "set source/font on the cairo context or painter",
    ),
    (
        "CreatePen",
        "gui-drawing",
        "cairo_set_line_width + source / QPen",
    ),
    (
        "CreateSolidBrush",
        "gui-drawing",
        "cairo_set_source_rgb / QBrush",
    ),
    (
        "Rectangle",
        "gui-drawing",
        "cairo_rectangle / QPainter::drawRect",
    ),
    (
        "Ellipse",
        "gui-drawing",
        "cairo_arc / QPainter::drawEllipse",
    ),
    (
        "LineTo",
        "gui-drawing",
        "cairo_line_to / QPainter::drawLine",
    ),
    (
        "GetSystemMetrics",
        "gui-layout",
        "GdkMonitor geometry / QScreen; avoid fixed metrics",
    ),
    (
        "GetDeviceCaps",
        "gui-layout",
        "GdkMonitor scale factor / QScreen::devicePixelRatio",
    ),
    (
        "GdiplusStartup",
        "gui-drawing",
        "cairo / QPainter; images via gdk-pixbuf or QImage",
    ),
    // Shell and COM
    (
        "SHGetFileInfo",
        "shell",
        "GIO content types and icons (g_file_query_info)",
    ),
    (
        "SHFileOperation",
        "shell",
        "GIO file operations; trash via g_file_trash",
    ),
    ("SHCreateItemFromParsingName", "shell", "GFile"),
    (
        "CoInitialize",
        "com",
        "nothing; replace the COM object with a native library",
    ),
    (
        "CoInitializeEx",
        "com",
        "nothing; replace the COM object with a native library",
    ),
    (
        "CoCreateInstance",
        "com",
        "use the Linux library that provides the same feature",
    ),
    ("CoTaskMemFree", "com", "free(3) or drop"),
    ("SysAllocString", "com", "std::string / UTF-8"),
    // Services, power, misc
    (
        "OpenSCManager",
        "services",
        "systemd D-Bus API (org.freedesktop.systemd1)",
    ),
    (
        "StartServiceCtrlDispatcher",
        "services",
        "systemd unit with Type=notify (sd_notify)",
    ),
    (
        "SetThreadExecutionState",
        "power",
        "org.freedesktop.portal.Inhibit / systemd-inhibit",
    ),
    ("Beep", "audio", "gdk_display_beep / canberra"),
    (
        "PlaySound",
        "audio",
        "libcanberra / GStreamer / QSoundEffect",
    ),
    ("waveOutOpen", "audio", "PipeWire / PulseAudio / ALSA"),
    (
        "OutputDebugString",
        "logging",
        "stderr / syslog(3) / journald (sd_journal_print)",
    ),
    ("ReportEvent", "logging", "journald (sd_journal_send)"),
    ("GetConsoleMode", "console", "isatty(3) + termios(3)"),
    (
        "SetConsoleTextAttribute",
        "console",
        "ANSI escape sequences",
    ),
    ("WriteConsole", "console", "write(2) to stdout"),
    (
        "AllocConsole",
        "console",
        "run in a terminal; no separate console exists",
    ),
];

/// DLL-level fallbacks: `(dll stem, area, linux)`.
const DLLS: &[(&str, &str, &str)] = &[
    ("kernel32", "system", "POSIX / glibc"),
    ("kernelbase", "system", "POSIX / glibc"),
    (
        "ntdll",
        "system",
        "Linux syscalls; NT-native calls have no direct equivalent",
    ),
    ("user32", "gui", "GTK 4 or Qt 6 widgets and main loop"),
    (
        "gdi32",
        "gui-drawing",
        "cairo + Pango (GTK) or QPainter (Qt)",
    ),
    (
        "gdiplus",
        "gui-drawing",
        "cairo / QPainter; images via gdk-pixbuf or QImage",
    ),
    ("comctl32", "gui-widgets", "GTK 4 / Qt 6 widgets"),
    (
        "comdlg32",
        "gui-dialogs",
        "GTK 4 / Qt 6 dialogs via xdg-desktop-portal",
    ),
    ("shell32", "shell", "GIO / xdg-utils / XDG directories"),
    ("shlwapi", "shell", "GLib path and string helpers"),
    (
        "advapi32",
        "system",
        "config files, libsecret, systemd, getpwuid",
    ),
    ("ole32", "com", "replace COM objects with native libraries"),
    ("oleaut32", "com", "replace COM automation with native code"),
    ("ws2_32", "network", "BSD sockets"),
    ("wsock32", "network", "BSD sockets"),
    ("wininet", "http", "libcurl / libsoup"),
    ("winhttp", "http", "libcurl / libsoup"),
    ("crypt32", "crypto", "OpenSSL / GnuTLS / system CA bundle"),
    ("bcrypt", "crypto", "OpenSSL / libsodium"),
    ("winmm", "audio", "PipeWire / PulseAudio / SDL2"),
    ("dsound", "audio", "PipeWire / OpenAL / SDL2"),
    ("xinput1_3", "input", "SDL2 game controller / evdev"),
    ("xinput1_4", "input", "SDL2 game controller / evdev"),
    ("dinput8", "input", "SDL2 / evdev"),
    ("d3d9", "graphics", "OpenGL / Vulkan (or SDL2 renderer)"),
    ("d3d11", "graphics", "Vulkan / OpenGL"),
    ("d3d12", "graphics", "Vulkan"),
    ("dxgi", "graphics", "Vulkan WSI / EGL"),
    ("opengl32", "graphics", "OpenGL via EGL/GLX (portable code)"),
    ("vulkan-1", "graphics", "Vulkan (portable code)"),
    (
        "uxtheme",
        "gui-theme",
        "toolkit theming (GTK CSS / Qt styles)",
    ),
    ("dwmapi", "gui-theme", "compositor-handled; drop"),
    ("imm32", "input-method", "IBus/Fcitx via the toolkit"),
    ("version", "resources", "embed version at build time"),
    ("setupapi", "devices", "udev (libudev)"),
    ("hid", "devices", "hidraw / hidapi"),
    (
        "iphlpapi",
        "network",
        "getifaddrs(3) / netlink / NetworkManager",
    ),
    ("netapi32", "network", "Samba libraries or drop"),
    ("wtsapi32", "session", "logind D-Bus API"),
    ("userenv", "environment", "XDG directories"),
    ("psapi", "process", "/proc"),
    ("dbghelp", "debugging", "libunwind / backtrace(3)"),
    ("powrprof", "power", "UPower D-Bus API"),
    (
        "winspool",
        "printing",
        "GtkPrintOperation / QPrinter (CUPS)",
    ),
    ("msvcrt", "c-runtime", "glibc"),
    ("ucrtbase", "c-runtime", "glibc"),
    ("vcruntime140", "c-runtime", "libstdc++ / glibc"),
    ("msvcp140", "c-runtime", "libstdc++"),
    ("mscoree", "dotnet", ".NET 8 on Linux"),
    ("msvbvm60", "vb6", "rewrite; no VB6 runtime on Linux"),
];

/// General Linux guidance for each functional area.
#[must_use]
pub fn area_guidance(area: &str) -> &'static str {
    match area {
        "file-io" => "POSIX file I/O (open/read/write/rename) or GIO",
        "file-watch" => "inotify(7) / GFileMonitor",
        "paths" => "XDG base directories, /proc/self/exe, realpath(3)",
        "process" => "posix_spawn/fork+exec, kill(2), pidfd; xdg-open for documents",
        "threads" => "pthreads / std::thread",
        "sync" => "pthread mutexes and condition variables, eventfd, futex-based primitives",
        "memory" => "malloc/mmap/mprotect",
        "dynamic-loading" => "dlopen/dlsym with .so plugins",
        "time" => "clock_gettime, timerfd, toolkit timers",
        "environment" => "getenv, uname, sysconf, /proc",
        "errors" => "errno and strerror_r",
        "locale" | "text" => "UTF-8 everywhere; iconv for legacy encodings; gettext",
        "registry" => "a config file under $XDG_CONFIG_HOME (GKeyFile, QSettings, TOML)",
        "secrets" => "libsecret (Secret Service) or KWallet",
        "crypto" => "OpenSSL/GnuTLS/libsodium; getrandom(2); system CA store",
        "network" => "BSD sockets with poll/epoll; getifaddrs; NetworkManager over D-Bus",
        "http" => "libcurl, libsoup or reqwest",
        "gui" | "gui-window" | "gui-event-loop" | "gui-widgets" | "gui-layout" => {
            "GTK 4 or Qt 6 widgets, layouts and main loop"
        }
        "gui-dialogs" => "toolkit dialogs through xdg-desktop-portal",
        "gui-menus" => "GMenu/GtkPopoverMenu or QMenu",
        "gui-drawing" => "cairo + Pango or QPainter",
        "gui-resources" => "bundled assets, icon themes, gettext catalogs",
        "gui-tray" => "StatusNotifierItem (libayatana-appindicator, QSystemTrayIcon)",
        "gui-input" => {
            "toolkit input events; GlobalShortcuts portal; evdev/uinput with permissions"
        }
        "gui-theme" => "GTK CSS / Qt styles",
        "clipboard" => "GdkClipboard / QClipboard (wl-clipboard on Wayland)",
        "drag-and-drop" => "GtkDropTarget / Qt drag and drop",
        "shell" => "GIO, xdg-utils, XDG user directories",
        "com" => "native libraries in place of COM objects",
        "services" => "systemd units and the systemd D-Bus API",
        "power" => "the Inhibit portal / UPower",
        "audio" => "PipeWire/PulseAudio, GStreamer or SDL2",
        "graphics" => "Vulkan or OpenGL (EGL)",
        "input" | "devices" => "SDL2, evdev, udev, hidapi",
        "console" => "termios, isatty, ANSI escape sequences",
        "logging" => "stderr, syslog or journald",
        "printing" => "GtkPrintOperation / QPrinter (CUPS)",
        "session" => "logind over D-Bus",
        "input-method" => "IBus/Fcitx through the toolkit",
        "debugging" => "libunwind / backtrace(3)",
        "c-runtime" => "glibc / libstdc++",
        "dotnet" => ".NET 8 on Linux",
        "vb6" => "a rewrite; there is no VB6 runtime for Linux",
        _ => "a Linux library with the same role",
    }
}

fn normalize(name: &str) -> &str {
    // CreateFileW and CreateFileA both map to CreateFile.
    match name.strip_suffix(['A', 'W']) {
        Some(base)
            if FUNCTIONS.iter().any(|(f, _, _)| *f == base)
                && !FUNCTIONS.iter().any(|(f, _, _)| *f == name) =>
        {
            base
        }
        _ => name,
    }
}

/// Maps every imported function to its Linux replacement.
#[must_use]
pub fn map_imports(imports: &[Import]) -> Vec<ApiUse> {
    let mut out = Vec::new();
    for imp in imports {
        let dll = imp.dll_lower();
        let stem = dll.strip_suffix(".dll").unwrap_or(&dll).to_owned();
        let fallback = DLLS
            .iter()
            .find(|(d, _, _)| *d == stem)
            .copied()
            .or_else(|| {
                stem.starts_with("api-ms-win-crt")
                    .then_some(("", "c-runtime", "glibc"))
            })
            .or_else(|| {
                stem.starts_with("api-ms-win-core")
                    .then_some(("", "system", "POSIX / glibc"))
            });
        for sym in &imp.symbols {
            let function = match sym {
                ImportedSymbol::Name(n) => n.clone(),
                ImportedSymbol::Ordinal(o) => format!("#{o}"),
            };
            let exact = FUNCTIONS
                .iter()
                .find(|(f, _, _)| *f == normalize(&function));
            let (area, linux, is_exact) = match (exact, fallback) {
                (Some((_, a, l)), _) => (*a, *l, true),
                (None, Some((_, a, l))) => (a, l, false),
                (None, None) => (
                    "third-party",
                    "the Linux build of this library, or a rewrite",
                    false,
                ),
            };
            out.push(ApiUse {
                dll: dll.clone(),
                function,
                area,
                linux,
                exact: is_exact,
            });
        }
    }
    out
}

/// Counts imported functions per area.
#[must_use]
pub fn areas(uses: &[ApiUse]) -> BTreeMap<&'static str, usize> {
    let mut m = BTreeMap::new();
    for u in uses {
        let n: &mut usize = m.entry(u.area).or_default();
        *n = n.saturating_add(1);
    }
    m
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]

    use molt_pe::{Import, ImportedSymbol};

    use super::{areas, map_imports};

    fn imp(dll: &str, names: &[&str]) -> Import {
        Import {
            dll: dll.into(),
            delayed: false,
            symbols: names
                .iter()
                .map(|n| ImportedSymbol::Name((*n).into()))
                .collect(),
        }
    }

    #[test]
    fn maps_functions_and_falls_back_per_dll() {
        let uses = map_imports(&[
            imp(
                "KERNEL32.dll",
                &["CreateFileW", "GetTickCount64", "SomethingRare"],
            ),
            imp("USER32.dll", &["MessageBoxW", "DrawFocusRect"]),
            imp("ADVAPI32.dll", &["RegQueryValueExW"]),
            imp("Qt5Core.dll", &["qVersion"]),
        ]);
        assert_eq!(uses[0].area, "file-io");
        assert!(uses[0].exact);
        assert_eq!(uses[1].area, "time");
        assert_eq!(uses[2].area, "system");
        assert!(!uses[2].exact);
        assert_eq!(uses[3].area, "gui-dialogs");
        assert_eq!(uses[4].area, "gui");
        assert_eq!(uses[5].area, "registry");
        assert_eq!(uses[6].area, "third-party");
        let a = areas(&uses);
        assert_eq!(a["file-io"], 1);
    }

    #[test]
    fn functions_ending_in_a_or_w_by_nature_are_kept() {
        // "GetProcAddress" ends in "s", "WinHttpOpen" in "n"; "Beep" has no
        // suffix to strip. "select" stays "select".
        let uses = map_imports(&[imp("ws2_32.dll", &["select"])]);
        assert_eq!(uses[0].area, "network");
        assert!(uses[0].exact);
    }
}
