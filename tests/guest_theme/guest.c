typedef unsigned U;
typedef unsigned short W;
typedef void *H;
#define I __declspec(dllimport)
typedef struct {
    U size;
    const W *names[4];
} Registration;
I void SetLastError(U);
I U GetLastError(void);
I int NtUserRegisterUserApiHook(H, H, H, H);
I int RegisterUserApiHook(const Registration *);
I H GetStdHandle(U);
I int WriteFile(H, const void *, U, U *, void *);
I __declspec(noreturn) void ExitProcess(U);
I H GetModuleHandleW(const W *);
I H CreateWindowExW(U, const W *, const W *, U, int, int, int, int, H, H, H, void *);
I int DestroyWindow(H);
I U GetDpiForWindow(H);
I void ThemesOnEarlyCreateSession(void);
I void ThemesOnTerminateSession(void);
I int IsThemeActive(void);
I int GetCurrentThemeName(W *, int, W *, int, W *, int);
I H OpenThemeDataForDpi(H, const W *, U);
I int GetThemePartSize(H, H, int, int, void *, int, int *);
I int CloseThemeData(H);

static W file[512], color[128], size[128];

static void say(const char *s) {
    U n = 0, written;
    while (s[n]) ++n;
    WriteFile(GetStdHandle((U)-11), s, n, &written, 0);
}

void Entry(void) {
    const Registration empty = {sizeof(Registration), {L"", L"", L"", L""}};
    SetLastError(0);
    int native = NtUserRegisterUserApiHook(0, 0, 0, 0);
    U native_error = GetLastError();
    SetLastError(0);
    int user = RegisterUserApiHook(&empty);
    U user_error = GetLastError();
    if (native || native_error != 120) ExitProcess(21);
    if (user || user_error != 120) ExitProcess(22);
    ThemesOnEarlyCreateSession();
    H win = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 48, 40,
        0, 0, GetModuleHandleW(0), 0);
    if (!win) ExitProcess(10);
    U dpi = GetDpiForWindow(win);
    if (!dpi) ExitProcess(11);
    int active = IsThemeActive();
    int name = GetCurrentThemeName(file, 512, color, 128, size, 128);
    H theme = OpenThemeDataForDpi(win, L"TaskbarPearl", dpi);
    int defined = 0;
    if (theme) {
        for (int part = 1; part <= 2; ++part) {
            int xy[2] = {0, 0};
            if (!GetThemePartSize(theme, 0, part, 0, 0, 1, xy) && xy[0] > 0 && xy[1] > 0)
                defined = 1;
        }
        CloseThemeData(theme);
    }
    DestroyWindow(win);
    ThemesOnTerminateSession();
    if (active && !name && file[0] && defined) {
        say("TaskbarPearl part available\n");
        ExitProcess(0);
    }
    say("TaskbarPearl unavailable\n");
    ExitProcess(12);
}
