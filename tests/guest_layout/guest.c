typedef unsigned U;
typedef unsigned short W;
typedef unsigned long long H;
typedef struct {
    W length;
    W capacity;
    W *buffer;
} String;

#define I __declspec(dllimport)
I __declspec(noreturn) void ExitProcess(U);
I U GetCurrentThreadId(void);
I U GetThreadLocale(void);
I U GetLastError(void);
I void SetLastError(U);
I H GetKeyboardLayout(U);
I int GetKeyboardLayoutList(int, H *);
I int GetKeyboardLayoutNameW(W *);
I int GetKeyboardLayoutNameA(char *);
I H CreateThread(void *, H, U (*)(void *), void *, U, U *);
I U WaitForSingleObject(H, U);
I int GetExitCodeThread(H, U *);
I int CloseHandle(H);
I int NtUserGetKeyboardLayoutName(String *);
I H ActivateKeyboardLayout(H, U);

static U ansi_name(void *unused) {
    (void)unused;
    char name[10];
    for (U i = 0; i < 10; i++) name[i] = '?';
    if (!GetKeyboardLayoutNameA(name)) return 17;
    for (U i = 0; i < 9; i++) if (name[i] != "00000804"[i]) return 18;
    if (name[9] != '?') return 19;
    return 0;
}

void Entry(void) {
    H active = GetKeyboardLayout(0);
    H list[2] = {0, 7};
    U locale = GetThreadLocale();
    if (active != 0x08040804 || GetKeyboardLayout(GetCurrentThreadId()) != active)
        ExitProcess(1);
    if (GetKeyboardLayoutList(0, 0) != 1 || GetKeyboardLayoutList(2, list) != 1 ||
        list[0] != active || list[1] != 7) ExitProcess(2);
    if (ActivateKeyboardLayout(active, 0x80) != active ||
        ActivateKeyboardLayout(active, 0) != active) ExitProcess(3);

    W name[10];
    for (U i = 0; i < 10; i++) name[i] = '?';
    if (!GetKeyboardLayoutNameW(name)) ExitProcess(4);
    for (U i = 0; i < 9; i++)
        if (name[i] != L"00000804"[i]) ExitProcess(5);
    if (name[9] != '?') ExitProcess(6);

    for (U i = 0; i < 9; i++) name[i] = '?';
    String output = {0, 16, name};
    SetLastError(0);
    if (NtUserGetKeyboardLayoutName(&output) || GetLastError() != 122 ||
        output.length) ExitProcess(7);
    for (U i = 0; i < 10; i++) if (name[i] != '?') ExitProcess(8);
    output.capacity = 18;
    if (!NtUserGetKeyboardLayoutName(&output) || output.length != 16 ||
        output.capacity != 18 || output.buffer != name || name[9] != '?') ExitProcess(9);
    for (U i = 0; i < 9; i++) if (name[i] != L"00000804"[i]) ExitProcess(10);

    SetLastError(0);
    if (GetKeyboardLayoutNameW(0) || GetLastError() != 998) ExitProcess(11);
    SetLastError(0);
    if (GetKeyboardLayoutList(1, 0) || GetLastError() != 998) ExitProcess(12);
    SetLastError(0);
    if (GetKeyboardLayoutList(-1, list) || GetLastError() != 87) ExitProcess(13);
    SetLastError(0);
    if (ActivateKeyboardLayout(~0ULL, 0) || GetLastError() != 1457) ExitProcess(14);
    SetLastError(0);
    if (ActivateKeyboardLayout(active, 0x40000000) || GetLastError() != 50)
        ExitProcess(15);
    if (GetKeyboardLayout(0) != active || GetThreadLocale() != locale) ExitProcess(16);
    U code = ansi_name(0);
    if (code) ExitProcess(code);
    H thread = CreateThread(0, 0, ansi_name, 0, 0, 0);
    if (!thread || WaitForSingleObject(thread, 10000) || !GetExitCodeThread(thread, &code))
        ExitProcess(20);
    CloseHandle(thread);
    if (code) ExitProcess(code + 4);
    ExitProcess(0);
}
