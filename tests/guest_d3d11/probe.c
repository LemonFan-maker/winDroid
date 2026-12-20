#include <stdint.h>

typedef uint32_t U;
typedef int32_t HRESULT;
typedef void *HMODULE;
typedef void *IDXGIAdapter;
typedef void *ID3D11Device;
typedef void *ID3D11DeviceContext;

struct Guid {
    U a;
    uint16_t b;
    uint16_t c;
    uint8_t d[8];
};

#define IMPORT __declspec(dllimport)
IMPORT void *GetStdHandle(U);
IMPORT int WriteFile(void *, const void *, U, U *, void *);
IMPORT __declspec(noreturn) void ExitProcess(U);
IMPORT HRESULT D3D11CreateDevice(IDXGIAdapter adapter, U driver_type,
    HMODULE software, U flags, const U *feature_levels, U feature_level_count,
    U sdk_version, ID3D11Device **device, U *feature_level,
    ID3D11DeviceContext **context);
IMPORT HRESULT CreateDXGIFactory1(const struct Guid *riid, void **factory);

static const struct Guid iid_factory1 = {
    0x770aae78u, 0xf26fu, 0x4dbau, {0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87}
};

enum {
    D3D_DRIVER_TYPE_WARP = 5,
    D3D11_SDK_VERSION = 7
};

static void say(const char *s, U n) {
    U written = 0;
    if (!WriteFile(GetStdHandle((U)-11), s, n, &written, 0) || written != n)
        ExitProcess(95);
}

static char *put(char *p, const char *s) {
    while (*s)
        *p++ = *s++;
    return p;
}

static char *put_hex32(char *p, U v) {
    *p++ = '0';
    *p++ = 'x';
    for (int i = 7; i >= 0; --i)
        *p++ = "0123456789abcdef"[(v >> (4 * i)) & 15];
    return p;
}

static void line(const char *name, U value) {
    char buf[64];
    char *p = put(buf, name);
    p = put_hex32(p, value);
    *p++ = '\n';
    say(buf, (U)(p - buf));
}

static void flag_line(const char *name, int value) {
    char buf[32];
    char *p = put(buf, name);
    *p++ = value ? '1' : '0';
    *p++ = '\n';
    say(buf, (U)(p - buf));
}

static void value_line(const char *name, U value) {
    char buf[48];
    char *p = put(buf, name);
    char digits[16];
    int n = 0;
    do {
        digits[n++] = (char)('0' + value % 10);
        value /= 10;
    } while (value);
    while (n)
        *p++ = digits[--n];
    *p++ = '\n';
    say(buf, (U)(p - buf));
}

void Entry(void) {
    ID3D11Device *device = 0;
    ID3D11DeviceContext *context = 0;
    U feature_level = 0;
    HRESULT hr = D3D11CreateDevice(0, D3D_DRIVER_TYPE_WARP, 0, 0, 0, 0,
        D3D11_SDK_VERSION, &device, &feature_level, &context);
    line("D3D11CreateDevice=", (U)hr);
    line("feature_level=", feature_level);
    flag_line("device=", device != 0);
    flag_line("context=", context != 0);

    void *factory = 0;
    hr = CreateDXGIFactory1(&iid_factory1, &factory);
    line("DXGIFactory=", (U)hr);
    if (hr >= 0 && factory) {
        void *adapter = 0;
        void **vtbl = *(void ***)factory;
        typedef HRESULT (*EnumAdapters1Fn)(void *, U, void **);
        hr = ((EnumAdapters1Fn)vtbl[12])(factory, 0, &adapter);
        line("DXGIEnumAdapters1=", (U)hr);
        if (hr >= 0 && adapter) {
            void **avtbl = *(void ***)adapter;
            ((U (*)(void *))avtbl[2])(adapter);
        }
        ((U (*)(void *))vtbl[2])(factory);
    }

    value_line("exit=", 0);
    ExitProcess(0);
}
