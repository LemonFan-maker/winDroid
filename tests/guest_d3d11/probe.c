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
IMPORT HRESULT CreateDXGIFactory2(U flags, const struct Guid *riid,
    void **factory);
IMPORT HRESULT DCompositionCreateDevice(void *dxgi_device,
    const struct Guid *riid, void **dcomp);

static const struct Guid iid_factory1 = {
    0x770aae78u, 0xf26fu, 0x4dbau, {0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87}
};
static const struct Guid iid_factory2 = {
    0x50c83a1cu, 0xe072u, 0x4c48u, {0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0}
};
static const struct Guid iid_dcomp = {
    0xc37ea93au, 0xe7aau, 0x450du, {0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3}
};

enum {
    D3D_DRIVER_TYPE_NULL = 3,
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
    char buf[48];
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

static void release(void *obj) {
    if (obj) {
        void **vtbl = *(void ***)obj;
        ((U (*)(void *))vtbl[2])(obj);
    }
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
    release(context);
    release(device);

    ID3D11Device *null_device = 0;
    ID3D11DeviceContext *null_context = 0;
    U null_feature_level = 0;
    hr = D3D11CreateDevice(0, D3D_DRIVER_TYPE_NULL, 0, 0, 0, 0,
        D3D11_SDK_VERSION, &null_device, &null_feature_level, &null_context);
    line("D3D11CreateDeviceNull=", (U)hr);
    line("null_feature_level=", null_feature_level);
    flag_line("null_device=", null_device != 0);
    flag_line("null_context=", null_context != 0);
    release(null_context);
    release(null_device);

    void *factory = 0;
    hr = CreateDXGIFactory1(&iid_factory1, &factory);
    line("DXGIFactory=", (U)hr);
    if (hr >= 0 && factory) {
        void *adapter = 0;
        void **vtbl = *(void ***)factory;
        typedef HRESULT (*EnumAdapters1Fn)(void *, U, void **);
        hr = ((EnumAdapters1Fn)vtbl[12])(factory, 0, &adapter);
        line("DXGIEnumAdapters1=", (U)hr);
        release(adapter);
        release(factory);
    }

    void *factory2 = 0;
    hr = CreateDXGIFactory2(0, &iid_factory2, &factory2);
    line("DXGIFactory2=", (U)hr);
    if (hr >= 0 && factory2) {
        void *adapter = 0;
        void **vtbl = *(void ***)factory2;
        typedef HRESULT (*EnumAdapters1Fn)(void *, U, void **);
        hr = ((EnumAdapters1Fn)vtbl[12])(factory2, 0, &adapter);
        line("DXGIFactory2EnumAdapters1=", (U)hr);
        release(adapter);
        release(factory2);
    }

    void *dcomp = 0;
    hr = DCompositionCreateDevice(0, &iid_dcomp, &dcomp);
    line("DCompositionCreateDevice=", (U)hr);
    flag_line("dcomp=", dcomp != 0);
    if (hr >= 0 && dcomp)
        release(dcomp);

    value_line("exit=", 0);
    ExitProcess(0);
}
