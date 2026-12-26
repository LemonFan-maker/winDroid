#include <stddef.h>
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

struct AdapterDesc1 {
    uint16_t Description[128];
    U VendorId;
    U DeviceId;
    U SubSysId;
    U Revision;
    uint64_t DedicatedVideoMemory;
    uint64_t DedicatedSystemMemory;
    uint64_t SharedSystemMemory;
    U LuidLow;
    int32_t LuidHigh;
    U Flags;
};

_Static_assert(offsetof(struct AdapterDesc1, VendorId) == 256, "vendor offset");
_Static_assert(offsetof(struct AdapterDesc1, DeviceId) == 260, "device offset");
_Static_assert(offsetof(struct AdapterDesc1, Flags) == 304, "flags offset");
_Static_assert(sizeof(struct AdapterDesc1) == 312, "desc1 size");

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
IMPORT void *CreateWindowExW(U, const uint16_t *, const uint16_t *, U,
    int, int, int, int, void *, void *, void *, void *);
IMPORT int ShowWindow(void *, int);
IMPORT int DestroyWindow(void *);

static const struct Guid iid_factory1 = {
    0x770aae78u, 0xf26fu, 0x4dbau, {0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87}
};
static const struct Guid iid_factory2 = {
    0x50c83a1cu, 0xe072u, 0x4c48u, {0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0}
};
static const struct Guid iid_factory4 = {
    0x1bc6ea02u, 0xef36u, 0x464fu, {0xbf, 0x0c, 0x21, 0xca, 0x39, 0xe5, 0x16, 0x8a}
};
static const struct Guid iid_adapter1 = {
    0x29038f61u, 0x3839u, 0x4626u, {0x91, 0xfd, 0x08, 0x68, 0x79, 0x01, 0x1a, 0x05}
};
static const struct Guid iid_dcomp = {
    0xc37ea93au, 0xe7aau, 0x450du, {0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3}
};
static const struct Guid iid_texture2d = {
    0x6f15aaf2u, 0xd208u, 0x4e89u, {0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c}
};

struct ModeDesc {
    U Width;
    U Height;
    U RefreshNum;
    U RefreshDen;
    U Format;
    U ScanlineOrdering;
    U Scaling;
};
struct SwapChainDesc {
    struct ModeDesc BufferDesc;
    U SampleCount;
    U SampleQuality;
    U BufferUsage;
    U BufferCount;
    void *OutputWindow;
    int32_t Windowed;
    U SwapEffect;
    U Flags;
};
struct Rational {
    U Num;
    U Den;
};
struct SwapChainDesc1 {
    U Width;
    U Height;
    U Format;
    int32_t Stereo;
    U SampleCount;
    U SampleQuality;
    U BufferUsage;
    U BufferCount;
    U Scaling;
    U SwapEffect;
    U AlphaMode;
    U Flags;
};
struct SwapChainFullscreenDesc {
    struct Rational RefreshRate;
    U ScanlineOrdering;
    U Scaling;
    int32_t Windowed;
};
_Static_assert(sizeof(struct SwapChainDesc1) == 48, "desc1 size");
_Static_assert(offsetof(struct SwapChainDesc1, BufferUsage) == 24,
    "desc1 usage offset");
_Static_assert(offsetof(struct SwapChainDesc1, SwapEffect) == 36,
    "desc1 effect offset");
_Static_assert(offsetof(struct SwapChainDesc1, AlphaMode) == 40,
    "desc1 alpha offset");
_Static_assert(sizeof(struct SwapChainFullscreenDesc) == 20,
    "fullscreen desc size");
_Static_assert(offsetof(struct SwapChainFullscreenDesc, Windowed) == 16,
    "fullscreen windowed offset");

enum {
    D3D_DRIVER_TYPE_NULL = 3,
    D3D_DRIVER_TYPE_WARP = 5,
    D3D11_SDK_VERSION = 7,
    DXGI_SWAP_EFFECT_FLIP_DISCARD = 4,
    DXGI_ALPHA_MODE_PREMULTIPLIED = 1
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

    struct AdapterDesc1 adapter_desc;
    uint8_t *adapter_desc_bytes = (uint8_t *)&adapter_desc;
    for (U i = 0; i < sizeof(adapter_desc); ++i) adapter_desc_bytes[i] = 0;
    HRESULT adapter_enum_hr = (HRESULT)0x80004005u;
    HRESULT adapter_desc_hr = (HRESULT)0x80004005u;
    void *factory = 0;
    hr = CreateDXGIFactory1(&iid_factory1, &factory);
    line("DXGIFactory=", (U)hr);
    if (hr >= 0 && factory) {
        void *adapter = 0;
        void **vtbl = *(void ***)factory;
        typedef HRESULT (*EnumAdapters1Fn)(void *, U, void **);
        adapter_enum_hr = ((EnumAdapters1Fn)vtbl[12])(factory, 0, &adapter);
        line("DXGIEnumAdapters1=", (U)adapter_enum_hr);
        flag_line("adapter1=", adapter != 0);
        if (adapter_enum_hr >= 0 && adapter) {
            void **avtbl = *(void ***)adapter;
            typedef HRESULT (*GetDesc1Fn)(void *, struct AdapterDesc1 *);
            adapter_desc_hr = ((GetDesc1Fn)avtbl[10])(adapter, &adapter_desc);
        }
        release(adapter);
        release(factory);
    }
    line("adapter_getdesc1=", (U)adapter_desc_hr);
    line("adapter_vendor=", adapter_desc.VendorId);
    line("adapter_device=", adapter_desc.DeviceId);
    line("adapter_flags=", adapter_desc.Flags);

    void *factory2 = 0;
    hr = CreateDXGIFactory2(0, &iid_factory2, &factory2);
    line("DXGIFactory2=", (U)hr);
    void *factory4 = 0;
    HRESULT factory4_hr = (HRESULT)0x80004005u;
    if (hr >= 0 && factory2) {
        void *adapter = 0;
        void **vtbl = *(void ***)factory2;
        typedef HRESULT (*EnumAdapters1Fn)(void *, U, void **);
        HRESULT enum_hr = ((EnumAdapters1Fn)vtbl[12])(factory2, 0, &adapter);
        line("DXGIFactory2EnumAdapters1=", (U)enum_hr);
        release(adapter);
        typedef HRESULT (*QueryInterfaceFn)(void *, const struct Guid *, void **);
        factory4_hr = ((QueryInterfaceFn)vtbl[0])(factory2, &iid_factory4, &factory4);
        release(factory2);
    }
    line("DXGIFactory4=", (U)factory4_hr);
    void *warp_adapter = 0;
    HRESULT warp_hr = (HRESULT)0x80004005u;
    if (factory4_hr >= 0 && factory4) {
        void **vtbl = *(void ***)factory4;
        typedef HRESULT (*EnumWarpAdapterFn)(void *, const struct Guid *, void **);
        warp_hr = ((EnumWarpAdapterFn)vtbl[27])(factory4, &iid_adapter1, &warp_adapter);
    }
    line("DXGIEnumWarpAdapter=", (U)warp_hr);
    flag_line("warp_adapter=", warp_adapter != 0);
    struct AdapterDesc1 desc;
    uint8_t *desc_bytes = (uint8_t *)&desc;
    for (U i = 0; i < sizeof(desc); ++i) desc_bytes[i] = 0;
    HRESULT desc_hr = (HRESULT)0x80004005u;
    if (warp_hr >= 0 && warp_adapter) {
        void **vtbl = *(void ***)warp_adapter;
        typedef HRESULT (*GetDesc1Fn)(void *, struct AdapterDesc1 *);
        desc_hr = ((GetDesc1Fn)vtbl[10])(warp_adapter, &desc);
    }
    line("warp_getdesc1=", (U)desc_hr);
    line("warp_vendor=", desc.VendorId);
    line("warp_device=", desc.DeviceId);
    line("warp_flags=", desc.Flags);
    release(warp_adapter);
    release(factory4);

    void *dcomp = 0;
    hr = DCompositionCreateDevice(0, &iid_dcomp, &dcomp);
    line("DCompositionCreateDevice=", (U)hr);
    flag_line("dcomp=", dcomp != 0);
    if (hr >= 0 && dcomp)
        release(dcomp);


    void *swap_hwnd = CreateWindowExW(0, (const uint16_t *)L"STATIC",
        (const uint16_t *)L"swap", 0x00CF0000u, 20, 20, 200, 200,
        0, 0, 0, 0);
    flag_line("SwapCreateWindow=", swap_hwnd != 0);
    if (swap_hwnd)
        ShowWindow(swap_hwnd, 5);
    ID3D11Device *swap_device = 0;
    ID3D11DeviceContext *swap_context = 0;
    U swap_fl = 0;
    hr = D3D11CreateDevice(0, D3D_DRIVER_TYPE_WARP, 0, 0, 0, 0,
        D3D11_SDK_VERSION, &swap_device, &swap_fl, &swap_context);
    line("SwapDeviceHr=", (U)hr);
    void *swap_factory = 0;
    hr = CreateDXGIFactory2(0, &iid_factory2, &swap_factory);
    line("SwapFactoryHr=", (U)hr);
    struct SwapChainDesc scd = {0};
    scd.BufferDesc.Width = 128;
    scd.BufferDesc.Height = 128;
    scd.BufferDesc.Format = 87;
    scd.SampleCount = 1;
    scd.BufferUsage = 0x20;
    scd.BufferCount = 2;
    scd.OutputWindow = swap_hwnd;
    scd.Windowed = 1;
    scd.SwapEffect = 0;
    void *swapchain = 0;
    HRESULT swap_hr = (HRESULT)0x80004005u;
    if (hr >= 0 && swap_factory && swap_device && swap_hwnd) {
        void **vtbl = *(void ***)swap_factory;
        typedef HRESULT (*CreateSwapChainFn)(void *, void *,
            const struct SwapChainDesc *, void **);
        swap_hr = ((CreateSwapChainFn)vtbl[10])(swap_factory, swap_device,
            &scd, &swapchain);
    }
    line("SwapCreate=", (U)swap_hr);
    flag_line("SwapChain=", swapchain != 0);
    struct SwapChainDesc1 scd1 = {0};
    scd1.Width = 128;
    scd1.Height = 128;
    scd1.Format = 87;
    scd1.SampleCount = 1;
    scd1.BufferUsage = 0x20;
    scd1.BufferCount = 2;
    scd1.Scaling = 0;
    scd1.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    struct SwapChainFullscreenDesc fsd = {0};
    fsd.RefreshRate.Num = 60;
    fsd.RefreshRate.Den = 1;
    fsd.Windowed = 1;
    void *swapchain1 = 0;
    HRESULT swap1_hr = (HRESULT)0x80004005u;
    if (swap_factory && swap_device && swap_hwnd) {
        void **vtbl = *(void ***)swap_factory;
        typedef HRESULT (*CreateSwapChainForHwndFn)(void *, void *, void *,
            const struct SwapChainDesc1 *,
            const struct SwapChainFullscreenDesc *, void *, void **);
        swap1_hr = ((CreateSwapChainForHwndFn)vtbl[15])(swap_factory,
            swap_device, swap_hwnd, &scd1, &fsd, 0, &swapchain1);
    }
    line("SwapForHwnd=", (U)swap1_hr);
    flag_line("SwapChain1=", swapchain1 != 0);
    void *comp_chain = 0;
    struct SwapChainDesc1 comp_desc = scd1;
    comp_desc.AlphaMode = DXGI_ALPHA_MODE_PREMULTIPLIED;
    HRESULT comp_hr = (HRESULT)0x80004005u;
    if (swap_factory && swap_device) {
        void **vtbl = *(void ***)swap_factory;
        typedef HRESULT (*CreateSwapChainForCompositionFn)(void *, void *,
            const struct SwapChainDesc1 *, void *, void **);
        comp_hr = ((CreateSwapChainForCompositionFn)vtbl[24])(swap_factory,
            swap_device, &comp_desc, 0, &comp_chain);
    }
    line("SwapForComposition=", (U)comp_hr);
    flag_line("CompChain=", comp_chain != 0);
    void *chain1_buf = 0;
    HRESULT chain1_getbuffer_hr = (HRESULT)0x80004005u;
    if (swap1_hr >= 0 && swapchain1) {
        void **svtbl = *(void ***)swapchain1;
        typedef HRESULT (*GetBufferFn)(void *, U, const struct Guid *, void **);
        chain1_getbuffer_hr = ((GetBufferFn)svtbl[9])(swapchain1, 0,
            &iid_texture2d, &chain1_buf);
    }
    line("Swap1GetBuffer=", (U)chain1_getbuffer_hr);
    flag_line("Swap1BackBuffer=", chain1_buf != 0);
    HRESULT chain1_present_hr = (HRESULT)0x80004005u;
    if (swap1_hr >= 0 && swapchain1) {
        void **svtbl = *(void ***)swapchain1;
        typedef HRESULT (*PresentFn)(void *, U, U);
        chain1_present_hr = ((PresentFn)svtbl[8])(swapchain1, 0, 0);
    }
    line("Swap1Present=", (U)chain1_present_hr);
    release(chain1_buf);
    release(comp_chain);
    release(swapchain1);
    if (swap_hr >= 0 && swapchain) {
        void **svtbl = *(void ***)swapchain;
        void *buf = 0;
        typedef HRESULT (*GetBufferFn)(void *, U, const struct Guid *, void **);
        HRESULT bhr = ((GetBufferFn)svtbl[9])(swapchain, 0, &iid_texture2d,
            &buf);
        line("SwapGetBuffer=", (U)bhr);
        flag_line("SwapBackBuffer=", buf != 0);
        void *rtv = 0;
        HRESULT rhr = (HRESULT)0x80004005u;
        if (bhr >= 0 && buf && swap_device) {
            void **dvtbl = *(void ***)swap_device;
            typedef HRESULT (*CreateRtvFn)(void *, void *, void *, void **);
            rhr = ((CreateRtvFn)dvtbl[9])(swap_device, buf, 0, &rtv);
        }
        line("SwapRtv=", (U)rhr);
        flag_line("SwapRtvPtr=", rtv != 0);
        HRESULT chr = (HRESULT)0x80004005u;
        if (rhr >= 0 && rtv && swap_context) {
            void **cvtbl = *(void ***)swap_context;
            const float clear[4] = {
                0x33 / 255.0f, 0x66 / 255.0f, 0xCC / 255.0f, 1.0f
            };
            typedef void (*ClearRtvFn)(void *, void *, const float *);
            ((ClearRtvFn)cvtbl[50])(swap_context, rtv, clear);
            chr = 0;
        }
        line("SwapClear=", (U)chr);
        HRESULT phr = (HRESULT)0x80004005u;
        if (chr >= 0) {
            typedef HRESULT (*PresentFn)(void *, U, U);
            phr = ((PresentFn)svtbl[8])(swapchain, 0, 0);
        }
        line("SwapPresent=", (U)phr);
        release(rtv);
        release(buf);
    }
    struct Tex2dDesc {
        U w, h, mip, arr, fmt, sc, sq, usage, bind, cpu, misc;
    };
    struct MappedSubresource {
        void *data;
        U row_pitch;
        U depth_pitch;
    };
    HRESULT rb_map_hr = (HRESULT)0x80004005u;
    U rb_pixel = 0;
    if (swap_device && swap_context) {
        void **dvt = *(void ***)swap_device;
        void **cvt = *(void ***)swap_context;
        struct Tex2dDesc rt_desc = {16, 16, 1, 1, 87, 1, 0, 0, 0x20, 0, 0};
        struct Tex2dDesc st_desc = {16, 16, 1, 1, 87, 1, 0, 3, 0, 0x20000, 0};
        void *rt_tex = 0, *st_tex = 0, *rb_rtv = 0;
        typedef HRESULT (*CreateTexFn)(void *, const struct Tex2dDesc *, void *, void **);
        typedef HRESULT (*CreateRtvFn)(void *, void *, void *, void **);
        typedef void (*ClearRtvFn)(void *, void *, const float *);
        typedef void (*CopyResFn)(void *, void *, void *);
        typedef void (*FlushFn)(void *);
        typedef HRESULT (*MapFn)(void *, void *, U, U, U, struct MappedSubresource *);
        typedef void (*UnmapFn)(void *, void *, U);
        if (((CreateTexFn)dvt[5])(swap_device, &rt_desc, 0, &rt_tex) >= 0 &&
            ((CreateTexFn)dvt[5])(swap_device, &st_desc, 0, &st_tex) >= 0 &&
            ((CreateRtvFn)dvt[9])(swap_device, rt_tex, 0, &rb_rtv) >= 0) {
            const float red[4] = {1.0f, 0.0f, 0.0f, 1.0f};
            ((ClearRtvFn)cvt[50])(swap_context, rb_rtv, red);
            ((CopyResFn)cvt[47])(swap_context, st_tex, rt_tex);
            ((FlushFn)cvt[111])(swap_context);
            struct MappedSubresource mapped = {0, 0, 0};
            rb_map_hr = ((MapFn)cvt[14])(swap_context, st_tex, 0, 1, 0, &mapped);
            if (rb_map_hr >= 0 && mapped.data) {
                rb_pixel = *(volatile U *)mapped.data;
                ((UnmapFn)cvt[15])(swap_context, st_tex, 0);
            }
        }
        release(rb_rtv);
        release(st_tex);
        release(rt_tex);
    }
    line("ReadbackMap=", (U)rb_map_hr);
    line("ReadbackPixel=", rb_pixel);
    release(swapchain);
    release(swap_factory);
    release(swap_context);
    release(swap_device);
    if (swap_hwnd)
        DestroyWindow(swap_hwnd);

    value_line("exit=", 0);
    ExitProcess(0);
}
