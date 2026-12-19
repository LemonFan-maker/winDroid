#define IMP __declspec(dllimport)
typedef unsigned long U32;
typedef unsigned short U16;
typedef void* P;
typedef const void* R;
IMP long RoInitialize(U32);
IMP void RoUninitialize(void);
IMP long WindowsCreateString(const U16*, U32, P*);
IMP long WindowsDeleteString(P);
IMP long RoGetActivationFactory(P, R, P*);
IMP long CoCreateInstance(R, P, U32, R, P*);
IMP long RegOpenKeyExW(P, const U16*, U32, U32, P*);
IMP long RegCloseKey(P);
IMP P GetStdHandle(U32);
IMP int WriteFile(P, R, U32, U32*, P);
IMP __declspec(noreturn) void ExitProcess(U32);
typedef U32 (*Release)(P);

static const U32 IID_Factory[] = {0x35, 0, 0xc0, 0x46000000};
static const U32 IID_Unknown[] = {0, 0, 0xc0, 0x46000000};
static const U32 CLSID_Immersive[] = {0xc2f03a33, 0x47fa21f5, 0x6315bbb4, 0x39f2a262};

static void wr(const char* s) {
    U32 n = 0, done;
    while (s[n])
        ++n;
    WriteFile(GetStdHandle((U32)-11), s, n, &done, 0);
}

static void result(const char* name, U32 value) {
    char s[] = "=0x00000000\n";
    for (int i = 0; i < 8; ++i)
        s[3 + i] = "0123456789abcdef"[(value >> (28 - 4 * i)) & 15];
    wr(name);
    wr(s);
}

static void release(P object) {
    if (object)
        ((Release)(*(P**)object)[2])(object);
}

static U32 factory(const char* label, const U16* name) {
    U32 length = 0;
    P string = 0, object = 0;
    while (name[length])
        ++length;
    long hr = WindowsCreateString(name, length, &string);
    if (hr >= 0) {
        hr = RoGetActivationFactory(string, IID_Factory, &object);
        WindowsDeleteString(string);
    }
    result(label, hr);
    U32 failed = hr < 0 || !object;
    release(object);
    return failed;
}

void ProbeEntry(void) {
    P key = 0, object = 0;
    long hr = RegOpenKeyExW((P)(long long)-2147483646,
        L"Software\\Microsoft\\WindowsRuntime\\ActivatableClassId\\"
        L"FileExplorerExtensions.AddressBarControlResources",
        0, 0x20019, &key);
    result("Registry.Machine.FileExp.AddressBar", hr);
    if (!hr)
        RegCloseKey(key);
    hr = RoInitialize(0);
    result("RoInitialize", hr);
    if (hr < 0)
        ExitProcess(16);
    U32 status =
        factory("FileExp.AddressBar", L"FileExplorerExtensions.AddressBarControlResources");
    status |= factory("FileExp.Metadata", L"FileExplorerExtensions.XamlMetaDataProvider") << 1;
    status |= factory("FileExp.Navigation", L"FileExplorerExtensions.NavigationContentExtension")
        << 2;
    status |= factory("WinUI.BreadcrumbBar", L"Microsoft.UI.Xaml.Controls.BreadcrumbBar") << 3;
    hr = CoCreateInstance(CLSID_Immersive, 0, 1, IID_Unknown, &object);
    result("IMMERSIVE_SHELL", hr);
    if (hr < 0 || !object)
        status |= 32;
    release(object);
    RoUninitialize();
    ExitProcess(status);
}
