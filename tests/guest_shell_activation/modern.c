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
IMP P GetModuleHandleW(const U16*);
IMP P GetProcAddress(P, const char*);
IMP P GetProcessHeap(void);
IMP int HeapFree(P, U32, P);
IMP __declspec(noreturn) void ExitProcess(U32);
typedef U32 (*Release)(P);
typedef long (*CreateDependency)(P, const U16*, unsigned long long, U32, U32, const U16*, U32, U16**);
typedef long (*AddDependency)(const U16*, int, U32, P*, U16**);
typedef long (*RemoveDependency)(P);
typedef long (*DeleteDependency)(const U16*);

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
    char line[80];
    U32 n = 0;
    while (n < sizeof(line) - 12 && name[n]) {
        line[n] = name[n];
        ++n;
    }
    line[n++] = '=';
    line[n++] = '0';
    line[n++] = 'x';
    for (int i = 0; i < 8; ++i)
        line[n++] = "0123456789abcdef"[(value >> (28 - 4 * i)) & 15];
    line[n++] = '\n';
    line[n] = 0;
    wr(line);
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
    if (hr >= 0 && !object) hr = (long)0x8000ffffu;
    result(label, hr);
    release(object);
    return hr < 0;
}

static U32 breadcrumb(void) {
    P module = GetModuleHandleW(L"KernelBase.dll");
    if (!module) {
        result("WinUI.PackageDependencyApi", 0x8007007eu);
        return 1;
    }
    CreateDependency create = (CreateDependency)GetProcAddress(module, "TryCreatePackageDependency");
    AddDependency add = (AddDependency)GetProcAddress(module, "AddPackageDependency");
    RemoveDependency remove = (RemoveDependency)GetProcAddress(module, "RemovePackageDependency");
    DeleteDependency drop = (DeleteDependency)GetProcAddress(module, "DeletePackageDependency");
    if (!create || !add || !remove || !drop) {
        result("WinUI.PackageDependencyApi", 0x8007007fu);
        return 1;
    }
    U16* id = 0;
    long hr = create(0, L"Microsoft.UI.Xaml.CBS_8wekyb3d8bbwe", 0, 0, 0, 0, 0, &id);
    if (hr >= 0 && !id) hr = (long)0x8000ffffu;
    result("WinUI.TryCreatePackageDependency", hr);
    if (hr < 0) return 1;

    U16* full_name = 0;
    P context = 0;
    hr = add(id, 0, 0, &context, &full_name);
    if (hr >= 0 && !context) hr = (long)0x8000ffffu;
    result("WinUI.AddPackageDependency", hr);
    U32 failed = 1;
    if (hr >= 0) failed = factory("WinUI.BreadcrumbBar", L"Microsoft.UI.Xaml.Controls.BreadcrumbBar");
    if (context) remove(context);
    drop(id);
    P heap = GetProcessHeap();
    if (full_name) HeapFree(heap, 0, full_name);
    HeapFree(heap, 0, id);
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
    status |= breadcrumb() << 3;
    hr = CoCreateInstance(CLSID_Immersive, 0, 1, IID_Unknown, &object);
    result("IMMERSIVE_SHELL", hr);
    if (hr < 0 || !object)
        status |= 32;
    release(object);
    RoUninitialize();
    ExitProcess(status);
}
