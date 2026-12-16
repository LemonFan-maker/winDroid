typedef unsigned char U8;
typedef unsigned short U16;
typedef unsigned long U32;
typedef void* Handle;

__declspec(dllimport) Handle GetStdHandle(U32);
__declspec(dllimport) int WriteFile(Handle, const void*, U32, U32*, Handle);
__declspec(dllimport) __declspec(noreturn) void ExitProcess(U32);
__declspec(dllimport) U32 GetLastError(void);
__declspec(dllimport) int CryptAcquireContextW(Handle*, const U16*, const U16*, U32, U32);
__declspec(dllimport) int CryptCreateHash(Handle, U32, Handle, U32, Handle*);
__declspec(dllimport) int CryptHashData(Handle, const U8*, U32, U32);
__declspec(dllimport) int CryptGetHashParam(Handle, U32, U8*, U32*, U32);
__declspec(dllimport) int CryptDestroyHash(Handle);
__declspec(dllimport) int CryptReleaseContext(Handle, U32);
__declspec(dllimport) U32 BCryptOpenAlgorithmProvider(Handle*, const U16*, const U16*, U32);
__declspec(dllimport) U32 BCryptGetProperty(Handle, const U16*, U8*, U32, U32*, U32);
__declspec(dllimport) U32 BCryptCreateHash(Handle, Handle*, U8*, U32, U8*, U32, U32);
__declspec(dllimport) U32 BCryptHashData(Handle, const U8*, U32, U32);
__declspec(dllimport) U32 BCryptFinishHash(Handle, U8*, U32, U32);
__declspec(dllimport) U32 BCryptDestroyHash(Handle);
__declspec(dllimport) U32 BCryptCloseAlgorithmProvider(Handle, U32);

__declspec(dllimport) U32 BCryptGenerateKeyPair(Handle, Handle*, U32, U32);
__declspec(dllimport) U32 BCryptFinalizeKeyPair(Handle, U32);
__declspec(dllimport) U32 BCryptSignHash(Handle, void*, U8*, U32, U8*, U32, U32*, U32);
__declspec(dllimport) U32 BCryptVerifySignature(Handle, void*, U8*, U32, U8*, U32, U32);
__declspec(dllimport) U32 BCryptDestroyKey(Handle);

static void print(const char* text) {
    U32 size = 0;
    U32 written;
    while (text[size]) ++size;
    WriteFile(GetStdHandle((U32)-11), text, size, &written, 0);
}

static int fail(const char* name, U32 status) {
    char hex[] = " 0x00000000\n";
    for (int i = 0; i < 8; ++i)
        hex[3 + i] = "0123456789abcdef"[(status >> (28 - 4 * i)) & 15];
    print("[FAIL] ");
    print(name);
    print(hex);
    return 1;
}

static int verify(const U8* digest, U32 len) {
    const char* expected = len ?
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" :
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const char* hex = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        if (hex[digest[i] >> 4] != expected[2 * i] ||
            hex[digest[i] & 15] != expected[2 * i + 1])
            return fail("SHA256 digest differs at byte", i);
    }
    print(len ? "[PASS] abc\n" : "[PASS] empty\n");
    return 0;
}

static int capi(U32 len) {
    Handle provider = 0;
    Handle hash = 0;
    U8 digest[32];
    U32 size = sizeof(digest);
    if (!CryptAcquireContextW(&provider, 0, 0, 24, 0xf0000040))
        return fail("CryptAcquireContextW", GetLastError());
    int result = 0;
    if (!CryptCreateHash(provider, 0x800c, 0, 0, &hash))
        result = fail("CryptCreateHash", GetLastError());
    else if (!CryptHashData(hash, (const U8*)"abc", len, 0))
        result = fail("CryptHashData", GetLastError());
    else if (!CryptGetHashParam(hash, 2, digest, &size, 0))
        result = fail("CryptGetHashParam", GetLastError());
    else if (size != sizeof(digest))
        result = fail("CryptGetHashParam size", size);
    else
        result = verify(digest, len);
    if (hash && !CryptDestroyHash(hash))
        result = fail("CryptDestroyHash", GetLastError());
    if (!CryptReleaseContext(provider, 0))
        result = fail("CryptReleaseContext", GetLastError());
    return result;
}

static int rsa(U8* digest) {
    Handle provider = 0;
    Handle key = 0;
    U32 status = BCryptOpenAlgorithmProvider(&provider, L"RSA", 0, 0);
    if (status) return fail("BCryptOpenAlgorithmProvider RSA", status);
    const U16* padding = L"SHA256";
    U8 signature[256];
    U32 size = 0;
    int result = 0;
    if ((status = BCryptGenerateKeyPair(provider, &key, 2048, 0)))
        result = fail("BCryptGenerateKeyPair", status);
    else if ((status = BCryptFinalizeKeyPair(key, 0)))
        result = fail("BCryptFinalizeKeyPair", status);
    else if ((status = BCryptSignHash(key, &padding, digest, 32,
        signature, sizeof(signature), &size, 2)))
        result = fail("BCryptSignHash", status);
    else if (size != sizeof(signature))
        result = fail("BCryptSignHash size", size);
    else if ((status = BCryptVerifySignature(key, &padding, digest, 32,
        signature, size, 2)))
        result = fail("BCryptVerifySignature", status);
    else {
        signature[16] ^= 1;
        status = BCryptVerifySignature(key, &padding, digest, 32,
            signature, size, 2);
        if (status != 0xc000a000)
            result = fail("BCryptVerifySignature modified", status);
        else
            print("[PASS] RSA-2048 signature accepted, modified signature rejected\n");
    }
    if (key && (status = BCryptDestroyKey(key)))
        result = fail("BCryptDestroyKey", status);
    if ((status = BCryptCloseAlgorithmProvider(provider, 0)))
        result = fail("BCryptCloseAlgorithmProvider RSA", status);
    return result;
}

static int cng(U32 len) {
    Handle provider = 0;
    Handle hash = 0;
    U8 digest[32];
    U8 object[2048];
    U32 size = 0;
    U32 returned = 0;
    U32 status = BCryptOpenAlgorithmProvider(&provider, L"SHA256", 0, 0);
    if (status) return fail("BCryptOpenAlgorithmProvider", status);
    int result = 0;
    status = BCryptGetProperty(provider, L"ObjectLength", (U8*)&size,
        sizeof(size), &returned, 0);
    if (status)
        result = fail("BCryptGetProperty", status);
    else if (returned != sizeof(size) || !size || size > sizeof(object))
        result = fail("BCryptGetProperty size", size);
    else if ((status = BCryptCreateHash(provider, &hash, object, size, 0, 0, 0)))
        result = fail("BCryptCreateHash", status);
    else if ((status = BCryptHashData(hash, (const U8*)"abc", len, 0)))
        result = fail("BCryptHashData", status);
    else if ((status = BCryptFinishHash(hash, digest, sizeof(digest), 0)))
        result = fail("BCryptFinishHash", status);
    else
        result = verify(digest, len);
    if (!result && len) result = rsa(digest);
    if (hash && (status = BCryptDestroyHash(hash)))
        result = fail("BCryptDestroyHash", status);
    if ((status = BCryptCloseAlgorithmProvider(provider, 0)))
        result = fail("BCryptCloseAlgorithmProvider", status);
    return result;
}

__declspec(dllimport) U8 SystemFunction036(U8*, U32);
__declspec(dllimport) U32 BCryptRegisterConfigChangeNotify(Handle*);
__declspec(dllimport) U32 BCryptUnregisterConfigChangeNotify(Handle);
__declspec(dllimport) long CoInitializeEx(Handle, U32);
__declspec(dllimport) void CoUninitialize(void);
__declspec(dllimport) void CoTaskMemFree(Handle);
__declspec(dllimport) long PSGetPropertyDescriptionListFromString(const U16*, const void*, Handle*);
__declspec(dllimport) long PSGetPropertyDescriptionByName(const U16*, const void*, Handle*);
__declspec(dllimport) long PSGetPropertyDescription(const void*, const void*, Handle*);
__declspec(dllimport) long PSGetPropertyKeyFromName(const U16*, void*);
__declspec(dllimport) long PSGetNameFromPropertyKey(const void*, U16**);

static int entropy(void) {
    U8 first[34] = {0};
    U8 next[34] = {0};
    first[0] = next[0] = 0x12;
    first[33] = next[33] = 0x34;
    if (!SystemFunction036(first + 1, 32) || !SystemFunction036(next + 1, 32))
        return fail("RtlGenRandom", GetLastError());
    if (first[0] != 0x12 || next[0] != 0x12 || first[33] != 0x34 || next[33] != 0x34)
        return fail("RtlGenRandom guards", 0);
    for (U32 i = 1; i <= 32; ++i) {
        if (first[i] != next[i]) {
            print("[PASS] RtlGenRandom\n");
            return 0;
        }
    }
    return fail("RtlGenRandom repeated output", 0);
}

static int changes(void) {
    Handle event = 0;
    U32 status = BCryptRegisterConfigChangeNotify(&event);
    if (status || !event) return fail("BCryptRegisterConfigChangeNotify", status);
    status = BCryptUnregisterConfigChangeNotify(event);
    if (status) return fail("BCryptUnregisterConfigChangeNotify", status);
    print("[PASS] Config change registration\n");
    return 0;
}

typedef U32 (*Release)(Handle);
typedef long (*GetCount)(Handle, U32*);
#define SLOT(p,i,T) ((T)(*(Handle**)(p))[i])

static const U32 iid_list[] = {0x1f9fc1d0, 0x4b26c39b, 0x19017f81, 0x0e44d367};
static const U32 iid_desc[] = {0x6f79d558, 0x45493e96, 0x757dd1a1, 0x148828d2};

static int columns(const U16* names, U32 expected) {
    Handle list = 0;
    long hr = PSGetPropertyDescriptionListFromString(names, iid_list, &list);
    U32 count = 0;
    if (list) {
        if (hr == 0) hr = SLOT(list, 3, GetCount)(list, &count);
        SLOT(list, 2, Release)(list);
    }
    if (hr != 0) return fail("PSGetPropertyDescriptionListFromString", hr);
    if (count != expected) return fail("Column count", count);
    print(expected == 4 ? "[PASS] Four columns\n" : "[PASS] Fifteen columns\n");
    return 0;
}

static int lookup(void) {
    const U32 key[] = {0xb725f130, 0x101a47ef, 0x6002f1a5, 0xaceb9e8c, 10};
    const U16* name = L"System.ItemNameDisplay";
    U32 found[5] = {0};
    long hr = PSGetPropertyKeyFromName(name, found);
    if (hr) return fail("PSGetPropertyKeyFromName", hr);
    for (U32 i = 0; i < 5; ++i)
        if (found[i] != key[i]) return fail("Wrong key", i);
    Handle desc = 0;
    hr = PSGetPropertyDescriptionByName(name, iid_desc, &desc);
    if (hr || !desc) return fail("PSGetPropertyDescriptionByName", hr);
    SLOT(desc, 2, Release)(desc);
    desc = 0;
    hr = PSGetPropertyDescription(key, iid_desc, &desc);
    if (hr || !desc) return fail("PSGetPropertyDescription", hr);
    SLOT(desc, 2, Release)(desc);
    U16* s = 0;
    hr = PSGetNameFromPropertyKey(key, &s);
    if (hr || !s) return fail("PSGetNameFromPropertyKey", hr);
    U32 i = 0;
    while (name[i] && name[i] == s[i]) ++i;
    int same = name[i] == s[i];
    CoTaskMemFree(s);
    if (!same) return fail("Wrong name", i);
    print("[PASS] System.ItemNameDisplay name, key and descriptions\n");
    return 0;
}

void ProbeEntry(void) {
    int errors = entropy();
    errors += changes();
    print("CryptoAPI SHA256\n");
    errors += capi(0);
    errors += capi(3);
    print("CNG SHA256\n");
    errors += cng(0);
    errors += cng(3);
    long hr = CoInitializeEx(0, 2);
    if (hr < 0) ExitProcess(errors + fail("CoInitializeEx", hr));
    errors += columns(L"prop:0System.ItemNameDisplay;0System.Size;"
        L"0System.ItemType;0System.DateModified", 4);
    errors += columns(L"prop:System.ItemNameDisplay;System.Size;"
        L"System.ItemType;System.DateModified", 4);
    errors += columns(L"prop:0System.ItemNameDisplay;0System.Size;"
        L"0System.ItemType;0System.DateModified;1System.DateCreated;"
        L"1System.DateAccessed;1System.FileAttributes;1System.PerceivedType;"
        L"1System.FileOwner;1System.Keywords;1System.Rating;1System.Author;"
        L"1System.Title;1System.Comment;1System.FileDescription", 15);
    errors += lookup();
    CoUninitialize();
    ExitProcess(errors);
}
