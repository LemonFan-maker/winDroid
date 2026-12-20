#include <stdint.h>

typedef uint32_t U;
typedef uint64_t H;
typedef uint16_t W;
typedef struct {
    uint16_t length;
    uint16_t capacity;
    const W* buffer;
} Name;
typedef struct {
    U size;
    H root;
    Name* name;
    U attributes;
    H security;
    H qos;
} Attributes;
typedef struct {
    H status;
    H information;
} Result;
typedef struct {
    U size;
    U flags;
    H filter;
    U bytes;
    U header;
} Query;

__declspec(dllimport) U NtCreateFile(H*, U, Attributes*, Result*, H, U, U, U, U, H, U);
__declspec(dllimport) U NtOpenFile(H*, U, Attributes*, Result*, U, U);
__declspec(dllimport) U NtDeviceIoControlFile(H, H, H, H, Result*, U, const void*, U, void*, U);
__declspec(dllimport) U NtQueryVolumeInformationFile(H, Result*, void*, U, U);
__declspec(dllimport) U NtQueryInformationFile(H, Result*, void*, U, U);
__declspec(dllimport) U NtSetInformationFile(H, Result*, void*, U, U);
__declspec(dllimport) U NtQuerySecurityObject(H, U, void*, U, U*);
__declspec(dllimport) U NtSetSecurityObject(H, U, void*);
__declspec(dllimport) U NtQueryObject(H, U, void*, U, U*);
__declspec(dllimport) U NtDuplicateObject(H, H, H, H*, U, U, U);
__declspec(dllimport) U NtLockFile(H, H, H, H, Result*, H*, H*, U, U, U);
__declspec(dllimport) U NtUnlockFile(H, Result*, H*, H*, U);
__declspec(dllimport) U NtCreateEvent(H*, U, void*, U, U);
__declspec(dllimport) U NtWaitForSingleObject(H, U, H*);
__declspec(dllimport) U NtClose(H);
__declspec(dllimport) U CM_Get_Device_ID_List_SizeW(U*, const W*, U);
__declspec(dllimport) U CM_Get_Device_ID_ListW(const W*, W*, U, U);
__declspec(dllimport) H GetStdHandle(U);
__declspec(dllimport) U WriteFile(H, const void*, U, U*, void*);
__declspec(dllimport) __declspec(noreturn) void ExitProcess(U);

#define check(expr) do { if (!(expr)) ExitProcess(__LINE__); } while (0)

static W ids[65536];
#ifndef CMAPI_ENUM_ONLY
static const W path[] = L"\\Device\\DeviceApi\\CMApi";
static const W notify_path[] = L"\\Device\\DeviceApi\\CMNotify";
static const W sibling[] = L"\\Device\\DeviceApi\\NoSuchDevice";
static U output[32778];
static const U code = 0x470803;
static const U denied = 0xc0000022;
static const U invalid = 0xc000000d;
static const U bad_request = 0xc0000010;
static const U bad_pointer = 0xc0000005;
static const U unsupported = 0xc00000bb;
static const U read = 0x80000000;
#endif

void Entry(void) {
    U n = 0;
    check(CM_Get_Device_ID_List_SizeW(&n, 0, 0) == 0);
    check(n > 2 && n <= sizeof(ids) / sizeof(W));
    ids[n-1] = 1;
    check(CM_Get_Device_ID_ListW(0, ids, n-1, 0) == 0x1a);
    check(CM_Get_Device_ID_ListW(0, ids, n, 0) == 0);
    check(ids[0] && !ids[n-1] && !ids[n-2]);
    U present = 0;
    check(CM_Get_Device_ID_List_SizeW(&present, 0, 0x100) != 0);

#ifndef CMAPI_ENUM_ONLY
    Name name = {sizeof(path)-2, sizeof(path), path};
    Attributes oa = {sizeof(oa), 0, &name, 0, 0, 0};
    H file = 0, other = 0, kept = 0, event = 0;
    Result io = {1, 2};
    check(NtCreateFile(&file, 0xc0000000, &oa, &io, 0, 0, 0, 1, 0, 0, 0) == denied);
    check(NtCreateFile(&file, read, &oa, &io, 0, 0, 0, 2, 0, 0, 0) != 0);
    check(NtOpenFile(&file, read, &oa, &io, 0, 1) != 0);
    check(NtOpenFile(&file, read, &oa, 0, 0, 0) == bad_pointer);
    check(NtOpenFile((H*)1, read, &oa, &io, 0, 0) == bad_pointer);
    check(NtOpenFile(&file, read, (Attributes*)1, &io, 0, 0) == bad_pointer);
    oa.name = (Name*)1;
    check(NtOpenFile(&file, read, &oa, &io, 0, 0) == bad_pointer);
    oa.name = &name;
    name.buffer = (W*)1;
    check(NtOpenFile(&file, read, &oa, &io, 0, 0) == bad_pointer);
    name.buffer = path;
    name.capacity = name.length-2;
    check(NtOpenFile(&file, read, &oa, &io, 0, 0) == invalid);
    name.capacity = sizeof(path);
    oa.root = 1;
    check(NtOpenFile(&file, read, &oa, &io, 0, 0) != 0);
    oa.root = 0;
    name = (Name){sizeof(sibling)-2, sizeof(sibling), sibling};
    check(NtOpenFile(&file, read, &oa, &io, 0, 0) != 0);
    check(!file && io.status == 1 && io.information == 2);
    name = (Name){sizeof(notify_path)-2, sizeof(notify_path), notify_path};
    check(NtOpenFile(&file, read, &oa, &io, 0, 0) == 0 && file);
    static uint8_t notify_in[520];
    H notify_id = 0;
    check(NtDeviceIoControlFile(file, 0, 0, 0, &io, 0x00470800, notify_in, 16, &notify_id, sizeof(notify_id)) == invalid);
    check(NtDeviceIoControlFile(file, 0, 0, 0, &io, 0x00470800, notify_in, sizeof(notify_in), &notify_id, sizeof(notify_id)) == 0);
    check(notify_id != 0 && io.information == sizeof(notify_id));
    check(NtDeviceIoControlFile(file, 0, 0, 0, &io, 0x0047080c, 0, 0, 0, 0) == 0);
    check(NtDeviceIoControlFile(file, 0, 0, 0, &io, 0x00470804, 0, 0, 0, 0) == bad_request);
    check(NtClose(file) == 0);
    file = 0;
    name = (Name){sizeof(path)-2, sizeof(path), path};
    check(NtOpenFile(&file, read, &oa, &io, 0, 0) == 0 && file);
    check(io.status == 0 && io.information == 1);
    U meta[32];
    check(NtQueryObject(file, 0, meta, sizeof(meta), 0) == 0 && meta[1] == 0x120089);
    check(NtQueryObject(file, 1, meta, sizeof(meta), 0) == 0);
    Name* object = (Name*)meta;
    check(object->length == name.length);
    for (U i = 0; i < name.length / 2; ++i) check(object->buffer[i] == path[i]);
    check(NtDuplicateObject(0, file, -1, &other, 0, 0, 2) == unsupported);
    check(NtDuplicateObject(-1, file, 0, &other, 0, 0, 2) == unsupported);
    check(NtDuplicateObject(-1, file, -1, &other, 0, 0, 1) == unsupported);
    check(!other);
    check(NtDuplicateObject(-1, file, -1, &other, 0x80, 0, 0) == 0);
    check(NtQueryObject(other, 0, meta, sizeof(meta), 0) == 0 && meta[1] == 0x80);
    check(NtDuplicateObject(-1, file, -1, &kept, 0, 0, 2) == 0);
    check(NtCreateEvent(&event, 0x1f0003, 0, 0, 0) == 0);
    H zero = 0, one = 1;
    Query q = {24, 0, 0, 0, 20};
    io = (Result){1, 2};
    output[0] = 9;
    check(NtQueryVolumeInformationFile(file, &io, output, 80, 1) == bad_request);
    check(NtQueryInformationFile(file, &io, output, 80, 4) != 0);
    check(NtSetInformationFile(file, &io, output, 80, 14) != 0);
    check(NtQuerySecurityObject(file, 4, output, 80, 0) != 0);
    check(NtSetSecurityObject(file, 4, output) != 0);
    check(NtLockFile(file, 0, 0, 0, &io, &zero, &one, 0, 1, 1) != 0);
    check(NtUnlockFile(file, &io, &zero, &one, 0) != 0);
    check(NtDeviceIoControlFile(file, 0, 0, 0, &io, code+4, &q, 24, output, 20) == bad_request);
    check(NtDeviceIoControlFile(file, event, 0, 0, &io, code, &q, 24, output, 20) == unsupported);
    check(NtWaitForSingleObject(event, 0, &zero) == 0x102);
    check(NtDeviceIoControlFile(file, 0, 1, 0, &io, code, &q, 24, output, 20) == unsupported);
    check(NtDeviceIoControlFile(file, 0, 0, 1, &io, code, &q, 24, output, 20) == unsupported);
    check(NtDeviceIoControlFile(other, 0, 0, 0, &io, code, &q, 24, output, 20) == denied);
    check(NtDeviceIoControlFile(file, 0, 0, 0, &io, code, &q, 23, output, 20) == invalid);
    check(NtDeviceIoControlFile(file, 0, 0, 0, &io, code, &q, 24, output, 19) == invalid);
    check(NtDeviceIoControlFile(file, 0, 0, 0, 0, code, &q, 24, output, 20) == bad_pointer);
    check(NtDeviceIoControlFile(file, 0, 0, 0, &io, code, 0, 24, output, 20) == bad_pointer);
    check(NtDeviceIoControlFile(file, 0, 0, 0, &io, code, &q, 24, 0, 20) == bad_pointer);
    check(NtDeviceIoControlFile(file, 0, 0, 0, &io, code, &q, 24, output, 0xffffffff) == bad_pointer);
    check(NtDeviceIoControlFile(file, 0, 0, 0, &io, code, &q, 0xffffffff, output, 20) == bad_pointer);
    check(NtDeviceIoControlFile(file, 0, 0, 0, &io, code, &q, 24, (char*)output+1, 20) == 0x80000002);
    q.header = 16;
    check(NtDeviceIoControlFile(file, 0, 0, 0, &io, code, &q, 24, output, 20) == invalid);
    q.header = 20;
    q.size = 20;
    check(NtDeviceIoControlFile(file, 0, 0, 0, &io, code, &q, 24, output, 20) == invalid);
    q.size = 24;
    q.flags = 1;
    check(NtDeviceIoControlFile(file, 0, 0, 0, &io, code, &q, 24, output, 20) == unsupported);
    q.flags = 0;
    q.filter = 1;
    check(NtDeviceIoControlFile(file, 0, 0, 0, &io, code, &q, 24, output, 20) == unsupported);
    q.filter = 0;
    check(NtClose(file) == 0);
    check(NtDeviceIoControlFile(file, 0, 0, 0, &io, code, &q, 24, output, 20) == 0xc0000008);
    check(io.status == 1 && io.information == 2 && output[0] == 9);
    check(NtDeviceIoControlFile(kept, 0, 0, 0, &io, code, &q, 24, output, 20) == 0);
    check(io.status == 0 && io.information == 20);
    check(output[0] == 20 && output[1] == 0xc0000023 && output[2] == n*2 && !output[3]);
    W* payload = (W*)(output+4);
    payload[n] = 91;
    check(NtDeviceIoControlFile(kept, 0, 0, 0, &io, code, &q, 24, output, 20+n*2) == 0);
    check(!io.status && io.information == 20+n*2 && output[0] == 20 && !output[1]);
    check(output[2] == n*2 && !output[3] && payload[n] == 91);
    for (U i = 0; i < n; ++i) check(payload[i] == ids[i]);
    check(NtClose(kept) == 0 && NtClose(other) == 0 && NtClose(event) == 0);
#endif
    U wrote;
    check(WriteFile(GetStdHandle((U)-11), ids, 2*n, &wrote, 0) && wrote == 2*n);
    ExitProcess(0);
}
