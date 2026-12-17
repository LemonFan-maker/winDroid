#include <stdint.h>

typedef uint64_t H;
typedef uint32_t U;
typedef uint16_t W;
#define NT(fn, ...) __declspec(dllimport) U fn(__VA_ARGS__)
NT(NtQueryInformationToken, H, U, void *, U, U *);
NT(NtOpenProcessTokenEx, H, U, U, H *);
NT(NtOpenProcessToken, H, U, H *);
NT(NtDuplicateObject, H, H, H, H *, U, U, U);
NT(NtDuplicateToken, H, U, H, U, U, H *);
NT(NtCreateUserProcess, H *, H *, U, U, H, H, U, U, H, H *, const void *);
NT(NtSetInformationProcess, H, U, const void *, U);
NT(CreateProcessAsUserW, H, const W *, W *, H, H, U, U, H, H, H *, H *);
NT(GetLastError, void);
NT(NtClose, H);
NT(NtAllocateVirtualMemory, H, H *, H, H *, U, U);
NT(NtProtectVirtualMemory, H, H *, H *, U, U *);
NT(NtFreeVirtualMemory, H, H *, H *, U);
NT(NtWriteFile, H, H, H, H, H *, const char *, U, H, H);
NT(NtTerminateProcess, H, U);
NT(RtlQueryPackageIdentity, H, W *, H *, W *, H *, unsigned char *);
NT(RtlQueryTokenHostIdAsUlong64, H, H *);
NT(GetCurrentApplicationUserModelId, U *, W *);
NT(GetCurrentPackageFullName, U *, W *);
NT(GetApplicationUserModelIdFromToken, H, U *, W *);
NT(GetPackageFullNameFromToken, H, U *, W *);

static void report(const char *text, U size) {
    H io[2];
    NtWriteFile(8, 0, 0, 0, io, text, size, 0, 0);
}

#define SAY(s) report(s "\n", sizeof(s))
#define CHECK(expr) do { if (!(expr)) { SAY("[FAIL] " #expr); NtTerminateProcess(~(H)0, 1); } } while (0)

static U query(H token, void *buffer, U size, U *length) {
    return NtQueryInformationToken(token, 39, buffer, size, length);
}

static U rejected(const void *list) {
    H process = 0, thread = 0;
    H info[11] = {sizeof(info)};
    U status = NtCreateUserProcess(&process, &thread, 0x1fffff, 0x1fffff,
        0, 0, 0, 1, 0, info, list);
    CHECK(status && !process && !thread && !info[1]);
    return status;
}

static void created(const void *list) {
    H process = 0, thread = 0;
    H info[11] = {sizeof(info)};
    U status = NtCreateUserProcess(&process, &thread, 0x1fffff, 0x1fffff,
        0, 0, 0, 1, 0, info, list);
    CHECK(!status && process && thread && (U)info[1] == 7 && info[7]);
    CHECK(!NtTerminateProcess(process, 0));
    CHECK(!NtClose(thread) && !NtClose(process));
}

static U start(H token) {
    H startup[13] = {sizeof(startup)};
    H pi[3] = {0};
    W cmd[] = L"C:\\token.exe";
    if (!CreateProcessAsUserW(token, L"C:\\token.exe", cmd, 0, 0, 0, 4, 0, 0, startup, pi)) {
        U error = GetLastError();
        CHECK(error && !pi[0] && !pi[1]);
        return error;
    }
    CHECK(pi[0] && pi[1]);
    CHECK(!NtTerminateProcess(pi[0], 0));
    CHECK(!NtClose(pi[1]) && !NtClose(pi[0]));
    return 0;
}

static void failed_identity(H token, U attribute_error, U package_error, U win32_error) {
    H header[2] = {7, 9};
    U len = 0;
    CHECK(query(token, header, sizeof(header), &len) == attribute_error);
    CHECK(header[0] == 7 && header[1] == 9);
    W data[260];
    H capacity = sizeof(data);
    unsigned char packaged = 0;
    CHECK(RtlQueryPackageIdentity(token, data, &capacity, 0, 0, &packaged) == package_error);
    len = 260;
    CHECK(GetPackageFullNameFromToken(token, &len, data) == win32_error);
    len = 260;
    CHECK(GetApplicationUserModelIdFromToken(token, &len, data) == win32_error);
}

static void process_tokens(H closed) {
    H primary = 0, query_only = 0;
    CHECK(!NtOpenProcessTokenEx((H)-1, 11, 0, &primary) && primary);
    CHECK(!NtOpenProcessToken((H)-1, 8, &query_only) && query_only);
    CHECK(!start(0));
    CHECK(!start(primary));
    CHECK(start(query_only) == 5);
    CHECK(start(closed) == 6);

    static const W image[] = L"\\??\\C:\\token.exe";
    static const W bad_image[] = L"\\??\\C:\\bad.exe";
    H bad_list[5] = {40, 0x20005, sizeof(bad_image) - 2, (H)bad_image, 0};
    CHECK(rejected(bad_list) == 0xc000007b);
    H list[13] = {72, 0x20005, sizeof(image) - 2, (H)image, 0,
        0x60002, 8, primary, 0, 0x60002, 8, primary, 0};
    created(list);
    H reduced = 0, same = 0, none = 0;
    CHECK(!NtDuplicateObject((H)-1, primary, (H)-1, &reduced, 8, 0, 0));
    CHECK(!NtDuplicateObject((H)-1, primary, (H)-1, &same, 0, 0, 2));
    CHECK(!NtDuplicateObject((H)-1, primary, (H)-1, &none, 0, 0, 0));
    CHECK(start(reduced) == 5 && !start(same));
    list[7] = none;
    CHECK(rejected(list) == 0xc0000022);
    failed_identity(reduced, 0xc00000bb, 0xc0000225, 50);
    failed_identity(none, 0xc0000022, 0xc0000022, 5);
    failed_identity(closed, 0xc0000008, 0xc0000008, 6);
    failed_identity(8, 0xc0000008, 0xc0000008, 6);
    CHECK(!NtClose(none));
    SAY("[PASS] Token identity errors distinguish denied, invalid and missing");
    H copy = 0, limited = 0, other = 0;
    CHECK(NtDuplicateToken(reduced, 0, 0, 0, 1, &copy) == 0xc0000022 && !copy);
    CHECK(!NtDuplicateToken(same, 0, 0, 0, 1, &copy) && copy);
    CHECK(!NtDuplicateToken(primary, 10, 0, 0, 1, &limited) && limited);
    CHECK(!NtDuplicateToken(limited, 0, 0, 0, 1, &other) && other);
    CHECK(!NtClose(limited) && !NtClose(reduced) && !NtClose(same));
    list[7] = copy;
    created(list);
    list[7] = other;
    CHECK(rejected(list) == 0xc0000022);
    CHECK(!NtClose(copy) && !NtClose(other));
    list[7] = primary;
    created(list);
    list[7] = query_only;
    CHECK(rejected(list) == 0xc0000022);
    list[7] = (H)-4;
    CHECK(rejected(list) == 0xc0000022);
    list[7] = 8;
    CHECK(rejected(list) == 0xc0000024);
    list[7] = closed;
    CHECK(rejected(list) == 0xc0000008);
    list[7] = 0;
    CHECK(rejected(list) == 0xc0000008);
    list[7] = primary;
    list[6] = 4;
    CHECK(rejected(list) == 0xc000000d);
    list[6] = 8;
    list[5] = 0x20002;
    CHECK(rejected(list) == 0xc000000d);
    list[5] = 0x60002;
    list[0] = sizeof(list);
    CHECK(rejected(list) == 0xc000000d);
    list[0] = 71;
    CHECK(rejected(list) == 0xc000000d);
    list[0] = (H)-1;
    CHECK(rejected(list) == 0xc000000d);
    CHECK(rejected((const void *)(H)-8) == 0xc0000005);

    H assignment[2] = {primary, 0};
    CHECK(NtSetInformationProcess((H)-1, 9, assignment, 16) == 0xc00000bb);
    CHECK(NtSetInformationProcess((H)-1, 9, assignment, 8) == 0xc0000004);
    CHECK(NtSetInformationProcess((H)-1, 9, 0, 16) == 0xc0000005);
    assignment[0] = closed;
    CHECK(NtSetInformationProcess((H)-1, 9, assignment, 16) == 0xc0000008);
    CHECK(!NtClose(query_only) && !NtClose(primary));
    H max_tok = 0;
    U priv_buf[128] = {0};
    U priv_len = 0;
    CHECK(!NtOpenProcessToken((H)-1, 0x02000000u, &max_tok) && max_tok);
    CHECK(!NtQueryInformationToken(max_tok, 3, priv_buf, sizeof(priv_buf), &priv_len) && priv_buf[0] > 0);
    U tagged_buf[128] = {0};
    U tagged_len = 0;
    CHECK(!NtQueryInformationToken(max_tok | 2, 3, tagged_buf, sizeof(tagged_buf), &tagged_len));
    CHECK(tagged_len == priv_len && tagged_buf[0] == priv_buf[0]);
    CHECK(!NtClose(max_tok));
    SAY("[PASS] Explicit tokens never fall back to the default process identity");
}

void Entry(void) {
    U length = 0;
    H output[3] = {7, 8, 9};
    for (H h = (H)-6; h <= (H)-4; h += 2) {
        CHECK(query(h, 0, 0, &length) == 0xc0000023 && length == 16);
        output[0] = 7;
        output[1] = 8;
        CHECK(query(h, output, 15, &length) == 0xc0000023 && length == 16);
        CHECK(output[0] == 7 && output[1] == 8);
        CHECK(!query(h, output, sizeof(output), &length) && length == 16);
        CHECK(output[0] == 1 && !output[1] && output[2] == 9);
    }
    H real = 0;
    CHECK(!NtOpenProcessTokenEx((H)-1, 8, 0, &real) && real);
    CHECK(query(real, output, 16, &length) == 0xc00000bb);
    CHECK(!NtClose(real));
    CHECK(query(real, output, 16, &length) == 0xc0000008);
    CHECK(query(8, output, 16, &length) == 0xc0000008);
    CHECK(query((H)-5, output, 16, &length) == 0xc000007c);
    const H self = (H)-4;
    CHECK(query(self, 0, 16, &length) == 0xc0000005);
    CHECK(query(self, output, 16, 0) == 0xc0000005);
    CHECK(query(self, (void *)(H)-8, 16, &length) == 0xc0000005);

    H region = 0;
    H size = 131072;
    CHECK(!NtAllocateVirtualMemory((H)-1, &region, 0, &size, 0x3000, 4));
    H split = region + 65536;
    H bytes = 65536;
    U old = 0;
    volatile H *edge = (H *)(split - 8);
    *edge = 0x12345678;
    CHECK(!NtProtectVirtualMemory((H)-1, &split, &bytes, 2, &old));
    CHECK(!query(self, (void *)region, 16, &length));
    CHECK(query(self, (void *)(split - 8), 16, &length) == 0xc0000005);
    CHECK(*edge == 0x12345678);
    CHECK(query(self, output, 16, (U *)split) == 0xc0000005);
    CHECK(!NtFreeVirtualMemory((H)-1, &split, &bytes, 0x4000));
    CHECK(query(self, (void *)split, 16, &length) == 0xc0000005);
    bytes = 0;
    CHECK(!NtFreeVirtualMemory((H)-1, &region, &bytes, 0x8000));

    W buffer[260];
    H capacity = sizeof(buffer);
    unsigned char packaged = 0;
    CHECK(RtlQueryPackageIdentity(self, buffer, &capacity, 0, 0, &packaged) == 0xc0000225);
    H host = 0;
    CHECK(RtlQueryTokenHostIdAsUlong64(self, &host) == 0xc0000225);
    length = 260;
    CHECK(GetCurrentPackageFullName(&length, buffer) == 0x3d54);
    length = 0;
    CHECK(GetCurrentApplicationUserModelId(&length, 0) == 0x3d57);
    length = 130;
    CHECK(GetCurrentApplicationUserModelId(&length, buffer) == 0x3d57);
    process_tokens(real);
    SAY("[PASS] Empty token attributes, no package, no application identity");
    NtTerminateProcess((H)-1, 0);
}
