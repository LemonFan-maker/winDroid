#include <stdint.h>

typedef uint32_t NTSTATUS;
typedef uint32_t ULONG;
typedef uint64_t HANDLE;
typedef uint64_t SIZE_T;

typedef struct {
    uint16_t Length;
    uint16_t MaximumLength;
    const uint16_t *Buffer;
} UNICODE_STRING;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    const UNICODE_STRING *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OBJECT_ATTRIBUTES;

typedef struct {
    union {
        NTSTATUS Status;
        void *Pointer;
    };
    SIZE_T Information;
} IO_STATUS_BLOCK;

typedef struct {
    void *BaseAddress;
    void *AllocationBase;
    ULONG AllocationProtect;
    uint16_t PartitionId;
    SIZE_T RegionSize;
    ULONG State;
    ULONG Protect;
    ULONG Type;
} MEMORY_BASIC_INFORMATION;

typedef struct {
    void *ImageBase;
    SIZE_T SizeOfImage;
    ULONG ImageFlags;
} MEMORY_IMAGE_INFORMATION;

typedef struct {
    void *AllocationBase;
    ULONG AllocationProtect;
    ULONG RegionType;
    SIZE_T RegionSize;
    SIZE_T CommitSize;
    SIZE_T PartitionId;
    SIZE_T NodePreference;
} MEMORY_REGION_INFORMATION;

_Static_assert(sizeof(MEMORY_REGION_INFORMATION) == 48, "MEMORY_REGION_INFORMATION size");

typedef struct {
    uint8_t *base;
    SIZE_T size;
} View;

#define NT(name, number, ...) \
    extern NTSTATUS name(__VA_ARGS__); \
    __asm__(".section .text.syscalls,\"xr\"\n.align 2\n.global " #name \
        "\n" #name ":\nsvc #" #number "\nret\n");

NT(NtWriteFile, 0x08, HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, const void *, ULONG, const int64_t *, const ULONG *)
NT(NtClose, 0x0f, HANDLE)
NT(NtAllocateVirtualMemory, 0x18, HANDLE, void **, SIZE_T, SIZE_T *, ULONG, ULONG)
NT(NtFreeVirtualMemory, 0x1e, HANDLE, void **, SIZE_T *, ULONG)
NT(NtQueryVirtualMemory, 0x23, HANDLE, const void *, ULONG, void *, SIZE_T, SIZE_T *)
NT(NtMapViewOfSection, 0x28, HANDLE, HANDLE, void **, SIZE_T, SIZE_T, const int64_t *, SIZE_T *, ULONG, ULONG, ULONG)
NT(NtUnmapViewOfSection, 0x2a, HANDLE, const void *)
NT(NtTerminateProcess, 0x2c, HANDLE, NTSTATUS)
NT(NtOpenFile, 0x33, HANDLE *, ULONG, const OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG)
NT(NtDuplicateObject, 0x3c, HANDLE, HANDLE, HANDLE, HANDLE *, ULONG, ULONG, ULONG)
NT(NtCreateSection, 0x4a, HANDLE *, ULONG, const OBJECT_ATTRIBUTES *, const int64_t *, ULONG, ULONG, HANDLE)
NT(NtAreMappedFilesTheSame, 0x90, const void *, const void *)

#define CURRENT_PROCESS (~(HANDLE)0)
#define STATUS_SUCCESS 0u
#define STATUS_UNSUCCESSFUL 0xc0000001u
#define STATUS_INVALID_HANDLE 0xc0000008u
#define STATUS_INVALID_PARAMETER 0xc000000du
#define STATUS_NOT_MAPPED_VIEW 0xc0000019u
#define STATUS_FILE_INVALID 0xc0000098u
#define STATUS_INVALID_ADDRESS 0xc0000141u
#define MEM_FREE 0x10000u
#define PAGE_READONLY 2u
#define PAGE_READWRITE 4u
#define PAGE_EXECUTE_READ 0x20u
#define SEC_IMAGE 0x1000000u
#define SEC_COMMIT 0x8000000u
#define MEM_COMMIT 0x1000u
#define MEM_RESERVE 0x2000u
#define MEM_RELEASE 0x8000u
#define MemoryBasicInformation 0u
#define MemoryMappedFilenameInformation 2u
#define MemoryRegionInformation 3u
#define MemoryImageInformation 6u

static HANDLE output;

static void print(const char *text) {
    ULONG length = 0;
    while (text[length]) ++length;
    IO_STATUS_BLOCK io = {0};
    NtWriteFile(output, 0, 0, 0, &io, text, length, 0, 0);
}

__attribute__((noreturn)) static void finish(NTSTATUS status) {
    NtTerminateProcess(CURRENT_PROCESS, status);
    for (;;) {}
}

__attribute__((noreturn)) static void fail(const char *expression) {
    print("[FAIL] ");
    print(expression);
    print("\n");
    finish(1);
}

static void print_status(NTSTATUS status) {
    char text[] = "0x00000000";
    const char digits[] = "0123456789abcdef";
    for (ULONG i = 0; i < 8; ++i) text[9 - i] = digits[(status >> (4 * i)) & 15];
    print(text);
}

__attribute__((noreturn)) static void fail_status(const char *expression,
    NTSTATUS actual, NTSTATUS expected) {
    print("[FAIL] ");
    print(expression);
    print(" returned ");
    print_status(actual);
    print(" expected ");
    print_status(expected);
    print("\n");
    finish(1);
}

#define CHECK(expression) do { if (!(expression)) fail(#expression); } while (0)
#define EXPECT_STATUS(call, expected) do { \
    NTSTATUS actual = (call); \
    if (actual != (expected)) fail_status(#call, actual, (expected)); \
} while (0)

static View map_view(HANDLE section, ULONG protect) {
    void *base = 0;
    SIZE_T size = 0;
    EXPECT_STATUS(NtMapViewOfSection(section, CURRENT_PROCESS, &base, 0, 0, 0,
        &size, 2, 0, protect), STATUS_SUCCESS);
    CHECK(base && size);
    return (View){base, size};
}

static void check_name(const void *address) {
    static const uint16_t expected[] = u"\\Device\\HarddiskVolume1\\image_fixture.dll";
    struct {
        UNICODE_STRING name;
        uint16_t text[128];
    } result;
    SIZE_T returned = 0;
    EXPECT_STATUS(NtQueryVirtualMemory(CURRENT_PROCESS, address,
        MemoryMappedFilenameInformation, &result, sizeof(result), &returned), STATUS_SUCCESS);
    CHECK(result.name.Length == sizeof(expected) - 2);
    for (ULONG i = 0; i < result.name.Length / 2; ++i)
        CHECK(result.name.Buffer[i] == expected[i]);
}

static void check_image(View view) {
    CHECK(*(const uint16_t *)view.base == 0x5a4d);
    const uint8_t *nt = view.base + *(const uint32_t *)(view.base + 0x3c);
    CHECK(*(const uint32_t *)nt == 0x4550);
    ULONG entry = *(const uint32_t *)(nt + 24 + 16);
    CHECK(entry && entry < view.size);
    CHECK(((ULONG (*)(void))(view.base + entry))() == 0x51c710adu);
    const void *addresses[] = {view.base, view.base + view.size - 1};
    for (ULONG i = 0; i < 2; ++i) {
        MEMORY_IMAGE_INFORMATION image;
        SIZE_T returned = 0;
        EXPECT_STATUS(NtQueryVirtualMemory(CURRENT_PROCESS, addresses[i],
            MemoryImageInformation, &image, sizeof(image), &returned), STATUS_SUCCESS);
        CHECK(returned == sizeof(image));
        CHECK(image.ImageBase == view.base && image.SizeOfImage == view.size);
        check_name(addresses[i]);
        MEMORY_REGION_INFORMATION region;
        EXPECT_STATUS(NtQueryVirtualMemory(CURRENT_PROCESS, addresses[i],
            MemoryRegionInformation, &region, sizeof(region), &returned), STATUS_SUCCESS);
        CHECK(returned == sizeof(region));
        CHECK(region.AllocationBase == view.base && region.RegionSize == view.size);
        CHECK(region.RegionType == 4);
    }
    EXPECT_STATUS(NtAreMappedFilesTheSame(view.base, view.base + view.size - 1), STATUS_SUCCESS);
}

static void check_released(View view, const void *live) {
    const void *addresses[] = {view.base, view.base + view.size / 2, view.base + view.size - 1};
    for (ULONG i = 0; i < 3; ++i) {
        MEMORY_BASIC_INFORMATION basic;
        EXPECT_STATUS(NtQueryVirtualMemory(CURRENT_PROCESS, addresses[i],
            MemoryBasicInformation, &basic, sizeof(basic), 0), STATUS_SUCCESS);
        CHECK(basic.State == MEM_FREE);
        MEMORY_IMAGE_INFORMATION image;
        EXPECT_STATUS(NtQueryVirtualMemory(CURRENT_PROCESS, addresses[i],
            MemoryImageInformation, &image, sizeof(image), 0), STATUS_INVALID_ADDRESS);
        MEMORY_REGION_INFORMATION region;
        EXPECT_STATUS(NtQueryVirtualMemory(CURRENT_PROCESS, addresses[i],
            MemoryRegionInformation, &region, sizeof(region), 0), STATUS_INVALID_ADDRESS);
        uint64_t name[40];
        EXPECT_STATUS(NtQueryVirtualMemory(CURRENT_PROCESS, addresses[i],
            MemoryMappedFilenameInformation, name, sizeof(name), 0), STATUS_FILE_INVALID);
        EXPECT_STATUS(NtAreMappedFilesTheSame(addresses[i], live), STATUS_INVALID_ADDRESS);
        EXPECT_STATUS(NtAreMappedFilesTheSame(live, addresses[i]), STATUS_INVALID_ADDRESS);
    }
}

void NtProcessStartup(void *peb) {
    const uint8_t *parameters = *(const uint8_t **)((uint8_t *)peb + 0x20);
    output = *(const HANDLE *)(parameters + 0x28);
    static const uint16_t path[] = u"\\??\\C:\\image_fixture.dll";
    static const uint16_t invalid_path[] = u"\\??\\C:\\image_invalid.dll";
    UNICODE_STRING name = {sizeof(path) - 2, sizeof(path), path};
    OBJECT_ATTRIBUTES attributes = {sizeof(attributes), 0, &name, 0x40, 0, 0};
    IO_STATUS_BLOCK io = {0};
    HANDLE file = 0, section = 0, data_section = 0, invalid_section = 0, process = 0;
    EXPECT_STATUS(NtOpenFile(&file, 0x80000000u, &attributes, &io, 1, 0), STATUS_SUCCESS);
    EXPECT_STATUS(NtCreateSection(&section, 0xf001f, 0, 0, PAGE_READONLY,
        SEC_IMAGE, file), STATUS_SUCCESS);
    EXPECT_STATUS(NtCreateSection(&data_section, 7, 0, 0, PAGE_READONLY,
        SEC_COMMIT, file), STATUS_SUCCESS);
    EXPECT_STATUS(NtClose(file), STATUS_SUCCESS);
    name = (UNICODE_STRING){sizeof(invalid_path) - 2, sizeof(invalid_path), invalid_path};
    EXPECT_STATUS(NtOpenFile(&file, 0x80000000u, &attributes, &io, 1, 0), STATUS_SUCCESS);
    EXPECT_STATUS(NtCreateSection(&invalid_section, 0xf001f, 0, 0, PAGE_READONLY,
        SEC_IMAGE, file), STATUS_SUCCESS);
    EXPECT_STATUS(NtClose(file), STATUS_SUCCESS);
    EXPECT_STATUS(NtDuplicateObject(CURRENT_PROCESS, CURRENT_PROCESS, CURRENT_PROCESS,
        &process, 0, 0, 2), STATUS_SUCCESS);
    CHECK(process && process != CURRENT_PROCESS);

    View anchor = map_view(section, PAGE_EXECUTE_READ);
    CHECK(anchor.size > 0x1000);
    check_image(anchor);
    View released = {0};
    View rollback_guard = {0};
    for (ULONG cycle = 0; cycle < 48; ++cycle) {
        View view = map_view(section, PAGE_EXECUTE_READ);
        CHECK(view.size == anchor.size);
        CHECK((uintptr_t)view.base + view.size <= (uintptr_t)anchor.base ||
            (uintptr_t)anchor.base + anchor.size <= (uintptr_t)view.base);
        // automatic slot reuse
        if (cycle) CHECK(view.base == released.base && view.size == released.size);
        check_image(view);
        EXPECT_STATUS(NtAreMappedFilesTheSame(anchor.base, view.base), STATUS_SUCCESS);
        if (cycle == 0) {
            EXPECT_STATUS(NtUnmapViewOfSection(0x12345678, view.base), STATUS_INVALID_HANDLE);
            check_image(view);
            check_image(anchor);
            EXPECT_STATUS(NtUnmapViewOfSection(CURRENT_PROCESS, 0), STATUS_INVALID_PARAMETER);
            check_image(view);
            check_image(anchor);
            EXPECT_STATUS(NtUnmapViewOfSection(CURRENT_PROCESS, (void *)1), STATUS_NOT_MAPPED_VIEW);
            check_image(view);
            check_image(anchor);
            View spare = map_view(section, PAGE_EXECUTE_READ);
            CHECK(spare.base != anchor.base && spare.base != view.base);
            EXPECT_STATUS(NtUnmapViewOfSection(CURRENT_PROCESS, spare.base), STATUS_SUCCESS);
            check_released(spare, anchor.base);
            for (ULONG failure = 0; failure < 8; ++failure) {
                void *failed_base = 0;
                SIZE_T failed_size = spare.size;
                EXPECT_STATUS(NtMapViewOfSection(invalid_section, CURRENT_PROCESS, &failed_base,
                    0, 0, 0, &failed_size, 2, 0, PAGE_EXECUTE_READ), STATUS_UNSUCCESSFUL);
                CHECK(!failed_base && failed_size == spare.size);
                check_released(spare, anchor.base);
                check_image(anchor);
                check_image(view);
                View retry = map_view(section, PAGE_EXECUTE_READ);
                CHECK(retry.base == spare.base && retry.size == spare.size);
                check_image(retry);
                EXPECT_STATUS(NtUnmapViewOfSection(CURRENT_PROCESS, retry.base), STATUS_SUCCESS);
                check_released(retry, anchor.base);
            }
            void *restored_base = spare.base;
            SIZE_T restored_size = spare.size;
            EXPECT_STATUS(NtAllocateVirtualMemory(CURRENT_PROCESS, &restored_base, 0,
                &restored_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), STATUS_SUCCESS);
            CHECK(restored_base == spare.base && restored_size == spare.size);
            volatile uint8_t *restored_bytes = restored_base;
            restored_bytes[0] = 0xa5;
            restored_bytes[restored_size - 1] = 0x5a;
            CHECK(restored_bytes[0] == 0xa5 && restored_bytes[restored_size - 1] == 0x5a);
            SIZE_T zero = 0;
            EXPECT_STATUS(NtFreeVirtualMemory(CURRENT_PROCESS, &restored_base, &zero,
                MEM_RELEASE), STATUS_SUCCESS);
            check_released(spare, anchor.base);
            View recovered = map_view(section, PAGE_EXECUTE_READ);
            CHECK(recovered.base == spare.base && recovered.size == spare.size);
            check_image(recovered);
            rollback_guard = recovered;
            check_image(anchor);
            check_image(view);
            EXPECT_STATUS(NtClose(invalid_section), STATUS_SUCCESS);
        }
        if (cycle == 47) EXPECT_STATUS(NtClose(section), STATUS_SUCCESS);
        HANDLE target = (cycle & 1) ? process : CURRENT_PROCESS;
        const void *address = (cycle & 1) ? view.base + 0x1001 : view.base;
        EXPECT_STATUS(NtUnmapViewOfSection(target, address), STATUS_SUCCESS);
        check_released(view, anchor.base);
        check_image(anchor);
        EXPECT_STATUS(NtUnmapViewOfSection(target, view.base), STATUS_NOT_MAPPED_VIEW);
        check_image(anchor);
        released = view;
    }

    void *allocation = released.base;
    SIZE_T size = released.size;
    EXPECT_STATUS(NtAllocateVirtualMemory(CURRENT_PROCESS, &allocation, 0, &size,
        MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), STATUS_SUCCESS);
    CHECK(allocation == released.base && size == released.size);
    volatile uint8_t *bytes = allocation;
    bytes[0] = 0x5a;
    bytes[size - 1] = 0xa5;
    CHECK(bytes[0] == 0x5a && bytes[size - 1] == 0xa5);
    check_image(anchor);
    SIZE_T release_size = 0;
    EXPECT_STATUS(NtFreeVirtualMemory(CURRENT_PROCESS, &allocation, &release_size,
        MEM_RELEASE), STATUS_SUCCESS);
    check_released(released, anchor.base);

    View raw = map_view(data_section, PAGE_READONLY);
    CHECK(raw.base == released.base);
    CHECK(*(const uint16_t *)raw.base == 0x5a4d);
    check_name(raw.base);
    MEMORY_IMAGE_INFORMATION image;
    EXPECT_STATUS(NtQueryVirtualMemory(CURRENT_PROCESS, raw.base,
        MemoryImageInformation, &image, sizeof(image), 0), STATUS_INVALID_ADDRESS);
    EXPECT_STATUS(NtAreMappedFilesTheSame(raw.base, anchor.base), STATUS_SUCCESS);
    EXPECT_STATUS(NtClose(data_section), STATUS_SUCCESS);
    EXPECT_STATUS(NtUnmapViewOfSection(process, anchor.base + 0x1001), STATUS_SUCCESS);
    check_released(anchor, raw.base);
    CHECK(*(const uint16_t *)raw.base == 0x5a4d);
    check_name(raw.base);
    EXPECT_STATUS(NtAreMappedFilesTheSame(raw.base, raw.base), STATUS_SUCCESS);
    EXPECT_STATUS(NtUnmapViewOfSection(CURRENT_PROCESS, raw.base + 1), STATUS_SUCCESS);
    check_released(raw, (const void *)&NtProcessStartup);
    EXPECT_STATUS(NtUnmapViewOfSection(CURRENT_PROCESS, raw.base), STATUS_NOT_MAPPED_VIEW);
    EXPECT_STATUS(NtClose(process), STATUS_SUCCESS);
    check_image(rollback_guard);
    EXPECT_STATUS(NtUnmapViewOfSection(CURRENT_PROCESS, rollback_guard.base), STATUS_SUCCESS);
    check_released(rollback_guard, (const void *)&NtProcessStartup);
    print("PASS guest_image_section\n");
    finish(0);
}
