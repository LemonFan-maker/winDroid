#ifndef PROCESS_CREATE_LAYOUT_H
#define PROCESS_CREATE_LAYOUT_H
#include <stddef.h>
#include <stdint.h>

typedef uint8_t B;
typedef uint16_t W;
typedef uint32_t U;
typedef uint64_t H;
typedef int64_t I;

#define STATUS_SUCCESS 0u
#define STATUS_PENDING 0x103u
#define STATUS_TIMEOUT 0x102u
#define STATUS_OBJECT_NAME_NOT_FOUND 0xc0000034u
#define STATUS_INVALID_HANDLE 0xc0000008u
#define STATUS_INVALID_CID 0xc000000bu
#define STATUS_INVALID_PARAMETER 0xc000000du
#define STATUS_NO_MEMORY 0xc0000017u
#define STATUS_ACCESS_VIOLATION 0xc0000005u
#define STATUS_OBJECT_TYPE_MISMATCH 0xc0000024u
#define STATUS_NOT_IMPLEMENTED 0xc0000002u
#define STATUS_NOT_SUPPORTED 0xc00000bbu

typedef struct {
    W Length;
    W MaximumLength;
    U pad;
    H Buffer;
} UStr;
static_assert(sizeof(UStr) == 16, "UNICODE_STRING");
static_assert(offsetof(UStr, Buffer) == 8, "UNICODE_STRING.Buffer");

typedef struct {
    U Length;
    U pad;
    H RootDirectory;
    UStr* ObjectName;
    U Attributes;
    U pad2;
    H SecurityDescriptor;
    H SecurityQoS;
} ObjAttr;
static_assert(sizeof(ObjAttr) == 48, "OBJECT_ATTRIBUTES");
static_assert(offsetof(ObjAttr, ObjectName) == 0x10, "ObjectName");

typedef struct {
    H Status;
    H Information;
} IoStatus;
static_assert(sizeof(IoStatus) == 16, "IO_STATUS_BLOCK");

typedef struct {
    U MaximumLength;
    U Length;
    U Flags;
    U DebugFlags;
    H ConsoleHandle;
    U ConsoleFlags;
    U pad0;
    H StandardInput;
    H StandardOutput;
    H StandardError;
    UStr CurrentDirectoryPath;
    H CurrentDirectoryHandle;
    UStr DllPath;
    UStr ImagePathName;
    UStr CommandLine;
    H Environment;
    B pad1[0x3f0 - 0x88];
    H EnvironmentSize;
    B tail[0x110];
} Params;
static_assert(offsetof(Params, CurrentDirectoryPath) == 0x38, "CurrentDirectoryPath");
static_assert(offsetof(Params, Environment) == 0x80, "Environment");
static_assert(offsetof(Params, EnvironmentSize) == 0x3f0, "EnvironmentSize");
static_assert(sizeof(Params) == 0x508, "Params size");

#define REL_CWD_OFFSET 0x418u
static_assert(REL_CWD_OFFSET >= offsetof(Params, tail), "relative cwd area");

typedef struct {
    H Attribute;
    H Size;
    H Value;
    H ReturnLength;
} PsAttr;
static_assert(sizeof(PsAttr) == 32, "PS_ATTRIBUTE");

typedef struct {
    H TotalLength;
    PsAttr Attrs[3];
} AttrList;
static_assert(sizeof(AttrList) == 104, "PS_ATTRIBUTE_LIST");

typedef struct {
    U ExitStatus;
    U pad;
    H PebBaseAddress;
    H AffinityMask;
    int32_t BasePriority;
    U pad1;
    H UniqueProcessId;
    H InheritedFromUniqueProcessId;
} BasicInfo;
static_assert(sizeof(BasicInfo) == 48, "PROCESS_BASIC_INFORMATION");

typedef struct {
    U ExitStatus;
    U pad;
    H TebBaseAddress;
    H UniqueProcess;
    H UniqueThread;
    H AffinityMask;
    int32_t Priority;
    int32_t BasePriority;
} ThreadInfo;
static_assert(sizeof(ThreadInfo) == 48, "THREAD_BASIC_INFORMATION");

typedef struct {
    H UniqueProcess;
    H UniqueThread;
} ClientId;

#define REPORT_MAGIC 0x50435231u
typedef struct {
    U magic;
    U pid;
    U tid;
    U pad0;
    H teb;
    H peb;
    H params;
    U cwd_len;
    U pad1;
    W cwd[64];
    U image_len;
    U pad2;
    W image[64];
    U cmd_len;
    U pad3;
    W cmd[64];
    H env_ptr;
    H env_size;
    U env_len;
    U env_words;
    W env[128];
} Report;

static const W child_report_path[] = L"\\??\\C:\\pchild_report.bin";
static const W child_image_path[] = L"\\??\\C:\\pchild.exe";
#endif
