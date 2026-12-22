#pragma once

#include <cstddef>
#include <cstdint>

namespace ntkernel {
using NTSTATUS = int32_t;
using ULONG = uint32_t;
using LONG = int32_t;
using USHORT = uint16_t;
using UCHAR = uint8_t;
using BOOLEAN = uint8_t;
using ULONG64 = uint64_t;
using LONG64 = int64_t;
using SIZE_T = uint64_t;
using ULONG_PTR = uint64_t;
using HANDLE = uint64_t;
using PVOID = uint64_t;

inline constexpr NTSTATUS STATUS_SUCCESS = 0x00000000;
inline constexpr NTSTATUS STATUS_PENDING = 0x00000103;
inline constexpr NTSTATUS STATUS_WAIT_0 = 0x00000000;
inline constexpr NTSTATUS STATUS_TIMEOUT = 0x00000102;
inline constexpr NTSTATUS STATUS_IMAGE_NOT_AT_BASE = 0x40000003;
inline constexpr NTSTATUS STATUS_BUFFER_OVERFLOW = static_cast<NTSTATUS>(0x80000005u);
inline constexpr NTSTATUS STATUS_NO_MORE_FILES = static_cast<NTSTATUS>(0x80000006u);
inline constexpr NTSTATUS STATUS_NO_MORE_ENTRIES = static_cast<NTSTATUS>(0x8000001Au);
inline constexpr NTSTATUS STATUS_UNSUCCESSFUL = static_cast<NTSTATUS>(0xC0000001u);
inline constexpr NTSTATUS STATUS_NOT_IMPLEMENTED = static_cast<NTSTATUS>(0xC0000002u);
inline constexpr NTSTATUS STATUS_INVALID_INFO_CLASS = static_cast<NTSTATUS>(0xC0000003u);
inline constexpr NTSTATUS STATUS_INFO_LENGTH_MISMATCH = static_cast<NTSTATUS>(0xC0000004u);
inline constexpr NTSTATUS STATUS_ACCESS_VIOLATION = static_cast<NTSTATUS>(0xC0000005u);
inline constexpr NTSTATUS STATUS_INVALID_CID = static_cast<NTSTATUS>(0xC000000Bu);
constexpr NTSTATUS STATUS_INVALID_HANDLE = static_cast<NTSTATUS>(0xC0000008u);
inline constexpr NTSTATUS STATUS_INVALID_PARAMETER = static_cast<NTSTATUS>(0xC000000Du);
inline constexpr NTSTATUS STATUS_NO_SUCH_FILE = static_cast<NTSTATUS>(0xC000000Fu);
inline constexpr NTSTATUS STATUS_INVALID_DEVICE_REQUEST = static_cast<NTSTATUS>(0xC0000010u);
inline constexpr NTSTATUS STATUS_END_OF_FILE = static_cast<NTSTATUS>(0xC0000011u);
inline constexpr NTSTATUS STATUS_NO_MEMORY = static_cast<NTSTATUS>(0xC0000017u);
inline constexpr NTSTATUS STATUS_CONFLICTING_ADDRESSES = static_cast<NTSTATUS>(0xC0000018u);
inline constexpr NTSTATUS STATUS_NOT_MAPPED_VIEW = static_cast<NTSTATUS>(0xC0000019u);
inline constexpr NTSTATUS STATUS_INVALID_VIEW_SIZE = static_cast<NTSTATUS>(0xC000001Fu);
inline constexpr NTSTATUS STATUS_INVALID_FILE_FOR_SECTION = static_cast<NTSTATUS>(0xC0000020u);
inline constexpr NTSTATUS STATUS_ACCESS_DENIED = static_cast<NTSTATUS>(0xC0000022u);
inline constexpr NTSTATUS STATUS_BUFFER_TOO_SMALL = static_cast<NTSTATUS>(0xC0000023u);
inline constexpr NTSTATUS STATUS_PORT_MESSAGE_TOO_LONG = static_cast<NTSTATUS>(0xC000002Fu);
inline constexpr NTSTATUS STATUS_OBJECT_NAME_NOT_FOUND = static_cast<NTSTATUS>(0xC0000034u);
inline constexpr NTSTATUS STATUS_OBJECT_NAME_COLLISION = static_cast<NTSTATUS>(0xC0000035u);
inline constexpr NTSTATUS STATUS_PORT_DISCONNECTED = static_cast<NTSTATUS>(0xC0000037u);
inline constexpr NTSTATUS STATUS_PORT_CONNECTION_REFUSED = static_cast<NTSTATUS>(0xC0000041u);
inline constexpr NTSTATUS STATUS_OBJECT_PATH_NOT_FOUND = static_cast<NTSTATUS>(0xC000003Au);
inline constexpr NTSTATUS STATUS_SECTION_TOO_BIG = static_cast<NTSTATUS>(0xC0000040u);
inline constexpr NTSTATUS STATUS_SHARING_VIOLATION = static_cast<NTSTATUS>(0xC0000043u);
inline constexpr NTSTATUS STATUS_SECTION_NOT_IMAGE = static_cast<NTSTATUS>(0xC0000049u);
inline constexpr NTSTATUS STATUS_INVALID_IMAGE_FORMAT = static_cast<NTSTATUS>(0xC000007Bu);
inline constexpr NTSTATUS STATUS_DISK_FULL = static_cast<NTSTATUS>(0xC000007Fu);
inline constexpr NTSTATUS STATUS_NOT_SUPPORTED = static_cast<NTSTATUS>(0xC00000BBu);
inline constexpr NTSTATUS STATUS_MAPPED_FILE_SIZE_ZERO = static_cast<NTSTATUS>(0xC000011Eu);

inline constexpr ULONG SEC_COMMIT = 0x08000000u;
inline constexpr ULONG SEC_IMAGE = 0x01000000u;
inline constexpr ULONG SEC_RESERVE = 0x04000000u;
inline constexpr ULONG SEC_NOCACHE = 0x10000000u;

inline constexpr HANDLE NT_CURRENT_PROCESS = static_cast<HANDLE>(-1LL);
inline constexpr HANDLE NT_CURRENT_THREAD = static_cast<HANDLE>(-2LL);

inline constexpr HANDLE STD_INPUT_HANDLE_VAL = 0x00000004ULL;
inline constexpr HANDLE STD_OUTPUT_HANDLE_VAL = 0x00000008ULL;
inline constexpr HANDLE STD_ERROR_HANDLE_VAL = 0x0000000CULL;

inline constexpr ULONG MEM_COMMIT = 0x00001000u;
inline constexpr ULONG MEM_RESERVE = 0x00002000u;
inline constexpr ULONG MEM_DECOMMIT = 0x00004000u;
inline constexpr ULONG MEM_RELEASE = 0x00008000u;
inline constexpr ULONG MEM_TOP_DOWN = 0x00100000u;

inline constexpr ULONG PAGE_NOACCESS = 0x01u;
inline constexpr ULONG PAGE_READONLY = 0x02u;
inline constexpr ULONG PAGE_READWRITE = 0x04u;
inline constexpr ULONG PAGE_WRITECOPY = 0x08u;
inline constexpr ULONG PAGE_EXECUTE = 0x10u;
inline constexpr ULONG PAGE_EXECUTE_READ = 0x20u;
inline constexpr ULONG PAGE_EXECUTE_READWRITE = 0x40u;
inline constexpr ULONG PAGE_EXECUTE_WRITECOPY = 0x80u;

inline constexpr uint64_t KUSER_SHARED_DATA_ADDR = 0x7FFE0000ULL;

struct UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    ULONG Padding;
    PVOID Buffer;
};
static_assert(sizeof(UNICODE_STRING) == 16);

struct OBJECT_ATTRIBUTES {
    ULONG Length;
    ULONG Padding0;
    HANDLE RootDirectory;
    PVOID ObjectName;
    ULONG Attributes;
    ULONG Padding1;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
};
static_assert(sizeof(OBJECT_ATTRIBUTES) == 48);

struct IO_STATUS_BLOCK {
    union {
        NTSTATUS Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
};
static_assert(sizeof(IO_STATUS_BLOCK) == 16);

struct CLIENT_ID {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
};
static_assert(sizeof(CLIENT_ID) == 16);

struct KSYSTEM_TIME {
    ULONG LowPart;
    LONG High1Time;
    LONG High2Time;
};
static_assert(sizeof(KSYSTEM_TIME) == 12);

struct KUSER_SHARED_DATA {
    ULONG TickCountLowDeprecated;
    ULONG TickCountMultiplier;
    KSYSTEM_TIME InterruptTime;
    KSYSTEM_TIME SystemTime;
    KSYSTEM_TIME TimeZoneBias;
    USHORT ImageNumberLow;
    USHORT ImageNumberHigh;
    uint16_t NtSystemRoot[260];
    ULONG MaxStackTraceDepth;
    ULONG CryptoExponent;
    ULONG TimeZoneId;
    ULONG LargePageMinimum;
    ULONG AitSamplingValue;
    ULONG AppCompatFlag;
    ULONG64 RNGSeedVersion;
    ULONG GlobalValidationRunlevel;
    LONG TimeZoneBiasStamp;
    ULONG NtBuildNumber;
    ULONG NtProductType;
    BOOLEAN ProductTypeIsValid;
    BOOLEAN Reserved0[1];
    USHORT NativeProcessorArchitecture;
    ULONG NtMajorVersion;
    ULONG NtMinorVersion;
    BOOLEAN ProcessorFeatures[64];
    uint8_t Reserved1[0x320 - 0x2B4];
    KSYSTEM_TIME TickCount;
    uint8_t Reserved2[0x1000 - 0x32C];
};
static_assert(offsetof(KUSER_SHARED_DATA, NtSystemRoot) == 0x030);
static_assert(offsetof(KUSER_SHARED_DATA, NtBuildNumber) == 0x260);
static_assert(offsetof(KUSER_SHARED_DATA, NtMajorVersion) == 0x26C);
static_assert(offsetof(KUSER_SHARED_DATA, TickCount) == 0x320);
static_assert(sizeof(KUSER_SHARED_DATA) == 0x1000);

struct RTL_USER_PROCESS_PARAMETERS {
    ULONG MaximumLength;
    ULONG Length;
    ULONG Flags;
    ULONG DebugFlags;
    HANDLE ConsoleHandle;
    ULONG ConsoleFlags;
    ULONG Padding0;
    HANDLE StandardInput;
    HANDLE StandardOutput;
    HANDLE StandardError;
    UNICODE_STRING CurrentDirectoryPath;
    HANDLE CurrentDirectoryHandle;
    UNICODE_STRING DllPath;
    UNICODE_STRING ImagePathName;
    UNICODE_STRING CommandLine;
    PVOID Environment;
};
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS, StandardInput) == 0x20);
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS, StandardOutput) == 0x28);
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS, StandardError) == 0x30);
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS, ImagePathName) == 0x60);
static_assert(offsetof(RTL_USER_PROCESS_PARAMETERS, CommandLine) == 0x70);

struct PEB {
    BOOLEAN InheritedAddressSpace;
    BOOLEAN ReadImageFileExecOptions;
    BOOLEAN BeingDebugged;
    BOOLEAN BitField;
    ULONG Padding0;
    HANDLE Mutant;
    PVOID ImageBaseAddress;
    PVOID Ldr;
    PVOID ProcessParameters;
    PVOID SubSystemData;
    PVOID ProcessHeap;
    PVOID FastPebLock;
    PVOID AtlThunkSListPtr;
    PVOID IFEOKey;
    ULONG CrossProcessFlags;
    ULONG Padding1;
    PVOID KernelCallbackTable;
    ULONG SystemReserved;
    ULONG AtlThunkSListPtr32;
    PVOID ApiSetMap;
    ULONG TlsExpansionCounter;
    ULONG Padding2;
    PVOID TlsBitmap;
    ULONG TlsBitmapBits[2];
    PVOID ReadOnlySharedMemoryBase;
    PVOID SharedData;
    PVOID ReadOnlyStaticServerData;
    PVOID AnsiCodePageData;
    PVOID OemCodePageData;
    PVOID UnicodeCaseTableData;
    ULONG NumberOfProcessors;
    ULONG NtGlobalFlag;
    int64_t CriticalSectionTimeout;
    uint8_t Reserved[0x118 - 0xC8];
    ULONG OSMajorVersion;
    ULONG OSMinorVersion;
    USHORT OSBuildNumber;
    USHORT OSCSDVersion;
    ULONG OSPlatformId;
    ULONG ImageSubsystem;
    ULONG ImageSubsystemMajorVersion;
    ULONG ImageSubsystemMinorVersion;
    uint8_t Reserved2[0x2F8 - 0x134];
    PVOID ActivationContextData;
    PVOID ProcessAssemblyStorageMap;
    PVOID SystemDefaultActivationContextData;
    PVOID SystemAssemblyStorageMap;
    uint8_t Reserved3[0x400 - 0x318];
};
static_assert(offsetof(PEB, ImageBaseAddress) == 0x10);
static_assert(offsetof(PEB, ProcessParameters) == 0x20);
static_assert(offsetof(PEB, ApiSetMap) == 0x68);
static_assert(offsetof(PEB, AnsiCodePageData) == 0xA0);
static_assert(offsetof(PEB, NumberOfProcessors) == 0xB8);
static_assert(offsetof(PEB, CriticalSectionTimeout) == 0xC0);
static_assert(offsetof(PEB, OSMajorVersion) == 0x118);
static_assert(offsetof(PEB, ActivationContextData) == 0x2F8);

inline constexpr ULONG CONTEXT_ARM64 = 0x00400000u;
inline constexpr ULONG CONTEXT_CONTROL_ARM64 = CONTEXT_ARM64 | 0x00000001u;
inline constexpr ULONG CONTEXT_INTEGER_ARM64 = CONTEXT_ARM64 | 0x00000002u;
inline constexpr ULONG CONTEXT_FLOATING_ARM64 = CONTEXT_ARM64 | 0x00000004u;
inline constexpr ULONG CONTEXT_FULL_ARM64 = CONTEXT_CONTROL_ARM64 | CONTEXT_INTEGER_ARM64 | CONTEXT_FLOATING_ARM64;

struct alignas(16) ARM64_CONTEXT {
    ULONG ContextFlags;
    ULONG Cpsr;
    ULONG64 X[29];
    ULONG64 Fp;
    ULONG64 Lr;
    ULONG64 Sp;
    ULONG64 Pc;
    uint8_t V[32 * 16];
    ULONG Fpcr;
    ULONG Fpsr;
    ULONG Bcr[8];
    ULONG64 Bvr[8];
    ULONG Wcr[2];
    ULONG64 Wvr[2];
};
static_assert(offsetof(ARM64_CONTEXT, X) == 0x008);
static_assert(offsetof(ARM64_CONTEXT, Fp) == 0x0F0);
static_assert(offsetof(ARM64_CONTEXT, Lr) == 0x0F8);
static_assert(offsetof(ARM64_CONTEXT, Sp) == 0x100);
static_assert(offsetof(ARM64_CONTEXT, Pc) == 0x108);
static_assert(offsetof(ARM64_CONTEXT, V) == 0x110);

struct NT_TIB {
    PVOID ExceptionList;
    PVOID StackBase;
    PVOID StackLimit;
    PVOID SubSystemTib;
    PVOID FiberData;
    PVOID ArbitraryUserPointer;
    PVOID Self;
};
static_assert(sizeof(NT_TIB) == 0x38);

struct TEB {
    NT_TIB NtTib;
    PVOID EnvironmentPointer;
    CLIENT_ID ClientId;
    PVOID ActiveRpcHandle;
    PVOID ThreadLocalStoragePointer;
    PVOID ProcessEnvironmentBlock;
    ULONG LastErrorValue;
    ULONG CountOfOwnedCriticalSections;
    uint8_t ReservedBeforeTicket[0x2B8 - 0x70];
    uint8_t WorkingOnBehalfTicket[8];
    uint8_t Reserved[0x1258 - 0x2C0];
    UNICODE_STRING StaticUnicodeString;
    char16_t StaticUnicodeBuffer[261];
    uint8_t ReservedTail[0x1800 - 0x1268 - sizeof(StaticUnicodeBuffer)];
};
static_assert(offsetof(TEB, NtTib) == 0x00);
static_assert(offsetof(TEB, ClientId) == 0x40);
static_assert(offsetof(TEB, ProcessEnvironmentBlock) == 0x60);
static_assert(offsetof(TEB, LastErrorValue) == 0x68);
static_assert(offsetof(TEB, WorkingOnBehalfTicket) == 0x2B8);
static_assert(offsetof(TEB, StaticUnicodeString) == 0x1258);
static_assert(offsetof(TEB, StaticUnicodeBuffer) == 0x1268);
static_assert(sizeof(TEB) == 0x1800);

inline void init_teb_string(TEB& teb) {
    teb.StaticUnicodeString = {0, sizeof(teb.StaticUnicodeBuffer), 0,
        reinterpret_cast<PVOID>(teb.StaticUnicodeBuffer)};
}

inline constexpr uint16_t IMAGE_DOS_SIGNATURE = 0x5A4D;
inline constexpr uint32_t IMAGE_NT_SIGNATURE = 0x00004550;
inline constexpr uint16_t IMAGE_FILE_MACHINE_ARM64 = 0xAA64;
inline constexpr uint16_t IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x020B;

inline constexpr uint32_t IMAGE_SCN_MEM_EXECUTE = 0x20000000u;
inline constexpr uint32_t IMAGE_SCN_MEM_READ = 0x40000000u;
inline constexpr uint32_t IMAGE_SCN_MEM_WRITE = 0x80000000u;

inline constexpr int IMAGE_DIRECTORY_ENTRY_EXPORT = 0;
inline constexpr int IMAGE_DIRECTORY_ENTRY_IMPORT = 1;
inline constexpr int IMAGE_DIRECTORY_ENTRY_BASERELOC = 5;

inline constexpr uint16_t IMAGE_REL_BASED_ABSOLUTE = 0;
inline constexpr uint16_t IMAGE_REL_BASED_HIGHLOW = 3;
inline constexpr uint16_t IMAGE_REL_BASED_DIR64 = 10;

#pragma pack(push, 1)
struct IMAGE_DOS_HEADER {
    uint16_t e_magic;
    uint16_t e_cblp;
    uint16_t e_cp;
    uint16_t e_crlc;
    uint16_t e_cparhdr;
    uint16_t e_minalloc;
    uint16_t e_maxalloc;
    uint16_t e_ss;
    uint16_t e_sp;
    uint16_t e_csum;
    uint16_t e_ip;
    uint16_t e_cs;
    uint16_t e_lfarlc;
    uint16_t e_ovno;
    uint16_t e_res[4];
    uint16_t e_oemid;
    uint16_t e_oeminfo;
    uint16_t e_res2[10];
    int32_t e_lfanew;
};

struct IMAGE_FILE_HEADER {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
};

struct IMAGE_DATA_DIRECTORY {
    uint32_t VirtualAddress;
    uint32_t Size;
};

struct IMAGE_OPTIONAL_HEADER64 {
    uint16_t Magic;
    uint8_t MajorLinkerVersion;
    uint8_t MinorLinkerVersion;
    uint32_t SizeOfCode;
    uint32_t SizeOfInitializedData;
    uint32_t SizeOfUninitializedData;
    uint32_t AddressOfEntryPoint;
    uint32_t BaseOfCode;
    uint64_t ImageBase;
    uint32_t SectionAlignment;
    uint32_t FileAlignment;
    uint16_t MajorOperatingSystemVersion;
    uint16_t MinorOperatingSystemVersion;
    uint16_t MajorImageVersion;
    uint16_t MinorImageVersion;
    uint16_t MajorSubsystemVersion;
    uint16_t MinorSubsystemVersion;
    uint32_t Win32VersionValue;
    uint32_t SizeOfImage;
    uint32_t SizeOfHeaders;
    uint32_t CheckSum;
    uint16_t Subsystem;
    uint16_t DllCharacteristics;
    uint64_t SizeOfStackReserve;
    uint64_t SizeOfStackCommit;
    uint64_t SizeOfHeapReserve;
    uint64_t SizeOfHeapCommit;
    uint32_t LoaderFlags;
    uint32_t NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[16];
};

struct IMAGE_NT_HEADERS64 {
    uint32_t Signature;
    IMAGE_FILE_HEADER FileHeader;
    IMAGE_OPTIONAL_HEADER64 OptionalHeader;
};

struct IMAGE_SECTION_HEADER {
    char Name[8];
    uint32_t VirtualSize;
    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t PointerToRelocations;
    uint32_t PointerToLinenumbers;
    uint16_t NumberOfRelocations;
    uint16_t NumberOfLinenumbers;
    uint32_t Characteristics;
};

struct IMAGE_BASE_RELOCATION {
    uint32_t VirtualAddress;
    uint32_t SizeOfBlock;
};

struct IMAGE_EXPORT_DIRECTORY {
    uint32_t Characteristics;
    uint32_t TimeDateStamp;
    uint16_t MajorVersion;
    uint16_t MinorVersion;
    uint32_t Name;
    uint32_t Base;
    uint32_t NumberOfFunctions;
    uint32_t NumberOfNames;
    uint32_t AddressOfFunctions;
    uint32_t AddressOfNames;
    uint32_t AddressOfNameOrdinals;
};
#pragma pack(pop)
}
