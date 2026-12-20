// One NDR32 operation: unsigned long Increment(handle_t, unsigned long).
#include <stddef.h>
#include <stdint.h>

typedef uint32_t U;
typedef struct {
    U a;
    uint16_t b, c;
    uint8_t d[8];
    uint16_t major, minor;
} Syntax;
typedef struct {
    void *binding;
    U format;
    void *data;
    U size, operation;
    Syntax *transfer;
    void *interface, *runtime, *manager, *context;
    U flags;
} Call;
typedef void (*Handler)(Call *);
typedef struct {
    U count;
    Handler *entries;
    void *reserved;
} Dispatch;
typedef struct {
    U length;
    Syntax service, ndr;
    Dispatch *dispatch;
    U endpoint_count;
    void *endpoints, *manager, *interpreter;
    U flags;
} Interface;
_Static_assert(sizeof(Call) == 80 && offsetof(Call, interface) == 40, "ARM64 RPC_MESSAGE");
_Static_assert(sizeof(Interface) == 96 && offsetof(Interface, dispatch) == 48, "ARM64 RPC interface");

#define IMPORT __declspec(dllimport)
IMPORT void *GetStdHandle(U);
IMPORT int WriteFile(void *, const void *, U, U *, void *);
IMPORT __declspec(noreturn) void ExitProcess(U);
IMPORT void *CreateFileW(const uint16_t *, U, U, void *, U, U, void *);
IMPORT U GetFileAttributesW(const uint16_t *);
IMPORT void Sleep(U);
IMPORT int CloseHandle(void *);
IMPORT U I_RpcGetBuffer(Call *);
IMPORT U I_RpcSendReceive(Call *);
IMPORT U I_RpcFreeBuffer(Call *);
IMPORT U RpcServerUseProtseqEpW(const uint16_t *, U, const uint16_t *, void *);
IMPORT U RpcServerRegisterIf(Interface *, void *, void *);
IMPORT U RpcMgmtSetAuthorizationFn(int (*)(void *, U, U *));
IMPORT U RpcServerListen(U, U, U);
IMPORT U RpcMgmtWaitServerListen(void);
IMPORT U RpcMgmtStopServerListening(void *);
IMPORT U RpcServerUnregisterIf(Interface *, void *, U);
IMPORT U RpcBindingFromStringBindingW(const uint16_t *, void **);
IMPORT U RpcBindingFree(void **);

static void say(const char *s, U length) {
    U written = 0;
    if (!WriteFile(GetStdHandle((U)-11), s, length, &written, 0) || written != length)
        ExitProcess(95);
}
#define SAY(s) say(s "\n", sizeof(s))
static void check_rpc(U status, const char *name, U size, U code) {
    if (!status) return;
    char number[] = " = 0x00000000\n";
    for (U i = 0; i < 8; ++i) number[12 - i] = "0123456789abcdef"[(status >> (4 * i)) & 15];
    say(name, size);
    say(number, sizeof(number) - 1);
    ExitProcess(code);
}
#define RPC(expr, code) check_rpc((expr), "FAIL " #expr, sizeof("FAIL " #expr) - 1, code)
#define CHECK(test, code)                                                                                  \
    do {                                                                                                   \
        if (!(test)) {                                                                                     \
            SAY("FAIL " #test);                                                                            \
            ExitProcess(code);                                                                             \
        }                                                                                                  \
    } while (0)

#ifdef SERVER
static U served;
typedef U (*Manager)(void *, U);
static U increment(void *binding, U value) {
    CHECK(binding && value == 41 && !__atomic_exchange_n(&served, 1, __ATOMIC_SEQ_CST), 42);
    return value + 1;
}
static Manager managers[] = {increment};
static void dispatch_increment(Call *call) {
    CHECK(call && call->size == 4 && call->data && (call->format & 255) == 0x10, 41);
    U value;
    __builtin_memcpy(&value, call->data, sizeof(value));
    CHECK(call->manager && call->operation == 0, 45);
    value = ((Manager *)call->manager)[0](call->binding, value);
    RPC(I_RpcGetBuffer(call), 43);
    CHECK(call->data, 46);
    __builtin_memcpy(call->data, &value, sizeof(value));
}
static Handler operations[] = {dispatch_increment, 0};
static Dispatch dispatch = {1, operations, 0};
static int authorize(void *binding, U operation, U *status) {
    (void)binding;
    (void)operation;
    (void)status;
    return 1;
}
#endif

static Interface service = {
    .length = sizeof(Interface),
    .service = {0x660a2bce, 0x7e29, 0x4b33, {0x9f, 1, 0x83, 0xd4, 0xa7, 0xd0, 0x45, 0x79}, 1, 0},
    .ndr = {0x8a885d04, 0x1ceb, 0x11c9, {0x9f, 0xe8, 8, 0, 0x2b, 0x10, 0x48, 0x60}, 2, 0},
#ifdef SERVER
    .dispatch = &dispatch,
    .manager = managers,
#endif
};

void Entry(void) {
#ifdef SERVER
    RPC(RpcServerUseProtseqEpW(L"ncalrpc", 10, L"WinDroidIncrement", 0), 11);
    RPC(RpcServerRegisterIf(&service, 0, 0), 12);
    RPC(RpcMgmtSetAuthorizationFn(authorize), 17);
    RPC(RpcServerListen(1, 1, 1), 13);
    SAY("READY");
    RPC(RpcMgmtWaitServerListen(), 14);
    U polls = 2000;
    while (GetFileAttributesW(L"C:\\windroid_rpc_stop.ack") == 0xffffffffu) {
        if (!polls--) {
            SAY("FAIL stop ack timeout");
            ExitProcess(18);
        }
        Sleep(1);
    }
    RPC(RpcServerUnregisterIf(&service, 0, 1), 15);
    CHECK(__atomic_load_n(&served, __ATOMIC_SEQ_CST) == 1, 16);
    SAY("PASS rpcrt4 server dispatched Increment(41)");
#else
    void *binding = 0;
    CHECK(!RpcBindingFromStringBindingW(L"ncalrpc:[WinDroidIncrement]", &binding) && binding, 21);
    Call call = {.binding = binding, .format = 0x10, .size = 4, .interface = &service};
    U status = I_RpcGetBuffer(&call);
    if (!status) {
        U value = 41;
        CHECK(call.data, 22);
        __builtin_memcpy(call.data, &value, sizeof(value));
        status = I_RpcSendReceive(&call);
        if (!status) {
            CHECK(call.data && call.size == 4 && (call.format & 255) == 0x10, 23);
            __builtin_memcpy(&value, call.data, sizeof(value));
            CHECK(value == 42, 24);
            RPC(RpcMgmtStopServerListening(binding), 44);
        }
        CHECK(!call.data || !I_RpcFreeBuffer(&call), 25);
    }
    CHECK(!RpcBindingFree(&binding), 26);
    if (status == 1722) {
        SAY("RPC_S_SERVER_UNAVAILABLE");
        ExitProcess(27);
    }
    RPC(status, 28);
    void *ack = CreateFileW(L"C:\\windroid_rpc_stop.ack", 0x40000000, 3, 0, 2, 0x80, 0);
    if (!ack || ack == (void *)(uintptr_t)-1) {
        SAY("FAIL CreateFileW stop ack");
        ExitProcess(29);
    }
    if (!CloseHandle(ack)) {
        SAY("FAIL CloseHandle stop ack");
        ExitProcess(30);
    }
    SAY("PASS rpcrt4 client received 42");
#endif
    ExitProcess(0);
}
