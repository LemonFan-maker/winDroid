#include "guest.h"

static const Name endpoint = NAME(L"\\RPC Control\\WindroidSenderThread");
static const int64_t limit = -50000000;

typedef struct {
    uint16_t length, total, type, offset;
    H pid, tid;
    U id, reserved;
    H tail;
    H sender_pid, sender_tid;  // Returned by the server in the accept payload.
} Msg;

typedef struct {
    U status, padding;
    H teb, pid, tid, affinity;
    U priority, base_priority;
} ThreadBasicInfo;

#ifdef SERVER
NT(NtAlpcCreatePort, 0x007d, H *, const Attr *, H)
NT(NtAlpcSendWaitReceivePort, 0x008a, H, U, Msg *, H, Msg *, H *, H, const int64_t *)
NT(NtAlpcOpenSenderThread, 0x7002, H *, H, const Msg *, U, U, const Attr *)
NT(NtAlpcAcceptConnectPort, 0x0079, H *, H, U, H, H, H, Msg *, H, U)

void Entry(void) {
    Attr attr = {sizeof(attr), 0, &endpoint, 0x40, 0, 0};
    H listener = 0, peer = 0, thread = 0;
    CHECK(!NtAlpcCreatePort(&listener, &attr, 0) && listener);
    SAY("READY");

    Msg msg;
    H size = sizeof(msg);
    CHECK(!NtAlpcSendWaitReceivePort(listener, 0, 0, 0, &msg, &size, 0, &limit));
    CHECK(size == sizeof(msg) && (msg.type & 255) == 10 && msg.id && msg.pid && msg.tid);
    CHECK(!NtAlpcOpenSenderThread(&thread, listener, &msg, 0, 0x40, 0) && thread);
    ThreadBasicInfo info;
    CHECK(!NtQueryInformationThread(thread, 0, &info, sizeof(info), 0));
    CHECK(info.pid == msg.pid && info.tid == msg.tid);
    CHECK(!NtClose(thread));

    msg.tid = 0;
    CHECK(NtAlpcOpenSenderThread(&thread, listener, &msg, 0, 0x40, 0) == 0xc000000d);
    msg.tid = info.tid;
    msg.sender_pid = info.pid;
    msg.sender_tid = info.tid;
    CHECK(!NtAlpcAcceptConnectPort(&peer, listener, 0, 0, 0, 0, &msg, 0, 1) && peer);
    CHECK(!NtClose(peer) && !NtClose(listener));
    PASS("NtAlpcOpenSenderThread");
}
#else
NT(NtAlpcConnectPort, 0x007e, H *, const Name *, H, H, U, const uint8_t *, Msg *, H *, H, H, const int64_t *)

void Entry(void) {
    static const uint8_t local_service[] = {1, 1, 0, 0, 0, 0, 0, 5, 19, 0, 0, 0};
    static const uint8_t system[] = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
    H port = 0;
    Msg msg = {.length = 2 * sizeof(H), .total = sizeof(msg)};
    H size = sizeof(msg);
    CHECK(NtAlpcConnectPort(&port, &endpoint, 0, 0, 0, local_service, &msg, &size, 0, 0, &limit) == 0xc0000022);
    CHECK(!port);
    CHECK(!NtAlpcConnectPort(&port, &endpoint, 0, 0, 0, system, &msg, &size, 0, 0, &limit) && port);
    ThreadBasicInfo self;
    CHECK(!NtQueryInformationThread((H)-2, 0, &self, sizeof(self), 0));
    CHECK(size == sizeof(msg) && msg.sender_pid == self.pid && msg.sender_tid == self.tid);
    CHECK(!NtClose(port));
    PASS("NtAlpcConnectPort RequiredServerSid");
}
#endif
