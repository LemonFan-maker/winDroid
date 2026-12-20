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

typedef struct {
    U allocated;
    U valid;
    U flags;
    U pad;
    H section;
    H view_base;
    H view_size;
} ViewMsgAttr;

typedef struct {
    U flags;
    U handle;
    U object_type;
    U access;
} HandleAttr32;

typedef struct {
    U allocated;
    U valid;
    U flags;
    U pad;
    H handle_or_array;
    U obj_type_or_count;
    U access;
} HandleMsgAttr;

typedef struct {
    U index;
    U flags;
    U handle;
    U object_type;
    U granted_access;
} MsgHandleInfo;

static const Name test_key_name = NAME(L"\\Registry\\Machine\\Software\\winDroidAlpcTest");

#ifdef SERVER
NT(NtAlpcCreatePort, 0x007d, H *, const Attr *, H)
NT(NtAlpcSendWaitReceivePort, 0x008a, H, U, Msg *, H, Msg *, H *, H, const int64_t *)
NT(NtAlpcOpenSenderThread, 0x7002, H *, H, const Msg *, U, U, const Attr *)
NT(NtAlpcAcceptConnectPort, 0x0079, H *, H, U, H, H, H, Msg *, H, U)
NT(NtAlpcDeleteSectionView, 0x7007, H, U, H)
NT(NtAlpcDeletePortSection, 0x7008, H, U, H)
NT(NtAlpcQueryInformationMessage, 0x7009, H, const Msg *, U, void *, U, U *)
NT(NtQueryKey, 0x700a, H, U, void *, U, U *)
NT(NtQueryInformationProcess, 0x700b, H, U, void *, U, U *)

void Entry(void) {
    Attr attr = {sizeof(attr), 0, &endpoint, 0x40, 0, 0};
    H listener = 0, peer = 0, async_peer = 0, thread = 0;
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

    // second connection is async connect (flags=0, message=NULL)
    size = sizeof(msg);
    CHECK(!NtAlpcSendWaitReceivePort(listener, 0, 0, 0, &msg, &size, 0, &limit));
    CHECK((msg.type & 255) == 10 && msg.id);
    CHECK(!NtAlpcAcceptConnectPort(&async_peer, listener, 0, 0, 0, 0, &msg, 0, 1) && async_peer);
    // receive 16KB ALPC data view on async_peer and verify contents
    ViewMsgAttr recv_attr = {.allocated = 0x40000000u, .valid = 0};
    size = sizeof(msg);
    CHECK(!NtAlpcSendWaitReceivePort(listener, 0, 0, 0, &msg, &size, (H)&recv_attr, &limit));
    CHECK((msg.type & 255) == 1 && msg.id);
    CHECK((recv_attr.valid & 0x40000000u) && recv_attr.view_base && recv_attr.view_size == 16384);
    const uint8_t *vbytes = (const uint8_t *)recv_attr.view_base;
    CHECK(vbytes[0] == 0x5a && vbytes[8191] == 0xa5 && vbytes[16383] == 0x3c);
    CHECK(!NtAlpcDeleteSectionView(listener, 0, recv_attr.view_base));
    CHECK(!NtAlpcDeletePortSection(listener, 0, recv_attr.section));
    CHECK(!NtAlpcSendWaitReceivePort(async_peer, 1, &msg, 0, 0, 0, 0, 0));

    // receive indirect multi-handle (Key + Process)
    HandleMsgAttr hrecv = {.allocated = 0x10000000u, .valid = 0};
    size = sizeof(msg);
    CHECK(!NtAlpcSendWaitReceivePort(listener, 0, 0, 0, &msg, &size, (H)&hrecv, &limit));
    CHECK((msg.type & 255) == 1 && msg.id);
    CHECK((hrecv.valid & 0x10000000u) && hrecv.flags == 0x40000u && hrecv.obj_type_or_count == 2);
    MsgHandleInfo mh = {0};
    U mh_len = 0;
    CHECK(!NtAlpcQueryInformationMessage(listener, &msg, 3, &mh, sizeof(mh), &mh_len));
    CHECK(mh_len == sizeof(mh) && mh.handle && mh.object_type == 0x100u);
    uint8_t kbuf[256] = {0};
    U klen = 0;
    CHECK(!NtQueryKey((H)mh.handle, 3, kbuf, sizeof(kbuf), &klen));
    U kn_bytes = *(U *)kbuf;
    CHECK(kn_bytes == test_key_name.length);
    CHECK(!NtClose((H)mh.handle));
    mh.index = 1;
    CHECK(!NtAlpcQueryInformationMessage(listener, &msg, 3, &mh, sizeof(mh), &mh_len));
    CHECK(mh.handle && mh.object_type == 0x20u);
    uint8_t pbuf[512] = {0};
    U plen = 0;
    CHECK(!NtQueryInformationProcess((H)mh.handle, 27, pbuf, sizeof(pbuf), &plen));
    uint16_t pbytes = *(uint16_t *)pbuf;
    const uint16_t *pstr = *(const uint16_t **)(pbuf + 8);
    CHECK(pbytes >= 20 && pstr[pbytes / 2 - 1] == 'e' && pstr[pbytes / 2 - 10] == 'c');
    CHECK(!NtClose((H)mh.handle));
    mh.index = 2;
    CHECK(NtAlpcQueryInformationMessage(listener, &msg, 3, &mh, sizeof(mh), &mh_len) == 0xc0000225u);
    CHECK(!NtAlpcSendWaitReceivePort(async_peer, 1, &msg, 0, 0, 0, 0, 0));

    CHECK(!NtClose(async_peer) && !NtClose(peer) && !NtClose(listener));
    PASS("NtAlpcOpenSenderThread PortSection View IndirectKeyProcess");
}
#else
NT(NtAlpcConnectPort, 0x007e, H *, const Name *, H, H, U, const uint8_t *, Msg *, H *, H, H, const int64_t *)
NT(NtAlpcQueryInformation, 0x7003, H, U, void *, U, U *)
NT(NtAlpcSendWaitReceivePort, 0x008a, H, U, Msg *, H, Msg *, H *, H, const int64_t *)
NT(NtAlpcCreatePortSection, 0x7004, H, U, H, H, H *, H *)
NT(NtAlpcCreateSectionView, 0x7005, H, U, void *)
NT(NtAlpcDeleteSectionView, 0x7007, H, U, H)
NT(NtAlpcDeletePortSection, 0x7008, H, U, H)
NT(NtCreateKey, 0x700c, H *, U, const Attr *, U, H, U, U *)
NT(NtOpenProcess, 0x700d, H *, U, const Attr *, const H *)

void Entry(void) {
    static const uint8_t local_service[] = {1, 1, 0, 0, 0, 0, 0, 5, 19, 0, 0, 0};
    static const uint8_t system[] = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
    H port = 0, async_port = 0;
    Msg msg = {.length = 2 * sizeof(H), .total = sizeof(msg)};
    H size = sizeof(msg);
    CHECK(NtAlpcConnectPort(&port, &endpoint, 0, 0, 0, local_service, &msg, &size, 0, 0, &limit) == 0xc0000022);
    CHECK(!port);
    CHECK(!NtAlpcConnectPort(&port, &endpoint, 0, 0, 0, system, &msg, &size, 0, 0, &limit) && port);
    ThreadBasicInfo self;
    CHECK(!NtQueryInformationThread((H)-2, 0, &self, sizeof(self), 0));
    CHECK(size == sizeof(msg) && msg.sender_pid == self.pid && msg.sender_tid == self.tid);

    U sess_info[2] = {0, 0}, ret_len = 0;
    CHECK(NtAlpcQueryInformation(port, 3, sess_info, 4, &ret_len) == 0xc0000004u);
    CHECK(!NtAlpcQueryInformation(port, 3, sess_info, sizeof(sess_info), &ret_len));
    CHECK(ret_len == sizeof(sess_info) && sess_info[0] == 1 && sess_info[1] && sess_info[1] != (U)self.pid);

    CHECK(!NtAlpcConnectPort(&async_port, &endpoint, 0, 0, 0, system, 0, 0, 0, 0, &limit) && async_port);
    U async_sess[2] = {0, 0};
    CHECK(!NtAlpcQueryInformation(async_port, 3, async_sess, sizeof(async_sess), &ret_len));
    CHECK(async_sess[0] == 1 && async_sess[1] == sess_info[1]);
    Msg reply = {0};
    H reply_len = sizeof(reply);
    CHECK(!NtAlpcSendWaitReceivePort(async_port, 0, 0, 0, &reply, &reply_len, 0, &limit));
    CHECK((reply.type & 255) == 11);
    H sec = 0, actual = 0;
    CHECK(!NtAlpcCreatePortSection(async_port, 0, 0, 16384, &sec, &actual) && sec && actual >= 16384);
    ViewMsgAttr send_attr = {.allocated = 0x40000000u, .valid = 0x40000000u, .section = sec, .view_size = 16384};
    CHECK(!NtAlpcCreateSectionView(async_port, 0, &send_attr.flags) && send_attr.view_base && send_attr.view_size == 16384);
    uint8_t *sbytes = (uint8_t *)send_attr.view_base;
    sbytes[0] = 0x5a;
    sbytes[8191] = 0xa5;
    sbytes[16383] = 0x3c;
    Msg ping = {.length = 2 * sizeof(H), .total = sizeof(ping)};
    reply_len = sizeof(ping);
    CHECK(!NtAlpcSendWaitReceivePort(async_port, 0x20000, &ping, (H)&send_attr, &ping, &reply_len, 0, &limit));
    CHECK(!NtAlpcDeleteSectionView(async_port, 0, send_attr.view_base));
    CHECK(!NtAlpcDeletePortSection(async_port, 0, sec));

    Attr key_oa = {sizeof(key_oa), 0, &test_key_name, 0x40, 0, 0};
    H key_h = 0, proc_h = 0;
    U disp = 0;
    CHECK(!NtCreateKey(&key_h, 0x000f003fu, &key_oa, 0, 0, 0, &disp) && key_h);
    Attr proc_oa = {sizeof(proc_oa), 0, 0, 0, 0, 0};
    H cid[2] = {self.pid, 0};
    CHECK(!NtOpenProcess(&proc_h, 0x400u, &proc_oa, cid) && proc_h);
    HandleAttr32 list[2] = {
        {0x10000u, (U)key_h, 0x100u, 0},
        {0x10000u, (U)proc_h, 0x20u, 0},
    };
    HandleMsgAttr hsend = {
        .allocated = 0x10000000u,
        .valid = 0x10000000u,
        .flags = 0x40000u,
        .handle_or_array = (H)(uintptr_t)list,
        .obj_type_or_count = 2,
    };
    reply_len = sizeof(ping);
    CHECK(!NtAlpcSendWaitReceivePort(async_port, 0x20000, &ping, (H)&hsend, &ping, &reply_len, 0, &limit));
    CHECK(!NtClose(proc_h) && !NtClose(key_h));

    CHECK(!NtClose(async_port) && !NtClose(port));
    PASS("NtAlpcConnectPort RequiredServerSid async ServerSessionInfo PortSection IndirectKeyProcess");
}
#endif
