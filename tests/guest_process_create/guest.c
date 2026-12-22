#include "layout.h"

void* memset(void* dst, int c, __SIZE_TYPE__ n) {
    B* p = (B*)dst;
    while (n--) *p++ = (B)c;
    return dst;
}

void* memcpy(void* dst, const void* src, __SIZE_TYPE__ n) {
    B* d = (B*)dst;
    const B* s = (const B*)src;
    while (n--) *d++ = *s++;
    return dst;
}

void* memmove(void* dst, const void* src, __SIZE_TYPE__ n) {
    B* d = (B*)dst;
    const B* s = (const B*)src;
    if (d < s) {
        while (n--) *d++ = *s++;
    } else {
        d += n;
        s += n;
        while (n--) *--d = *--s;
    }
    return dst;
}

#define NT(fn, ...) __declspec(dllimport) U fn(__VA_ARGS__)
NT(NtCreateUserProcess, H*, H*, U, U, H, H, U, U, H, H*, H*);
NT(NtResumeThread, H, U*);
NT(NtSuspendThread, H, U*);
NT(NtTerminateProcess, H, U);
NT(NtClose, H);
NT(NtWaitForSingleObject, H, U, const I*);
NT(NtOpenProcess, H*, U, H, const ClientId*);
NT(NtOpenThread, H*, U, H, const ClientId*);
NT(NtQueryInformationProcess, H, U, void*, U, U*);
NT(NtQueryInformationThread, H, U, void*, U, U*);
NT(NtCreateThreadEx, H*, U, H, H, H, H, U, U, U, U, H);
NT(NtCreateFile, H*, U, ObjAttr*, IoStatus*, H, U, U, U, U, H, U);
NT(NtOpenFile, H*, U, ObjAttr*, IoStatus*, U, U);
NT(NtReadFile, H, H, H, H, IoStatus*, void*, U, H*, H);
NT(NtWriteFile, H, H, H, H, IoStatus*, const void*, U, H*, H);

static const H self = (H)-1;

static void say(const char* text, U len) {
    IoStatus io;
    NtWriteFile(8, 0, 0, 0, &io, text, len, 0, 0);
}
#define SAY(s) say(s "\n", sizeof(s))
#define CHECK(x) do { if (!(x)) { SAY("[FAIL] " #x); \
    NtTerminateProcess(self, 1); } } while (0)

static U wait_ms(H h, I ms) {
    I timeout = -ms * 10000;
    return NtWaitForSingleObject(h, 0, &timeout);
}

static U report_status(void) {
    static W path[] = L"\\??\\C:\\pchild_report.bin";
    static UStr name = {sizeof(path) - 2, sizeof(path), 0, 0};
    name.Buffer = (H)path;
    ObjAttr oa = {sizeof(oa), 0, 0, &name, 0x40, 0, 0, 0};
    IoStatus io = {0};
    H file = 0;
    U st = NtOpenFile(&file, 0x80000000u, &oa, &io, 0, 0);
    if (st == STATUS_SUCCESS) NtClose(file);
    return st;
}

static U read_report(Report* r) {
    static W path[] = L"\\??\\C:\\pchild_report.bin";
    static UStr name = {sizeof(path) - 2, sizeof(path), 0, 0};
    name.Buffer = (H)path;
    ObjAttr oa = {sizeof(oa), 0, 0, &name, 0x40, 0, 0, 0};
    IoStatus io = {0};
    H file = 0;
    U st = NtOpenFile(&file, 0x80000000u, &oa, &io, 0, 0);
    if (st) return st;
    for (U i = 0; i < sizeof(*r) / sizeof(U); ++i)
        ((U*)r)[i] = 0;
    st = NtReadFile(file, 0, 0, 0, &io, r, sizeof(*r), 0, 0);
    NtClose(file);
    if (!st && io.Information < sizeof(*r)) return 0xc0000004u;
    return st;
}

static void setup_params(Params* p, const W* cwd, U cwd_bytes, H env, H env_size) {
    B* b = (B*)p;
    for (U i = 0; i < sizeof(*p); ++i) b[i] = 0;
    p->MaximumLength = 0x2000;
    p->Length = 0x2000;
    p->Flags = 1;
    if (cwd) {
        p->CurrentDirectoryPath.Length = (W)(cwd_bytes - 2);
        p->CurrentDirectoryPath.MaximumLength = (W)cwd_bytes;
        p->CurrentDirectoryPath.Buffer = (H)cwd;
    }
    p->Environment = env;
    p->EnvironmentSize = env_size;
}

static U make_attrs(AttrList* list, ClientId* cid_out, H* cid_len, H* img_info, H* img_len) {
    static W image[] = L"\\??\\C:\\pchild.exe";
    list->TotalLength = sizeof(*list);
    list->Attrs[0].Attribute = 0x20005u;
    list->Attrs[0].Size = sizeof(image) - 2;
    list->Attrs[0].Value = (H)image;
    list->Attrs[0].ReturnLength = 0;
    list->Attrs[1].Attribute = 0x10003u;
    list->Attrs[1].Size = sizeof(ClientId);
    list->Attrs[1].Value = (H)cid_out;
    list->Attrs[1].ReturnLength = (H)cid_len;
    list->Attrs[2].Attribute = 0x6u;
    list->Attrs[2].Size = 0x40;
    list->Attrs[2].Value = (H)img_info;
    list->Attrs[2].ReturnLength = (H)img_len;
    return STATUS_SUCCESS;
}

static void check_create_outputs(H proc, H th, H* info, const ClientId* cid,
    H* cid_len, const B* img_info, H img_len) {
    CHECK(proc && th);
    CHECK(info[1] == 7 && info[5] != 0 && info[7] != 0);
    CHECK(*cid_len == sizeof(ClientId));
    CHECK(cid->UniqueProcess != 0 && cid->UniqueThread != 0);
    CHECK(img_len == 0x40);
    CHECK(*(const U*)(img_info + 0x20) == 3);
    CHECK(*(const W*)(img_info + 0x30) == 0xaa64);
}

static void check_pbi_pending(H proc, H* info, const ClientId* cid, U expect_pid) {
    BasicInfo pbi = {0};
    U ret = 0;
    U st = NtQueryInformationProcess(proc, 0, &pbi, sizeof(pbi), &ret);
    CHECK(st == STATUS_SUCCESS && ret == sizeof(pbi));
    CHECK(pbi.ExitStatus == STATUS_PENDING);
    CHECK(pbi.PebBaseAddress == info[7]);
    CHECK(pbi.UniqueProcessId == cid->UniqueProcess);
    if (expect_pid) CHECK(pbi.InheritedFromUniqueProcessId == expect_pid);
}

static void check_tbi_pending(H th, const ClientId* cid) {
    ThreadInfo tbi = {0};
    U ret = 0;
    U st = NtQueryInformationThread(th, 0, &tbi, sizeof(tbi), &ret);
    CHECK(st == STATUS_SUCCESS && ret == sizeof(tbi));
    CHECK(tbi.ExitStatus == STATUS_PENDING);
    CHECK(tbi.TebBaseAddress != 0);
    CHECK(tbi.UniqueProcess == cid->UniqueProcess);
    CHECK(tbi.UniqueThread == cid->UniqueThread);
}

static void check_tbi_exited(H th, const ClientId* cid, H expect_teb) {
    ThreadInfo tbi = {0};
    U ret = 0;
    U st = NtQueryInformationThread(th, 0, &tbi, sizeof(tbi), &ret);
    CHECK(st == STATUS_SUCCESS && ret == sizeof(tbi));
    CHECK(tbi.ExitStatus == 0);
    CHECK(tbi.TebBaseAddress != 0 && tbi.TebBaseAddress == expect_teb);
    CHECK(tbi.UniqueProcess == cid->UniqueProcess);
    CHECK(tbi.UniqueThread == cid->UniqueThread);
}

static U env_has(const Report* r, const W* var) {
    U n = r->env_words;
    if (n > 128) n = 128;
    U i = 0;
    while (i < n) {
        U b = i;
        while (i < n && r->env[i]) ++i;
        U len = i - b;
        if (!len) break;
        U j = 0;
        while (j < len && var[j] && r->env[b + j] == var[j]) ++j;
        if (j == len && !var[j]) return 1;
        if (i < n) ++i;
    }
    return 0;
}

static void check_report(const Report* r, const ClientId* cid, H* info,
    const W* cwd, U cwd_chars, U env_kind, const W* env, U env_bytes) {
    CHECK(r->magic == REPORT_MAGIC);
    CHECK(r->pid == (U)cid->UniqueProcess && r->tid == (U)cid->UniqueThread);
    CHECK(r->teb != 0);
    CHECK(r->peb == info[7]);
    CHECK(r->params != 0);
    CHECK(r->cwd_len == cwd_chars);
    for (U i = 0; i < cwd_chars; ++i) CHECK(r->cwd[i] == cwd[i]);
    CHECK(r->env_ptr != 0);
    CHECK(r->env_len == r->env_size);
    CHECK(r->env_words >= 2 && r->env_len == (H)r->env_words * 2);
    if (env_kind == 0) {
        U pos = 0;
        U vars = 0;
        while (pos + 1 < env_bytes / 2 && env[pos]) {
            CHECK(env_has(r, env + pos));
            while (pos + 1 < env_bytes / 2 && env[pos]) ++pos;
            ++pos;
            ++vars;
        }
        CHECK(vars >= 1);
        CHECK(!env_has(r, L"SystemDrive=C:") && !env_has(r, L"SystemRoot=C:\\Windows"));
    } else if (env_kind == 1) {
        CHECK(!env_has(r, L"SystemDrive=C:") && !env_has(r, L"SystemRoot=C:\\Windows"));
    } else {
        CHECK(r->env_len > 4);
        CHECK(env_has(r, L"SystemDrive=C:"));
        CHECK(env_has(r, L"SystemRoot=C:\\Windows"));
        CHECK(env_has(r, L"windir=C:\\Windows"));
    }
}

static U dummy_thread(void* arg) {
    (void)arg;
    return 0;
}

static void rejections(void) {
    AttrList list = {0};
    ClientId cid = {0};
    H cid_len = 0, img_len = 0;
    H img_info[8] = {0};
    H info[11];
    H proc = 0, th = 0;
    U st;

    // invalid thread flags and process flags are rejected before spawning
    for (U i = 0; i < 11; ++i) info[i] = 0;
    info[0] = sizeof(info);
    make_attrs(&list, &cid, &cid_len, img_info, &img_len);
    proc = th = 0;
    st = NtCreateUserProcess(&proc, &th, 0x1fffff, 0x1fffff, 0, 0, 0, 2,
        (H)&(Params){0}, info, (H*)&list);
    CHECK(st == STATUS_INVALID_PARAMETER && !proc && !th && info[1] == 0);

    proc = th = 0;
    st = NtCreateUserProcess(&proc, &th, 0x1fffff, 0x1fffff, 0, 0, 0x1, 1,
        (H)&(Params){0}, info, (H*)&list);
    CHECK(st == STATUS_NOT_SUPPORTED && !proc && !th && info[1] == 0);

    proc = th = 0;
    st = NtCreateUserProcess(&proc, &th, 0x1fffff, 0x1fffff, 0, 0, 0x800, 1,
        (H)&(Params){0}, info, (H*)&list);
    CHECK(st == STATUS_NOT_SUPPORTED && !proc && !th && info[1] == 0);

    proc = th = 0;
    st = NtCreateUserProcess(&proc, &th, 0x1fffff, 0x1fffff, 0, 0, 0x80000000u, 1,
        (H)&(Params){0}, info, (H*)&list);
    CHECK(st == STATUS_INVALID_PARAMETER && !proc && !th && info[1] == 0);

    // unsupported public attribute reports NOT_SUPPORTED instead of being ignored
    struct { H TotalLength; PsAttr Attrs[4]; } extra = {0};
    static W ximage[] = L"\\??\\C:\\pchild.exe";
    extra.TotalLength = sizeof(extra);
    extra.Attrs[0].Attribute = 0x20005u;
    extra.Attrs[0].Size = sizeof(ximage) - 2;
    extra.Attrs[0].Value = (H)ximage;
    extra.Attrs[1].Attribute = 0x10003u;
    extra.Attrs[1].Size = sizeof(ClientId);
    extra.Attrs[1].Value = (H)&cid;
    extra.Attrs[1].ReturnLength = (H)&cid_len;
    extra.Attrs[2].Attribute = 0x6u;
    extra.Attrs[2].Size = 0x40;
    extra.Attrs[2].Value = (H)img_info;
    extra.Attrs[2].ReturnLength = (H)&img_len;
    extra.Attrs[3].Size = sizeof(H);
    extra.Attrs[3].Value = 0;
    extra.Attrs[3].ReturnLength = 0;
    static const H attr_values[4] = {0x60001u, 0x60000u, 0x60021u, 0x60025u};
    for (U i = 0; i < 4; ++i) {
        extra.Attrs[3].Attribute = attr_values[i];
        proc = th = 0;
        st = NtCreateUserProcess(&proc, &th, 0x1fffff, 0x1fffff, 0, 0, 0, 1,
            (H)&(Params){0}, info, (H*)&extra);
        U expect = i < 2 ? STATUS_NOT_SUPPORTED : STATUS_INVALID_PARAMETER;
        CHECK(st == expect && !proc && !th && info[1] == 0);
    }
    U std_info[2] = {1u | (1u << 2), 3};
    extra.Attrs[3].Attribute = 0x2000au;
    extra.Attrs[3].Size = sizeof(std_info);
    extra.Attrs[3].Value = (H)std_info;
    proc = th = 0;
    st = NtCreateUserProcess(&proc, &th, 0x1fffff, 0x1fffff, 0, 0, 0, 1,
        (H)&(Params){0}, info, (H*)&extra);
    CHECK(st == STATUS_NOT_SUPPORTED && !proc && !th && info[1] == 0);
    extra.Attrs[3].Attribute = 0x6001au;
    extra.Attrs[3].Size = 2;
    extra.Attrs[3].Value = 1;
    proc = th = 0;
    st = NtCreateUserProcess(&proc, &th, 0x1fffff, 0x1fffff, 0, 0, 0, 1,
        (H)&(Params){0}, info, (H*)&extra);
    CHECK(st == STATUS_INVALID_PARAMETER && !proc && !th && info[1] == 0);

    // environment contract errors are reported, not silently replaced by defaults
    static Params badp;
    setup_params(&badp, 0, 0, 0x1000, 0);
    proc = th = 0;
    st = NtCreateUserProcess(&proc, &th, 0x1fffff, 0x1fffff, 0, 0, 0, 1,
        (H)&badp, info, (H*)&list);
    CHECK(st == STATUS_ACCESS_VIOLATION && !proc && !th && info[1] == 0);

    static W unterminated[32768];
    for (U i = 0; i < 32768; ++i) unterminated[i] = 'X';
    setup_params(&badp, 0, 0, (H)unterminated, sizeof(unterminated));
    proc = th = 0;
    st = NtCreateUserProcess(&proc, &th, 0x1fffff, 0x1fffff, 0, 0, 0, 1,
        (H)&badp, info, (H*)&list);
    CHECK(st == STATUS_INVALID_PARAMETER && !proc && !th && info[1] == 0);

    // resume/suspend/terminate validate handle type and leave outputs unchanged
    U prev = 0xdeadbeefu;
    CHECK(NtResumeThread(0, &prev) == STATUS_INVALID_HANDLE && prev == 0xdeadbeefu);
    CHECK(NtResumeThread(8, &prev) == STATUS_OBJECT_TYPE_MISMATCH && prev == 0xdeadbeefu);
    CHECK(NtSuspendThread(0, &prev) == STATUS_INVALID_HANDLE && prev == 0xdeadbeefu);
    CHECK(NtSuspendThread(8, &prev) == STATUS_OBJECT_TYPE_MISMATCH && prev == 0xdeadbeefu);
    CHECK(NtTerminateProcess(8, 0) == STATUS_OBJECT_TYPE_MISMATCH);
}

void Entry(void) {
    SAY("[info] process create rejection checks");
    rejections();

    BasicInfo self_pbi = {0};
    U ret = 0;
    CHECK(NtQueryInformationProcess(self, 0, &self_pbi, sizeof(self_pbi), &ret) == 0);
    static W cwd1[] = L"C:\\wd-cwd\\one\\";
    static const W env1[] = {'A','=','1',0,'B','=','t','w','o',0,0};
    static Params p1;
    setup_params(&p1, cwd1, sizeof(cwd1), (H)env1, sizeof(env1));
    AttrList list1 = {0};
    ClientId cid1 = {0};
    H cid_len1 = 0, img_len1 = 0;
    H img_info1[8] = {0};
    H info1[11] = {sizeof(info1)};
    H proc1 = 0, th1 = 0;
    SAY("[info] suspended create with cwd and environment");
    make_attrs(&list1, &cid1, &cid_len1, (H*)img_info1, &img_len1);
    U st = NtCreateUserProcess(&proc1, &th1, 0x1fffff, 0x1fffff, 0, 0, 0x2, 1,
        (H)&p1, info1, (H*)&list1);
    CHECK(st == STATUS_SUCCESS);
    check_create_outputs(proc1, th1, info1, &cid1, &cid_len1, (B*)img_info1, img_len1);
    CHECK(cid1.UniqueProcess != (H)self_pbi.UniqueProcessId);
    CHECK(cid1.UniqueProcess == (H)(U)cid1.UniqueProcess);
    check_pbi_pending(proc1, info1, &cid1, (U)self_pbi.UniqueProcessId);
    check_tbi_pending(th1, &cid1);
    I zero = 0;
    CHECK(NtWaitForSingleObject(proc1, 0, &zero) == STATUS_TIMEOUT);
    CHECK(report_status() == STATUS_OBJECT_NAME_NOT_FOUND);

    ClientId ocid = {cid1.UniqueProcess, 0};
    ClientId tcid = {cid1.UniqueProcess, cid1.UniqueThread};
    H open_proc = 0, open_th = 0;
    CHECK(NtOpenProcess(&open_proc, 0x1fffff, 0, &ocid) == 0 && open_proc);
    check_pbi_pending(open_proc, info1, &cid1, (U)self_pbi.UniqueProcessId);
    CHECK(NtWaitForSingleObject(open_proc, 0, &zero) == STATUS_TIMEOUT);
    CHECK(NtOpenThread(&open_th, 0x1fffff, 0, &tcid) == 0 && open_th);
    check_tbi_pending(open_th, &cid1);
    CHECK(NtWaitForSingleObject(open_th, 0, &zero) == STATUS_TIMEOUT);
    H new_thread = 0;
    CHECK(NtCreateThreadEx(&new_thread, 0x1fffff, 0, open_proc,
        (H)dummy_thread, 0, 0, 0, 0, 0, 0) == STATUS_NOT_IMPLEMENTED && !new_thread);

    U prev = 0;
    CHECK(NtResumeThread(th1, &prev) == 0 && prev == 1);
    CHECK(wait_ms(proc1, 4000) == 0);
    BasicInfo pbi1 = {0};
    CHECK(NtQueryInformationProcess(proc1, 0, &pbi1, sizeof(pbi1), &ret) == 0);
    CHECK(pbi1.ExitStatus == 0 && pbi1.UniqueProcessId == cid1.UniqueProcess &&
        pbi1.PebBaseAddress == info1[7]);
    CHECK(NtWaitForSingleObject(open_proc, 0, &zero) == 0);
    CHECK(NtWaitForSingleObject(open_th, 0, &zero) == 0);
    prev = 0xdeadbeefu;
    CHECK(NtResumeThread(th1, &prev) == 0 && prev == 0);
    Report r = {0};
    CHECK(read_report(&r) == 0);
    check_report(&r, &cid1, info1, cwd1, sizeof(cwd1) / 2 - 1, 0, env1,
        sizeof(env1));
    check_tbi_exited(open_th, &cid1, r.teb);
    H late_proc = 0, late_th = 0;
    CHECK(NtOpenProcess(&late_proc, 0x1fffff, 0, &ocid) == 0 && late_proc);
    BasicInfo late_pbi = {0};
    ret = 0;
    CHECK(NtQueryInformationProcess(late_proc, 0, &late_pbi, sizeof(late_pbi), &ret) == 0);
    CHECK(late_pbi.ExitStatus == 0 &&
        late_pbi.UniqueProcessId == cid1.UniqueProcess &&
        late_pbi.PebBaseAddress == info1[7]);
    CHECK(NtOpenThread(&late_th, 0x1fffff, 0, &tcid) == 0 && late_th);
    check_tbi_exited(late_th, &cid1, r.teb);
    CHECK(wait_ms(late_proc, 0) == 0 && wait_ms(late_th, 0) == 0);
    CHECK(NtClose(late_th) == 0 && NtClose(late_proc) == 0);
    CHECK(NtClose(open_th) == 0 && NtClose(open_proc) == 0 &&
        NtClose(th1) == 0 && NtClose(proc1) == 0);
    late_proc = late_th = 0;
    CHECK(NtOpenProcess(&late_proc, 0x1fffff, 0, &ocid) == STATUS_INVALID_CID &&
        !late_proc);
    CHECK(NtOpenThread(&late_th, 0x1fffff, 0, &tcid) == STATUS_INVALID_CID &&
        !late_th);

    static W cwd2[] = L"C:\\wd-cwd\\two\\";
    static const W env2[] = {'X','=','y',0,0};
    static Params p2;
    setup_params(&p2, 0, 0, (H)env2, sizeof(env2));
    p2.Flags = 0;
    W* rel = (W*)((B*)&p2 + REL_CWD_OFFSET);
    for (U i = 0; i < sizeof(cwd2) / 2; ++i) rel[i] = cwd2[i];
    p2.CurrentDirectoryPath.Length = sizeof(cwd2) - 2;
    p2.CurrentDirectoryPath.MaximumLength = sizeof(cwd2);
    p2.CurrentDirectoryPath.Buffer = REL_CWD_OFFSET;
    p2.ImagePathName.Buffer = 0;
    p2.CommandLine.Buffer = 0;
    AttrList list2 = {0};
    ClientId cid2 = {0};
    H cid_len2 = 0, img_len2 = 0;
    H img_info2[8] = {0};
    H info2[11] = {sizeof(info2)};
    H proc2 = 0, th2 = 0;
    SAY("[info] unsuspended create with relative cwd");
    make_attrs(&list2, &cid2, &cid_len2, (H*)img_info2, &img_len2);
    st = NtCreateUserProcess(&proc2, &th2, 0x1fffff, 0x1fffff, 0, 0, 0, 0,
        (H)&p2, info2, (H*)&list2);
    CHECK(st == 0);
    check_create_outputs(proc2, th2, info2, &cid2, &cid_len2, (B*)img_info2, img_len2);
    CHECK(cid2.UniqueProcess != cid1.UniqueProcess);
    CHECK(wait_ms(proc2, 4000) == 0);
    r = (Report){0};
    CHECK(read_report(&r) == 0);
    check_report(&r, &cid2, info2, cwd2, sizeof(cwd2) / 2 - 1, 0, env2,
        sizeof(env2));
    CHECK(NtClose(th2) == 0 && NtClose(proc2) == 0);

    // PROCESS_CREATE_FLAGS_CREATE_SUSPENDED with a non-suspended thread flag,
    // a canonical empty environment, and an extra NtSuspendThread count.
    static Params p3;
    setup_params(&p3, cwd1, sizeof(cwd1), (H)env1, sizeof(env1));
    // use a dedicated empty environment block (two zero WCHARs)
    static const W empty_env[] = {0, 0};
    p3.Environment = (H)empty_env;
    p3.EnvironmentSize = sizeof(empty_env);
    AttrList list3 = {0};
    ClientId cid3 = {0};
    H cid_len3 = 0, img_len3 = 0;
    H img_info3[8] = {0};
    H info3[11] = {sizeof(info3)};
    H proc3 = 0, th3 = 0;
    SAY("[info] process-flag suspension, empty environment and suspend count");
    make_attrs(&list3, &cid3, &cid_len3, (H*)img_info3, &img_len3);
    st = NtCreateUserProcess(&proc3, &th3, 0x1fffff, 0x1fffff, 0, 0, 0x200, 0,
        (H)&p3, info3, (H*)&list3);
    CHECK(st == 0);
    check_create_outputs(proc3, th3, info3, &cid3, &cid_len3, (B*)img_info3, img_len3);
    CHECK(NtWaitForSingleObject(proc3, 0, &zero) == STATUS_TIMEOUT);
    prev = 0;
    CHECK(NtSuspendThread(th3, &prev) == 0 && prev == 1);
    CHECK(NtWaitForSingleObject(proc3, 0, &zero) == STATUS_TIMEOUT);
    CHECK(NtResumeThread(th3, &prev) == 0 && prev == 2);
    CHECK(NtWaitForSingleObject(proc3, 0, &zero) == STATUS_TIMEOUT);
    CHECK(NtResumeThread(th3, &prev) == 0 && prev == 1);
    CHECK(wait_ms(proc3, 4000) == 0);
    r = (Report){0};
    CHECK(read_report(&r) == 0);
    check_report(&r, &cid3, info3, cwd1, sizeof(cwd1) / 2 - 1, 1, 0, 0);
    CHECK(NtClose(th3) == 0 && NtClose(proc3) == 0);

    // absent Environment asks the loader for its default environment block
    static W cwd4[] = L"C:\\wd-cwd\\default\\";
    static Params p4;
    setup_params(&p4, cwd4, sizeof(cwd4), 0, 0);
    AttrList list4 = {0};
    ClientId cid4 = {0};
    H cid_len4 = 0, img_len4 = 0;
    H img_info4[8] = {0};
    H info4[11] = {sizeof(info4)};
    H proc4 = 0, th4 = 0;
    SAY("[info] default environment when Environment is null");
    make_attrs(&list4, &cid4, &cid_len4, (H*)img_info4, &img_len4);
    st = NtCreateUserProcess(&proc4, &th4, 0x1fffff, 0x1fffff, 0, 0, 0, 0,
        (H)&p4, info4, (H*)&list4);
    CHECK(st == 0);
    check_create_outputs(proc4, th4, info4, &cid4, &cid_len4, (B*)img_info4, img_len4);
    CHECK(wait_ms(proc4, 4000) == 0);
    r = (Report){0};
    CHECK(read_report(&r) == 0);
    check_report(&r, &cid4, info4, cwd4, sizeof(cwd4) / 2 - 1, 2, 0, 0);
    CHECK(NtClose(th4) == 0 && NtClose(proc4) == 0);

    SAY("[PASS] NtCreateUserProcess cwd, environment, Ready->Go and identity");
    NtTerminateProcess(self, 0);
}
