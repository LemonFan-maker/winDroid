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
NT(NtCreateFile, H*, U, ObjAttr*, IoStatus*, H, U, U, U, U, H, U);
NT(NtWriteFile, H, H, H, H, IoStatus*, const void*, U, H*, H);
NT(NtClose, H);
NT(NtTerminateProcess, H, U);

static void copy_wide(W* dst, U* out_count, U cap, const W* src, W Length) {
    U count = Length / 2;
    if (count > cap) count = cap;
    for (U i = 0; i < count; ++i) dst[i] = src[i];
    *out_count = count;
}

void Entry(void) {
    B* teb = 0;
    __asm__ volatile("mov %0, x18" : "=r"(teb));
    Report r = {0};
    r.magic = REPORT_MAGIC;
    if (!teb) NtTerminateProcess((H)-1, 20);
    if (*(H*)(teb + 0x60) == 0) NtTerminateProcess((H)-1, 21);
    const H* cid = (const H*)(teb + 0x40);
    r.pid = (U)cid[0];
    r.tid = (U)cid[1];
    r.teb = (H)teb;
    r.peb = *(H*)(teb + 0x60);
    r.params = *(H*)(r.peb + 0x20);
    if (!r.peb || !r.params || !r.pid || !r.tid) NtTerminateProcess((H)-1, 22);

    const Params* p = (const Params*)r.params;
    copy_wide(r.cwd, &r.cwd_len, 64, (const W*)p->CurrentDirectoryPath.Buffer,
        p->CurrentDirectoryPath.Length);
    copy_wide(r.image, &r.image_len, 64, (const W*)p->ImagePathName.Buffer,
        p->ImagePathName.Length);
    copy_wide(r.cmd, &r.cmd_len, 64, (const W*)p->CommandLine.Buffer,
        p->CommandLine.Length);

    r.env_ptr = p->Environment;
    r.env_size = *(const H*)((const B*)p + 0x3f0);
    if (r.env_ptr) {
        W prev = 1;
        for (U i = 0; i < 4096; ++i) {
            W ch = ((const W*)r.env_ptr)[i];
            if (i < 128) r.env[i] = ch;
            r.env_len += 2;
            if (ch == 0 && prev == 0) {
                r.env_words = i + 1;
                break;
            }
            prev = ch;
        }
    }

    static UStr name = {sizeof(child_report_path) - 2,
        sizeof(child_report_path), 0, 0};
    name.Buffer = (H)child_report_path;
    ObjAttr oa = {sizeof(oa), 0, 0, &name, 0x40, 0, 0, 0};
    IoStatus io = {0};
    H file = 0;
    U st = NtCreateFile(&file, 0x40000000u, &oa, &io, 0, 0x80, 0, 5, 0, 0, 0);
    if (st != STATUS_SUCCESS || !file) NtTerminateProcess((H)-1, 23);
    st = NtWriteFile(file, 0, 0, 0, &io, &r, sizeof(r), 0, 0);
    NtClose(file);
    if (st != STATUS_SUCCESS) NtTerminateProcess((H)-1, 24);
    NtTerminateProcess((H)-1, 0);
}
