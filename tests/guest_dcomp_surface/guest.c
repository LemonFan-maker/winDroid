#include "../guest_service_syscalls/guest.h"

typedef uint64_t Size;

NT(NtMapViewOfSection, 0x28, H, H, H*, Size, Size, Size*, Size*, U, U, U)
NT(NtUnmapViewOfSection, 0x29, H, H)
NT(NtDCompositionCreateChannel, 0xffff, H*, H*, H*)
NT(NtDCompositionDestroyChannel, 0xffff, H)
NT(NtDCompositionProcessChannelBatchBuffer, 0xffff, H, U, U*, U*)
NT(NtDCompositionCreateSharedResourceHandle, 0xffff, U, H*)
NT(NtDCompositionCommitChannel, 0xffff, H, U*, U*, U, H)
NT(NtDCompositionGetBatchId, 0xffff, H, U, U*)
NT(NtDCompositionReleaseAllResources, 0xffff, H, U*)
NT(NtDCompositionSetChannelConnectionId, 0xffff, H, U, H)
NT(NtDCompositionSetChannelCommitCompletionEvent, 0xffff, H, H, U)
NT(NtDCompositionWaitForChannel, 0xffff, H, U)
NT(NtCreateEvent, 0xffff, H*, U, void*, U, U)
NT(NtWaitForSingleObject, 0xffff, H, U, const int64_t*)
NT(NtClearEvent, 0xffff, H)
NT(NtDCompositionCreateAndBindSharedSection, 0xffff, H, U, Size, H*)
NT(NtDCompositionWaitForCompositorClock, 0xffff, U, const H*, U)
NT(NtDCompositionGetFrameId, 0xffff, U, H*)
NT(NtCreateCompositionSurfaceHandle, 0xffff, H, U, H*)
NT(NtBindCompositionSurface, 0xffff, H, int32_t, U, int32_t, void*, void*)
NT(NtUnBindCompositionSurface, 0xffff, H, U)

struct BindDesc { U kind, flags; };
struct SectionDesc { U kind, flags; };

static void create_shared_resource(H ch, volatile U* batch, U id) {
    batch[0] = 2; // 24H2 CreateResource
    batch[1] = id;
    batch[2] = 0x9c; // 24H2 CSharedSection
    batch[3] = 0;
    U o1 = 0x11111111u, o2 = 0x22222222u;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(ch, 0x10, &o1, &o2));
    CHECK(o1 == 1u && o2 == 0x22222200u);
}

void Entry(void) {
    const Size fb_bytes = 1280ull * 720ull * 4ull;

    H surf = 0x1122334455667788ull;
    CHECK(NtCreateCompositionSurfaceHandle(0, 3, (H*)1) == 0xc0000005u);
    CHECK(NtCreateCompositionSurfaceHandle(0, 3, 0) == 0xc000000du);
    CHECK(NtCreateCompositionSurfaceHandle(0, 4, &surf) == 0xc000000du);
    CHECK(surf == 0x1122334455667788ull);
    CHECK(NtCreateCompositionSurfaceHandle(0, 0x80000000u, &surf) == 0xc000000du);
    CHECK(surf == 0x1122334455667788ull);
    CHECK(!NtCreateCompositionSurfaceHandle(0, 3, &surf));
    CHECK(surf && surf != 0x1122334455667788ull);
    H surf0 = 0, surf1 = 0, surf2 = 0;
    CHECK(!NtCreateCompositionSurfaceHandle(0, 0, &surf0));
    CHECK(!NtCreateCompositionSurfaceHandle(0, 1, &surf1));
    CHECK(!NtCreateCompositionSurfaceHandle(0, 2, &surf2));
    CHECK(surf0 && surf1 && surf2);
    CHECK(surf0 != surf && surf1 != surf0 && surf2 != surf1);
    CHECK(!NtClose(surf));
    CHECK(NtClose(surf) == 0xc0000008u);
    CHECK(!NtClose(surf0) && !NtClose(surf1) && !NtClose(surf2));

    H bsurf = 0;
    CHECK(!NtCreateCompositionSurfaceHandle(0, 3, &bsurf));
    struct BindDesc bd = {2, 0};
    struct SectionDesc sd = {0, 0};
    CHECK(NtBindCompositionSurface(0xdead, 1, 0, 0, &bd, &sd) == 0xc0000008u);
    CHECK(NtBindCompositionSurface(bsurf, 1, 0, 0, 0, &sd) == 0xc000000du);
    CHECK(NtBindCompositionSurface(bsurf, 1, 0, 0, &bd, 0) == 0xc000000du);
    CHECK(NtBindCompositionSurface(bsurf, 1, 0, 0, (void*)1, &sd) == 0xc0000005u);
    CHECK(NtBindCompositionSurface(bsurf, 1, 0, 0, &bd, (void*)1) == 0xc0000005u);
    CHECK(NtBindCompositionSurface(bsurf, 2, 0, 0, &bd, &sd) == 0xc0000002u);
    CHECK(NtBindCompositionSurface(bsurf, 1, 1, 0, &bd, &sd) == 0xc0000002u);
    CHECK(NtBindCompositionSurface(bsurf, 1, 0, 0, &bd, &sd) == 0);
    CHECK(NtBindCompositionSurface(bsurf, 1, 0, 0, &bd, &sd) == 0xc000000du);
    CHECK(NtUnBindCompositionSurface(0xdead, 1) == 0xc0000008u);
    CHECK(NtUnBindCompositionSurface(bsurf, 0) == 0xc0000002u);
    CHECK(NtUnBindCompositionSurface(bsurf, 1) == 0);
    CHECK(NtUnBindCompositionSurface(bsurf, 1) == 0xc000000du);
    CHECK(!NtClose(bsurf));

    H frame_id = 0x1122334455667788ull;
    CHECK(NtDCompositionGetFrameId(3, &frame_id) == 0xc000000du);
    CHECK(frame_id == 0x1122334455667788ull);
    CHECK(NtDCompositionGetFrameId((U)-1, &frame_id) == 0xc000000du);
    CHECK(frame_id == 0x1122334455667788ull);
    CHECK(NtDCompositionGetFrameId(0, 0) == 0xc0000005u);
    CHECK(NtDCompositionGetFrameId(0, (H*)1) == 0xc0000005u);
    H f0 = 0, f1 = 0, f2 = 0;
    CHECK(!NtDCompositionGetFrameId(0, &f0));
    CHECK(!NtDCompositionGetFrameId(1, &f1));
    CHECK(!NtDCompositionGetFrameId(2, &f2));
    CHECK(f0 == f1 && f1 == f2);
    H before_wait = 0, after_wait = 0;
    CHECK(!NtDCompositionGetFrameId(2, &before_wait));
    CHECK(!NtDCompositionWaitForCompositorClock(0, 0, 0));
    CHECK(!NtDCompositionGetFrameId(2, &after_wait));
    CHECK(after_wait > before_wait);

    H out = 0x12345678ull;
    CHECK(NtDCompositionCreateAndBindSharedSection(0, 1, fb_bytes, &out) == 0xc0000008u);
    CHECK(out == 0x12345678ull);

    H ch = 0, sz = 0, mapped = 0;
    CHECK(!NtDCompositionCreateChannel(&ch, &sz, &mapped));
    CHECK(ch && mapped && sz >= 0x10000);
    CHECK(NtDCompositionGetBatchId(ch, 2, (U*)1) == 0xc0000005u);
    H ev = 0;
    CHECK(!NtCreateEvent(&ev, 0x1f0003u, 0, 0, 0) && ev);
    CHECK(!NtDCompositionSetChannelConnectionId(ch, 0, 0));
    CHECK(!NtDCompositionSetChannelCommitCompletionEvent(ch, ev, 1));
    CHECK(!NtDCompositionWaitForChannel(ch, 0));
    CHECK(!NtClose(ev));
    CHECK(NtDCompositionSetChannelConnectionId(ev, 0, 0) == 0xc0000008u);
    CHECK(NtDCompositionSetChannelCommitCompletionEvent(ev, 0, 0) == 0xc0000008u);
    CHECK(NtDCompositionWaitForChannel(ev, 0) == 0xc0000008u);
    CHECK(NtDCompositionSetChannelCommitCompletionEvent(ch, ev, 1) == 0xc0000008u);
    CHECK(!NtDCompositionSetChannelCommitCompletionEvent(ch, 0, 0));
    volatile U* batch = (volatile U*)(uintptr_t)mapped;
    U o1 = 0x11111111u, o2 = 0x22222222u;
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 0, &o1, &o2) == 0xc0000002u);
    CHECK(o1 == 0x11111111u && o2 == 0x22222222u);
    batch[0] = 0x13572468u;
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 0x10, &o1, &o2) == 0xc0000002u);
    CHECK(batch[0] == 0x13572468u && o1 == 0x11111111u && o2 == 0x22222222u);
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 0, (U*)1, &o2) == 0xc0000005u);
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 0, &o1, (U*)1) == 0xc0000005u);
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 0x20000, &o1, &o2) == 0xc000000du);

    batch[0] = 2;
    batch[1] = 9;
    batch[2] = 0x37;
    batch[3] = 0;
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 0x10, &o1, &o2) == 0xc0000002u);
    batch[0] = 2;
    batch[1] = 9;
    batch[2] = 0x9c;
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 12, &o1, &o2) == 0xc000000du);

    create_shared_resource(ch, batch, 1);
    batch[0] = 2;
    batch[1] = 1;
    batch[2] = 0x9c;
    batch[3] = 0;
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 0x10, &o1, &o2) == 0xc000000du);
    batch[0] = 4;
    batch[1] = 99;
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 8, &o1, &o2) == 0xc0000008u);

    // Public CREATE_RESOURCE::IsSharedResource accepts 0 (private) and 1
    // (shared); both create bindable CSharedSection resources.
    batch[0] = 2;
    batch[1] = 10;
    batch[2] = 0x9c;
    batch[3] = 1;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(ch, 0x10, &o1, &o2));
    H sec_shared = 0;
    CHECK(!NtDCompositionCreateAndBindSharedSection(ch, 10, 0x1000, &sec_shared));
    CHECK(sec_shared != 0);
    CHECK(!NtClose(sec_shared));
    batch[0] = 4;
    batch[1] = 10;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(ch, 8, &o1, &o2));
    CHECK(NtDCompositionCreateAndBindSharedSection(ch, 10, 0x1000, &sec_shared) == 0xc0000008u);
    batch[0] = 2;
    batch[1] = 11;
    batch[2] = 0x9c;
    batch[3] = 2;
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 0x10, &o1, &o2) == 0xc0000002u);

    H sec = 0x5555555555555555ull;
    CHECK(NtDCompositionCreateAndBindSharedSection(ch, 1, fb_bytes, (H*)1) == 0xc0000005u);
    CHECK(sec == 0x5555555555555555ull);
    CHECK(NtDCompositionCreateAndBindSharedSection(ch, 99, fb_bytes, &sec) == 0xc0000008u);
    CHECK(sec == 0x5555555555555555ull);
    CHECK(NtDCompositionCreateAndBindSharedSection(ch, 1, 0, &sec) == 0xc000000du);
    CHECK(sec == 0x5555555555555555ull);
    sec = 0;
    CHECK(!NtDCompositionCreateAndBindSharedSection(ch, 1, fb_bytes, &sec));
    CHECK(sec != 0);
    H sec2 = 0;
    CHECK(NtDCompositionCreateAndBindSharedSection(ch, 1, fb_bytes, &sec2) == 0xc000000du);
    CHECK(sec2 == 0);

    H self = (H)-1;
    H view = 0;
    Size view_size = 0;
    CHECK(!NtMapViewOfSection(sec, self, &view, 0, 0, 0, &view_size, 1, 0, 4));
    CHECK(view && view_size >= fb_bytes);
    volatile U* pixels = (volatile U*)(uintptr_t)view;
    for (Size i = 0; i < fb_bytes / 4; ++i) pixels[i] = 0xFF102030u;
    pixels[10 + 10 * 1280] = 0xFF112233u;
    CHECK(NtDCompositionReleaseAllResources(ch, (U*)1) == 0xc0000005u);
    H pre_commit = 0, post_commit = 0;
    CHECK(!NtDCompositionGetFrameId(0, &pre_commit));
    const int64_t zero_timeout = 0;
    H done = 0;
    CHECK(!NtCreateEvent(&done, 0x1f0003u, 0, 1, 0) && done);
    CHECK(!NtDCompositionSetChannelCommitCompletionEvent(ch, done, 1));
    CHECK(NtDCompositionSetChannelCommitCompletionEvent(ch, (H)0xdeadbeefdeadbeefull, 1) == 0xc0000008u);
    CHECK(NtWaitForSingleObject(done, 0, &zero_timeout) == 0x102u);
    U sync = 0x33333333u, needs = 0x44444444u;
    CHECK(!NtDCompositionCommitChannel(ch, &sync, &needs, 0, 0));
    CHECK(!sync && !needs);
    CHECK(!NtDCompositionGetFrameId(0, &post_commit));
    CHECK(post_commit > pre_commit);
    CHECK(!NtWaitForSingleObject(done, 0, &zero_timeout));
    CHECK(NtWaitForSingleObject(done, 0, &zero_timeout) == 0x102u);

    pixels[0] = 0xFF405060u;
    pixels[640 + 360 * 1280] = 0xFF778899u;
    pixels[1279 + 719 * 1280] = 0xFFA1B2C3u;
    sync = 0x33333333u;
    needs = 0x44444444u;
    CHECK(!NtDCompositionCommitChannel(ch, &sync, &needs, 0, 0));
    CHECK(!sync && !needs);
    CHECK(!NtWaitForSingleObject(done, 0, &zero_timeout));
    H pre_second = 0, post_failed = 0;
    CHECK(!NtDCompositionGetFrameId(1, &pre_second));
    CHECK(pre_second > post_commit);
    sync = 0x55555555u;
    needs = 0x66666666u;
    CHECK(NtWaitForSingleObject(done, 0, &zero_timeout) == 0x102u);
    CHECK(NtDCompositionCommitChannel(ch, &sync, &needs, 1, 0) == 0xc0000002u);
    CHECK(sync == 0x55555555u && needs == 0x66666666u);
    CHECK(NtWaitForSingleObject(done, 0, &zero_timeout) == 0x102u);
    CHECK(!NtDCompositionGetFrameId(1, &post_failed));
    CHECK(post_failed == pre_second);

    // Multiple distinct CSharedSection resources can be bound on one channel.
    create_shared_resource(ch, batch, 2);
    H sec_extra = 0;
    CHECK(!NtDCompositionCreateAndBindSharedSection(ch, 2, 0x1000, &sec_extra));
    CHECK(sec_extra != 0);
    CHECK(!NtClose(sec_extra));
    batch[0] = 4;
    batch[1] = 2;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(ch, 8, &o1, &o2));
    sync = 0x33333333u;
    needs = 0x44444444u;
    CHECK(!NtDCompositionCommitChannel(ch, &sync, &needs, 0, 0));
    CHECK(!sync && !needs);
    CHECK(!NtWaitForSingleObject(done, 0, &zero_timeout));
    // Clearing the completion event disables further completion signaling.
    CHECK(!NtDCompositionSetChannelCommitCompletionEvent(ch, 0, 0));
    CHECK(!NtDCompositionCommitChannel(ch, &sync, &needs, 0, 0));
    CHECK(NtWaitForSingleObject(done, 0, &zero_timeout) == 0x102u);
    CHECK(!NtClose(done));

    CHECK(!NtUnmapViewOfSection(self, view));
    CHECK(!NtClose(sec));

    batch[0] = 1;
    batch[1] = 3;
    batch[2] = 0x9b;
    batch[3] = 0;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(ch, 0x10, &o1, &o2));
    batch[0] = 3;
    batch[1] = 3;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(ch, 8, &o1, &o2));
    batch[0] = 2;
    batch[1] = 4;
    batch[2] = 0x9c;
    batch[3] = 0;
    batch[4] = 4;
    batch[5] = 4;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(ch, 0x18, &o1, &o2));

    // Observed Win11 26100 shared-resource handle + OpenSharedResource batch.
    H shr_sentinel = 0x1122334455667788ull;
    H shr = shr_sentinel;
    CHECK(NtDCompositionCreateSharedResourceHandle(0xb5, 0) == 0xc000000du);
    CHECK(NtDCompositionCreateSharedResourceHandle(0xb5, (H*)1) == 0xc0000005u);
    CHECK(NtDCompositionCreateSharedResourceHandle(0, &shr) == 0xc000000du);
    CHECK(shr == shr_sentinel);
    CHECK(NtDCompositionCreateSharedResourceHandle(0x9c, &shr) == 0xc000000du);
    CHECK(shr == shr_sentinel);
    CHECK(NtDCompositionCreateSharedResourceHandle(0xc0, &shr) == 0xc000000du);
    CHECK(shr == shr_sentinel);
    CHECK(!NtDCompositionCreateSharedResourceHandle(0xb5, &shr));
    CHECK(shr != 0 && shr != shr_sentinel);

    H closed_hr = 0;
    CHECK(!NtDCompositionCreateSharedResourceHandle(0xb5, &closed_hr));
    CHECK(!NtClose(closed_hr));
    CHECK(NtClose(closed_hr) == 0xc0000008u);

    H och = 0, osz = 0, omap = 0;
    CHECK(!NtDCompositionCreateChannel(&och, &osz, &omap));
    volatile U* ob = (volatile U*)(uintptr_t)omap;
    U oo1 = 0x11111111u, oo2 = 0x22222222u;

    // Truncated 24-byte OpenSharedResource record (20 bytes total).
    ob[0] = 3;
    ob[1] = 1;
    ob[2] = (U)shr;
    ob[3] = (U)(shr >> 32);
    ob[4] = 0xb5;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x14, &oo1, &oo2) == 0xc000000du);
    CHECK(oo1 == 0x11111111u && oo2 == 0x22222222u);
    // Unsupported public command 9 (OpenSharedResourceHandle) stays unimplemented.
    ob[0] = 9;
    ob[1] = 1;
    ob[2] = 0;
    ob[3] = 0;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x10, &oo1, &oo2) == 0xc0000002u);
    CHECK(oo1 == 0x11111111u && oo2 == 0x22222222u);

    // Exact observed 24-byte batch: cmd=3, id=1, handle, type=0xb5, mode=1.
    ob[0] = 3;
    ob[1] = 1;
    ob[2] = (U)shr;
    ob[3] = (U)(shr >> 32);
    ob[4] = 0xb5;
    ob[5] = 1;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(och, 0x18, &oo1, &oo2));
    CHECK(oo1 == 1u && oo2 == 0x22222200u);
    H osentinel = 0x5555555555555555ull;
    H osec = osentinel;
    // Imported type 0xb5 is not a CSharedSection (0x9b/0x9c).
    CHECK(NtDCompositionCreateAndBindSharedSection(och, 1, fb_bytes, &osec) == 0xc000000du);
    CHECK(osec == osentinel);

    // Observed Win11 26100 SetResourceFloatProperty batch:
    // cmd=0x0c, id=1, property=0x23, FValue=1.0f (0x3f800000).
    ob[0] = 0x0c;
    ob[1] = 1;
    ob[2] = 0x23;
    ob[3] = 0x3f800000u;
    oo1 = 0x11111111u;
    oo2 = 0x22222222u;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(och, 0x10, &oo1, &oo2));
    CHECK(oo1 == 1u && oo2 == 0x22222200u);
    // Public SetFloatProperty stores any 32-bit float for a valid float property.
    ob[3] = 0x41414141u;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(och, 0x10, &oo1, &oo2));
    // Unknown resource id on SetFloatProperty returns STATUS_ACCESS_DENIED.
    ob[1] = 99;
    ob[2] = 0x23;
    ob[3] = 0x3f800000u;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x10, &oo1, &oo2) == 0xc0000022u);
    CHECK(oo1 == 1u && oo2 == 0x22222200u);
    ob[1] = 1;
    // Truncated cmd12 records are rejected.
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 4, &oo1, &oo2) == 0xc000000du);
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 8, &oo1, &oo2) == 0xc000000du);
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 12, &oo1, &oo2) == 0xc000000du);
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 15, &oo1, &oo2) == 0xc000000du);
    // Trailing bytes beyond the exact 16-byte record are rejected atomically.
    ob[4] = 0;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x11, &oo1, &oo2) == 0xc000000du);
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x12, &oo1, &oo2) == 0xc000000du);
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x13, &oo1, &oo2) == 0xc000000du);
    ob[4] = 0x0c;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x14, &oo1, &oo2) == 0xc000000du);
    // Invalid/out-of-range property ids or non-float Visual slots are rejected.
    ob[2] = 0x0;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x10, &oo1, &oo2) == 0xc000000du);
    ob[2] = 0x4;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x10, &oo1, &oo2) == 0xc000000du);
    ob[2] = 0x5;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x10, &oo1, &oo2) == 0xc000000du);
    ob[2] = 0x8;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x10, &oo1, &oo2) == 0xc000000du);
    ob[2] = 0xc;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x10, &oo1, &oo2) == 0xc000000du);
    ob[2] = 0x17;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x10, &oo1, &oo2) == 0xc000000du);
    ob[2] = 0xffffffffu;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x10, &oo1, &oo2) == 0xc000000du);
    // Other public 26100 Visual float properties are accepted.
    ob[2] = 0x1;
    ob[3] = 0;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(och, 0x10, &oo1, &oo2));
    ob[2] = 0x2c;
    ob[3] = 0xbf800000u;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(och, 0x10, &oo1, &oo2));
    ob[2] = 0x23;
    ob[3] = 0x3f800000u;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(och, 0x10, &oo1, &oo2));
    // Atomic: valid OpenSharedResource id 7 followed by truncated cmd12
    // changes nothing.
    ob[0] = 3;
    ob[1] = 7;
    ob[2] = (U)shr;
    ob[3] = (U)(shr >> 32);
    ob[4] = 0xb5;
    ob[5] = 1;
    ob[6] = 0x0c;
    ob[7] = 7;
    ob[8] = 0x23;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x24, &oo1, &oo2) == 0xc000000du);
    H prop_sec = 0;
    CHECK(NtDCompositionCreateAndBindSharedSection(och, 7, fb_bytes, &prop_sec) == 0xc0000008u);
    // Atomic: valid OpenSharedResource id 7 + cmd12 with invalid property 0x4.
    ob[6] = 0x0c;
    ob[7] = 7;
    ob[8] = 0x4;
    ob[9] = 0x3f800000u;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x28, &oo1, &oo2) == 0xc000000du);
    CHECK(NtDCompositionCreateAndBindSharedSection(och, 7, fb_bytes, &prop_sec) == 0xc0000008u);
    // Atomic: valid CreateResource id 7 + cmd12 on non-Visual id 7.
    ob[0] = 2;
    ob[1] = 7;
    ob[2] = 0x9c;
    ob[3] = 0;
    ob[4] = 0x0c;
    ob[5] = 7;
    ob[6] = 0x23;
    ob[7] = 0x3f800000u;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x20, &oo1, &oo2) == 0xc000000du);
    CHECK(NtDCompositionCreateAndBindSharedSection(och, 7, fb_bytes, &prop_sec) == 0xc0000008u);
    // Atomic: valid cmd12 on id 1 followed by malformed cmd12 leaves id 1 intact.
    ob[0] = 0x0c;
    ob[1] = 1;
    ob[2] = 0x23;
    ob[3] = 0x3f800000u;
    ob[4] = 0x0c;
    ob[5] = 1;
    ob[6] = 0x4;
    ob[7] = 0;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x20, &oo1, &oo2) == 0xc000000du);
    CHECK(NtDCompositionCreateAndBindSharedSection(och, 1, fb_bytes, &prop_sec) == 0xc000000du);
    // Multi-command batch: OpenSharedResource id 8 + SetFloatProperty id 8.
    ob[0] = 3;
    ob[1] = 8;
    ob[2] = (U)shr;
    ob[3] = (U)(shr >> 32);
    ob[4] = 0xb5;
    ob[5] = 1;
    ob[6] = 0x0c;
    ob[7] = 8;
    ob[8] = 0x23;
    ob[9] = 0x3f800000u;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(och, 0x28, &oo1, &oo2));
    CHECK(oo1 == 2u && oo2 == 0x22222200u);
    ob[0] = 4;
    ob[1] = 8;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(och, 8, &oo1, &oo2));
    CHECK(oo1 == 1u && oo2 == 0x22222200u);
    ob[0] = 0x0c;
    ob[1] = 8;
    ob[2] = 0x23;
    ob[3] = 0x3f800000u;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x10, &oo1, &oo2) == 0xc0000022u);

    // Restore observed OpenSharedResource id 1 batch for following assertions.
    ob[0] = 3;
    ob[1] = 1;
    ob[2] = (U)shr;
    ob[3] = (U)(shr >> 32);
    ob[4] = 0xb5;
    ob[5] = 1;

    // Duplicate resource id rejected atomically.
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x18, &oo1, &oo2) == 0xc000000du);
    // Type mismatch, invalid modes, and out-of-range types are rejected.
    ob[1] = 2;
    ob[4] = 0x9cu;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x18, &oo1, &oo2) == 0xc000000du);
    ob[4] = 0xb5;
    ob[5] = 2;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(och, 0x18, &oo1, &oo2));
    // Read mode (2) is valid; release and reject invalid mode 3.
    ob[0] = 4;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(och, 8, &oo1, &oo2));
    ob[0] = 3;
    ob[5] = 3;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x18, &oo1, &oo2) == 0xc000000du);
    ob[5] = 1;
    ob[4] = 0xc0;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x18, &oo1, &oo2) == 0xc000000du);
    ob[4] = 0;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x18, &oo1, &oo2) == 0xc000000du);
    // Foreign, closed, out-of-range, and non-shared object handles rejected.
    ob[4] = 0xb5;
    ob[2] = 0xdeadbeefu;
    ob[3] = 0;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x18, &oo1, &oo2) == 0xc0000008u);
    ob[2] = (U)closed_hr;
    ob[3] = (U)(closed_hr >> 32);
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x18, &oo1, &oo2) == 0xc0000008u);
    ob[2] = (U)-1;
    ob[3] = (U)-1;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x18, &oo1, &oo2) == 0xc0000008u);
    ob[2] = (U)och;
    ob[3] = (U)(och >> 32);
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x18, &oo1, &oo2) == 0xc0000008u);
    CHECK(NtDCompositionCreateAndBindSharedSection(och, 2, fb_bytes, &osec) == 0xc0000008u);
    // Read mode (0) is accepted; release via 24H2 cmd 4.
    ob[2] = (U)shr;
    ob[3] = (U)(shr >> 32);
    ob[4] = 0xb5;
    ob[5] = 0;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(och, 0x18, &oo1, &oo2));
    ob[0] = 4;
    ob[1] = 2;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(och, 8, &oo1, &oo2));
    ob[1] = 1;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(och, 8, &oo1, &oo2));
    CHECK(NtDCompositionCreateAndBindSharedSection(och, 1, fb_bytes, &osec) == 0xc0000008u);
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 8, &oo1, &oo2) == 0xc0000008u);

    // Atomic batch: valid create + invalid foreign shared handle changes nothing.
    ob[0] = 2;
    ob[1] = 7;
    ob[2] = 0x9c;
    ob[3] = 0;
    ob[4] = 3;
    ob[5] = 8;
    ob[6] = 0xdeadbeefu;
    ob[7] = 0;
    ob[8] = 0xb5;
    ob[9] = 1;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x28, &oo1, &oo2) == 0xc0000008u);
    CHECK(NtDCompositionCreateAndBindSharedSection(och, 7, fb_bytes, &osec) == 0xc0000008u);

    // Re-import id 1, close the user handle, and ensure channel owns it until release.
    ob[0] = 3;
    ob[1] = 1;
    ob[2] = (U)shr;
    ob[3] = (U)(shr >> 32);
    ob[4] = 0xb5;
    ob[5] = 1;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(och, 0x18, &oo1, &oo2));
    // Atomic release + invalid open must leave id 1 intact.
    ob[0] = 4;
    ob[1] = 1;
    ob[2] = 3;
    ob[3] = 2;
    ob[4] = 0xdeadbeefu;
    ob[5] = 0;
    ob[6] = 0xb5;
    ob[7] = 1;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x20, &oo1, &oo2) == 0xc0000008u);
    CHECK(NtDCompositionCreateAndBindSharedSection(och, 1, fb_bytes, &osec) == 0xc000000du);
    CHECK(!NtClose(shr));
    // Closed handle cannot be re-opened even while channel still holds resource 1.
    ob[0] = 3;
    ob[1] = 2;
    ob[2] = (U)shr;
    ob[3] = (U)(shr >> 32);
    ob[4] = 0xb5;
    ob[5] = 1;
    CHECK(NtDCompositionProcessChannelBatchBuffer(och, 0x18, &oo1, &oo2) == 0xc0000008u);
    CHECK(NtDCompositionCreateAndBindSharedSection(och, 2, fb_bytes, &osec) == 0xc0000008u);
    ob[0] = 4;
    ob[1] = 1;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(och, 8, &oo1, &oo2));
    CHECK(NtDCompositionCreateAndBindSharedSection(och, 1, fb_bytes, &osec) == 0xc0000008u);
    // Re-open with a fresh handle, then clear via ReleaseAllResources.
    H shr2 = 0;
    CHECK(!NtDCompositionCreateSharedResourceHandle(0xb5, &shr2));
    ob[0] = 3;
    ob[1] = 1;
    ob[2] = (U)shr2;
    ob[3] = (U)(shr2 >> 32);
    ob[4] = 0xb5;
    ob[5] = 1;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(och, 0x18, &oo1, &oo2));
    H mev = 0;
    CHECK(!NtCreateEvent(&mev, 0x1f0003u, 0, 0, 0) && mev);
    CHECK(!NtDCompositionSetChannelCommitCompletionEvent(och, mev, 1));
    CHECK(NtWaitForSingleObject(mev, 0, &zero_timeout) == 0x102u);
    sync = 0x12121212u;
    needs = 0x34343434u;
    CHECK(!NtDCompositionCommitChannel(och, &sync, &needs, 0, 0));
    CHECK(!sync && !needs);
    CHECK(!NtWaitForSingleObject(mev, 0, &zero_timeout));
    CHECK(!NtWaitForSingleObject(mev, 0, &zero_timeout));
    CHECK(!NtClearEvent(mev));
    CHECK(NtWaitForSingleObject(mev, 0, &zero_timeout) == 0x102u);
    CHECK(!NtDCompositionSetChannelCommitCompletionEvent(och, 0, 0));
    CHECK(!NtDCompositionCommitChannel(och, &sync, &needs, 0, 0));
    CHECK(NtWaitForSingleObject(mev, 0, &zero_timeout) == 0x102u);
    CHECK(!NtClose(mev));
    U orel = 0x99999999u;
    CHECK(!NtDCompositionReleaseAllResources(och, &orel) && !orel);
    CHECK(NtDCompositionCreateAndBindSharedSection(och, 1, fb_bytes, &osec) == 0xc0000008u);
    CHECK(!NtClose(shr2));
    CHECK(!NtDCompositionDestroyChannel(och));

    H small_ch = 0, small_sz = 0, small_map = 0;
    CHECK(!NtDCompositionCreateChannel(&small_ch, &small_sz, &small_map));
    volatile U* small_batch = (volatile U*)(uintptr_t)small_map;
    create_shared_resource(small_ch, small_batch, 1);
    H small = 0;
    CHECK(!NtDCompositionCreateAndBindSharedSection(small_ch, 1, 0x1000, &small));
    CHECK(small != 0);
    H small_ev = 0;
    CHECK(!NtCreateEvent(&small_ev, 0x1f0003u, 0, 1, 0) && small_ev);
    CHECK(!NtDCompositionSetChannelCommitCompletionEvent(small_ch, small_ev, 1));
    sync = 0x77777777u;
    needs = 0x88888888u;
    CHECK(NtDCompositionCommitChannel(small_ch, &sync, &needs, 0, 0) == 0xc0000002u);
    CHECK(sync == 0x77777777u && needs == 0x88888888u);
    CHECK(NtWaitForSingleObject(small_ev, 0, &zero_timeout) == 0x102u);
    CHECK(!NtDCompositionSetChannelCommitCompletionEvent(small_ch, 0, 0));
    CHECK(!NtClose(small_ev));
    U rel = 0x99999999u;
    CHECK(!NtDCompositionReleaseAllResources(small_ch, &rel) && !rel);
    CHECK(!NtClose(small));
    CHECK(!NtDCompositionDestroyChannel(small_ch));

    U rel_main = 0xaaaaaaaau;
    CHECK(!NtDCompositionReleaseAllResources(ch, &rel_main) && !rel_main);
    CHECK(!NtDCompositionDestroyChannel(ch));
    PASS("DComposition shared section surface presentation");
}
