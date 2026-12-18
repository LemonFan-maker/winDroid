#include "guest.h"

NT(NtQuerySecurityAttributesToken, 0x0167, H, const void *, U, void *, U, U *)
NT(NtQueryInformationToken, 0x0021, H, U, void *, U, U *)

struct Ustr {
    uint16_t len;
    uint16_t max_len;
    U pad;
    const uint16_t *buf;
};

struct SecAttrsHdr {
    uint16_t version;
    uint16_t reserved;
    U count;
    const void *entries;
};

struct SecAttrV1 {
    struct Ustr name;
    uint16_t value_type;
    uint16_t reserved;
    U flags;
    U value_count;
    U pad;
    const void *values;
};

static int ustr_eq_ascii(const struct Ustr *u, const char *s) {
    U n = 0;
    while (s[n]) ++n;
    if (u->len != n * 2 || !u->buf) return 0;
    for (U i = 0; i < n; ++i) {
        if (u->buf[i] != (uint16_t)(unsigned char)s[i]) return 0;
    }
    return u->buf[n] == 0;
}

void Entry(void) {
    static const uint16_t k_sysappid[] = u"WIN://SYSAPPID";
    struct Ustr req = {28, 30, 0, k_sysappid};
    uint8_t buf[1024];
    U ret = 0;
    CHECK(NtQuerySecurityAttributesToken((H)-4, &req, 1, 0, 0, &ret) == 0xc0000023u);
    CHECK(ret > sizeof(struct SecAttrsHdr) && ret <= sizeof(buf));
    CHECK(!NtQuerySecurityAttributesToken((H)-4, &req, 1, buf, sizeof(buf), &ret));
    const struct SecAttrsHdr *hdr = (const void *)buf;
    CHECK(hdr->version == 1 && hdr->count == 1 && hdr->entries != 0);
    const struct SecAttrV1 *a = (const void *)hdr->entries;
    CHECK(a->value_type == 3 && a->value_count == 3);
    const struct Ustr *vals = (const void *)a->values;
    CHECK(ustr_eq_ascii(&vals[0], "Test.App_1.2.3.4_neutral_neutral_cw5n1h2txyewy"));
    CHECK(ustr_eq_ascii(&vals[1], "cw5n1h2txyewy"));
    CHECK(ustr_eq_ascii(&vals[2], "MainApp"));

    ret = 0;
    CHECK(NtQueryInformationToken((H)-4, 39, 0, 0, &ret) == 0xc0000023u);
    CHECK(ret > sizeof(struct SecAttrsHdr) && ret <= sizeof(buf));
    CHECK(!NtQueryInformationToken((H)-4, 39, buf, sizeof(buf), &ret));
    CHECK(hdr->version == 1 && hdr->count == 2);
    PASS("NtQuerySecurityAttributesToken AppxManifest");
}
