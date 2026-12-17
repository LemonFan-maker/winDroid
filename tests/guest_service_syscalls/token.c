#include "guest.h"

typedef struct { U revision_count, authority, rid; } Sid;
typedef struct { const Sid *sid; U attributes; } Group;
typedef struct { U count; Group entries[2]; } Groups;

enum { Query = 8, AdjustGroups = 0x40, Mandatory = 1, ByDefault = 2, Enabled = 4 };

NT(NtCreateToken, 0x00cd, H *, U, const Attr *, U, const H *, const H *,
   const Group *, const Groups *, const U *, H, H, H, H)
NT(NtCreateTokenEx, 0x7001, H *, U, const Attr *, U, const H *, const H *,
   const Group *, const Groups *, const U *, H, H, H, H, H, H, H, H)
NT(NtAdjustGroupsToken, 0x006c, H, U, const Groups *, U, void *, U *)
NT(NtQueryInformationToken, 0x0021, H, U, void *, U, U *)

static const Sid optional = {0x101, 0x05000000, 1001};
static const Sid required = {0x101, 0x05000000, 1002};

static void check_groups(H token, U attributes) {
    struct { Groups groups; Sid sids[2]; } result;
    U length = 0;
    CHECK(NtQueryInformationToken(token, 2, &result, sizeof(result), &length) == 0);
    CHECK(length == sizeof(result) && result.groups.count == 2);
    CHECK(result.groups.entries[0].sid == &result.sids[0]);
    CHECK(result.groups.entries[1].sid == &result.sids[1]);
    CHECK(result.sids[0].rid == optional.rid && result.sids[1].rid == required.rid);
    CHECK(result.groups.entries[0].attributes == attributes);
    CHECK(result.groups.entries[1].attributes == (Mandatory | Enabled));
}

void Entry(void) {
    H primary = 0, impersonation = 0;
    const H auth = 0x12345678, expires = 0x7fffffffffffffffULL;
    const Sid account = {0x101, 0x05000000, 1000};
    const Group user = {&account, 0};
    const Groups groups = {2, {{&optional, ByDefault | Enabled}, {&required, Mandatory | Enabled}}};
    const U no_privileges = 0;
    Groups change = {1, {{0, 0}}};
    CHECK(NtCreateToken(&primary, Query, 0, 3, &auth, &expires, &user, &groups,
                        &no_privileges, 0, 0, 0, 0) == 0xc000000du);
    CHECK(NtCreateTokenEx(&impersonation, Query, 0, 2, &auth, &expires, &user, &change,
                          &no_privileges, 0, 0, 0, 0, 0, 0, 0, 0) == 0xc0000078u);
    CHECK(primary == 0 && impersonation == 0);
    CHECK(NtCreateToken(&primary, Query | AdjustGroups, 0, 1, &auth, &expires, &user, &groups,
                        &no_privileges, 0, 0, 0, 0) == 0);
    CHECK(NtCreateTokenEx(&impersonation, Query, 0, 2, &auth, &expires, &user, &groups,
                          &no_privileges, 0, 0, 0, 0, 0, 0, 0, 0) == 0);
    U type = 0, length = 0;
    CHECK(NtQueryInformationToken(primary, 8, &type, sizeof(type), &length) == 0 && type == 1);
    CHECK(NtQueryInformationToken(impersonation, 8, &type, sizeof(type), &length) == 0 && type == 2);
    check_groups(primary, ByDefault | Enabled);

    change.entries[0].sid = &required;
    CHECK(NtAdjustGroupsToken(primary, 0, &change, 0, 0, 0) == 0xc000005du);
    change.entries[0].sid = &optional;
    CHECK(NtAdjustGroupsToken(impersonation, 0, &change, 0, 0, 0) == 0xc0000022u);
    struct { U count; Group entry; Sid sid; } previous;
    CHECK(NtAdjustGroupsToken(primary, 0, &change, sizeof(previous), &previous, &length) == 0);
    CHECK(length == 8 + sizeof(Group) + sizeof(Sid) && previous.count == 1);
    CHECK(previous.entry.sid == &previous.sid && previous.sid.rid == optional.rid);
    CHECK(previous.entry.attributes == (ByDefault | Enabled));
    check_groups(primary, ByDefault);
    check_groups(impersonation, ByDefault | Enabled);
    CHECK(NtAdjustGroupsToken(primary, 1, 0, 0, 0, 0) == 0);
    check_groups(primary, ByDefault | Enabled);
    CHECK(NtClose(impersonation) == 0);
    CHECK(NtClose(primary) == 0);
    PASS("NtCreateToken NtCreateTokenEx NtAdjustGroupsToken");
}
