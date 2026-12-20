#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint16_t length;
    uint16_t capacity;
    uint32_t pad;
    const wchar_t* ptr;
} String;

typedef struct {
    uint8_t pad[0x60];
    String image;
    String command;
} Params;

_Static_assert(sizeof(wchar_t) == 2, "UTF-16");
_Static_assert(offsetof(Params, image) == 0x60, "ImagePathName");
_Static_assert(offsetof(Params, command) == 0x70, "CommandLine");

static const wchar_t ascii[] = L"A  \"one two\" ";
static const wchar_t unicode[] = L"U  \"\u00e9\u684c\u9762\U0001f30d\" ";
static const wchar_t sym_image[] = L"C:\\Windows\\guest.exe";

static int equal(String s, const wchar_t* expected, size_t count) {
    if (s.length != count * 2 || s.capacity != (count + 1) * 2) return 0;
    for (size_t i = 0; i < count; ++i)
        if (s.ptr[i] != expected[i]) return 0;
    return s.ptr[count] == 0;
}

uint64_t Entry(const uint8_t* peb) {
    if (*(const int64_t*)(peb + 0xC0) != -25920000000000LL) return 17;
    const Params* p = *(const Params* const*)(peb + 0x20);
    if (!p || !p->command.ptr || p->command.length < 2) return 10;
    String s = p->command;
    switch (s.ptr[0]) {
    case L'A':
        return equal(s, ascii, sizeof(ascii) / 2 - 1) ? 'A' : 11;
    case L'U':
        return equal(s, unicode, sizeof(unicode) / 2 - 1) ? 'U' : 12;
    case L'X':
        if (s.length != 1020 || s.capacity != 1022 || s.ptr[510])
            return 13;
        for (size_t i = 1; i < 510; ++i)
            if (s.ptr[i] != L'a') return 14;
        return 'X';
    case L'I':
        return equal(p->image, sym_image, sizeof(sym_image) / 2 - 1) ? 'I' : 16;
    default:
        return 15;
    }
}
