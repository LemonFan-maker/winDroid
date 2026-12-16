typedef unsigned short U16;
typedef unsigned long U32;
typedef unsigned long long U64;
typedef void* Ptr;

typedef struct {
    Ptr icon;
    int index;
    U32 attributes;
    U16 name[260];
    U16 type[80];
} FileInfo;

typedef struct {
    U32 is_icon;
    U32 x;
    U32 y;
    Ptr mask;
    Ptr color;
} IconInfo;

typedef struct {
    int type;
    int width;
    int height;
    int stride;
    U16 planes;
    U16 bits;
    Ptr data;
} Bitmap;

typedef struct {
    Ptr image;
    Ptr mask;
    int unused[2];
    int x;
    int y;
    int right;
    int bottom;
} ImageInfo;

typedef struct {
    U32 size;
    Ptr list;
    int index;
    Ptr dc;
    int x, y, width, height;
    int offset_x, offset_y;
    U32 background, foreground;
    U32 style, rop, state, frame, effect;
} DrawParams;

typedef long (*Draw)(Ptr, DrawParams*);
typedef long (*GetIcon)(Ptr, int, U32, Ptr*);
typedef long (*GetImageInfo)(Ptr, int, ImageInfo*);
typedef U32 (*Release)(Ptr);
#define SLOT(p, i, type) ((type)(*(Ptr**)(p))[i])

__declspec(dllimport) Ptr GetStdHandle(U32);
__declspec(dllimport) Ptr CreateFileW(const U16*, U32, U32, Ptr, U32, U32, Ptr);
__declspec(dllimport) int CloseHandle(Ptr);
__declspec(dllimport) int WriteFile(Ptr, const void*, U32, U32*, Ptr);
__declspec(dllimport) __declspec(noreturn) void ExitProcess(U32);
__declspec(dllimport) long CoInitializeEx(Ptr, U32);
__declspec(dllimport) void CoUninitialize(void);
__declspec(dllimport) void CoTaskMemFree(Ptr);
__declspec(dllimport) long SHGetSpecialFolderLocation(Ptr, int, Ptr*);
__declspec(dllimport) long SHParseDisplayName(const U16*, Ptr, Ptr*, U32, U32*);
__declspec(dllimport) long SHGetImageList(int, const void*, Ptr*);
__declspec(dllimport) U64 SHGetFileInfoW(Ptr, U32, FileInfo*, U32, U32);
__declspec(dllimport) int GetIconInfo(Ptr, IconInfo*);
__declspec(dllimport) int DestroyIcon(Ptr);
__declspec(dllimport) Ptr CreateCompatibleDC(Ptr);
__declspec(dllimport) Ptr CreateDIBSection(Ptr, const U32*, U32, Ptr*, Ptr, U32);
__declspec(dllimport) Ptr SelectObject(Ptr, Ptr);
__declspec(dllimport) int GdiFlush(void);
__declspec(dllimport) int DeleteDC(Ptr);
__declspec(dllimport) int DeleteObject(Ptr);
__declspec(dllimport) int GetObjectW(Ptr, int, Ptr);
__declspec(dllimport) int GetDIBits(Ptr, Ptr, U32, U32, Ptr, Ptr, U32);

static Ptr output;
static U32 tile[32 * 32];
static U32 resolved[32 * 32];
static U32 backing[1024 * 1024];

static void print(const char* text) {
    U32 size = 0;
    U32 written;
    while (text[size]) ++size;
    WriteFile(GetStdHandle((U32)-11), text, size, &written, 0);
}

static int read_bitmap(Ptr bitmap, U32* target, int width, int height) {
    U32 header[11] = {40, (U32)width, (U32)-height, 0x200001, 0, 0, 0, 0, 0, 0, 0};
    Ptr dc = CreateCompatibleDC(0);
    if (!dc) return 0;
    int n = GetDIBits(dc, bitmap, 0, height, target, header, 0);
    DeleteDC(dc);
    return n == height;
}

static U32 straight(U32 pixel) {
    U32 alpha = pixel >> 24;
    if (!alpha || alpha == 255) return pixel;
    U32 result = alpha << 24;
    for (int shift = 0; shift < 24; shift += 8) {
        U32 channel = ((pixel >> shift) & 255) * 255 / alpha;
        result |= (channel > 255 ? 255 : channel) << shift;
    }
    return result;
}

static int compare(Ptr list, int index, Ptr icon) {
    IconInfo ic;
    ImageInfo ii;
    Bitmap a, b;
    if (!GetIconInfo(icon, &ic) || !ic.color || !ic.mask) return 4;
    if (SLOT(list, 11, GetImageInfo)(list, index, &ii) < 0 || !ii.image) return 5;
    if (GetObjectW(ic.color, sizeof(a), &a) != sizeof(a)
        || GetObjectW(ii.image, sizeof(b), &b) != sizeof(b)) return 6;
    if (ii.right - ii.x != 32 || ii.bottom - ii.y != 32 || ii.x < 0 || ii.y < 0
        || ii.right > b.width || ii.bottom > b.height || a.width != 32 || a.height != 32
        || b.width > 4096 || b.height > 4096 || b.width * b.height > 1024 * 1024) return 7;
    if (!read_bitmap(ic.color, resolved, a.width, a.height)
        || !read_bitmap(ii.image, backing, b.width, b.height)) return 8;
    DeleteObject(ic.mask);
    DeleteObject(ic.color);
    int color = 0, clear = 0, partial = 0;
    for (int y = 0; y < 32; ++y) {
        for (int x = 0; x < 32; ++x) {
            U32 pixel = resolved[y * 32 + x];
            tile[y * 32 + x] = backing[(y + ii.y) * b.width + x + ii.x];
            if (pixel != straight(tile[y * 32 + x])) return 9;
            if (pixel & 0xffffff) ++color;
            if (!(pixel >> 24)) ++clear;
            else if ((pixel >> 24) < 255) ++partial;
        }
    }
    U32 n;
    if (!WriteFile(output, tile, sizeof(tile), &n, 0) || n != sizeof(tile)
        || !WriteFile(output, resolved, sizeof(resolved), &n, 0) || n != sizeof(resolved)) return 12;
    return color && clear && partial ? 0 : 10;
}

static int check(Ptr list, Ptr pidl, int direct) {
    FileInfo file;
    U32 flags = direct ? 0x4108 : 0x4008;
    if (!SHGetFileInfoW(pidl, 0, &file, sizeof(file), flags) || file.index < 0) return 2;
    Ptr icon = direct ? file.icon : 0;
    if (!direct && SLOT(list, 10, GetIcon)(list, file.index, 0, &icon) < 0) return 3;
    if (!icon) return 3;
    int result = compare(list, file.index, icon);
    DestroyIcon(icon);
    return result;
}

static U32 over(U32 pixel, U32 base) {
    U32 inverse = 255 - (pixel >> 24);
    U32 result = 0;
    for (int k = 0; k < 32; k += 8) {
        U32 v = ((pixel >> k) & 255) + ((base >> k) & 255) * inverse / 255;
        result |= (v > 255 ? 255 : v) << k;
    }
    return result;
}

static int check_draw(Ptr list, Ptr pidl) {
    FileInfo file;
    Ptr icon = 0;
    if (!SHGetFileInfoW(pidl, 0, &file, sizeof(file), 0x4008) || file.index < 0
        || SLOT(list, 10, GetIcon)(list, file.index, 0, &icon) < 0 || !icon) return 14;
    DestroyIcon(icon);
    ImageInfo ii;
    Bitmap b;
    if (SLOT(list, 11, GetImageInfo)(list, file.index, &ii) < 0 || !ii.image
        || GetObjectW(ii.image, sizeof(b), &b) != sizeof(b)) return 15;
    if (b.width < 48 || b.height < 48 || b.width > 4096 || b.height > 4096
        || ii.x < 0 || ii.y < 0 || ii.x > b.width - 48 || ii.y > b.height - 48
        || ii.right != ii.x + 48 || ii.bottom != ii.y + 48 || b.width * b.height > 1024 * 1024
        || !read_bitmap(ii.image, backing, b.width, b.height)) return 16;
    Ptr dc = CreateCompatibleDC(0);
    Ptr data = 0;
    U32 header[11] = {40, 52, (U32)-52, 0x200001, 0, 0, 0, 0, 0, 0, 0};
    Ptr bmp = CreateDIBSection(dc, header, 0, &data, 0, 0);
    if (!dc || !bmp || !data) return 17;
    Ptr old = SelectObject(dc, bmp);
    if (!old) return 17;
    volatile U32* bits = data;
    U32 bases[] = {0, 0xff000000, 0xffffffff, 0xff5188da, 0x803a4033};
    int color = 0, clear = 0, partial = 0;
    for (int i = 0; i < 5; ++i) {
        U32 base = bases[i];
        for (int k = 0; k < 52 * 52; ++k) bits[k] = base;
        DrawParams p = {sizeof(p), list, file.index, dc, 2, 2, 0, 0, 0, 0,
            0xffffffff, 0xff000000, 1, 0xcc0020, 0, 0, 0};
        if (SLOT(list, 8, Draw)(list, &p) < 0 || !GdiFlush()) return 18;
        for (int y = 0; y < 52; ++y) {
            for (int x = 0; x < 52; ++x) {
                U32 expected = base;
                if (x >= 2 && y >= 2 && x < 50 && y < 50) {
                    U32 source = backing[(ii.y + y - 2) * b.width + ii.x + x - 2];
                    if (source & 0xffffff) ++color;
                    if (!(source >> 24)) ++clear;
                    else if ((source >> 24) < 255) ++partial;
                    expected = over(source, base);
                }
                if (bits[y * 52 + x] != expected) return 19;
            }
        }
    }
    SelectObject(dc, old);
    DeleteObject(bmp);
    DeleteDC(dc);
    return color && clear && partial ? 0 : 20;
}

static long item_id(int i, Ptr* id) {
    return i < 2 ? SHGetSpecialFolderLocation(0, i == 0 ? 0x11 : 10, id)
            : SHParseDisplayName(L"C:\\Users\\Administrator\\Desktop\\check.txt", 0, id, 0, 0);
}

#ifdef ICON_OWNERDATA
#include "ownerdata.h"
#endif

void ProbeEntry(void) {
    static const U32 iid[] = {0x46eb5926, 0x4017582e, 0x99e8df9f, 0x5009aa8d};
    Ptr list = 0;
    if (CoInitializeEx(0, 2) < 0 || SHGetImageList(0, iid, &list) < 0 || !list)
        ExitProcess(1);
    Ptr large = 0;
    if (SHGetImageList(2, iid, &large) < 0 || !large) ExitProcess(14);
#ifdef ICON_OWNERDATA
    int status = owner_data(large);
    if (status) ExitProcess(status);
#endif
    output = CreateFileW(L"C:\\windroid-icons.bin", 0x40000000, 0, 0, 1, 0x80, 0);
    if (output == (Ptr)-1) ExitProcess(12);
    const char* names[] = {"This PC", "Recycle Bin", "Desktop text"};
    for (int i = 0; i < 3; ++i) {
        Ptr id = 0;
        long hr = item_id(i, &id);
        int error = hr < 0 || !id ? 11 : check(list, id, 0);
        if (!error) {
            error = check(list, id, 1);
            if (error) print("SHGFI_ICON ");
        }
        if (!error) {
            error = check_draw(large, id);
            if (error) print("IImageList::Draw ");
        }
        if (id) CoTaskMemFree(id);
        print(names[i]);
        if (error) {
            print(": FAIL\n");
            ExitProcess(error);
        }
        print(": PASS 2 x 32px icons and 5 x 48px draws\n");
    }
    if (!CloseHandle(output)) ExitProcess(13);
    SLOT(large, 2, Release)(large);
    SLOT(list, 2, Release)(list);
    CoUninitialize();
    ExitProcess(0);
}
