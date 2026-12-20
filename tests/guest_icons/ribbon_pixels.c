typedef unsigned char U8;
typedef unsigned short U16;
typedef unsigned long U32;
typedef unsigned long long U64;
typedef void* Ptr;

typedef struct {
    U32 icon, x, y;
    Ptr mask, color;
} IconInfo;
typedef struct {
    int type, width, height, stride;
    U16 planes, bits;
    Ptr data;
} Bitmap;

__declspec(dllimport) Ptr GetStdHandle(U32);
__declspec(dllimport) int WriteFile(Ptr, const void*, U32, U32*, Ptr);
__declspec(dllimport) __declspec(noreturn) void ExitProcess(U32);
__declspec(dllimport) U32 GetLastError(void);
__declspec(dllimport) void SetLastError(U32);
__declspec(dllimport) Ptr CreateFileW(const U16*, U32, U32, Ptr, U32, U32, Ptr);
__declspec(dllimport) int CloseHandle(Ptr);
__declspec(dllimport) Ptr LoadLibraryExW(const U16*, Ptr, U32);
__declspec(dllimport) int FreeLibrary(Ptr);
__declspec(dllimport) int EnumResourceNamesW(
    Ptr, const U16*, int (*)(Ptr, const U16*, U16*, U64), U64);
__declspec(dllimport) Ptr FindResourceW(Ptr, const U16*, const U16*);
__declspec(dllimport) U32 SizeofResource(Ptr, Ptr);
__declspec(dllimport) Ptr LoadResource(Ptr, Ptr);
__declspec(dllimport) Ptr LockResource(Ptr);
__declspec(dllimport) Ptr LoadImageW(Ptr, const U16*, U32, int, int, U32);
__declspec(dllimport) Ptr LoadBitmapW(Ptr, const U16*);
__declspec(dllimport) Ptr CreateDIBitmap(Ptr, const void*, U32, const void*, const void*, U32);
__declspec(dllimport) Ptr CreateIconFromResourceEx(const U8*, U32, int, U32, int, int, U32);
__declspec(dllimport) int GetIconInfo(Ptr, IconInfo*);
__declspec(dllimport) int DestroyIcon(Ptr);
__declspec(dllimport) int GetObjectW(Ptr, int, Ptr);
__declspec(dllimport) int GetDIBits(Ptr, Ptr, U32, U32, Ptr, Ptr, U32);
__declspec(dllimport) Ptr CreateCompatibleDC(Ptr);
__declspec(dllimport) int DeleteObject(Ptr);
__declspec(dllimport) int DeleteDC(Ptr);

#ifndef RIBBON_BITMAP_PATHS
#define RIBBON_BITMAP_PATHS 0
#endif

#define MAX_EDGE 64
#define MAX_CANDIDATES 128
#define MAX_NAMES 2048

static Ptr index_file, pixel_file, dc;
static U32 pixels[MAX_EDGE * MAX_EDGE];
static char text[4096];
static U32 used, offset, io_error, io_failed;
static U32 candidates, exported, oversized, unsupported, errors, names, bounded;
static U32 type_candidates, type_bounded;
static U32 total_candidates, total_exported, total_errors, total_unsupported, total_oversized;
static U32 total_bounded;
static const char* module_name;
static const U16* resource_name;
static U32 resource_type, icon_id;

/* Documented API contracts:
 * https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw
 * https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-enumresourcenamesw
 * https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-loadimagew
 * https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-createiconfromresourceex
 * https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-geticoninfo
 * https://learn.microsoft.com/en-us/windows/win32/api/wingdi/nf-wingdi-getobjectw
 * https://learn.microsoft.com/en-us/windows/win32/api/wingdi/nf-wingdi-getdibits
 * Zero LoadImageW dimensions preserve bitmap size. Explicit icon dimensions
 * select the directory entry's native size. GetDIBits requests top-down RGB.
 * Its fourth byte has no documented alpha-preservation guarantee. An optional
 * separate native_bgra32 array copies BI_RGB resource bytes with original alpha.
 */
static int output(Ptr file, const void* data, U32 length) {
    const U8* bytes = data;
    while (length && !io_failed) {
        U32 written = 0;
        SetLastError(0);
        if (!WriteFile(file, bytes, length, &written, 0) || !written) {
            io_error = GetLastError();
            io_failed = 1;
            return 0;
        }
        bytes += written;
        length -= written;
    }
    return !io_failed;
}

static void flush(void) {
    if (used) {
        output(index_file, text, used);
        used = 0;
    }
}

static void put(const char* value) {
    while (*value) {
        if (used == sizeof(text))
            flush();
        text[used++] = *value++;
    }
}

static void number(U32 value) {
    char digits[11];
    int n = 10;
    digits[n] = 0;
    do {
        digits[--n] = '0' + value % 10;
        value /= 10;
    } while (value);
    put(digits + n);
}

static void quoted_name(const U16* name) {
    if ((U64)name <= 65535) {
        number((U32)(U64)name);
        return;
    }
    static const char hex[] = "0123456789abcdef";
    put("\"");
    while (*name) {
        U16 c = *name++;
        if (c >= 32 && c < 127 && c != '"' && c != '\\') {
            char one[2] = {(char)c, 0};
            put(one);
        } else {
            char escape[7] = {'\\', 'u', hex[c >> 12], hex[(c >> 8) & 15],
                hex[(c >> 4) & 15], hex[c & 15], 0};
            put(escape);
        }
    }
    put("\"");
}

static const U16* id(U32 value) {
    return (const U16*)(U64)value;
}

static U32 word(const U8* p) {
    return p[0] | ((U32)p[1] << 8);
}

static U32 dword(const U8* p) {
    return word(p) | (word(p + 2) << 16);
}

static void context(const char* kind) {
    put("{\"kind\":\"");
    put(kind);
    put("\",\"module\":\"");
    put(module_name);
    put("\",\"type\":");
    number(resource_type);
    put(",\"resource\":");
    quoted_name(resource_name);
    put(",\"icon_id\":");
    number(icon_id);
}

static void error(const char* stage, U32 code) {
    ++errors;
    context("error");
    put(",\"stage\":\"");
    put(stage);
    put("\",\"last_error\":");
    number(code);
    put("}\n");
}

static void skip(const char* reason) {
    ++unsupported;
    context("unsupported");
    put(",\"reason\":\"");
    put(reason);
    put("\"}\n");
}

static const U8* resource(Ptr module, const U16* name, U32 type, U32* size) {
    SetLastError(0);
    Ptr found = FindResourceW(module, name, id(type));
    if (!found) {
        error("FindResourceW", GetLastError());
        return 0;
    }
    *size = SizeofResource(module, found);
    Ptr loaded = LoadResource(module, found);
    if (!loaded) {
        error("LoadResource", GetLastError());
        return 0;
    }
    const U8* data = LockResource(loaded);
    if (!data)
        error("LockResource", GetLastError());
    return data;
}

static int read_bitmap(Ptr bitmap, int width, int height, U32* bits) {
    Bitmap info;
    SetLastError(0);
    if (GetObjectW(bitmap, sizeof(info), &info) != sizeof(info)) {
        error("GetObjectW", GetLastError());
        return 0;
    }
    if (info.width != width || info.height != height) {
        skip("loaded bitmap dimensions differ from native resource");
        return 0;
    }
    *bits = info.bits;
    U32 header[11] = {40, (U32)width, (U32)-height, 0x200001, 0, 0, 0, 0, 0, 0, 0};
    SetLastError(0);
    int lines = GetDIBits(dc, bitmap, 0, height, pixels, header, 0);
    if (lines != height) {
        U32 code = GetLastError();
        context("getdibits_result");
        put(",\"returned_lines\":");
        number((U32)lines);
        put(",\"requested_lines\":");
        number(height);
        put("}\n");
        error("GetDIBits", code);
        return 0;
    }
    return 1;
}

static int native32(const U8* data, U32 size, int width, int height, int icon) {
    if (size < 40)
        return 0;
    U32 header = dword(data);
    if ((header != 40 && header != 108 && header != 124) || header > size ||
        word(data + 12) != 1 || word(data + 14) != 32 || dword(data + 16) ||
        dword(data + 32) || (int)dword(data + 4) != width)
        return 0;
    int source_height = (int)dword(data + 8);
    if (source_height < 0)
        source_height = -source_height;
    return source_height == height * (icon ? 2 : 1) &&
        (U32)(width * height * 4) <= size - header;
}

static void array(const char* label, const U8* data, int width, int height, int reverse) {
    put(",\"");
    put(label);
    put("\":{\"offset\":");
    number(offset);
    put(",\"bytes\":");
    U32 bytes = width * height * 4;
    number(bytes);
    put("}");
    if (reverse) {
        for (int y = height - 1; y >= 0; --y)
            output(pixel_file, data + y * width * 4, width * 4);
    } else
        output(pixel_file, data, bytes);
    offset += bytes;
}

static void export_bitmap(Ptr bitmap, const U8* data, U32 size, int width, int height,
    int icon, Ptr mask) {
    U32 bits = 0;
    if (!read_bitmap(bitmap, width, height, &bits))
        return;
    context("pixels");
    put(",\"width\":");
    number(width);
    put(",\"height\":");
    number(height);
    put(",\"loaded_bpp\":");
    number(bits);
    put(",\"order\":\"top-down row-major\",\"gdi_format\":\"BGRX32\","
        "\"gdi_alpha\":\"fourth byte untrusted\"");
    array("gdi_bgrx32", (const U8*)pixels, width, height, 0);
    if (native32(data, size, width, height, icon)) {
        put(",\"native_alpha\":\"original BI_RGB bytes\"");
        array("native_bgra32", data + dword(data), width, height, (int)dword(data + 8) > 0);
    } else
        put(",\"native_alpha\":\"unavailable for this resource format\"");
    put("}\n");
    ++exported;
    if (mask && read_bitmap(mask, width, height, &bits)) {
        context("icon_mask");
        put(",\"width\":");
        number(width);
        put(",\"height\":");
        number(height);
        put(",\"format\":\"BGRX32\",\"white\":\"transparent AND-mask pixel\"");
        array("mask_bgrx32", (const U8*)pixels, width, height, 0);
        put("}\n");
    }
}

static int candidate(int width, int height) {
    if (width < 1 || height < 1) {
        skip("invalid native dimensions");
        return 0;
    }
    if (width > MAX_EDGE || height > MAX_EDGE) {
        ++oversized;
        return 0;
    }
    if (type_candidates == MAX_CANDIDATES) {
        type_bounded = bounded = 1;
        return 0;
    }
    ++candidates;
    ++type_candidates;
    return 1;
}

static int enumerate(Ptr module, const U16* type, U16* name, U64 param) {
    (void)type;
    (void)param;
    if (++names > MAX_NAMES) {
        type_bounded = bounded = 1;
        return 0;
    }
    resource_name = name;
    icon_id = 0;
    U32 size = 0;
    const U8* data = resource(module, name, resource_type, &size);
    if (!data)
        return !io_failed;
    if (resource_type == 2) {
        int width, height;
        if (size >= 12 && dword(data) == 12) {
            width = word(data + 4);
            height = word(data + 6);
        } else if (size >= 40 && dword(data) >= 40 && dword(data) <= size) {
            width = (int)dword(data + 4);
            height = (int)dword(data + 8);
            if (height < 0 && height != (int)0x80000000u)
                height = -height;
        } else {
            skip("unsupported or truncated bitmap header");
            return 1;
        }
        if (!candidate(width, height))
            return !type_bounded;
        SetLastError(0);
        Ptr bitmap = LoadImageW(module, name, 0, 0, 0, 0);
        if (!bitmap)
            error("LoadImageW RT_BITMAP", GetLastError());
        else {
            export_bitmap(bitmap, data, size, width, height, 0, 0);
            DeleteObject(bitmap);
        }
    } else {
        if (size < 6 || word(data) || word(data + 2) != 1 ||
            word(data + 4) > (size - 6) / 14) {
            skip("unsupported or truncated icon group");
            return 1;
        }
        for (U32 i = 0; i < word(data + 4) && !io_failed; ++i) {
            const U8* entry = data + 6 + i * 14;
            int width = entry[0] ? entry[0] : 256;
            int height = entry[1] ? entry[1] : 256;
            icon_id = word(entry + 12);
            if (!candidate(width, height)) {
                if (type_bounded)
                    return 0;
                continue;
            }
            U32 icon_size = 0;
            const U8* image = resource(module, id(icon_id), 3, &icon_size);
            if (!image)
                continue;
            SetLastError(0);
            Ptr icon = CreateIconFromResourceEx(image, icon_size, 1, 0x30000, width, height, 0);
            if (!icon) {
                error("CreateIconFromResourceEx", GetLastError());
                continue;
            }
            IconInfo info = {0};
            SetLastError(0);
            if (!GetIconInfo(icon, &info))
                error("GetIconInfo", GetLastError());
            else if (!info.color)
                skip("monochrome icon has doubled-height AND/XOR mask");
            else
                export_bitmap(info.color, image, icon_size, width, height, 1, info.mask);
            if (info.color)
                DeleteObject(info.color);
            if (info.mask)
                DeleteObject(info.mask);
            DestroyIcon(icon);
        }
    }
    return !io_failed;
}


#if RIBBON_BITMAP_PATHS
static U32 guarded_pixels[MAX_EDGE * MAX_EDGE + 32];
static U32 path_handles, path_nulls, path_reads, path_guard_changes;

static void bitmap_header(const U8* data, U32 size, const char* kind) {
    context(kind);
    put(",\"bytes\":");
    number(size);
    put(",\"header\":");
    number(dword(data));
    put(",\"width\":");
    number(dword(data + 4));
    put(",\"height\":");
    number(dword(data + 8));
    put(",\"planes\":");
    number(word(data + 12));
    put(",\"bpp\":");
    number(word(data + 14));
    put(",\"compression\":");
    number(dword(data + 16));
    put(",\"image_bytes\":");
    number(dword(data + 20));
    put(",\"palette_colors\":");
    number(dword(data + 32));
    put("}\n");
}

static void bitmap_path(Ptr bitmap, const char* api, U32 api_error, int width, int height) {
    context("bitmap_path");
    put(",\"api\":\"");
    put(api);
    put("\",\"handle_present\":");
    number(bitmap != 0);
    put(",\"api_last_error\":");
    number(api_error);
    if (!bitmap) {
        ++path_nulls;
        put("}\n");
        return;
    }
    ++path_handles;
    Bitmap info = {0};
    SetLastError(0);
    int object_size = GetObjectW(bitmap, sizeof(info), &info);
    U32 object_error = GetLastError();
    put(",\"getobject_return\":");
    number((U32)object_size);
    put(",\"getobject_last_error\":");
    number(object_error);
    if (object_size != sizeof(info)) {
        put("}\n");
        DeleteObject(bitmap);
        return;
    }
    put(",\"width\":");
    number((U32)info.width);
    put(",\"height\":");
    number((U32)info.height);
    put(",\"stride\":");
    number((U32)info.stride);
    put(",\"planes\":");
    number(info.planes);
    put(",\"bpp\":");
    number(info.bits);
    put(",\"native_dimensions\":");
    int native = info.width == width && info.height == height;
    number(native);
    if (!native) {
        put("}\n");
        DeleteObject(bitmap);
        return;
    }
    U32 count = width * height;
    for (U32 i = 0; i < count + 32; ++i)
        guarded_pixels[i] = 0x5a3cc35a;
    U32 header[11] = {40, (U32)width, (U32)-height, 0x200001, 0, 0, 0, 0, 0, 0, 0};
    SetLastError(0);
    int lines = GetDIBits(dc, bitmap, 0, height, guarded_pixels + 4, header, 0);
    U32 dib_error = GetLastError();
    U32 prefix_changes = 0, suffix_changes = 0, alpha_zero = 0, alpha_full = 0;
    for (U32 i = 0; i < 4; ++i)
        prefix_changes += guarded_pixels[i] != 0x5a3cc35a;
    for (U32 i = count + 4; i < count + 32; ++i)
        suffix_changes += guarded_pixels[i] != 0x5a3cc35a;
    put(",\"getdibits_lines\":");
    number((U32)lines);
    put(",\"getdibits_last_error\":");
    number(dib_error);
    put(",\"prefix_guard_changes\":");
    number(prefix_changes);
    put(",\"suffix_guard_changes\":");
    number(suffix_changes);
    path_guard_changes += prefix_changes + suffix_changes;
    if (lines == height) {
        ++path_reads;
        for (U32 i = 0; i < count; ++i) {
            alpha_zero += (guarded_pixels[i + 4] >> 24) == 0;
            alpha_full += (guarded_pixels[i + 4] >> 24) == 255;
        }
        put(",\"alpha_zero_pixels\":");
        number(alpha_zero);
        put(",\"alpha_full_pixels\":");
        number(alpha_full);
        put(",\"order\":\"top-down row-major\",\"gdi_format\":\"BGRX32\","
            "\"gdi_alpha\":\"fourth byte untrusted\"");
        array("gdi_bgrx32", (const U8*)(guarded_pixels + 4), width, height, 0);
    }
    put("}\n");
    DeleteObject(bitmap);
}

static void bitmap_paths(void) {
    static const U16 failed_ids[] = {
        1446, 1454, 1456, 1457, 1458, 1459, 1460, 1469, 1470, 1473,
        1474, 1475, 1476, 1477, 1478, 1479, 1480, 1481, 1536, 1541,
        1542, 1543, 1550, 1551, 1552, 1553, 1554, 1555, 1556, 1557,
        1577, 1624, 1625, 1626, 1627, 1628, 1634, 1636, 1637, 1638
    };
    static const U16 selected_ids[] = {1543, 1540};
    index_file = CreateFileW(L"C:\\Atlas\\bitmap_paths.jsonl", 0x40000000, 0, 0, 2, 0x80, 0);
    if (index_file == (Ptr)(U64)-1) {
        U32 code = GetLastError();
        index_file = GetStdHandle((U32)-11);
        put("ERROR bitmap_paths.jsonl CreateFileW last_error ");
        number(code);
        put("\n");
        flush();
        ExitProcess(1);
    }
    pixel_file = CreateFileW(L"C:\\Atlas\\bitmap_paths.bgra32", 0x40000000, 0, 0, 2, 0x80, 0);
    if (pixel_file == (Ptr)(U64)-1) {
        module_name = "UIRibbonRes.dll";
        error("bitmap_paths.bgra32 CreateFileW", GetLastError());
        flush();
        ExitProcess(1);
    }
    put("{\"kind\":\"format\",\"version\":1,\"mode\":\"bitmap-paths\","
        "\"pixel_file\":\"bitmap_paths.bgra32\",\"byte_order\":\"little-endian\","
        "\"prior_atlas_null_bitmap_count\":40,\"selected_resource_ids\":[1543,1540],"
        "\"selection\":\"native 16x32 RLE8 and native 32x64 RGB8 Ribbon strips\","
        "\"alpha_limitation\":\"8bpp palette fourth bytes are reserved; GetDIBits BGRX fourth byte is untrusted\"}\n");
    module_name = "UIRibbonRes.dll";
    resource_type = 2;
    SetLastError(0);
    Ptr module = LoadLibraryExW(L"C:\\Windows\\System32\\UIRibbonRes.dll", 0, 2);
    if (!module) {
        error("LoadLibraryExW LOAD_LIBRARY_AS_DATAFILE", GetLastError());
        flush();
        ExitProcess(1);
    }
    for (U32 i = 0; i < sizeof(failed_ids) / sizeof(failed_ids[0]); ++i) {
        resource_name = id(failed_ids[i]);
        U32 size = 0;
        const U8* data = resource(module, resource_name, 2, &size);
        if (data && size >= 40)
            bitmap_header(data, size, "prior_null_resource_header");
    }
    SetLastError(0);
    dc = CreateCompatibleDC(0);
    if (!dc) {
        error("CreateCompatibleDC", GetLastError());
        flush();
        ExitProcess(1);
    }
    for (U32 i = 0; i < sizeof(selected_ids) / sizeof(selected_ids[0]); ++i) {
        resource_name = id(selected_ids[i]);
        U32 size = 0;
        const U8* data = resource(module, resource_name, 2, &size);
        if (!data || size < 40)
            continue;
        bitmap_header(data, size, "selected_resource_header");
        int width = (int)dword(data + 4), height = (int)dword(data + 8);
        U32 colors = dword(data + 32);
        U32 bpp = word(data + 14);
        U32 pal_n = colors ? colors : (bpp <= 8 ? (1u << bpp) : 0u);
        U32 bits_offset = dword(data) + pal_n * 4;
        context("resource_blob");
        put(",\"offset\":");
        number(offset);
        put(",\"bytes\":");
        number(size);
        put(",\"bits_offset\":");
        number(bits_offset);
        put("}\n");
        output(pixel_file, data, size);
        offset += size;
        SetLastError(0);
        Ptr bitmap = LoadImageW(module, resource_name, 0, 0, 0, 0);
        U32 code = GetLastError();
        bitmap_path(bitmap, "LoadImageW IMAGE_BITMAP size0", code, width, height);
        SetLastError(0);
        bitmap = LoadImageW(module, resource_name, 0, width, height, 0);
        code = GetLastError();
        bitmap_path(bitmap, "LoadImageW IMAGE_BITMAP native-size", code, width, height);
        SetLastError(0);
        bitmap = LoadBitmapW(module, resource_name);
        code = GetLastError();
        bitmap_path(bitmap, "LoadBitmapW", code, width, height);
        SetLastError(0);
        bitmap = CreateDIBitmap(dc, data, 4, data + bits_offset, data, 0);
        code = GetLastError();
        bitmap_path(bitmap, "CreateDIBitmap CBM_INIT original-header", code, width, height);
    }
    DeleteDC(dc);
    FreeLibrary(module);
    put("{\"kind\":\"bitmap_paths_summary\",\"handles_returned\":");
    number(path_handles);
    put(",\"null_handles\":");
    number(path_nulls);
    put(",\"pixel_reads\":");
    number(path_reads);
    put(",\"guard_changes\":");
    number(path_guard_changes);
    put(",\"resource_errors\":");
    number(errors);
    put(",\"io_failed\":");
    number(io_failed);
    put("}\n");
    flush();
    CloseHandle(index_file);
    CloseHandle(pixel_file);
    U32 failed = io_failed;
    io_failed = 0;
    index_file = GetStdHandle((U32)-11);
    put("SUMMARY bitmap-paths handles ");
    number(path_handles);
    put(" null_handles ");
    number(path_nulls);
    put(" pixel_reads ");
    number(path_reads);
    put(" guard_changes ");
    number(path_guard_changes);
    put(" io_failed ");
    number(failed);
    put("\n");
    flush();
    ExitProcess(failed || io_failed || errors || path_nulls || path_guard_changes || path_reads != 8 ? 1 : 0);
}
#endif

void ProbeEntry(void) {
#if RIBBON_BITMAP_PATHS
    bitmap_paths();
#endif
    index_file = CreateFileW(L"C:\\Atlas\\atlas.jsonl", 0x40000000, 0, 0, 2, 0x80, 0);
    U32 open_error = index_file == (Ptr)(U64)-1 ? GetLastError() : 0;
    pixel_file = CreateFileW(L"C:\\Atlas\\atlas.bgra32", 0x40000000, 0, 0, 2, 0x80, 0);
    if (index_file == (Ptr)(U64)-1 || pixel_file == (Ptr)(U64)-1) {
        U32 code = index_file == (Ptr)(U64)-1 ? open_error : GetLastError();
        index_file = GetStdHandle((U32)-11);
        put("ERROR CreateFileW last_error ");
        number(code);
        put("\n");
        flush();
        ExitProcess(1);
    }
    put("{\"kind\":\"format\",\"version\":1,\"pixel_file\":\"atlas.bgra32\","
        "\"byte_order\":\"little-endian\",\"edge_limit\":64,\"candidate_limit_per_module\":256,\"candidate_limit_per_type\":128,"
        "\"name_limit_per_type\":2048,\"source_scope\":\"RT_BITMAP and RT_GROUP_ICON\","
        "\"alpha_limitation\":\"GetDIBits BGRX fourth byte is untrusted; native_bgra32 preserves BI_RGB source bytes\","
        "\"association\":\"resource atlas awaiting live command coordinates\"}\n");
    SetLastError(0);
    dc = CreateCompatibleDC(0);
    if (!dc) {
        module_name = "gdi32";
        error("CreateCompatibleDC", GetLastError());
        flush();
        ExitProcess(1);
    }
    const U16* paths[] = {L"C:\\Windows\\System32\\UIRibbonRes.dll",
        L"C:\\Windows\\System32\\ExplorerFrame.dll"};
    const char* labels[] = {"UIRibbonRes.dll", "ExplorerFrame.dll"};
    for (int i = 0; i < 2 && !io_failed; ++i) {
        module_name = labels[i];
        candidates = exported = oversized = unsupported = errors = bounded = 0;
        resource_name = 0;
        resource_type = icon_id = 0;
        SetLastError(0);
        Ptr module = LoadLibraryExW(paths[i], 0, 0x2);
        if (!module)
            error("LoadLibraryExW LOAD_LIBRARY_AS_DATAFILE", GetLastError());
        else {
            for (int type = 0; type < 2 && !io_failed; ++type) {
                resource_type = type ? 14 : 2;
                resource_name = 0;
                icon_id = names = type_candidates = type_bounded = 0;
                SetLastError(0);
                int ok = EnumResourceNamesW(module, id(resource_type), enumerate, 0);
                U32 code = GetLastError();
                if (!ok && !type_bounded && !io_failed)
                    error("EnumResourceNamesW", code);
                resource_name = 0;
                icon_id = 0;
                context("enumeration");
                put(",\"names_visited\":");
                number(names);
                put(",\"bounded\":");
                number(type_bounded);
                put("}\n");
            }
            FreeLibrary(module);
        }
        put("{\"kind\":\"summary\",\"module\":\"");
        put(module_name);
        put("\",\"candidates\":");
        number(candidates);
        put(",\"exported\":");
        number(exported);
        put(",\"oversized\":");
        number(oversized);
        put(",\"unsupported\":");
        number(unsupported);
        put(",\"errors\":");
        number(errors);
        put(",\"bounded\":");
        number(bounded);
        put("}\n");
        total_candidates += candidates;
        total_exported += exported;
        total_errors += errors;
        total_bounded += bounded;
        total_unsupported += unsupported;
        total_oversized += oversized;
    }
    DeleteDC(dc);
    flush();
    CloseHandle(index_file);
    CloseHandle(pixel_file);
    U32 failed = io_failed;
    io_failed = 0;
    index_file = GetStdHandle((U32)-11);
    put("SUMMARY candidates ");
    number(total_candidates);
    put(" exported ");
    number(total_exported);
    put(" oversized ");
    number(total_oversized);
    put(" unsupported ");
    number(total_unsupported);
    put(" errors ");
    number(total_errors);
    put(" bounded ");
    number(total_bounded);
    put(" bytes ");
    number(offset);
    put(" io_failed ");
    number(failed);
    put(" io_last_error ");
    number(io_error);
    put("\n");
    flush();
    U32 status = total_exported ? 0 : 77;
    if (failed || io_failed || total_errors || total_bounded) status = 1;
    ExitProcess(status);
}
