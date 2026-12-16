typedef struct {
    U32 mask;
    int index, subitem;
    U32 state, state_mask;
    U16* text;
    int capacity, image;
    U64 param;
    int indent, group;
    U32 columns;
    Ptr column, format;
    int list_group;
} Item;

typedef struct {
    Ptr from;
    U64 id;
    int code;
    Item item;
} Notice;

typedef struct {
    U32 size, style;
    Ptr proc;
    int class_bytes, window_bytes;
    Ptr module, icon, cursor, background;
    const U16* menu;
    const U16* name;
    Ptr small;
} WindowClass;

typedef struct { int left, top, right, bottom; } Rect;

__declspec(dllimport) int InitCommonControlsEx(const U32*);
__declspec(dllimport) Ptr GetModuleHandleW(const U16*);
__declspec(dllimport) U16 RegisterClassExW(const WindowClass*);
__declspec(dllimport) U64 DefWindowProcW(Ptr, U32, U64, U64);
__declspec(dllimport) Ptr CreateWindowExW(U32, const U16*, const U16*, U32, int, int,
    int, int, Ptr, Ptr, Ptr, Ptr);
__declspec(dllimport) U64 SendMessageW(Ptr, U32, U64, U64);
__declspec(dllimport) int RedrawWindow(Ptr, const Rect*, Ptr, U32);
__declspec(dllimport) int UpdateWindow(Ptr);
__declspec(dllimport) int DestroyWindow(Ptr);
__declspec(dllimport) Ptr GetDC(Ptr);
__declspec(dllimport) int ReleaseDC(Ptr, Ptr);
__declspec(dllimport) int BitBlt(Ptr, int, int, int, int, Ptr, int, int, U32);

static FileInfo files[3];
static U32 requests;

static U64 notify(Ptr window, U32 message, U64 wp, U64 lp) {
    if (message == 0x55) return 2;
    if (message == 0x4e && lp) {
        Notice* note = (Notice*)lp;
        Item* item = &note->item;
        if (note->code == -177 && note->id == 123 && (U32)item->index < 3) {
            if (item->mask & 1) item->text = files[item->index].name;
            if (item->mask & 2) {
                item->image = files[item->index].index;
                requests |= 1u << item->index;
            }
            return 0;
        }
    }
    return DefWindowProcW(window, message, wp, lp);
}

static int verify_items(Ptr view, Ptr list, Rect* rects) {
    static Item item;
    if (SendMessageW(view, 0x1002, 0, 0) != (U64)list) return 0;
    requests = 0;
    for (int i = 0; i < 3; ++i) {
        item.mask = 2;
        item.index = i;
        item.image = -1;
        Rect* r = &rects[i];
        r->left = 1;
        if (!SendMessageW(view, 0x104b, 0, (U64)&item) || item.image != files[i].index
            || !SendMessageW(view, 0x100e, i, (U64)r) || r->left < 0 || r->top < 0
            || r->right > 512 || r->bottom > 240 || r->bottom - r->top != (list ? 52 : 4)
            || (list && r->right - r->left < 48)) return 0;
    }
    return requests == 7;
}

static int verify_control(Ptr list, Rect* rects, const volatile U32* bits, U32 base) {
    for (int i = 0; i < 3; ++i) {
        ImageInfo ii;
        Bitmap b;
        if (SLOT(list, 11, GetImageInfo)(list, files[i].index, &ii) < 0 || !ii.image
            || GetObjectW(ii.image, sizeof(b), &b) != sizeof(b) || b.width < 48 || b.height < 48
            || b.width > 4096 || b.height > 4096 || b.width * b.height > 1024 * 1024
            || ii.x < 0 || ii.y < 0 || ii.x > b.width - 48 || ii.y > b.height - 48
            || ii.right != ii.x + 48 || ii.bottom != ii.y + 48
            || !read_bitmap(ii.image, backing, b.width, b.height)) return 0;
        int left = (rects[i].left + rects[i].right - 48) / 2;
        int top = rects[i].top + 2;
        int partial = 0;
        for (int y = 0; y < 48; ++y) {
            for (int x = 0; x < 48; ++x) {
                U32 src = backing[(ii.y + y) * b.width + ii.x + x];
                if ((src >> 24) && (src >> 24) < 255) ++partial;
                if (bits[(top + y) * 512 + left + x] != over(src, base)) return 0;
            }
        }
        if (!partial) return 0;
    }
    return 1;
}

static int owner_data(Ptr list) {
    const U32 classes[] = {8, 1};
    Ptr module = GetModuleHandleW(0);
    const WindowClass wc = {sizeof(wc), 0, (Ptr)notify, 0, 0, module, 0, 0, 0, 0,
        L"OwnerDataTest", 0};
    if (!InitCommonControlsEx(classes) || !RegisterClassExW(&wc)) return 21;
    Ptr parent = CreateWindowExW(0, wc.name, L"", 0x92000000, 0, 0, 512, 240, 0, 0, module, 0);
    if (!parent) return 22;
    Ptr view = CreateWindowExW(0, L"SysListView32", L"", 0x56003a40, 0, 0, 512, 240,
        parent, (Ptr)123, module, 0);
    if (!view) return 22;
    for (int i = 0; i < 3; ++i) {
        Ptr id = 0;
        if (item_id(i, &id) < 0 || !id || !SHGetFileInfoW(id, 0, &files[i], sizeof(FileInfo), 0x4208)
            || files[i].index <= 0) return 23;
        CoTaskMemFree(id);
    }
    Rect rects[3];
    if (!SendMessageW(view, 0x102f, 3, 0) || !SendMessageW(view, 0x1016, 0, 0)
        || !verify_items(view, 0, rects)) return 24;
    SendMessageW(view, 0x1003, 0, (U64)list);
    if (!SendMessageW(view, 0x1016, 0, 0) || !verify_items(view, list, rects)) return 25;
    U32 color = (U32)SendMessageW(view, 0x1000, 0, 0);
    U32 base = 0xff000000 | ((color & 255) << 16) | (color & 0xff00) | ((color >> 16) & 255);
    U32 header[11] = {40, 512, (U32)-240, 0x200001, 0, 0, 0, 0, 0, 0, 0};
    Ptr data = 0;
    Ptr dc = CreateCompatibleDC(0);
    Ptr bmp = CreateDIBSection(dc, header, 0, &data, 0, 0);
    if (!dc || !bmp || !data) return 26;
    Ptr old = SelectObject(dc, bmp);
    if (!old || !RedrawWindow(view, 0, 0, 0x105) || !UpdateWindow(view)) return 27;
    Ptr window = GetDC(view);
    if (!window || !BitBlt(dc, 0, 0, 512, 240, window, 0, 0, 0xcc0020)
        || !GdiFlush() || !verify_control(list, rects, data, base)) return 28;
    ReleaseDC(view, window);
    volatile U32* bits = data;
    for (int i = 0; i < 512 * 240; ++i) bits[i] = 0;
    SendMessageW(view, 0x318, (U64)dc, 12);
    if (!GdiFlush() || !verify_control(list, rects, bits, base)) return 29;
    SelectObject(dc, old);
    DeleteObject(bmp);
    DeleteDC(dc);
    SendMessageW(view, 0x1003, 0, 0);
    DestroyWindow(view);
    DestroyWindow(parent);
    print("PASS owner-data list view, three 48px icons, window and WM_PRINTCLIENT\n");
    return 0;
}
