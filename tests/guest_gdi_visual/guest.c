#include "../guest_service_syscalls/guest.h"

NT(NtGdiCreateCompatibleDC, 0xffff, H)
NT(NtGdiCreateDIBSection, 0xffff, H, H, U, const U *, U, U, U, H, H *)
NT(NtGdiCreateBitmap, 0xffff, int32_t, int32_t, U, U, const void *)
NT(NtGdiSelectBitmap, 0xffff, H, H)
NT(NtGdiHfontCreate, 0xffff, const void *, U, U, U, void *)
NT(NtGdiSelectFont, 0xffff, H, H)
NT(NtGdiExtTextOutW, 0xffff, H, int32_t, int32_t, U, const void *,
    const uint16_t *, U, const int32_t *, U)
NT(NtGdiGetTextExtentExW, 0xffff, H, const uint16_t *, U, int32_t, int32_t *,
    int32_t *, int32_t *, U)
NT(NtGdiGetCharWidthW, 0xffff, H, U, U, const uint16_t *, U, int32_t *)
NT(NtGdiBitBlt, 0xffff, H, int32_t, int32_t, int32_t, int32_t, H, int32_t,
    int32_t, U, U, U)
NT(NtGdiAlphaBlend, 0xffff, H, int32_t, int32_t, int32_t, int32_t, H, int32_t,
    int32_t, int32_t, int32_t, U, H)

#define WIDTH 400
#define HEIGHT 64
#define COUNT(a) ((U)(sizeof(a) / sizeof((a)[0])))
#define BACKGROUND 0xfff0e8d8u
#define CHARWIDTH_INT 0x02u

struct enumlogfontexdv {
    int32_t height, width, escapement, orientation, weight;
    uint8_t italic, underline, strikeout, charset;
    uint8_t out_precision, clip_precision, quality, pitch_and_family;
    uint16_t face[32], full_name[64], style[32], script[32];
    U reserved, num_axes;
    int32_t axes[16];
};

_Static_assert(sizeof(struct enumlogfontexdv) == 420, "ENUMLOGFONTEXDVW size");

static U failures;
static U expected[WIDTH * HEIGHT];
static const uint16_t controls[] = {0x200b, 0x200c, 0x200d, 0x200e, 0x200f,
    0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
    0x2066, 0x2067, 0x2068, 0x2069, 0xfeff};
static const uint16_t date[] = {0x65e5, 0x671f, '2', '0', '2', '6',
    '/', '1', '2', '/', '1', '8',
    ' ', '8', ':', '5', '8'};

static void write_text(const char *text) {
    H io[2] = {0, 0};
    U length = 0;
    while (text[length])
        ++length;
    NtWriteFile(8, 0, 0, 0, io, text, length, 0, 0);
}

static void report(U passed, const char *name) {
    write_text(passed ? "PASS " : "FAIL ");
    write_text(name);
    write_text("\n");
    if (!passed)
        ++failures;
}

static H create_dib(H dc, U w, U h, H *bits) {
    U bmi[10] = {40, w, 0u - h, 0x00200001, 0, 0, 0, 0, 0, 0};
    return NtGdiCreateDIBSection(dc, 0, 0, bmi, 0, sizeof(bmi), 0, 0, bits);
}

static void fill(U *pixels, U color) {
    for (U i = 0; i < WIDTH * HEIGHT; ++i)
        pixels[i] = color;
}

static U matches(const U *pixels) {
    for (U i = 0; i < WIDTH * HEIGHT; ++i) {
        if ((pixels[i] & 0xffffffu) != (expected[i] & 0xffffffu))
            return 0;
    }
    return 1;
}

static H select_font(H dc, U size) {
    struct enumlogfontexdv font = {0};
    font.height = -(int32_t)size;
    font.weight = 400;
    H handle = NtGdiHfontCreate(&font, sizeof(font), 0, 0, 0);
    if (handle)
        NtGdiSelectFont(dc, handle);
    return handle;
}

static void test_control_text(H dc, U *pixels) {
    static const char *names[] = {
        "date/Chinese U+200B", "date/Chinese U+200C", "date/Chinese U+200D",
        "date/Chinese U+200E", "date/Chinese U+200F", "date/Chinese U+202A",
        "date/Chinese U+202B", "date/Chinese U+202C", "date/Chinese U+202D",
        "date/Chinese U+202E", "date/Chinese U+2066", "date/Chinese U+2067",
        "date/Chinese U+2068", "date/Chinese U+2069", "date/Chinese U+FEFF"};
    U ok = select_font(dc, 16) != 0;
    fill(pixels, BACKGROUND);
    ok &= NtGdiExtTextOutW(dc, 4, 4, 0, 0, date, COUNT(date), 0, 0) != 0;
    U ink = 0;
    U border = 1;
    for (U y = 0; y < HEIGHT; ++y) {
        for (U x = 0; x < WIDTH; ++x) {
            U i = y * WIDTH + x;
            expected[i] = pixels[i];
            if ((pixels[i] & 0xffffffu) != (BACKGROUND & 0xffffffu)) {
                ink += (pixels[i] & 0xffffffu) == 0;
                if (x < 4 || y < 4 || x >= WIDTH - 4 || y >= HEIGHT - 4)
                    border = 0;
            }
        }
    }
    report(ok && ink > 0 && border,
        "date/Chinese renders ink with unchanged surrounding pixels");
    for (U c = 0; c < COUNT(controls); ++c) {
        uint16_t text[COUNT(date) + 3];
        U n = 0;
        text[n++] = controls[c];
        for (U i = 0; i < COUNT(date); ++i) {
            text[n++] = date[i];
            if (i == 1)
                text[n++] = controls[c];
        }
        text[n++] = controls[c];
        fill(pixels, BACKGROUND);
        U drawn = NtGdiExtTextOutW(dc, 4, 4, 0, 0, text, n, 0, 0) != 0;
        report(drawn && matches(pixels), names[c]);
    }
    uint16_t text[COUNT(date) + COUNT(controls)];
    for (U i = 0; i < COUNT(controls); ++i)
        text[i] = controls[i];
    for (U i = 0; i < COUNT(date); ++i)
        text[COUNT(controls) + i] = date[i];
    fill(pixels, BACKGROUND);
    U drawn = NtGdiExtTextOutW(dc, 4, 4, 0, 0, text, COUNT(text), 0, 0) != 0;
    report(drawn && matches(pixels),
        "all controls preserve date/Chinese rendering");
}

static void test_text_metrics(H dc) {
    static const U sizes[] = {12, 16, 32};
    static const char *full_names[] = {"12px date/Chinese alpDx and lpnFit",
        "16px date/Chinese alpDx and lpnFit",
        "32px date/Chinese alpDx and lpnFit"};
    static const char *clip_names[] = {"12px width-limit fit clipping",
        "16px width-limit fit clipping",
        "32px width-limit fit clipping"};
    static const char *width_names[] = {
        "12px integer character array and range widths",
        "16px integer character array and range widths",
        "32px integer character array and range widths"};
    uint16_t text[COUNT(date) + COUNT(controls)];
    for (U i = 0; i < COUNT(date); ++i)
        text[i < 2 ? i : i + COUNT(controls)] = date[i];
    for (U i = 0; i < COUNT(controls); ++i)
        text[2 + i] = controls[i];
    int32_t previous_width = 0;
    int32_t previous_height = 0;
    for (U s = 0; s < COUNT(sizes); ++s) {
        int32_t size[2] = {-1, -1};
        int32_t plain_size[2] = {-1, -1};
        int32_t dx[COUNT(text)];
        int32_t widths[COUNT(text)];
        int32_t fit = -1;
        for (U i = 0; i < COUNT(text); ++i)
            dx[i] = widths[i] = -1;
        U ok = select_font(dc, sizes[s]) != 0;
        ok &= NtGdiGetTextExtentExW(dc, text, COUNT(text), 4096, &fit, dx, size,
                  0) != 0;
        ok &= NtGdiGetTextExtentExW(dc, date, COUNT(date), 4096, 0, 0, plain_size,
                  0) != 0;
        U widths_ok = NtGdiGetCharWidthW(dc, 0, COUNT(text), text, CHARWIDTH_INT,
                          widths) != 0;
        int32_t cumulative = 0;
        for (U i = 0; i < COUNT(text); ++i) {
            if (i < 2 || i >= 2 + COUNT(controls))
                widths_ok &= widths[i] > 0;
            else
                widths_ok &= widths[i] == 0;
            cumulative += widths[i];
            ok &= dx[i] == cumulative;
        }
        ok &= fit == (int32_t)COUNT(text) && size[0] == cumulative;
        ok &= size[0] == plain_size[0] && size[1] == plain_size[1];
        ok &= size[0] > previous_width && size[1] > previous_height;
        report(ok && widths_ok, full_names[s]);
        previous_width = size[0];
        previous_height = size[1];
        int32_t range[2] = {-1, -1};
        uint16_t letters[2] = {'A', 'B'};
        int32_t array[2] = {-1, -1};
        widths_ok &= NtGdiGetCharWidthW(dc, 'A', 2, 0, CHARWIDTH_INT, range) != 0;
        widths_ok &=
            NtGdiGetCharWidthW(dc, 0, 2, letters, CHARWIDTH_INT, array) != 0;
        report(widths_ok && range[0] > 0 && range[1] > 0 && range[0] == array[0] &&
                range[1] == array[1],
            width_names[s]);
        U clipped = 1;
        int32_t limits[] = {0, dx[1] - 1, dx[1], size[0] - 1, size[0]};
        for (U l = 0; l < COUNT(limits); ++l) {
            int32_t clip_dx[COUNT(text)];
            int32_t clip_size[2] = {-1, -1};
            int32_t clip_fit = -1;
            int32_t expected_fit = 0;
            for (U i = 0; i < COUNT(text); ++i) {
                clip_dx[i] = -1;
                if (dx[i] <= limits[l])
                    expected_fit = (int32_t)i + 1;
            }
            clipped &= NtGdiGetTextExtentExW(dc, text, COUNT(text), limits[l],
                           &clip_fit, clip_dx, clip_size, 0) != 0;
            clipped &= clip_fit == expected_fit && clip_size[0] == size[0] &&
                clip_size[1] == size[1];
            for (U i = 0; i < COUNT(text) && (int32_t)i < clip_fit; ++i)
                clipped &= clip_dx[i] == dx[i];
        }
        report(clipped && ok, clip_names[s]);
    }
}

static void test_icon(H dc, U *pixels, U monochrome) {
    static const uint8_t mono_bits[2] = {0xa0, 0};
    H mask_dc = NtGdiCreateCompatibleDC(dc);
    H color_dc = NtGdiCreateCompatibleDC(dc);
    H mask_bits = 0;
    H color_bits = 0;
    H mask = monochrome ? NtGdiCreateBitmap(4, 1, 1, 1, mono_bits)
                        : create_dib(mask_dc, 4, 1, &mask_bits);
    H color = create_dib(color_dc, 4, 1, &color_bits);
    if (!mask_dc || !color_dc || !mask || !color || !color_bits ||
        (!monochrome && !mask_bits)) {
        report(0, monochrome ? "1bpp icon setup" : "32bpp icon setup");
        return;
    }
    NtGdiSelectBitmap(mask_dc, mask);
    NtGdiSelectBitmap(color_dc, color);
    U *source = (U *)color_bits;
    source[0] = 0;
    source[1] = 0x002468ac;
    source[2] = monochrome ? 0 : 0x00102040;
    source[3] = 0x00905030;
    if (!monochrome) {
        U *mask_pixels = (U *)mask_bits;
        mask_pixels[0] = 0x00ffffff;
        mask_pixels[1] = 0;
        mask_pixels[2] = 0x000ff00f;
        mask_pixels[3] = 0;
    }
    fill(pixels, BACKGROUND);
    fill(expected, BACKGROUND);
    U offset = 7 * WIDTH + 5;
    expected[offset + 1] = 0;
    expected[offset + 2] = monochrome ? BACKGROUND : 0x0000e008;
    expected[offset + 3] = 0;
    U ok = NtGdiBitBlt(dc, 5, 7, 4, 1, mask_dc, 0, 0, 0x008800c6, 0, 0) != 0;
    report(ok && matches(pixels),
        monochrome ? "1bpp icon SRCAND intermediate RGB and surroundings"
                   : "32bpp icon SRCAND intermediate RGB and surroundings");
    expected[offset + 1] = 0x002468ac;
    expected[offset + 2] = monochrome ? BACKGROUND : 0x0010e048;
    expected[offset + 3] = 0x00905030;
    ok = NtGdiBitBlt(dc, 5, 7, 4, 1, color_dc, 0, 0, 0x00ee0086, 0, 0) != 0;
    report(ok && matches(pixels),
        monochrome ? "1bpp icon SRCPAINT final RGB and surroundings"
                   : "32bpp icon SRCPAINT final RGB and surroundings");
}

static void test_alpha(H dc, U *pixels) {
    H source_dc = NtGdiCreateCompatibleDC(dc);
    H bits = 0;
    H bitmap = create_dib(source_dc, 3, 1, &bits);
    if (!source_dc || !bitmap || !bits) {
        report(0, "AlphaBlend setup");
        return;
    }
    NtGdiSelectBitmap(source_dc, bitmap);
    U *source = (U *)bits;
    source[0] = 0xff204060;
    source[1] = 0x80402010;
    source[2] = 0;
    static const U rgb[] = {0x00204060, 0x00b7937b, BACKGROUND};
    static const char *names[] = {
        "AlphaBlend opaque premultiplied RGB and surroundings",
        "AlphaBlend half-alpha premultiplied RGB and surroundings",
        "AlphaBlend zero-alpha RGB and surroundings"};
    for (U i = 0; i < 3; ++i) {
        fill(pixels, BACKGROUND);
        fill(expected, BACKGROUND);
        expected[9 * WIDTH + 6] = rgb[i];
        U ok = NtGdiAlphaBlend(dc, 6, 9, 1, 1, source_dc, i, 0, 1, 1, 0x01ff0000,
                   0) != 0;
        report(ok && matches(pixels), names[i]);
    }
}

void Entry(void) {
    H dc = NtGdiCreateCompatibleDC(0);
    H bits = 0;
    H bitmap = create_dib(dc, WIDTH, HEIGHT, &bits);
    U *pixels = (U *)bits;
    if (!dc || !bitmap || !pixels) {
        report(0, "GDI visual test setup");
        NtTerminateProcess((H)-1, 1);
        return;
    }
    NtGdiSelectBitmap(dc, bitmap);
    test_control_text(dc, pixels);
    test_text_metrics(dc);
    test_icon(dc, pixels, 1);
    test_icon(dc, pixels, 0);
    test_alpha(dc, pixels);
    NtTerminateProcess((H)-1, failures ? 1 : 0);
}
