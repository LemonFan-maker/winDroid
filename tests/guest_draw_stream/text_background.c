typedef unsigned U;
typedef unsigned short U16;
typedef void *H;

typedef struct {
  int left;
  int top;
  int right;
  int bottom;
} Rect;

typedef struct {
  int cx;
  int cy;
} Size;

__declspec(dllimport) H CreateCompatibleDC(H);
__declspec(dllimport) H CreateDIBSection(H, const void *, U, volatile U **, H,
                                         U);
__declspec(dllimport) H CreateFontW(int, int, int, int, int, U, U, U, U, U, U,
                                    U, U, const U16 *);
__declspec(dllimport) H SelectObject(H, H);
__declspec(dllimport) int DeleteObject(H);
__declspec(dllimport) int DeleteDC(H);
__declspec(dllimport) int SetBkMode(H, int);
__declspec(dllimport) U SetTextColor(H, U);
__declspec(dllimport) U SetBkColor(H, U);
__declspec(dllimport) int ExtTextOutW(H, int, int, U, const Rect *, const U16 *,
                                      U, const int *);
__declspec(dllimport) int GetTextExtentPoint32W(H, const U16 *, int, Size *);
__declspec(dllimport) int GdiFlush(void);
__declspec(dllimport) H GetStdHandle(U);
__declspec(dllimport) int WriteFile(H, const void *, U, U *, void *);
__declspec(dllimport) U GetLastError(void);
__declspec(dllimport) __declspec(noreturn) void ExitProcess(U);

#define WIDTH 320u
#define HEIGHT 96u
#define BLUE 0x001f6bd8u
#define WHITE 0x00ffffffu
#define TRANSPARENT 1
#define OPAQUE 2
#define ETO_OPAQUE 2u
#define COUNT(a) ((U)(sizeof(a) / sizeof((a)[0])))

#if TEXT_CASE == 0
#define CASE_NAME "TRANSPARENT"
#define CASE_MODE TRANSPARENT
#define CASE_OPTIONS 0u
#elif TEXT_CASE == 1
#define CASE_NAME "OPAQUE"
#define CASE_MODE OPAQUE
#define CASE_OPTIONS 0u
#elif TEXT_CASE == 2
#define CASE_NAME "TRANSPARENT+ETO_OPAQUE"
#define CASE_MODE TRANSPARENT
#define CASE_OPTIONS ETO_OPAQUE
#elif TEXT_CASE == 3
#define CASE_NAME "OPAQUE+ETO_OPAQUE"
#define CASE_MODE OPAQUE
#define CASE_OPTIONS ETO_OPAQUE
#else
#error TEXT_CASE must be in the range 0..3
#endif

#ifdef GUEST_MIXED_TEXT
static const U16 text[] = {0x4e2d, ' ', 'A', ' ', 'B'};
#else
static const U16 text[] = {'A', ' ', 'B', ' ', 'C'};
#endif

static volatile U *pixels;
static H output;
static U failures;
static const int text_x = 32;
static const int text_y = 20;
static const Rect paint_rect = {16, 12, 220, 60};
static int cell_right;
static int cell_bottom;

static void write_text(const char *value) {
  U length = 0;
  U written = 0;
  while (value[length])
    ++length;
  WriteFile(output, value, length, &written, 0);
}

static void write_u(U value) {
  char digits[10];
  U length = 0;
  U written;
  if (!value) {
    write_text("0");
    return;
  }
  while (value) {
    digits[length++] = (char)('0' + value % 10);
    value /= 10;
  }
  while (length) {
    --length;
    WriteFile(output, &digits[length], 1, &written, 0);
  }
}

static void write_hex(U value) {
  static const char digits[] = "0123456789abcdef";
  char text_value[8];
  U i;
  U written;
  write_text("0x");
  for (i = 0; i < 8; ++i)
    text_value[i] = digits[(value >> (28 - i * 4)) & 0xf];
  WriteFile(output, text_value, sizeof(text_value), &written, 0);
}

static U rgb(U value) { return value & 0xffffffu; }

static void fill(U color) {
  U i;
  for (i = 0; i < WIDTH * HEIGHT; ++i)
    pixels[i] = color;
}

static U color_count(int left, int top, int right, int bottom, U color) {
  U count = 0;
  int x;
  int y;
  for (y = top; y < bottom; ++y)
    for (x = left; x < right; ++x)
      if (rgb(pixels[(U)y * WIDTH + (U)x]) == rgb(color))
        ++count;
  return count;
}

static U blue_outside_rect(void) {
  U count = 0;
  int x;
  int y;
  for (y = 0; y < (int)HEIGHT; ++y) {
    for (x = 0; x < (int)WIDTH; ++x) {
      if ((x < paint_rect.left || x >= paint_rect.right || y < paint_rect.top ||
           y >= paint_rect.bottom) &&
          rgb(pixels[(U)y * WIDTH + (U)x]) == rgb(BLUE))
        ++count;
    }
  }
  return count;
}

static U outside_rect_area(void) {
  return WIDTH * HEIGHT - (U)(paint_rect.right - paint_rect.left) *
                              (U)(paint_rect.bottom - paint_rect.top);
}

static void test_case(H dc) {
  U cell_area = (U)(cell_right - text_x) * (U)(cell_bottom - text_y);
  U rect_area = (U)(paint_rect.right - paint_rect.left) *
                (U)(paint_rect.bottom - paint_rect.top);
  U mode_result;
  U text_result;
  U background_result;
  U api_result;
  U flush_result;
  U error = 0;
  U cell_blue;
  U cell_white;
  U rect_white;
  U guard_blue;
  U pass;

  fill(BLUE);
  mode_result = (U)SetBkMode(dc, CASE_MODE);
  text_result = SetTextColor(dc, WHITE);
  background_result = SetBkColor(dc, WHITE);
  api_result = (U)(ExtTextOutW(dc, text_x, text_y, CASE_OPTIONS,
                               CASE_OPTIONS ? &paint_rect : 0, text,
                               COUNT(text), 0) != 0);
  if (!api_result)
    error = GetLastError();
  flush_result = (U)(GdiFlush() != 0);
  cell_blue = color_count(text_x, text_y, cell_right, cell_bottom, BLUE);
  cell_white = color_count(text_x, text_y, cell_right, cell_bottom, WHITE);
  rect_white = color_count(paint_rect.left, paint_rect.top, paint_rect.right,
                           paint_rect.bottom, WHITE);
  guard_blue = blue_outside_rect();

  if (TEXT_CASE == 0) {
    pass = api_result && flush_result && mode_result &&
           text_result != 0xffffffffu && background_result != 0xffffffffu &&
           cell_blue > 0 && cell_white > 0 && rect_white == cell_white &&
           guard_blue == outside_rect_area();
  } else {
    U expected_rect_white = CASE_OPTIONS ? rect_area : cell_area;
    pass = api_result && flush_result && mode_result &&
           text_result != 0xffffffffu && background_result != 0xffffffffu &&
           cell_blue == 0 && cell_white == cell_area &&
           rect_white == expected_rect_white &&
           guard_blue == outside_rect_area();
  }

  write_text(pass ? "PASS " : "FAIL ");
  write_text(CASE_NAME);
  write_text(" ret=");
  write_u(api_result);
  write_text(" flush=");
  write_u(flush_result);
  write_text(" initial=");
  write_hex(BLUE);
  write_text(" bk=");
  write_hex(WHITE);
  write_text(" observed(cellblue=");
  write_u(cell_blue);
  write_text(",cellwhite=");
  write_u(cell_white);
  write_text(",rectwhite=");
  write_u(rect_white);
  write_text(",guardblue=");
  write_u(guard_blue);
  write_text(",gle=");
  write_u(error);
  write_text(") expected(");
  if (TEXT_CASE == 0) {
    write_text("cellblue>0,cellwhite>0,rectwhite=cellwhite,guardblue=");
  } else {
    write_text("cellblue=0,cellwhite=");
    write_u(cell_area);
    write_text(",rectwhite=");
    write_u(CASE_OPTIONS ? rect_area : cell_area);
    write_text(",guardblue=");
  }
  write_u(outside_rect_area());
  write_text(")\n");
  if (!pass)
    ++failures;
}

void Entry(void) {
  U bmi[10] = {40, WIDTH, 0u - HEIGHT, 0x00200001u, 0, 0, 0, 0, 0, 0};
  static const U16 face[] = {'S', 'e', 'g', 'o', 'e', ' ', 'U', 'I', 0};
  H dc = CreateCompatibleDC(0);
  H bitmap;
  H font;
  H old_bitmap;
  H old_font;
  Size extent = {0, 0};
  U setup_ok;

  output = GetStdHandle(0xfffffff5u);
  bitmap = dc ? CreateDIBSection(dc, bmi, 0, &pixels, 0, 0) : 0;
  font =
      bitmap ? CreateFontW(-24, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 0, 0, face) : 0;
  old_bitmap = bitmap ? SelectObject(dc, bitmap) : 0;
  old_font = font ? SelectObject(dc, font) : 0;
  setup_ok = dc && bitmap && pixels && font && old_bitmap && old_font;
  if (setup_ok)
    setup_ok =
        (U)(GetTextExtentPoint32W(dc, text, (int)COUNT(text), &extent) != 0);
  if (!setup_ok || extent.cx <= 0 || extent.cy <= 0 ||
      text_x + extent.cx > (int)WIDTH || text_y + extent.cy > (int)HEIGHT) {
    write_text("FAIL setup text extent\n");
    ExitProcess(2);
  }
  cell_right = text_x + extent.cx;
  cell_bottom = text_y + extent.cy;
  write_text("TEXT extent=");
  write_u((U)extent.cx);
  write_text("x");
  write_u((U)extent.cy);
  write_text(" mixed=");
#ifdef GUEST_MIXED_TEXT
  write_text("1\n");
#else
  write_text("0\n");
#endif

  test_case(dc);
  if (old_font)
    SelectObject(dc, old_font);
  if (font)
    DeleteObject(font);
  if (old_bitmap)
    SelectObject(dc, old_bitmap);
  if (bitmap)
    DeleteObject(bitmap);
  if (dc)
    DeleteDC(dc);
  write_text(failures ? "SUMMARY text_background FAIL\n"
                      : "SUMMARY text_background PASS\n");
  ExitProcess(failures ? 1 : 0);
}
