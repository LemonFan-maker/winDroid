// Run only on a private Xvfb display. Verify an actual guest pixel before
// exercising the native window through X11, without an HTTP listener.
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/extensions/XTest.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
    Display* d = XOpenDisplay(NULL);
    if (!d) return 1;
    Window root = DefaultRootWindow(d);
    const int x = 250, y = 190; // Guest test window's blue rectangle.
    for (int i = 0; i < 250; ++i) {
        XImage* image = XGetImage(d, root, x, y, 1, 1, AllPlanes, ZPixmap);
        if (!image) return 1;
        unsigned long pixel = XGetPixel(image, 0, 0);
        XDestroyImage(image);
        if ((pixel & 0xffffff) == 0x0078d4) {
            XTestFakeMotionEvent(d, DefaultScreen(d), x, y, 0);
            for (int j = 0; j < 2; ++j) {
                XTestFakeButtonEvent(d, 1, True, 15);
                XTestFakeButtonEvent(d, 1, False, 15);
            }
            KeyCode key = XKeysymToKeycode(d, XStringToKeysym("a"));
            XTestFakeKeyEvent(d, key, True, 50);
            XTestFakeKeyEvent(d, key, False, 15);
            XSync(d, False);
            XCloseDisplay(d);
            puts("[PASS] Guest pixels on the native SDL2 window");
            return 0;
        }
        usleep(20000);
    }
    fputs("Missing guest frame on Xvfb\n", stderr);
    return 1;
}
