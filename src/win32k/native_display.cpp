#include "ntkernel/native_display.hpp"
#include "ntkernel/session.hpp"

#include <SDL.h>
#include <cstdio>
#include <cstdlib>

namespace ntkernel {
namespace {
int virtual_key(SDL_Keycode key) {
    if (key >= SDLK_a && key <= SDLK_z) return 'A' + key - SDLK_a;
    if (key >= SDLK_0 && key <= SDLK_9) return key;
    if (key >= SDLK_F1 && key <= SDLK_F12) return 0x70 + key - SDLK_F1;
    switch (key) {
    case SDLK_BACKSPACE: case SDLK_TAB: case SDLK_RETURN:
    case SDLK_ESCAPE: case SDLK_SPACE: return key;
    case SDLK_KP_ENTER: return 0x0d;
    case SDLK_PAGEUP: return 0x21;
    case SDLK_PAGEDOWN: return 0x22;
    case SDLK_END: return 0x23;
    case SDLK_HOME: return 0x24;
    case SDLK_LEFT: return 0x25;
    case SDLK_UP: return 0x26;
    case SDLK_RIGHT: return 0x27;
    case SDLK_DOWN: return 0x28;
    case SDLK_INSERT: return 0x2d;
    case SDLK_DELETE: return 0x2e;
    default: return 0;
    }
}
}

NativeDisplay::~NativeDisplay() {
    if (!window_) return;
    SDL_StopTextInput();
    SDL_DestroyWindow(window_);
    SDL_QuitSubSystem(SDL_INIT_VIDEO);
}

bool NativeDisplay::open(int width, int height) {
    if (SDL_InitSubSystem(SDL_INIT_VIDEO) == 0) {
        window_ = SDL_CreateWindow("winDroid", SDL_WINDOWPOS_CENTERED,
            SDL_WINDOWPOS_CENTERED, width, height, SDL_WINDOW_SHOWN);
    }
    if (!window_) {
        std::fprintf(stderr, "[ntserver] SDL2 display unavailable: %s\n", SDL_GetError());
        SDL_QuitSubSystem(SDL_INIT_VIDEO);
        return false;
    }
    std::fprintf(stderr, "[ntserver] Native display %s %dx%d\n",
        SDL_GetCurrentVideoDriver(), width, height);
    SDL_StartTextInput();
    return true;
}

bool NativeDisplay::pump(SessionServer& session) {
    using Input = SessionInputKind;
    bool expose = false;
    SDL_Event ev;
    while (SDL_PollEvent(&ev)) {
        switch (ev.type) {
        case SDL_QUIT: return false;
        case SDL_WINDOWEVENT:
            if (ev.window.event == SDL_WINDOWEVENT_CLOSE) return false;
            if (ev.window.event == SDL_WINDOWEVENT_FOCUS_LOST) pressed_ = false;
            if (ev.window.event == SDL_WINDOWEVENT_EXPOSED) expose = true;
            break;
        case SDL_MOUSEBUTTONDOWN:
            if (ev.button.button != SDL_BUTTON_LEFT) break;
            pressed_ = true;
            down_x_ = ev.button.x;
            down_y_ = ev.button.y;
            break;
        case SDL_MOUSEBUTTONUP:
            if (ev.button.button != SDL_BUTTON_LEFT || !pressed_) break;
            pressed_ = false;
            if (std::abs(ev.button.x - down_x_) > 3 || std::abs(ev.button.y - down_y_) > 3) {
                session.handle_input(Input::Drag, down_x_, down_y_, ev.button.x, ev.button.y, {});
            } else {
                auto kind = ev.button.clicks == 2 ? Input::DblClick : Input::Click;
                session.handle_input(kind, down_x_, down_y_, kind == Input::DblClick, 0, {});
            }
            break;
        case SDL_MOUSEWHEEL: {
            int x, y;
            SDL_GetMouseState(&x, &y);
            int delta = ev.wheel.direction == SDL_MOUSEWHEEL_FLIPPED ? -ev.wheel.y : ev.wheel.y;
            if (delta) session.handle_input(Input::Wheel, x, y, -delta, 0, {});
            break;
        }
        case SDL_KEYDOWN: {
            int vk = virtual_key(ev.key.keysym.sym);
            bool ctrl = (ev.key.keysym.mod & KMOD_CTRL) != 0;
            if (vk && (ctrl || vk < 0x20 || ev.key.keysym.sym >= SDLK_SCANCODE_MASK ||
                    ev.key.keysym.sym == SDLK_DELETE))
                session.handle_input(Input::Key, vk, 0, ctrl, 0, {});
            break;
        }
        case SDL_TEXTINPUT:
            if (!(SDL_GetModState() & KMOD_CTRL))
                session.handle_input(Input::Text, 0, 0, 0, 0, ev.text.text);
            break;
        }
    }

    uint32_t w, h;
    const auto& pixels = session.composite_frame(w, h);
    SDL_Rect rect;
    session.get_last_damage(rect.x, rect.y, rect.w, rect.h);
    if (expose) rect = {0, 0, static_cast<int>(w), static_cast<int>(h)};
    if (!rect.w || !rect.h) return true;

    SDL_Surface* dst = SDL_GetWindowSurface(window_);
    if (!dst || dst->w != static_cast<int>(w) || dst->h != static_cast<int>(h) ||
        SDL_LockSurface(dst) != 0) {
        failed_ = true;
    } else {
        auto* out = static_cast<uint8_t*>(dst->pixels) + rect.y * dst->pitch +
            rect.x * dst->format->BytesPerPixel;
        int result = SDL_ConvertPixels(rect.w, rect.h, SDL_PIXELFORMAT_ARGB8888,
            pixels.data() + rect.y * w + rect.x, w * 4, dst->format->format, out, dst->pitch);
        SDL_UnlockSurface(dst);
        failed_ = result != 0 || SDL_UpdateWindowSurfaceRects(window_, &rect, 1) != 0;
    }
    if (failed_) std::fprintf(stderr, "[ntserver] SDL2 present failed: %s\n", SDL_GetError());
    return !failed_;
}
}
