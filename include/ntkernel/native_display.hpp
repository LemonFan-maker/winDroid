#pragma once

struct SDL_Window;

namespace ntkernel {
class SessionServer;

class NativeDisplay {
public:
    NativeDisplay() = default;
    NativeDisplay(const NativeDisplay&) = delete;
    NativeDisplay& operator=(const NativeDisplay&) = delete;
    ~NativeDisplay();

    bool open(int width, int height);
    bool pump(SessionServer& session);
    bool failed() const { return failed_; }

private:
    SDL_Window* window_ = nullptr;
    bool pressed_ = false;
    bool failed_ = false;
    int down_x_ = 0;
    int down_y_ = 0;
};
}
