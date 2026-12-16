#pragma once

#include <algorithm>
#include <cstdint>
#include <vector>

namespace ntkernel {
struct GdiRect {
    int32_t left;
    int32_t top;
    int32_t right;
    int32_t bottom;

    bool empty() const {
        return left >= right || top >= bottom;
    }

    uint64_t area() const {
        return (int64_t(right) - left) * uint64_t(int64_t(bottom) - top);
    }

    GdiRect intersect(GdiRect rc) const {
        return {std::max(left, rc.left), std::max(top, rc.top),
            std::min(right, rc.right), std::min(bottom, rc.bottom)};
    }
};

inline bool valid_region_box(GdiRect rc) {
    constexpr int limit = 1 << 26;
    return rc.left >= -limit && rc.top >= -limit &&
        rc.right < limit && rc.bottom < limit;
}

struct GdiClip {
    std::vector<GdiRect> parts;

    void add(GdiRect rc) {
        if (!rc.empty()) parts.push_back(rc);
    }

    bool contains(int x, int y) const {
        for (auto rc : parts) {
            if (x >= rc.left && x < rc.right && y >= rc.top && y < rc.bottom) return true;
        }
        return false;
    }

    int complexity(GdiRect& box) const {
        box = {};
        if (parts.empty()) return 1;
        box = parts.front();
        uint64_t area = 0;
        for (auto rc : parts) {
            box.left = std::min(box.left, rc.left);
            box.top = std::min(box.top, rc.top);
            box.right = std::max(box.right, rc.right);
            box.bottom = std::max(box.bottom, rc.bottom);
            area += rc.area();
        }
        return area == box.area() ? 2 : 3;
    }

    void append_difference(GdiRect rc, GdiRect cut) {
        auto inner = rc.intersect(cut);
        if (inner.empty()) {
            add(rc);
            return;
        }
        add({rc.left, rc.top, rc.right, inner.top});
        add({rc.left, inner.bottom, rc.right, rc.bottom});
        add({rc.left, inner.top, inner.left, inner.bottom});
        add({inner.right, inner.top, rc.right, inner.bottom});
    }
};
}
