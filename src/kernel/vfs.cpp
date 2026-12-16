#include "ntkernel/object.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>

namespace fs = std::filesystem;

namespace ntkernel {
NtVfs& NtVfs::instance() {
    static NtVfs vfs;
    return vfs;
}

void NtVfs::set_root(const std::string& host_root) {
    root_ = host_root.empty() ? "." : host_root;
}

std::string NtVfs::utf16_to_utf8(const UNICODE_STRING& us) {
    if (!us.Buffer || us.Length == 0) return {};
    const auto* ptr = reinterpret_cast<const uint16_t*>(us.Buffer);
    const size_t chars = us.Length / 2;
    std::string out;
    out.reserve(chars);
    for (size_t i = 0; i < chars; ++i) {
        uint32_t ch = ptr[i];
        if (ch >= 0xD800 && ch <= 0xDBFF && i + 1 < chars) {
            const uint32_t low = ptr[i + 1];
            if (low >= 0xDC00 && low <= 0xDFFF) {
                ch = 0x10000 + ((ch - 0xD800) << 10) + (low - 0xDC00);
                ++i;
            }
        }
        if (ch < 0x80) {
            out.push_back(static_cast<char>(ch));
        } else if (ch < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (ch >> 6)));
            out.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
        } else if (ch < 0x10000) {
            out.push_back(static_cast<char>(0xE0 | (ch >> 12)));
            out.push_back(static_cast<char>(0x80 | ((ch >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (ch >> 18)));
            out.push_back(static_cast<char>(0x80 | ((ch >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((ch >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
        }
    }
    return out;
}

bool NtVfs::resolve_nt_path(const std::string& nt_path, std::string& host_path) const {
    if (nt_path.empty()) return false;

    std::string rel = nt_path;
    auto starts_with_ci = [](const std::string& s, const char* prefix) {
        size_t len = std::char_traits<char>::length(prefix);
        if (s.size() < len) return false;
        for (size_t i = 0; i < len; ++i) {
            if (std::tolower(static_cast<unsigned char>(s[i])) !=
                std::tolower(static_cast<unsigned char>(prefix[i]))) {
                return false;
            }
        }
        return true;
    };

    if (starts_with_ci(rel, "\\??\\")) {
        rel.erase(0, 4);
    } else if (starts_with_ci(rel, "\\DosDevices\\")) {
        rel.erase(0, 12);
    } else if (starts_with_ci(rel, "\\Device\\HarddiskVolume1\\")) {
        rel.erase(0, 24);
    }

    if (rel.size() >= 2 && std::isalpha(static_cast<unsigned char>(rel[0])) && rel[1] == ':') {
        rel.erase(0, 2);
    }

    std::replace(rel.begin(), rel.end(), '\\', '/');
    while (!rel.empty() && rel.front() == '/') {
        rel.erase(0, 1);
    }

    fs::path cur(root_);
    std::string comp;
    auto push_component = [&](const std::string& part) -> bool {
        if (part.empty() || part == ".") return true;
        if (part == "..") return false;

        fs::path exact = cur / part;
        if (fs::exists(exact)) {
            cur = exact;
            return true;
        }
        if (fs::exists(cur) && fs::is_directory(cur)) {
            std::string lower_part = part;
            std::transform(lower_part.begin(), lower_part.end(), lower_part.begin(),
                [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            for (const auto& entry : fs::directory_iterator(cur)) {
                std::string name = entry.path().filename().string();
                std::string lower_name = name;
                std::transform(lower_name.begin(), lower_name.end(), lower_name.begin(),
                    [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                if (lower_name == lower_part) {
                    cur = entry.path();
                    return true;
                }
            }
        }
        cur /= part;
        return true;
    };

    for (char c : rel) {
        if (c == '/') {
            if (!push_component(comp)) return false;
            comp.clear();
        } else {
            comp.push_back(c);
        }
    }
    if (!comp.empty() && !push_component(comp)) {
        return false;
    }

    host_path = cur.string();
    return true;
}
}
