#include "ntkernel/png_loader.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <fstream>

namespace ntkernel {
namespace {
uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
        (static_cast<uint32_t>(p[1]) << 16) |
            (static_cast<uint32_t>(p[2]) << 8) |
        static_cast<uint32_t>(p[3]);
}

uint16_t read_le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t read_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
        (static_cast<uint32_t>(p[1]) << 8) |
            (static_cast<uint32_t>(p[2]) << 16) |
        (static_cast<uint32_t>(p[3]) << 24);
}

struct BitReader {
    const uint8_t* data = nullptr;
    size_t size = 0;
    size_t pos = 0;
    uint32_t bitbuf = 0;
    int bitcnt = 0;

    bool ensure(int n) {
        while (bitcnt < n) {
            if (pos >= size) return false;
            bitbuf |= static_cast<uint32_t>(data[pos++]) << bitcnt;
            bitcnt += 8;
        }
        return true;
    }

    uint32_t peek(int n) {
        return bitbuf & ((1u << n) - 1u);
    }

    void drop(int n) {
        bitbuf >>= n;
        bitcnt -= n;
    }

    uint32_t read_bits(int n) {
        if (n == 0) return 0;
        if (!ensure(n)) return 0;
        uint32_t v = peek(n);
        drop(n);
        return v;
    }

    void align_byte() {
        int rem = bitcnt & 7;
        if (rem) drop(rem);
    }
};

struct HuffTree {
    static constexpr int kMaxBits = 15;
    std::array<int, kMaxBits + 1> count{};
    std::vector<uint16_t> symbols;

    bool build(const uint8_t* lengths, int num_syms) {
        count.fill(0);
        for (int i = 0; i < num_syms; ++i) {
            if (lengths[i] > kMaxBits) return false;
            if (lengths[i] > 0) count[lengths[i]]++;
        }
        std::array<int, kMaxBits + 1> offs{};
        int total = 0;
        for (int b = 1; b <= kMaxBits; ++b) {
            offs[b] = total;
            total += count[b];
        }
        symbols.assign(static_cast<size_t>(std::max(1, total)), 0);
        for (int i = 0; i < num_syms; ++i) {
            uint8_t len = lengths[i];
            if (len > 0) {
                symbols[static_cast<size_t>(offs[len]++)] = static_cast<uint16_t>(i);
            }
        }
        return true;
    }

    int decode(BitReader& br) const {
        int code = 0;
        int first = 0;
        int index = 0;
        for (int len = 1; len <= kMaxBits; ++len) {
            if (!br.ensure(1)) return -1;
            code |= static_cast<int>(br.read_bits(1));
            int c = count[len];
            if (code - c < first) {
                return symbols[static_cast<size_t>(index + (code - first))];
            }
            index += c;
            first += c;
            first <<= 1;
            code <<= 1;
        }
        return -1;
    }
};

bool inflate_zlib(const uint8_t* zdata, size_t zsize, std::vector<uint8_t>& out) {
    if (zsize < 6) return false;
    uint8_t cmf = zdata[0];
    uint8_t flg = zdata[1];
    if ((cmf & 0x0Fu) != 8u) return false;
    if (((static_cast<uint32_t>(cmf) * 256u + flg) % 31u) != 0u) return false;
    size_t start = (flg & 0x20u) ? 6 : 2;
    if (start >= zsize) return false;

    BitReader br{zdata + start, zsize - start, 0, 0, 0};

    static const int kLenBase[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,
        35,43,51,59,67,83,99,115,131,163,195,227,258
    };
    static const int kLenExtra[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,
        3,3,3,3,4,4,4,4,5,5,5,5,0
    };
    static const int kDistBase[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,
        257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
    };
    static const int kDistExtra[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,
        7,7,8,8,9,9,10,10,11,11,12,12,13,13
    };
    static const int kCodeOrder[19] = {
        16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
    };

    bool bfinal = false;
    while (!bfinal) {
        if (!br.ensure(3)) return false;
        bfinal = (br.read_bits(1) != 0);
        uint32_t btype = br.read_bits(2);

        if (btype == 0) {
            br.align_byte();
            if (!br.ensure(32)) return false;
            uint16_t len = static_cast<uint16_t>(br.read_bits(16));
            uint16_t nlen = static_cast<uint16_t>(br.read_bits(16));
            if ((len ^ 0xFFFFu) != nlen) return false;
            for (uint16_t i = 0; i < len; ++i) {
                if (!br.ensure(8)) return false;
                out.push_back(static_cast<uint8_t>(br.read_bits(8)));
            }
        } else if (btype == 1 || btype == 2) {
            HuffTree lit_tree, dist_tree;
            if (btype == 1) {
                uint8_t lit_lens[288];
                for (int i = 0; i <= 143; ++i) lit_lens[i] = 8;
                for (int i = 144; i <= 255; ++i) lit_lens[i] = 9;
                for (int i = 256; i <= 279; ++i) lit_lens[i] = 7;
                for (int i = 280; i <= 287; ++i) lit_lens[i] = 8;
                uint8_t dist_lens[32];
                std::fill(std::begin(dist_lens), std::end(dist_lens), 5);
                lit_tree.build(lit_lens, 288);
                dist_tree.build(dist_lens, 32);
            } else {
                int hlit = static_cast<int>(br.read_bits(5)) + 257;
                int hdist = static_cast<int>(br.read_bits(5)) + 1;
                int hclen = static_cast<int>(br.read_bits(4)) + 4;
                uint8_t cl_lens[19] = {0};
                for (int i = 0; i < hclen; ++i) {
                    cl_lens[kCodeOrder[i]] = static_cast<uint8_t>(br.read_bits(3));
                }
                HuffTree cl_tree;
                if (!cl_tree.build(cl_lens, 19)) return false;

                std::vector<uint8_t> lens(static_cast<size_t>(hlit + hdist), 0);
                int idx = 0;
                while (idx < hlit + hdist) {
                    int sym = cl_tree.decode(br);
                    if (sym < 0) return false;
                    if (sym < 16) {
                        lens[static_cast<size_t>(idx++)] = static_cast<uint8_t>(sym);
                    } else if (sym == 16) {
                        if (idx == 0) return false;
                        int rep = static_cast<int>(br.read_bits(2)) + 3;
                        uint8_t prev = lens[static_cast<size_t>(idx - 1)];
                        while (rep-- > 0 && idx < hlit + hdist) {
                            lens[static_cast<size_t>(idx++)] = prev;
                        }
                    } else if (sym == 17) {
                        int rep = static_cast<int>(br.read_bits(3)) + 3;
                        while (rep-- > 0 && idx < hlit + hdist) {
                            lens[static_cast<size_t>(idx++)] = 0;
                        }
                    } else if (sym == 18) {
                        int rep = static_cast<int>(br.read_bits(7)) + 11;
                        while (rep-- > 0 && idx < hlit + hdist) {
                            lens[static_cast<size_t>(idx++)] = 0;
                        }
                    } else {
                        return false;
                    }
                }
                if (!lit_tree.build(lens.data(), hlit)) return false;
                if (!dist_tree.build(lens.data() + hlit, hdist)) return false;
            }

            for (;;) {
                int sym = lit_tree.decode(br);
                if (sym < 0) return false;
                if (sym < 256) {
                    out.push_back(static_cast<uint8_t>(sym));
                } else if (sym == 256) {
                    break;
                } else {
                    int li = sym - 257;
                    if (li < 0 || li >= 29) return false;
                    int length = kLenBase[li] + static_cast<int>(br.read_bits(kLenExtra[li]));
                    int di = dist_tree.decode(br);
                    if (di < 0 || di >= 30) return false;
                    int dist = kDistBase[di] + static_cast<int>(br.read_bits(kDistExtra[di]));
                    if (dist <= 0 || static_cast<size_t>(dist) > out.size()) return false;
                    for (int k = 0; k < length; ++k) {
                        out.push_back(out[out.size() - static_cast<size_t>(dist)]);
                    }
                }
            }
        } else {
            return false;
        }
    }
    return true;
}

uint8_t paeth_predictor(int a, int b, int c) {
    int p = a + b - c;
    int pa = std::abs(p - a);
    int pb = std::abs(p - b);
    int pc = std::abs(p - c);
    if (pa <= pb && pa <= pc) return static_cast<uint8_t>(a);
    if (pb <= pc) return static_cast<uint8_t>(b);
    return static_cast<uint8_t>(c);
}

std::string utf16_chars_to_utf8(const uint8_t* p, size_t char_count) {
    std::string out;
    out.reserve(char_count * 3);
    for (size_t i = 0; i < char_count; ++i) {
        uint32_t cp = read_le16(p + i * 2);
        if (cp >= 0xD800u && cp <= 0xDBFFu && i + 1 < char_count) {
            uint32_t lo = read_le16(p + (i + 1) * 2);
            if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                ++i;
            }
        }
        if (cp < 0x80u) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800u) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp < 0x10000u) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }
    return out;
}

struct PeResourceImage {
    std::vector<uint8_t> buf;
    uint32_t rsrc_rva = 0;
    uint32_t rsrc_size = 0;
    struct Sec {
        uint32_t va, vsize, raw_ptr, raw_size;
    };
    std::vector<Sec> secs;

    bool load(const std::string& path) {
        std::ifstream f(path, std::ios::binary | std::ios::ate);
        if (!f) return false;
        auto sz = f.tellg();
        if (sz < 256 || sz > 64 * 1024 * 1024) return false;
        buf.resize(static_cast<size_t>(sz));
        f.seekg(0, std::ios::beg);
        f.read(reinterpret_cast<char*>(buf.data()), sz);
        if (!f || read_le16(buf.data()) != 0x5A4Du) return false;

        uint32_t lfanew = read_le32(buf.data() + 0x3C);
        if (lfanew + 24 + 96 > buf.size()) return false;
        if (read_le32(buf.data() + lfanew) != 0x00004550u) return false;

        uint16_t num_secs = read_le16(buf.data() + lfanew + 6);
        uint16_t opt_size = read_le16(buf.data() + lfanew + 20);
        size_t opt_off = lfanew + 24;
        if (opt_off + opt_size > buf.size()) return false;

        uint16_t magic = read_le16(buf.data() + opt_off);
        size_t dd_off = 0;
        if (magic == 0x010Bu) {
            dd_off = opt_off + 96;
        } else if (magic == 0x020Bu) {
            dd_off = opt_off + 112;
        } else {
            return false;
        }

        if (dd_off + 3 * 8 > opt_off + opt_size) return false;
        rsrc_rva = read_le32(buf.data() + dd_off + 2 * 8);
        rsrc_size = read_le32(buf.data() + dd_off + 2 * 8 + 4);
        if (rsrc_rva == 0 || rsrc_size == 0) return false;

        size_t sec_off = opt_off + opt_size;
        for (uint16_t i = 0; i < num_secs; ++i) {
            size_t s = sec_off + static_cast<size_t>(i) * 40;
            if (s + 40 > buf.size()) break;
            secs.push_back({
                read_le32(buf.data() + s + 12),
                read_le32(buf.data() + s + 8),
                read_le32(buf.data() + s + 20),
                read_le32(buf.data() + s + 16),
                });
        }
        return !secs.empty();
    }

    size_t rva_to_off(uint32_t rva) const {
        for (const auto& s : secs) {
            uint32_t span = std::max(s.vsize, s.raw_size);
            if (rva >= s.va && rva < s.va + span) {
                size_t off = static_cast<size_t>(s.raw_ptr) + (rva - s.va);
                return (off < buf.size()) ? off : 0;
            }
        }
        return 0;
    }
};
}

bool decode_png_rgba(const uint8_t* data, size_t size, RgbaImage& out_img) {
    out_img = RgbaImage{};
    static const uint8_t kPngSig[8] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    if (!data || size < 33 || std::memcmp(data, kPngSig, 8) != 0) return false;

    uint32_t width = 0, height = 0;
    uint8_t bit_depth = 0, color_type = 0, interlace = 0;
    std::vector<uint8_t> idat;
    std::array<uint32_t, 256> palette{};
    palette.fill(0xFF000000u);

    size_t pos = 8;
    while (pos + 12 <= size) {
        uint32_t clen = read_be32(data + pos);
        uint32_t ctag = read_be32(data + pos + 4);
        pos += 8;
        if (pos + clen + 4 > size) return false;
        const uint8_t* cdata = data + pos;

        if (ctag == 0x49484452u && clen >= 13) {
            width = read_be32(cdata);
            height = read_be32(cdata + 4);
            bit_depth = cdata[8];
            color_type = cdata[9];
            interlace = cdata[12];
        } else if (ctag == 0x504C5445u) {
            size_t entries = std::min<size_t>(256, clen / 3);
            for (size_t i = 0; i < entries; ++i) {
                palette[i] = 0xFF000000u |
                    (static_cast<uint32_t>(cdata[i * 3]) << 16) |
                        (static_cast<uint32_t>(cdata[i * 3 + 1]) << 8) |
                            static_cast<uint32_t>(cdata[i * 3 + 2]);
            }
        } else if (ctag == 0x74524E53u && color_type == 3) {
            size_t entries = std::min<size_t>(256, clen);
            for (size_t i = 0; i < entries; ++i) {
                palette[i] = (palette[i] & 0x00FFFFFFu) | (static_cast<uint32_t>(cdata[i]) << 24);
            }
        } else if (ctag == 0x49444154u) {
            idat.insert(idat.end(), cdata, cdata + clen);
        } else if (ctag == 0x49454E44u) {
            break;
        }
        pos += clen + 4;
    }

    if (width == 0 || height == 0 || width > 4096 || height > 4096 ||
        bit_depth != 8 || interlace != 0 || idat.empty()) {
        return false;
    }

    int bpp = 0;
    if (color_type == 0 || color_type == 3) bpp = 1;
    else if (color_type == 4) bpp = 2;
    else if (color_type == 2) bpp = 3;
    else if (color_type == 6) bpp = 4;
    else return false;

    std::vector<uint8_t> raw;
    size_t stride = static_cast<size_t>(width) * bpp;
    raw.reserve((stride + 1) * height);
    if (!inflate_zlib(idat.data(), idat.size(), raw)) return false;
    if (raw.size() < (stride + 1) * height) return false;

    out_img.width = static_cast<int>(width);
    out_img.height = static_cast<int>(height);
    out_img.pixels.resize(static_cast<size_t>(width) * height);

    std::vector<uint8_t> prev_row(stride, 0);
    std::vector<uint8_t> cur_row(stride, 0);

    for (uint32_t y = 0; y < height; ++y) {
        const uint8_t* src = raw.data() + static_cast<size_t>(y) * (stride + 1);
        uint8_t filt = src[0];
        const uint8_t* srow = src + 1;

        for (size_t x = 0; x < stride; ++x) {
            int a = (x >= static_cast<size_t>(bpp)) ? cur_row[x - bpp] : 0;
            int b = prev_row[x];
            int c = (x >= static_cast<size_t>(bpp)) ? prev_row[x - bpp] : 0;
            uint8_t recon = 0;
            switch (filt) {
                case 0: recon = srow[x]; break;
                case 1: recon = static_cast<uint8_t>(srow[x] + a); break;
                case 2: recon = static_cast<uint8_t>(srow[x] + b); break;
                case 3: recon = static_cast<uint8_t>(srow[x] + ((a + b) >> 1)); break;
                case 4: recon = static_cast<uint8_t>(srow[x] + paeth_predictor(a, b, c)); break;
                default: return false;
            }
            cur_row[x] = recon;
        }

        uint32_t* dst = out_img.pixels.data() + static_cast<size_t>(y) * width;
        for (uint32_t px = 0; px < width; ++px) {
            if (color_type == 6) {
                uint8_t r = cur_row[px * 4 + 0];
                uint8_t g = cur_row[px * 4 + 1];
                uint8_t b = cur_row[px * 4 + 2];
                uint8_t a = cur_row[px * 4 + 3];
                dst[px] = (static_cast<uint32_t>(a) << 24) |
                    (static_cast<uint32_t>(r) << 16) |
                        (static_cast<uint32_t>(g) << 8) | b;
            } else if (color_type == 2) {
                uint8_t r = cur_row[px * 3 + 0];
                uint8_t g = cur_row[px * 3 + 1];
                uint8_t b = cur_row[px * 3 + 2];
                dst[px] = 0xFF000000u |
                    (static_cast<uint32_t>(r) << 16) |
                        (static_cast<uint32_t>(g) << 8) | b;
            } else if (color_type == 4) {
                uint8_t g = cur_row[px * 2 + 0];
                uint8_t a = cur_row[px * 2 + 1];
                dst[px] = (static_cast<uint32_t>(a) << 24) |
                    (static_cast<uint32_t>(g) << 16) |
                        (static_cast<uint32_t>(g) << 8) | g;
            } else if (color_type == 0) {
                uint8_t g = cur_row[px];
                dst[px] = 0xFF000000u |
                    (static_cast<uint32_t>(g) << 16) |
                        (static_cast<uint32_t>(g) << 8) | g;
            } else if (color_type == 3) {
                dst[px] = palette[cur_row[px]];
            }
        }
        prev_row.swap(cur_row);
    }
    return true;
}

bool extract_pe_resource(const std::string& pe_path,
    const std::string& type_name,
    uint32_t type_id,
    uint32_t res_id,
    std::vector<uint8_t>& out_data) {
    out_data.clear();
    PeResourceImage pe;
    if (!pe.load(pe_path)) return false;

    size_t rsrc_base = pe.rva_to_off(pe.rsrc_rva);
    if (!rsrc_base || rsrc_base + 16 > pe.buf.size()) return false;

    auto read_dir_entry_name = [&](uint32_t name_off) -> std::string {
        size_t p = rsrc_base + (name_off & 0x7FFFFFFFu);
        if (p + 2 > pe.buf.size()) return {};
        uint16_t len = read_le16(pe.buf.data() + p);
        if (p + 2 + static_cast<size_t>(len) * 2 > pe.buf.size()) return {};
        return utf16_chars_to_utf8(pe.buf.data() + p + 2, len);
    };

    auto eq_ci = [](const std::string& a, const std::string& b) {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); ++i) {
            char ca = (a[i] >= 'a' && a[i] <= 'z') ? static_cast<char>(a[i] - 32) : a[i];
            char cb = (b[i] >= 'a' && b[i] <= 'z') ? static_cast<char>(b[i] - 32) : b[i];
            if (ca != cb) return false;
        }
        return true;
    };

    uint16_t n_named1 = read_le16(pe.buf.data() + rsrc_base + 12);
    uint16_t n_id1 = read_le16(pe.buf.data() + rsrc_base + 14);
    uint32_t l2_sub = 0;
    for (uint32_t i = 0; i < static_cast<uint32_t>(n_named1 + n_id1); ++i) {
        size_t e = rsrc_base + 16 + i * 8;
        if (e + 8 > pe.buf.size()) break;
        uint32_t id_or_name = read_le32(pe.buf.data() + e);
        uint32_t sub_off = read_le32(pe.buf.data() + e + 4);
        if (!(sub_off & 0x80000000u)) continue;
        if (!type_name.empty() && (id_or_name & 0x80000000u)) {
            if (eq_ci(read_dir_entry_name(id_or_name), type_name)) {
                l2_sub = sub_off & 0x7FFFFFFFu;
                break;
            }
        } else if (type_name.empty() && !(id_or_name & 0x80000000u) && id_or_name == type_id) {
            l2_sub = sub_off & 0x7FFFFFFFu;
            break;
        }
    }
    if (!l2_sub || rsrc_base + l2_sub + 16 > pe.buf.size()) return false;

    size_t dir2 = rsrc_base + l2_sub;
    uint16_t n_named2 = read_le16(pe.buf.data() + dir2 + 12);
    uint16_t n_id2 = read_le16(pe.buf.data() + dir2 + 14);
    uint32_t l3_sub = 0;
    for (uint32_t i = 0; i < static_cast<uint32_t>(n_named2 + n_id2); ++i) {
        size_t e = dir2 + 16 + i * 8;
        if (e + 8 > pe.buf.size()) break;
        uint32_t id_or_name = read_le32(pe.buf.data() + e);
        uint32_t sub_off = read_le32(pe.buf.data() + e + 4);
        if (!(id_or_name & 0x80000000u) && id_or_name == res_id && (sub_off & 0x80000000u)) {
            l3_sub = sub_off & 0x7FFFFFFFu;
            break;
        }
    }
    if (!l3_sub || rsrc_base + l3_sub + 24 > pe.buf.size()) return false;

    size_t dir3 = rsrc_base + l3_sub;
    uint16_t total3 = read_le16(pe.buf.data() + dir3 + 12) + read_le16(pe.buf.data() + dir3 + 14);
    if (total3 == 0) return false;
    uint32_t data_ent_off = read_le32(pe.buf.data() + dir3 + 16 + 4);
    if (data_ent_off & 0x80000000u) return false;

    size_t dent = rsrc_base + data_ent_off;
    if (dent + 16 > pe.buf.size()) return false;
    uint32_t data_rva = read_le32(pe.buf.data() + dent);
    uint32_t data_size = read_le32(pe.buf.data() + dent + 4);
    size_t file_off = pe.rva_to_off(data_rva);
    if (!file_off || file_off + data_size > pe.buf.size()) return false;

    out_data.assign(pe.buf.data() + file_off, pe.buf.data() + file_off + data_size);
    return !out_data.empty();
}

bool extract_pe_string_table(const std::string& pe_path,
    std::unordered_map<uint32_t, std::string>& out_strings) {
    out_strings.clear();
    PeResourceImage pe;
    if (!pe.load(pe_path)) return false;

    size_t rsrc_base = pe.rva_to_off(pe.rsrc_rva);
    if (!rsrc_base || rsrc_base + 16 > pe.buf.size()) return false;

    uint16_t n1 = read_le16(pe.buf.data() + rsrc_base + 12) + read_le16(pe.buf.data() + rsrc_base + 14);
    uint32_t l2_sub = 0;
    for (uint16_t i = 0; i < n1; ++i) {
        size_t e = rsrc_base + 16 + static_cast<size_t>(i) * 8;
        if (e + 8 > pe.buf.size()) break;
        uint32_t id = read_le32(pe.buf.data() + e);
        uint32_t sub = read_le32(pe.buf.data() + e + 4);
        if (id == 6u && (sub & 0x80000000u)) {
            l2_sub = sub & 0x7FFFFFFFu;
            break;
        }
    }
    if (!l2_sub || rsrc_base + l2_sub + 16 > pe.buf.size()) return false;

    size_t dir2 = rsrc_base + l2_sub;
    uint16_t n2 = read_le16(pe.buf.data() + dir2 + 12) + read_le16(pe.buf.data() + dir2 + 14);
    for (uint16_t i = 0; i < n2; ++i) {
        size_t e = dir2 + 16 + static_cast<size_t>(i) * 8;
        if (e + 8 > pe.buf.size()) break;
        uint32_t bundle_id = read_le32(pe.buf.data() + e);
        uint32_t sub = read_le32(pe.buf.data() + e + 4);
        if ((bundle_id & 0x80000000u) || bundle_id == 0 || !(sub & 0x80000000u)) continue;

        size_t dir3 = rsrc_base + (sub & 0x7FFFFFFFu);
        if (dir3 + 24 > pe.buf.size()) continue;
        uint16_t n3 = read_le16(pe.buf.data() + dir3 + 12) + read_le16(pe.buf.data() + dir3 + 14);
        if (n3 == 0) continue;
        uint32_t dent_off = read_le32(pe.buf.data() + dir3 + 20);
        if (dent_off & 0x80000000u) continue;
        size_t dent = rsrc_base + dent_off;
        if (dent + 16 > pe.buf.size()) continue;

        uint32_t data_rva = read_le32(pe.buf.data() + dent);
        uint32_t data_size = read_le32(pe.buf.data() + dent + 4);
        size_t p = pe.rva_to_off(data_rva);
        size_t end = p + data_size;
        if (!p || end > pe.buf.size()) continue;

        for (uint32_t idx = 0; idx < 16 && p + 2 <= end; ++idx) {
            uint16_t slen = read_le16(pe.buf.data() + p);
            p += 2;
            if (p + static_cast<size_t>(slen) * 2 > end) break;
            if (slen > 0) {
                uint32_t sid = (bundle_id - 1) * 16 + idx;
                out_strings[sid] = utf16_chars_to_utf8(pe.buf.data() + p, slen);
            }
            p += static_cast<size_t>(slen) * 2;
        }
    }
    return !out_strings.empty();
}
}
