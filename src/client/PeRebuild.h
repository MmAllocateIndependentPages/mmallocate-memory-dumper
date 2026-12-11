#pragma once

#include <Windows.h>

#include <cmath>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace pe {

constexpr uint32_t kFileAlignment = 0x200;
constexpr uint32_t kSectionHeaderSize = 40;

constexpr double kEntropyLimit = 7.30;
constexpr uint32_t kEntropySample = 0x40000;

struct Section {
    char name[9] = {};
    uint32_t virtualSize = 0;
    uint32_t va = 0;
    uint32_t rawSize = 0;
    uint32_t rawPointer = 0;
    uint32_t characteristics = 0;
    uint32_t headerOffset = 0;
};

struct Layout {
    uint32_t sizeOfHeaders = 0;
    uint32_t sizeOfImage = 0;
    uint32_t sectionTable = 0;
    std::vector<Section> sections;
};

inline std::string Lower(const char* text) {
    std::string out;
    for (const char* cursor = text; cursor && *cursor; ++cursor) {
        out.push_back(static_cast<char>(tolower(static_cast<unsigned char>(*cursor))));
    }
    return out;
}

inline uint32_t ReadU32(const uint8_t* data, uint64_t offset) {
    uint32_t value = 0;
    std::memcpy(&value, data + offset, sizeof(value));
    return value;
}

inline uint16_t ReadU16(const uint8_t* data, uint64_t offset) {
    uint16_t value = 0;
    std::memcpy(&value, data + offset, sizeof(value));
    return value;
}

inline bool Parse(const std::vector<uint8_t>& headers, Layout& out) {
    if (headers.size() < 0x40) return false;
    if (headers[0] != 'M' || headers[1] != 'Z') return false;

    const uint32_t peOffset = ReadU32(headers.data(), 0x3C);
    if (static_cast<uint64_t>(peOffset) + 0x18 > headers.size()) return false;
    if (std::memcmp(headers.data() + peOffset, "PE\0\0", 4) != 0) return false;

    const uint32_t coff = peOffset + 4;
    const uint16_t sectionCount = ReadU16(headers.data(), coff + 2);
    const uint16_t optionalSize = ReadU16(headers.data(), coff + 16);
    const uint32_t optional = coff + 20;

    if (static_cast<uint64_t>(optional) + optionalSize > headers.size()) return false;
    if (ReadU16(headers.data(), optional) != 0x20B) return false;

    out.sizeOfImage = ReadU32(headers.data(), optional + 56);
    out.sizeOfHeaders = ReadU32(headers.data(), optional + 60);
    out.sectionTable = optional + optionalSize;

    if (out.sizeOfImage == 0) return false;

    for (uint16_t index = 0; index < sectionCount; ++index) {
        const uint32_t base = out.sectionTable + index * kSectionHeaderSize;
        if (static_cast<uint64_t>(base) + kSectionHeaderSize > headers.size()) break;

        Section section{};
        std::memcpy(section.name, headers.data() + base, 8);
        section.name[8] = '\0';
        section.virtualSize = ReadU32(headers.data(), base + 8);
        section.va = ReadU32(headers.data(), base + 12);
        section.rawSize = ReadU32(headers.data(), base + 16);
        section.rawPointer = ReadU32(headers.data(), base + 20);
        section.characteristics = ReadU32(headers.data(), base + 36);
        section.headerOffset = base;
        out.sections.push_back(section);
    }

    return !out.sections.empty();
}

inline constexpr uint8_t kProloguePatterns[][3] = {
    { 0x48, 0x83, 0xEC },
    { 0x48, 0x81, 0xEC },
    { 0x48, 0x89, 0x5C },
    { 0x48, 0x89, 0x4C },
    { 0x48, 0x8B, 0xC4 },
    { 0x4C, 0x8B, 0xDC },
    { 0x40, 0x55 },
    { 0x48, 0x83, 0x64 },
};

inline size_t PrologueHits(const uint8_t* data, size_t size) {
    size_t count = 0;

    for (size_t index = 0; index + 3 <= size; ++index) {
        for (const auto& pattern : kProloguePatterns) {
            if (data[index] == pattern[0] && data[index + 1] == pattern[1] &&
                data[index + 2] == pattern[2]) {
                ++count;
                break;
            }
        }
    }

    return count;
}

inline size_t Prologues(const std::vector<uint8_t>& body, size_t limit = 0x200000) {
    const size_t size = (body.size() < limit) ? body.size() : limit;
    return PrologueHits(body.data(), size);
}

constexpr uint32_t kPageBytes = 0x1000;

constexpr double kPageEntropyLimit = 7.55;

inline bool PageIsCipher(const uint8_t* page, uint32_t size) {
    size_t counts[256] = {};
    for (uint32_t index = 0; index < size; ++index) ++counts[page[index]];

    double entropy = 0.0;
    for (size_t value = 0; value < 256; ++value) {
        if (!counts[value]) continue;
        const double probability = static_cast<double>(counts[value]) / static_cast<double>(size);
        entropy -= probability * std::log2(probability);
    }

    if (entropy < kPageEntropyLimit) return false;
    if (PrologueHits(page, size) != 0) return false;

    return true;
}

inline uint64_t ZeroCipherPages(std::vector<uint8_t>& body, uint64_t& pages) {
    pages = 0;
    uint64_t bytes = 0;

    for (uint64_t offset = 0; offset + kPageBytes <= body.size(); offset += kPageBytes) {
        if (!PageIsCipher(body.data() + offset, kPageBytes)) continue;
        std::memset(body.data() + offset, 0, kPageBytes);
        ++pages;
        bytes += kPageBytes;
    }

    return bytes;
}

inline double Entropy(const std::vector<uint8_t>& body) {
    if (body.empty()) return 0.0;

    const size_t size = (body.size() < kEntropySample) ? body.size() : kEntropySample;
    size_t counts[256] = {};

    for (size_t index = 0; index < size; ++index) ++counts[body[index]];

    double entropy = 0.0;
    for (size_t value = 0; value < 256; ++value) {
        if (!counts[value]) continue;
        const double probability = static_cast<double>(counts[value]) / static_cast<double>(size);
        entropy -= probability * std::log2(probability);
    }

    return entropy;
}

inline bool Keep(const Section& section, const std::vector<uint8_t>& body, std::string& why) {
    if (body.empty()) {
        why = "not present";
        return false;
    }

    const std::string name = Lower(section.name);
    const bool executable = (section.characteristics & 0x20000000) != 0;

    if (name == ".rsrc" || name == ".reloc" || name.rfind(".debug", 0) == 0 || name == ".pdb") {
        why = "dropped (" + name + " - needed to load the file, not to read it)";
        return false;
    }

    if (!executable) {
        char note[160];
        std::snprintf(note, sizeof(note), "kept (data, %.1f MB, entropy %.3f)",
            body.size() / 1048576.0, Entropy(body));
        why = note;
        return true;
    }

    if (body.size() < 0x10000) {
        why = "kept (small)";
        return true;
    }

    const double entropy = Entropy(body);
    if (entropy > kEntropyLimit) {

        const size_t sampled = (body.size() < 0x200000) ? body.size() : 0x200000;
        const double perMegabyte = Prologues(body) * 1048576.0 / (sampled ? sampled : 1);

        if (perMegabyte >= 100.0) {
            char note[160];
            std::snprintf(note, sizeof(note),
                "kept (entropy %.3f but %.0f prologue(s)/MB - dense real code, not ciphertext)",
                entropy, perMegabyte);
            why = note;
            return true;
        }

        char note[160];
        std::snprintf(note, sizeof(note),
            "dropped (entropy %.3f and %.0f prologue(s)/MB - still encrypted, the engine has not unpacked it)",
            entropy, perMegabyte);
        why = note;
        return false;
    }

    char note[128];
    std::snprintf(note, sizeof(note), "kept (%s, entropy %.3f)",
        executable ? "code" : "data", entropy);
    why = note;
    return true;
}

inline bool Rebuild(std::vector<uint8_t> headers, const Layout& layout,
    std::vector<std::vector<uint8_t>> bodies, const std::vector<bool>& keep,
    std::vector<uint8_t>& out) {
    if (bodies.size() != layout.sections.size() || keep.size() != layout.sections.size()) return false;

    std::vector<std::pair<uint64_t, uint64_t>> dropped;
    for (size_t index = 0; index < layout.sections.size(); ++index) {
        if (keep[index]) continue;
        const Section& section = layout.sections[index];
        const uint64_t low = section.va;
        const uint64_t high = section.va + (section.virtualSize ? section.virtualSize : 0x1000);
        dropped.emplace_back(low, high);
    }

    for (size_t index = 0; index < layout.sections.size(); ++index) {
        if (!keep[index] || Lower(layout.sections[index].name) != ".pdata") continue;
        if (dropped.empty()) break;

        std::vector<uint8_t>& body = bodies[index];
        for (size_t offset = 0; offset + 12 <= body.size(); offset += 12) {
            const uint32_t begin = ReadU32(body.data(), offset);
            bool inside = false;
            for (const auto& range : dropped) {
                if (begin >= range.first && begin < range.second) {
                    inside = true;
                    break;
                }
            }
            if (inside) {
                std::memset(body.data() + offset, 0, 12);
            }
        }
        break;
    }

    uint64_t headerBytes = layout.sizeOfHeaders ? layout.sizeOfHeaders : 0x400;
    if (headerBytes > headers.size()) headerBytes = headers.size();

    out.assign(headers.begin(), headers.begin() + static_cast<size_t>(headerBytes));
    out.resize(static_cast<size_t>(headerBytes) + 1, 0);
    out.resize(static_cast<size_t>(headerBytes), 0);

    for (size_t index = 0; index < layout.sections.size(); ++index) {
        const Section& section = layout.sections[index];
        uint32_t rawPointer = 0;
        uint32_t rawSize = 0;

        if (keep[index] && !bodies[index].empty()) {
            while (out.size() % kFileAlignment) out.push_back(0);
            rawPointer = static_cast<uint32_t>(out.size());
            rawSize = static_cast<uint32_t>(bodies[index].size());
            out.insert(out.end(), bodies[index].begin(), bodies[index].end());
        }

        std::memcpy(&out[section.headerOffset + 16], &rawSize, sizeof(rawSize));
        std::memcpy(&out[section.headerOffset + 20], &rawPointer, sizeof(rawPointer));
    }

    return true;
}

}
