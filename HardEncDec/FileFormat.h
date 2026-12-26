#pragma once

#include "EncDecUtils.h"
#include <algorithm>
#include <array>
#include <fstream>
#include <openssl/rand.h>
#include <stdexcept>
#include <vector>

namespace format {
constexpr std::array<unsigned char, 7> magic{'H','A','R','D','E','N','C'};
constexpr size_t v4Prefix = magic.size() + 1 + 4 + 2; // version, iterations, name length
constexpr size_t v4Size = v4Prefix + SALT_SIZE + AES_IVLEN;
constexpr size_t v5Size = v4Size + 8; // includes payload size
constexpr size_t metadataSize = 13; // Unix seconds, nanoseconds, owner read/write flags
constexpr size_t v3Size = 1 + SALT_SIZE + AES_IVLEN;
constexpr size_t maxName = 4096;

struct Header {
    std::vector<unsigned char> bytes;
    size_t nameLength = 0;
    bool legacy() const { return bytes.size() == v3Size; }
    bool metadata() const { return bytes.size() == v5Size; }
    int version() const { return legacy() ? 3 : bytes[magic.size()]; }
    std::streamsize overhead() const {
        return static_cast<std::streamsize>(bytes.size() + nameLength + TAG_SIZE + (metadata() ? metadataSize : 0));
    }
    const unsigned char* salt() const { return bytes.data() + bytes.size() - AES_IVLEN - SALT_SIZE; }
    const unsigned char* iv() const { return bytes.data() + bytes.size() - AES_IVLEN; }
};

inline void readExact(std::istream& input, unsigned char* out, std::streamsize count) {
    if (!input.read(reinterpret_cast<char*>(out), count)) {
        throw std::runtime_error("Incomplete input or read error");
    }
}

// This only suggests an operation. A matching header cannot authenticate a file.
inline bool looksEncrypted(std::ifstream& input, std::streamsize size) {
    std::array<unsigned char, magic.size()> prefix{};
    if (size < static_cast<std::streamsize>(prefix.size())) return false;
    readExact(input, prefix.data(), prefix.size());
    if (!input.seekg(0)) throw std::runtime_error("Cannot rewind input");
    return prefix == magic || (prefix[0] == 3 && size >= static_cast<std::streamsize>(v3Size + TAG_SIZE));
}

inline void putInteger(unsigned char* out, uint64_t value, size_t bytes) {
    while (bytes) {
        out[--bytes] = static_cast<unsigned char>(value);
        value >>= 8;
    }
}

inline uint64_t getInteger(const unsigned char* in, size_t bytes) {
    uint64_t value = 0;
    for (size_t i = 0; i < bytes; ++i) value = (value << 8) | in[i];
    return value;
}

inline Header create(size_t nameLength, bool metadata, uint64_t size) {
    if (!nameLength || nameLength > maxName) throw std::runtime_error("Invalid original filename length");
    Header h{std::vector<unsigned char>(metadata ? v5Size : v4Size), nameLength};
    std::copy(magic.begin(), magic.end(), h.bytes.begin());
    size_t i = magic.size();
    h.bytes[i++] = metadata ? 5 : FILE_VERSION;
    for (int shift = 24; shift >= 0; shift -= 8) {
        h.bytes[i++] = static_cast<unsigned char>(PBKDF2_ITERATIONS >> shift);
    }
    h.bytes[i++] = static_cast<unsigned char>(nameLength >> 8);
    h.bytes[i++] = static_cast<unsigned char>(nameLength);
    if (metadata) {
        putInteger(h.bytes.data() + i, size, 8);
        i += 8;
    }
    if (RAND_bytes(h.bytes.data() + i, SALT_SIZE + AES_IVLEN) != 1) {
        throw std::runtime_error("Random number generation failed");
    }
    return h;
}

inline Header read(std::ifstream& input, std::streamsize size) {
    if (size < static_cast<std::streamsize>(v3Size + TAG_SIZE)) {
        throw std::runtime_error("File too short to be encrypted by HardEncDec");
    }
    const bool legacy = input.peek() == 3;
    Header h{std::vector<unsigned char>(legacy ? v3Size : v4Size)};
    readExact(input, h.bytes.data(), h.bytes.size());
    if (legacy) return h;

    if (!std::equal(magic.begin(), magic.end(), h.bytes.begin())) {
        throw std::runtime_error("Unrecognized file format. Expected HardEncDec v3, v4 or v5");
    }
    size_t i = magic.size();
    if (h.version() == 5) {
        h.bytes.resize(v5Size);
        readExact(input, h.bytes.data() + v4Size, v5Size - v4Size);
    } else if (h.version() != FILE_VERSION) {
        throw std::runtime_error("Unsupported HardEncDec version");
    }
    ++i;
    uint32_t iterations = 0;
    for (int j = 0; j < 4; ++j) iterations = (iterations << 8) | h.bytes[i++];
    // Reject unknown costs before starting any work based on an unverified header.
    if (iterations != PBKDF2_ITERATIONS) throw std::runtime_error("Unsupported key derivation parameters");
    h.nameLength = (h.bytes[i] << 8) | h.bytes[i + 1];
    if (!h.nameLength || h.nameLength > maxName ||
        size < h.overhead()) {
        throw std::runtime_error("Invalid filename length or truncated file");
    }
    if (h.metadata() && getInteger(h.bytes.data() + v4Prefix, 8) != static_cast<uint64_t>(size - h.overhead())) {
        throw std::runtime_error("V5 payload length mismatch. File truncated or extended");
    }
    return h;
}
} // namespace format
