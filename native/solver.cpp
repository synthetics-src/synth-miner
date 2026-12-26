// Fixed-header verification and bounded reference search for the private SYNTH v1 profile.
#include "randomx.h"
#include <openssl/sha.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

using Digest = std::array<uint8_t, 32>;
using Prefix = std::array<uint8_t, 140>;
using Header = std::array<uint8_t, 173>;
using Clock = std::chrono::system_clock;
constexpr std::string_view profile = "synth-rx-v1-dev-01";

void require(bool ok, const char* reason) {
    if (!ok) throw std::runtime_error(reason);
}

uint8_t nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    throw std::runtime_error("invalid hex character");
}

template <size_t N>
std::array<uint8_t, N> decode(std::string_view in) {
    require(in.size() == N * 2, "incorrect hex field length");
    std::array<uint8_t, N> out{};
    for (size_t i = 0; i < N; ++i) out[i] = (nibble(in[2*i]) << 4) | nibble(in[2*i+1]);
    return out;
}

template <size_t N>
std::string hex(const std::array<uint8_t, N>& in, bool reverse = false) {
    constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(2*N);
    for (size_t i = 0; i < N; ++i) {
        uint8_t b = in[reverse ? N-1-i : i];
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 15]);
    }
    return out;
}

uint64_t positive_decimal(std::string_view s) {
    uint64_t n = 0;
    auto parsed = std::from_chars(s.data(), s.data() + s.size(), n);
    require(parsed.ec == std::errc{} && parsed.ptr == s.data() + s.size() && n > 0, "expected positive decimal uint64");
    return n;
}

Digest expanded(const std::array<uint8_t, 4>& bits) {
    // Numeric nBits in big-endian display order. Place the mantissa into LE256.
    require(!(bits[1] & 0x80), "negative compact target");
    Digest result{};
    for (int i = 0; i < 3; ++i) {
        int pos = static_cast<int>(bits[0]) - 3 + i;
        uint8_t byte = bits[3-i];
        if (pos >= 32) require(byte == 0, "compact target exceeds 256 bits");
        if (pos >= 0 && pos < 32) result[pos] = byte;
    }
    require(result != Digest{}, "zero compact target");
    return result;
}

bool meets(const Digest& value, const Digest& target) {
    return !std::lexicographical_compare(target.rbegin(), target.rend(), value.rbegin(), value.rend());
}

// Add to all 32 nonce bytes in wire/little-endian order, without wrapping.
bool add_nonce(Prefix& h, uint64_t delta) {
    for (size_t i = 108; delta && i < h.size(); ++i) {
        unsigned sum = h[i] + (delta & 255);
        h[i] = static_cast<uint8_t>(sum);
        delta = (delta >> 8) + (sum >> 8);
    }
    return delta == 0;
}

struct Engine {
    using Cache = std::unique_ptr<randomx_cache, decltype(&randomx_release_cache)>;
    using Vm = std::unique_ptr<randomx_vm, decltype(&randomx_destroy_vm)>;
    Cache cache{nullptr, randomx_release_cache};
    Vm vm{nullptr, randomx_destroy_vm};

    Engine(randomx_flags flags, const void* key, size_t size) {
        cache.reset(randomx_alloc_cache(flags));
        require(static_cast<bool>(cache), "RandomX cache allocation failed");
        randomx_init_cache(cache.get(), key, size);
        vm.reset(randomx_create_vm(flags, cache.get(), nullptr));
        require(static_cast<bool>(vm), "RandomX VM creation failed");
    }

    Digest hash(const void* data, size_t length) {
        Digest r{};
        randomx_calculate_hash(vm.get(), data, length, r.data());
        return r;
    }
};

Digest sha256d(const Header& header) {
    Digest first{}, second{};
    require(SHA256(header.data(), header.size(), first.data()) != nullptr, "SHA256 failed");
    require(SHA256(first.data(), first.size(), second.data()) != nullptr, "SHA256 failed");
    return second;
}

void self_test(randomx_flags flags) {
    const std::string key = "test key 000";
    Engine engine(flags, key.data(), key.size());
    const std::array<std::pair<std::string_view, std::string_view>, 2> cases{{
        {"This is a test", "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f"},
        {"Lorem ipsum dolor sit amet", "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969"}
    }};
    for (const auto& [input, expected] : cases)
        require(engine.hash(input.data(), input.size()) == decode<32>(expected), "RandomX startup known-answer mismatch");
    const auto raw = decode<32>(cases[0].second);
    Digest commitment{};
    randomx_calculate_commitment(cases[0].first.data(), cases[0].first.size(), raw.data(), commitment.data());
    require(hex(commitment) == "d53ccf348b75291b7be76f0a7ac8208bbced734b912f6fca60539ab6f86be919", "commitment startup mismatch");
    Digest t = expanded(decode<4>("03000100"));
    Digest lower{}, higher{};
    lower[0] = 255;
    higher[1] = higher[0] = 1;
    require(meets(lower, t) && meets(t, t) && !meets(higher, t), "LE target boundary mismatch");
    Prefix h{};
    std::fill(h.begin()+108, h.end()-1, 255);
    require(add_nonce(h, 1) && h.back() == 1 && std::all_of(h.begin(), h.end()-1, [](uint8_t x){return x == 0;}), "nonce carry mismatch");
    std::fill(h.begin()+108, h.end(), 255);
    require(!add_nonce(h, 1), "nonce wrap");
}

