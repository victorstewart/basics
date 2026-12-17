// Copyright 2026 Victor Stewart
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>

// Prodigy SDK aegis.hash.demo.bin hashes the bytes 0x10 through 0x1f.
namespace AegisFixture {
inline constexpr __uint128_t secret = (__uint128_t(0x1f1e1d1c1b1a1918ULL) << 64) | 0x1716151413121110ULL;
inline constexpr uint64_t hash = 0x644307111ccdb9a9ULL;
}
