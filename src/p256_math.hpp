// SPDX-License-Identifier: MIT
#pragma once

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
// Constant-time NIST P-256 (secp256r1) scalar/point validation and fixed-base
// public-key derivation (Q = d * G) in pure C++20. Used by the Windows BCrypt
// provider to populate and validate complete BCRYPT_ECCPRIVATE_BLOB /
// BCRYPT_ECCPUBLIC_BLOB structures without depending on non-portable CNG
// zero-coordinate extensions or 128-bit compiler intrinsics (safe on Win32,
// x64, and ARM64).
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace robotweax::srt::p256_math {

using FieldElement = std::array<std::uint32_t, 8>;

// NIST P-256 prime p = 2^256 - 2^224 + 2^192 + 2^96 - 1 (little-endian limbs).
inline constexpr FieldElement prime {0xffffffffU, 0xffffffffU, 0xffffffffU,
    0x00000000U, 0x00000000U, 0x00000000U, 0x00000001U, 0xffffffffU};

// NIST P-256 group order n (little-endian limbs).
inline constexpr FieldElement group_order {0xfc632551U, 0xf3b9cac2U,
    0xa7179e84U, 0xbce6faadU, 0xffffffffU, 0xffffffffU, 0x00000000U,
    0xffffffffU};

// Montgomery constants for R = 2^256 mod p (note: -p^-1 mod 2^32 == 1).
inline constexpr FieldElement mont_one {0x00000001U, 0x00000000U, 0x00000000U,
    0xffffffffU, 0xffffffffU, 0xffffffffU, 0xfffffffeU, 0x00000000U};
inline constexpr FieldElement mont_r2 {0x00000003U, 0x00000000U, 0xffffffffU,
    0xfffffffbU, 0xfffffffeU, 0xffffffffU, 0xfffffffdU, 0x00000004U};
inline constexpr FieldElement mont_b {0x29c4bddfU, 0xd89cdf62U, 0x78843090U,
    0xacf005cdU, 0xf7212ed6U, 0xe5a220abU, 0x04874834U, 0xdc30061dU};
inline constexpr FieldElement mont_gx {0x18a9143cU, 0x79e730d4U, 0x5fedb601U,
    0x75ba95fcU, 0x77622510U, 0x79fb732bU, 0xa53755c6U, 0x18905f76U};
inline constexpr FieldElement mont_gy {0xce95560aU, 0xddf25357U, 0xba19e45cU,
    0x8b4ab8e4U, 0xdd21f325U, 0xd2e88688U, 0x25885d85U, 0x8571ff18U};
inline constexpr FieldElement prime_minus_two {0xfffffffdU, 0xffffffffU,
    0xffffffffU, 0x00000000U, 0x00000000U, 0x00000000U, 0x00000001U,
    0xffffffffU};

[[nodiscard]] inline FieldElement from_big_endian(
    std::span<const std::byte, 32> bytes) noexcept
{
    FieldElement out {};
    for (std::size_t i = 0; i < 8U; ++i) {
        const std::size_t base = (7U - i) * 4U;
        out[i] = (std::to_integer<std::uint32_t>(bytes[base]) << 24U)
            | (std::to_integer<std::uint32_t>(bytes[base + 1U]) << 16U)
            | (std::to_integer<std::uint32_t>(bytes[base + 2U]) << 8U)
            | std::to_integer<std::uint32_t>(bytes[base + 3U]);
    }
    return out;
}

inline void to_big_endian(
    const FieldElement& value, std::span<std::byte, 32> bytes) noexcept
{
    for (std::size_t i = 0; i < 8U; ++i) {
        const std::size_t base = (7U - i) * 4U;
        const std::uint32_t limb = value[i];
        bytes[base] = static_cast<std::byte>((limb >> 24U) & 0xffU);
        bytes[base + 1U] = static_cast<std::byte>((limb >> 16U) & 0xffU);
        bytes[base + 2U] = static_cast<std::byte>((limb >> 8U) & 0xffU);
        bytes[base + 3U] = static_cast<std::byte>(limb & 0xffU);
    }
}

[[nodiscard]] inline bool is_zero(const FieldElement& value) noexcept
{
    std::uint32_t bits = 0;
    for (const std::uint32_t limb : value)
        bits |= limb;
    return bits == 0U;
}

// Constant-time unsigned comparison: returns true iff a < b.
[[nodiscard]] inline bool less_than(
    const FieldElement& a, const FieldElement& b) noexcept
{
    std::uint64_t borrow = 0;
    for (std::size_t i = 0; i < 8U; ++i) {
        const std::uint64_t diff =
            static_cast<std::uint64_t>(a[i]) - b[i] - borrow;
        borrow = (diff >> 63U) & 1U;
    }
    return borrow != 0U;
}

inline void erase_element(FieldElement& value) noexcept
{
    volatile std::uint32_t* words = value.data();
    for (std::size_t i = 0; i < value.size(); ++i)
        words[i] = 0U;
}

// Returns true iff 1 <= scalar < n (constant time).
[[nodiscard]] inline bool is_valid_scalar(
    std::span<const std::byte, 32> scalar) noexcept
{
    FieldElement value = from_big_endian(scalar);
    const bool valid = !is_zero(value) && less_than(value, group_order);
    erase_element(value);
    return valid;
}

[[nodiscard]] inline FieldElement fe_cselect(
    std::uint32_t mask, const FieldElement& a, const FieldElement& b) noexcept
{
    FieldElement out {};
    const std::uint32_t inv = ~mask;
    for (std::size_t i = 0; i < 8U; ++i)
        out[i] = (a[i] & mask) | (b[i] & inv);
    return out;
}

[[nodiscard]] inline FieldElement fe_add(
    const FieldElement& a, const FieldElement& b) noexcept
{
    FieldElement sum {};
    std::uint64_t carry = 0;
    for (std::size_t i = 0; i < 8U; ++i) {
        const std::uint64_t acc =
            static_cast<std::uint64_t>(a[i]) + b[i] + carry;
        sum[i] = static_cast<std::uint32_t>(acc);
        carry = acc >> 32U;
    }
    FieldElement reduced {};
    std::uint64_t borrow = 0;
    for (std::size_t i = 0; i < 8U; ++i) {
        const std::uint64_t diff =
            static_cast<std::uint64_t>(sum[i]) - prime[i] - borrow;
        reduced[i] = static_cast<std::uint32_t>(diff);
        borrow = (diff >> 63U) & 1U;
    }
    const std::uint64_t rem = carry - borrow;
    const std::uint32_t use_reduced =
        static_cast<std::uint32_t>((rem >> 63U) - 1U);
    return fe_cselect(use_reduced, reduced, sum);
}

[[nodiscard]] inline FieldElement fe_sub(
    const FieldElement& a, const FieldElement& b) noexcept
{
    FieldElement diff {};
    std::uint64_t borrow = 0;
    for (std::size_t i = 0; i < 8U; ++i) {
        const std::uint64_t d =
            static_cast<std::uint64_t>(a[i]) - b[i] - borrow;
        diff[i] = static_cast<std::uint32_t>(d);
        borrow = (d >> 63U) & 1U;
    }
    const std::uint32_t add_mask = 0U - static_cast<std::uint32_t>(borrow);
    FieldElement out {};
    std::uint64_t carry = 0;
    for (std::size_t i = 0; i < 8U; ++i) {
        const std::uint64_t acc =
            static_cast<std::uint64_t>(diff[i]) + (prime[i] & add_mask) + carry;
        out[i] = static_cast<std::uint32_t>(acc);
        carry = acc >> 32U;
    }
    return out;
}

// CIOS Montgomery multiplication: returns a * b * R^-1 mod p (constant time).
[[nodiscard]] inline FieldElement fe_mul(
    const FieldElement& a, const FieldElement& b) noexcept
{
    std::array<std::uint32_t, 10> t {};
    for (std::size_t i = 0; i < 8U; ++i) {
        std::uint64_t carry = 0;
        const std::uint64_t bi = b[i];
        for (std::size_t j = 0; j < 8U; ++j) {
            const std::uint64_t acc = static_cast<std::uint64_t>(t[j])
                + static_cast<std::uint64_t>(a[j]) * bi + carry;
            t[j] = static_cast<std::uint32_t>(acc);
            carry = acc >> 32U;
        }
        const std::uint64_t top = static_cast<std::uint64_t>(t[8]) + carry;
        t[8] = static_cast<std::uint32_t>(top);
        t[9] = static_cast<std::uint32_t>(top >> 32U);

        // Since -p^-1 mod 2^32 == 1, the Montgomery quotient is m = t[0].
        const std::uint64_t m = t[0];
        std::uint64_t rcarry =
            (static_cast<std::uint64_t>(t[0]) + m * prime[0]) >> 32U;
        for (std::size_t j = 1; j < 8U; ++j) {
            const std::uint64_t acc =
                static_cast<std::uint64_t>(t[j]) + m * prime[j] + rcarry;
            t[j - 1U] = static_cast<std::uint32_t>(acc);
            rcarry = acc >> 32U;
        }
        const std::uint64_t rtop = static_cast<std::uint64_t>(t[8]) + rcarry;
        t[7] = static_cast<std::uint32_t>(rtop);
        t[8] = t[9] + static_cast<std::uint32_t>(rtop >> 32U);
        t[9] = 0U;
    }
    FieldElement raw {};
    FieldElement reduced {};
    std::uint64_t borrow = 0;
    for (std::size_t i = 0; i < 8U; ++i) {
        raw[i] = t[i];
        const std::uint64_t diff =
            static_cast<std::uint64_t>(t[i]) - prime[i] - borrow;
        reduced[i] = static_cast<std::uint32_t>(diff);
        borrow = (diff >> 63U) & 1U;
    }
    const std::uint64_t rem = static_cast<std::uint64_t>(t[8]) - borrow;
    const std::uint32_t use_reduced =
        static_cast<std::uint32_t>((rem >> 63U) - 1U);
    return fe_cselect(use_reduced, reduced, raw);
}

[[nodiscard]] inline FieldElement fe_to_mont(const FieldElement& a) noexcept
{
    return fe_mul(a, mont_r2);
}

[[nodiscard]] inline FieldElement fe_from_mont(const FieldElement& a) noexcept
{
    constexpr FieldElement one {1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
    return fe_mul(a, one);
}

// Fermat inversion in Montgomery form: a^(p - 2) mod p (fixed public exponent).
[[nodiscard]] inline FieldElement fe_inv_mont(const FieldElement& a) noexcept
{
    FieldElement result = mont_one;
    FieldElement base = a;
    for (std::size_t i = 0; i < 8U; ++i) {
        const std::uint32_t limb = prime_minus_two[i];
        for (unsigned bit = 0; bit < 32U; ++bit) {
            if (((limb >> bit) & 1U) != 0U)
                result = fe_mul(result, base);
            base = fe_mul(base, base);
        }
    }
    return result;
}

// Validates 0 <= x < p, 0 <= y < p, and y^2 == x^3 - 3x + b (mod p).
// P-256 has cofactor 1 and b != 0 mod p, so (0, 0) / infinity and every
// non-curve or out-of-range coordinate is rejected.
[[nodiscard]] inline bool is_valid_public_point(
    std::span<const std::byte, 64> point) noexcept
{
    const FieldElement x_raw = from_big_endian(point.first<32>());
    const FieldElement y_raw = from_big_endian(point.last<32>());
    if (!less_than(x_raw, prime) || !less_than(y_raw, prime))
        return false;
    const FieldElement x = fe_to_mont(x_raw);
    const FieldElement y = fe_to_mont(y_raw);
    const FieldElement lhs = fe_mul(y, y);
    const FieldElement x2 = fe_mul(x, x);
    const FieldElement x3 = fe_mul(x2, x);
    const FieldElement three_x = fe_add(fe_add(x, x), x);
    const FieldElement rhs = fe_add(fe_sub(x3, three_x), mont_b);
    std::uint32_t diff = 0;
    for (std::size_t i = 0; i < 8U; ++i)
        diff |= lhs[i] ^ rhs[i];
    return diff == 0U;
}

struct ProjectivePoint {
    FieldElement x {};
    FieldElement y {};
    FieldElement z {};
};

// Renes-Costello-Batina (2015) Algorithm 4 complete projective addition for
// prime-order short Weierstrass curves with a = -3 (NIST P-256). Exception-free
// for all inputs including P == Q, P == -Q, and the point at infinity (0, 1, 0).
[[nodiscard]] inline ProjectivePoint point_add(
    const ProjectivePoint& p1, const ProjectivePoint& p2) noexcept
{
    FieldElement t0 = fe_mul(p1.x, p2.x);
    FieldElement t1 = fe_mul(p1.y, p2.y);
    FieldElement t2 = fe_mul(p1.z, p2.z);
    FieldElement t3 = fe_add(p1.x, p1.y);
    FieldElement t4 = fe_add(p2.x, p2.y);
    t3 = fe_mul(t3, t4);
    t4 = fe_add(t0, t1);
    t3 = fe_sub(t3, t4);
    t4 = fe_add(p1.y, p1.z);
    FieldElement x3 = fe_add(p2.y, p2.z);
    t4 = fe_mul(t4, x3);
    x3 = fe_add(t1, t2);
    t4 = fe_sub(t4, x3);
    x3 = fe_add(p1.x, p1.z);
    FieldElement y3 = fe_add(p2.x, p2.z);
    x3 = fe_mul(x3, y3);
    y3 = fe_add(t0, t2);
    y3 = fe_sub(x3, y3);
    FieldElement z3 = fe_mul(mont_b, t2);
    x3 = fe_sub(y3, z3);
    z3 = fe_add(x3, x3);
    x3 = fe_add(x3, z3);
    z3 = fe_sub(t1, x3);
    x3 = fe_add(t1, x3);
    y3 = fe_mul(mont_b, y3);
    t1 = fe_add(t2, t2);
    t2 = fe_add(t1, t2);
    y3 = fe_sub(y3, t2);
    y3 = fe_sub(y3, t0);
    t1 = fe_add(y3, y3);
    y3 = fe_add(t1, y3);
    t1 = fe_add(t0, t0);
    t0 = fe_add(t1, t0);
    t0 = fe_sub(t0, t2);
    t1 = fe_mul(t4, y3);
    t2 = fe_mul(t0, y3);
    y3 = fe_mul(x3, z3);
    y3 = fe_add(y3, t2);
    x3 = fe_mul(t3, x3);
    x3 = fe_sub(x3, t1);
    z3 = fe_mul(t4, z3);
    t1 = fe_mul(t3, t0);
    z3 = fe_add(z3, t1);
    return {x3, y3, z3};
}

[[nodiscard]] inline ProjectivePoint point_cselect(std::uint32_t mask,
    const ProjectivePoint& a, const ProjectivePoint& b) noexcept
{
    return {
        fe_cselect(mask, a.x, b.x),
        fe_cselect(mask, a.y, b.y),
        fe_cselect(mask, a.z, b.z),
    };
}

inline void erase_point(ProjectivePoint& point) noexcept
{
    erase_element(point.x);
    erase_element(point.y);
    erase_element(point.z);
}

// Constant-time fixed-base scalar multiplication Q = d * G for 1 <= d < n.
[[nodiscard]] inline bool derive_public_key(
    std::span<const std::byte, 32> scalar,
    std::span<std::byte, 64> public_key) noexcept
{
    if (!is_valid_scalar(scalar))
        return false;
    ProjectivePoint acc {{}, mont_one, {}}; // Identity (0, 1, 0) in Mont form.
    ProjectivePoint added {};
    const ProjectivePoint generator {mont_gx, mont_gy, mont_one};
    for (std::size_t byte_index = 0; byte_index < 32U; ++byte_index) {
        const unsigned octet = std::to_integer<unsigned>(scalar[byte_index]);
        for (int shift = 7; shift >= 0; --shift) {
            acc = point_add(acc, acc);
            added = point_add(acc, generator);
            const std::uint32_t mask = 0U - ((octet >> shift) & 1U);
            acc = point_cselect(mask, added, acc);
        }
    }
    FieldElement z_inv = fe_inv_mont(acc.z);
    FieldElement x_affine = fe_from_mont(fe_mul(acc.x, z_inv));
    FieldElement y_affine = fe_from_mont(fe_mul(acc.y, z_inv));
    to_big_endian(x_affine, public_key.first<32>());
    to_big_endian(y_affine, public_key.last<32>());
    erase_point(acc);
    erase_point(added);
    erase_element(z_inv);
    erase_element(x_affine);
    erase_element(y_affine);
    return is_valid_public_point(public_key);
}

} // namespace robotweax::srt::p256_math
#endif
