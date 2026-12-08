//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

// Writes oracle_bls24_509_relic.json5, BLS24-509 as RELIC computes it.

#include <relic.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

static_assert(RLC_ALLOC == RLC_AUTO, "RELIC values must be plain structs");

namespace {
//! The ciphersuite of signatures.
constexpr std::string_view kSigDst = "BLS_SIG_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_";
//! The ciphersuite of proofs of possession.
constexpr std::string_view kPopDst = "BLS_POP_BLS24509G1_XMD:SHA-384_SVDW_RO_POP_";

/** A message as RFC 9380 writes those of its vectors. */
struct Message {
  //! The text it starts with.
  std::string_view prefix;
  //! The character that follows the prefix @c count times.
  char fill;
  size_t count;
  std::string_view note;
};

//! The messages of the hash_to_curve vectors of RFC 9380.
constexpr std::array<Message, 5> kHashMessages = {{
  {"", 0, 0, "empty"},
  {"abc", 0, 0, "3 bytes"},
  {"abcdef0123456789", 0, 0, "16 bytes"},
  {"q128_", 'q', 128, "133 bytes, over a block of SHA-384"},
  {"a512_", 'a', 512, "517 bytes, over four blocks"},
}};

/** A value in hex, and what it pins. */
struct Input {
  std::string_view hex;
  std::string_view note;
};

//! Scalars below r, the edges first.
constexpr std::array<Input, 12> kScalars = {{
  {"0", "zero"},
  {"1", "one"},
  {"2", "two"},
  {"3", "three"},
  {"800000ffff801", "|u|"},
  {"800007fffc387fc8e70caedadb79f5e8f0464a64f0c9db9276ac5c83ffbe188d406be55e323ba3571f65b13e4a1"
   "ccc22bff000",
   "(r - 1) / 2"},
  {"100000ffff870ff91ce195db5b6f3ebd1e08c94c9e193b724ed58b907ff7c311a80d7cabc647746ae3ecb627c94"
   "3998457fe000",
   "r - 1"},
  {"a03571381750d1fd76500d34085f80841043d2acbcb8e7dd08e9b89e41baff06f836c23b7e118fb0f024208eec4a"
   "087abc0c3f",
   "picked once"},
  {"ef3fd5c4f126d632f964b60f4cbe701ae1f9e8d26e09839ffb6ff0ac8453de306897328c11fbfec8a4d0dd7f3e74"
   "bcb775cf20",
   "picked once"},
  {"b077e30454db0603da6a8ff63fbeb503d8cdf3728391b224e564942e71e97bd5d09869d9cf86401916ce05f8da36"
   "e84fe1d892",
   "picked once"},
  {"f5fc771c94936b0f9a5709bd2c6b6a358db10fa9ed84dc33c4d38bfabeb68f6d74175dd5914f8d65ac3cb0791e8a"
   "4cbc83cf17",
   "picked once"},
  {"81cfbc5d0d505d3ad6be898c1b839dcf2b56209b991d7a84c063801e05564c3e554436d7a40fe06aa49e8a1a2760"
   "e2399834b9",
   "picked once"},
}};

//! The first scalar picked once.
constexpr size_t kPicked = 7;

//! Messages that keys sign.
constexpr std::array<Input, 3> kSignMessages = {{
  {"", "empty"},
  {"616263", "3 bytes"},
  {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "32 bytes"},
}};

//! Scalars that sign each message, the smallest and largest keys first.
constexpr std::array<size_t, 4> kSignKeys = {1, 6, kPicked, kPicked + 1};

//! Share ids, small and one picked once.
constexpr std::array<std::string_view, 5> kShareIds = {
  "1",
  "2",
  "3",
  "6a5369341e548dfb5651e3bceb2b1198136964ff38826bbe101320b5fffcf50d511485a195bbfd047d556019c99b"
  "9727bac17b",
  "7",
};

/** A scalar and the message it signs, as indices of their lists. */
struct Signer {
  size_t key;
  size_t msg;
};

/** Signers whose signatures add up, and the pairs listed against the sum. */
struct Aggregate {
  std::array<Signer, 3> signers;
  std::array<Signer, 3> listed;
  size_t count;
  std::string_view note;
};

constexpr std::array<Aggregate, 6> kAggregates = {{
  {{{{7, 1}, {8, 1}}}, {{{7, 1}, {8, 1}}}, 2, "a shared message"},
  {{{{7, 0}, {8, 1}, {9, 2}}}, {{{7, 0}, {8, 1}, {9, 2}}}, 3, "distinct messages"},
  {{{{7, 1}}}, {{{7, 1}}}, 1, "one signer"},
  {{{{7, 1}, {8, 2}}}, {{{7, 2}, {8, 1}}}, 2, "messages swapped between keys"},
  {{{{7, 1}, {8, 2}}}, {{{7, 1}, {9, 2}}}, 2, "a key replaced"},
  {{{{7, 1}, {8, 1}}}, {{{7, 1}, {9, 1}}}, 2, "a key replaced under a shared message"},
}};

/** A secret polynomial of @c threshold coefficients, and the shares that sign. */
struct Threshold {
  size_t threshold;
  size_t shares;
};

constexpr std::array<Threshold, 4> kThresholds = {{{2, 2}, {2, 3}, {3, 3}, {3, 5}}};

//! Scalars that multiply the generators of G1 and G2 before they pair.
constexpr std::array<std::array<size_t, 2>, 5> kPairings = {
  {{1, 1}, {2, 3}, {6, 1}, {kPicked, kPicked + 1}, {kPicked + 2, kPicked + 3}}
};

/** A small abscissa of E, or its negation, and what it pins. */
struct SmallFp {
  dig_t x;
  bool negated;
  std::string_view note;
};

constexpr std::array<SmallFp, 6> kDecodeG1 = {{
  {0, false, "(0, 1), of order 3"},
  {1, false, "x = 1"},
  {2, false, "(2, 3), of order 6"},
  {3, false, "x = 3"},
  {4, false, "x = 4"},
  {1, true, "(-1, 0), of order 2"},
}};

/** A small abscissa of the twist, c0 + c1 u + (c2 + c3 u) v. */
struct SmallFp4 {
  std::array<dig_t, 4> c;
  std::string_view note;
};

constexpr std::array<SmallFp4, 10> kDecodeG2 = {{
  {{0, 0, 0, 0}, "x = 0"},
  {{1, 0, 0, 0}, "x = 1"},
  {{2, 0, 0, 0}, "x = 2"},
  {{4, 0, 0, 0}, "x = 4"},
  {{6, 0, 0, 0}, "x = 6"},
  {{1, 1, 1, 1}, "four coefficients of 1"},
  {{2, 2, 2, 2}, "four coefficients of 2"},
  {{3, 3, 3, 3}, "four coefficients of 3"},
  {{4, 4, 4, 4}, "four coefficients of 4"},
  {{6, 6, 6, 6}, "four coefficients of 6"},
}};

constexpr size_t kFpBytes = 64;
constexpr size_t kScalarBytes = 52;
constexpr uint8_t kCompressed = 0x80;
constexpr uint8_t kInfinity = 0x40;
constexpr uint8_t kSign = 0x20;

using Bytes = std::vector<uint8_t>;

/** Throws @p what unless @p ok holds and RELIC raised no error. */
void Require(bool ok, const char* what)
{
  if (err_get_code() != RLC_OK || !ok) {
    throw std::runtime_error(what);
  }
}

std::string Hex(const Bytes& bytes)
{
  static constexpr std::string_view digits = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (const uint8_t byte : bytes) {
    out.push_back(digits.at(byte >> 4));
    out.push_back(digits.at(byte & 15));
  }
  return out;
}

Bytes Unhex(std::string_view text)
{
  auto nibble = [](char c) -> uint8_t {
    if (c >= '0' && c <= '9') {
      return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
      return c - 'a' + 10;
    }
    throw std::invalid_argument("not lowercase hex");
  };
  if (text.size() % 2 != 0) {
    throw std::invalid_argument("odd hex length");
  }
  Bytes out(text.size() / 2);
  for (size_t i = 0; i < out.size(); ++i) {
    out[i] = nibble(text.at(2 * i)) << 4 | nibble(text.at(2 * i + 1));
  }
  return out;
}

Bytes Ascii(std::string_view text)
{
  return {text.begin(), text.end()};
}

Bytes Expand(const Message& msg)
{
  Bytes out = Ascii(msg.prefix);
  out.insert(out.end(), msg.count, static_cast<uint8_t>(msg.fill));
  return out;
}

/** An integer of RELIC. */
struct Int {
  bn_t v{};

  Int()
  {
    bn_new(v);
  }
  explicit Int(std::string_view hex)
      : Int()
  {
    bn_read_str(v, hex.data(), hex.size(), 16);
    Require(true, "unreadable integer");
  }
};

/** A point of G1, kept in affine coordinates. */
struct G1 {
  ep_t v{};

  G1()
  {
    ep_set_infty(v);
  }
};

/** A point of G2, kept in affine coordinates. */
struct G2 {
  ep4_t v{};

  G2()
  {
    ep4_set_infty(v);
  }
};

/** An element of the target group. */
struct Gt {
  fp24_t v{};

  Gt()
  {
    fp24_set_dig(v, 1);
  }
};

const Int& Order()
{
  static const Int order = [] {
    Int r;
    ep_curve_get_ord(r.v);
    return r;
  }();
  return order;
}

Int Scalar(size_t index)
{
  return Int(kScalars.at(index).hex);
}

Int operator+(const Int& a, const Int& b)
{
  Int out;
  bn_add(out.v, a.v, b.v);
  bn_mod(out.v, out.v, Order().v);
  return out;
}

Int operator-(const Int& a, const Int& b)
{
  Int out;
  bn_add(out.v, a.v, Order().v);
  bn_sub(out.v, out.v, b.v);
  bn_mod(out.v, out.v, Order().v);
  return out;
}

Int operator*(const Int& a, const Int& b)
{
  Int out;
  bn_mul(out.v, a.v, b.v);
  bn_mod(out.v, out.v, Order().v);
  return out;
}

Int Invert(const Int& a)
{
  Int out;
  bn_mod_inv(out.v, a.v, Order().v);
  return out;
}

bool operator==(const Int& a, const Int& b)
{
  return bn_cmp(a.v, b.v) == RLC_EQ;
}

G1 operator*(const G1& p, const Int& k)
{
  G1 out;
  ep_mul(out.v, p.v, k.v);
  ep_norm(out.v, out.v);
  return out;
}

G2 operator*(const G2& p, const Int& k)
{
  G2 out;
  ep4_mul(out.v, p.v, k.v);
  ep4_norm(out.v, out.v);
  return out;
}

G1 operator+(const G1& a, const G1& b)
{
  G1 out;
  ep_add(out.v, a.v, b.v);
  ep_norm(out.v, out.v);
  return out;
}

bool operator==(const G1& a, const G1& b)
{
  return ep_cmp(a.v, b.v) == RLC_EQ;
}

Gt operator*(const Gt& a, const Gt& b)
{
  Gt out;
  fp24_mul(out.v, a.v, b.v);
  return out;
}

bool operator==(const Gt& a, const Gt& b)
{
  return fp24_cmp(a.v, b.v) == RLC_EQ;
}

Gt Pow(const Gt& a, const Int& k)
{
  Gt out;
  fp24_exp(out.v, a.v, k.v);
  return out;
}

G1 Generator1()
{
  G1 out;
  ep_curve_get_gen(out.v);
  ep_norm(out.v, out.v);
  return out;
}

G2 Generator2()
{
  G2 out;
  ep4_curve_get_gen(out.v);
  ep4_norm(out.v, out.v);
  return out;
}

G1 Hash(const Bytes& msg, std::string_view dst)
{
  G1 out;
  const Bytes tag = Ascii(dst);
  ep_map_dst(out.v, msg.data(), msg.size(), tag.data(), tag.size());
  ep_norm(out.v, out.v);
  return out;
}

Gt Pairing(const G1& a, const G2& b)
{
  Gt out;
  pp_map_k24(out.v, a.v, b.v);
  return out;
}

/**
 * @return Whether r times @p p is the point at infinity. The affine formulas
 * hold at the points of order 2 and 6, where the projective ones fail.
 */
bool InSubgroup(const G1& p)
{
  G1 out;
  for (size_t i = bn_bits(Order().v); i-- > 0;) {
    ep_dbl_basic(out.v, out.v);
    if (bn_get_bit(Order().v, i) == 1) {
      ep_add_basic(out.v, out.v, p.v);
    }
  }
  return ep_is_infty(out.v) == 1;
}

bool InSubgroup(const G2& p)
{
  G2 out;
  for (size_t i = bn_bits(Order().v); i-- > 0;) {
    ep4_dbl_basic(out.v, out.v);
    if (bn_get_bit(Order().v, i) == 1) {
      ep4_add_basic(out.v, out.v, p.v);
    }
  }
  return ep4_is_infty(out.v) == 1;
}

Bytes ScalarBytes(const Int& k)
{
  Bytes out(kScalarBytes);
  bn_write_bin(out.data(), out.size(), k.v);
  return out;
}

Bytes FpBytes(const fp_t a)
{
  Int value;
  fp_prime_back(value.v, a);
  Bytes out(kFpBytes);
  bn_write_bin(out.data(), out.size(), value.v);
  return out;
}

/** @return The coefficients of @p a over the prime field, lowest index first. */
std::array<const dig_t*, 4> Coefficients(const fp4_t a)
{
  return {a[0][0], a[0][1], a[1][0], a[1][1]};
}

/** @return Whether @p a exceeds its negation, sign_GF_p of the curves draft. */
bool Larger(const fp_t a)
{
  fp_t negated{};
  fp_neg(negated, a);
  Int value;
  Int other;
  fp_prime_back(value.v, a);
  fp_prime_back(other.v, negated);
  return bn_cmp(value.v, other.v) == RLC_GT;
}

/** @return sign_GF_p^m of the curves draft, decided by the top nonzero coefficient. */
bool Larger(const fp4_t a)
{
  const auto coefficients = Coefficients(a);
  for (size_t i = coefficients.size(); i-- > 0;) {
    if (fp_is_zero(coefficients.at(i)) == 0) {
      return Larger(coefficients.at(i));
    }
  }
  return false;
}

/** @return The x coordinate of @p p, highest coefficient first, with @p flags. */
Bytes Abscissa(const fp_t x, uint8_t flags)
{
  Bytes out = FpBytes(x);
  out.at(0) |= flags;
  return out;
}

Bytes Abscissa(const fp4_t x, uint8_t flags)
{
  Bytes out;
  const auto coefficients = Coefficients(x);
  for (size_t i = coefficients.size(); i-- > 0;) {
    const Bytes part = FpBytes(coefficients.at(i));
    out.insert(out.end(), part.begin(), part.end());
  }
  out.at(0) |= flags;
  return out;
}

/** @return The compressed encoding of section 5 of the curves draft. */
std::string Encode(const G1& p)
{
  if (ep_is_infty(p.v) == 1) {
    Bytes out(kFpBytes);
    out.at(0) = kCompressed | kInfinity;
    return Hex(out);
  }
  return Hex(Abscissa(p.v->x, kCompressed | (Larger(p.v->y) ? kSign : 0)));
}

std::string Encode(const G2& p)
{
  if (ep4_is_infty(p.v) == 1) {
    Bytes out(4 * kFpBytes);
    out.at(0) = kCompressed | kInfinity;
    return Hex(out);
  }
  return Hex(Abscissa(p.v->x, kCompressed | (Larger(p.v->y) ? kSign : 0)));
}

/** A vector, printed as a JSON object on one line, then what it pins. */
class Row
{
public:
  explicit Row(std::string note)
      : note_(std::move(note))
  {
  }

  Row& Set(std::string_view key, std::string_view value)
  {
    Open(key);
    text_ += '"';
    text_ += value;
    text_ += '"';
    return *this;
  }

  Row& Set(std::string_view key, const std::vector<std::string>& values)
  {
    Open(key);
    text_ += '[';
    for (size_t i = 0; i < values.size(); ++i) {
      text_ += i == 0 ? "\"" : ", \"";
      text_ += values[i];
      text_ += '"';
    }
    text_ += ']';
    return *this;
  }

  [[nodiscard]] std::string Text() const
  {
    return text_ + "}, // " + note_;
  }

private:
  void Open(std::string_view key)
  {
    text_ += text_.empty() ? "{\"" : ", \"";
    text_ += key;
    text_ += "\": ";
  }

  std::string text_;
  std::string note_;
};

/** The corpus text, a JSON5 object of named lists of vectors. */
class Corpus
{
public:
  Corpus()
  {
    text_ += "// BLS24-509 as RELIC ";
    text_ += RLC_VERSION;
    text_ += " computes it, written by contrib/regen.py through\n";
    text_ += "// contrib/oracle/relic, which compresses RELIC's points as in section 5\n";
    text_ += "// of draft-irtf-cfrg-pairing-friendly-curves-16.\n{\n";
  }

  void Section(std::string_view name, std::string_view about, const std::vector<Row>& rows)
  {
    text_ += "  // ";
    text_ += about;
    text_ += "\n  \"";
    text_ += name;
    text_ += "\": [\n";
    for (const Row& row : rows) {
      text_ += "    " + row.Text() + "\n";
    }
    text_ += "  ],\n";
  }

  [[nodiscard]] std::string Text() const
  {
    return text_ + "}\n";
  }

private:
  std::string text_;
};

std::vector<Row> HashRows()
{
  std::vector<Row> rows;
  for (const std::string_view dst : {kSigDst, kPopDst}) {
    for (const Message& message : kHashMessages) {
      const Bytes msg = Expand(message);
      const G1 point = Hash(msg, dst);
      Require(ep_on_curve(point.v) == 1 && InSubgroup(point), "a hash left G1");
      rows.push_back(Row(std::string(message.note))
                       .Set("dst", dst)
                       .Set("msg", Hex(msg))
                       .Set("out", Encode(point)));
    }
  }
  return rows;
}

template <typename Point>
std::vector<Row> MultipleRows(const Point& generator)
{
  std::vector<Row> rows;
  for (size_t i = 0; i < kScalars.size(); ++i) {
    const Int k = Scalar(i);
    const Point point = generator * k;
    Require(InSubgroup(point), "a multiple left the group");
    rows.push_back(
      Row(std::string(kScalars.at(i).note)).Set("k", Hex(ScalarBytes(k))).Set("out", Encode(point))
    );
  }
  return rows;
}

std::vector<Row> SignRows()
{
  const G2 g2 = Generator2();
  std::vector<Row> rows;
  for (const size_t key : kSignKeys) {
    const Int sk = Scalar(key);
    const G2 pk = g2 * sk;
    const std::string pk_hex = Encode(pk);
    const G1 pop_base = Hash(Unhex(pk_hex), kPopDst);
    const G1 pop = pop_base * sk;
    Require(Pairing(pop, g2) == Pairing(pop_base, pk), "a proof of possession fails");
    for (const Input& msg : kSignMessages) {
      const G1 base = Hash(Unhex(msg.hex), kSigDst);
      const G1 sig = base * sk;
      Require(Pairing(sig, g2) == Pairing(base, pk), "a signature fails");
      const std::string note = std::string(kScalars.at(key).note) + ", " + std::string(msg.note);
      rows.push_back(Row(note)
                       .Set("sk", Hex(ScalarBytes(sk)))
                       .Set("msg", msg.hex)
                       .Set("pk", pk_hex)
                       .Set("sig", Encode(sig))
                       .Set("pop", Encode(pop)));
    }
  }
  return rows;
}

std::vector<Row> AggregateRows()
{
  const G2 g2 = Generator2();
  std::vector<Row> rows;
  for (const Aggregate& aggregate : kAggregates) {
    G1 sig;
    Gt product;
    std::vector<std::string> pks;
    std::vector<std::string> msgs;
    for (size_t i = 0; i < aggregate.count; ++i) {
      const Signer& signer = aggregate.signers.at(i);
      sig = sig + Hash(Unhex(kSignMessages.at(signer.msg).hex), kSigDst) * Scalar(signer.key);
      const Signer& listed = aggregate.listed.at(i);
      const G2 pk = g2 * Scalar(listed.key);
      const std::string_view msg = kSignMessages.at(listed.msg).hex;
      product = product * Pairing(Hash(Unhex(msg), kSigDst), pk);
      pks.push_back(Encode(pk));
      msgs.emplace_back(msg);
    }
    const bool valid = product == Pairing(sig, g2);
    rows.push_back(Row(std::string(aggregate.note))
                     .Set("pks", pks)
                     .Set("msgs", msgs)
                     .Set("sig", Encode(sig))
                     .Set("out", valid ? "valid" : "invalid"));
  }
  return rows;
}

/** @return The polynomial with coefficients @p coefficients at @p x. */
Int Evaluate(const std::vector<Int>& coefficients, const Int& x)
{
  Int out = Scalar(0);
  for (size_t i = coefficients.size(); i-- > 0;) {
    out = out * x + coefficients.at(i);
  }
  return out;
}

/** @return The Lagrange coefficient at zero of the @p i th of @p ids. */
Int Lagrange(const std::vector<Int>& ids, size_t i)
{
  Int numerator = Scalar(1);
  Int denominator = Scalar(1);
  for (size_t j = 0; j < ids.size(); ++j) {
    if (j != i) {
      numerator = numerator * ids.at(j);
      denominator = denominator * (ids.at(j) - ids.at(i));
    }
  }
  return numerator * Invert(denominator);
}

std::vector<Row> ThresholdRows()
{
  const G2 g2 = Generator2();
  const Bytes msg = Unhex(kSignMessages.at(1).hex);
  const G1 base = Hash(msg, kSigDst);
  std::vector<Row> rows;
  for (const Threshold& threshold : kThresholds) {
    std::vector<Int> coefficients;
    std::vector<std::string> master_pks;
    for (size_t j = 0; j < threshold.threshold; ++j) {
      coefficients.push_back(Scalar(kPicked + j));
      master_pks.push_back(Encode(g2 * coefficients.back()));
    }
    std::vector<Int> ids;
    std::vector<std::string> id_hex;
    std::vector<std::string> pk_shares;
    std::vector<std::string> sig_shares;
    std::vector<G1> sigs;
    for (size_t i = 0; i < threshold.shares; ++i) {
      ids.emplace_back(kShareIds.at(i));
      const Int share = Evaluate(coefficients, ids.back());
      id_hex.push_back(Hex(ScalarBytes(ids.back())));
      pk_shares.push_back(Encode(g2 * share));
      sigs.push_back(base * share);
      sig_shares.push_back(Encode(sigs.back()));
    }
    const G1 sig = base * coefficients.at(0);
    G1 recovered;
    for (size_t i = 0; i < ids.size(); ++i) {
      recovered = recovered + sigs.at(i) * Lagrange(ids, i);
    }
    Require(recovered == sig, "the shares do not recover the signature");
    const std::string note =
      std::to_string(threshold.threshold) + " of " + std::to_string(threshold.shares) + " shares";
    rows.push_back(Row(note)
                     .Set("msg", Hex(msg))
                     .Set("ids", id_hex)
                     .Set("master_pks", master_pks)
                     .Set("pk_shares", pk_shares)
                     .Set("sig_shares", sig_shares)
                     .Set("sig", Encode(sig)));
  }
  return rows;
}

/** @return The coefficients of @p e, those of w^0 to w^5 over the tower of the crate. */
std::vector<std::string> GtCoefficients(const Gt& e)
{
  std::vector<std::string> out;
  for (size_t k = 0; k < 6; ++k) {
    for (const dig_t* c : Coefficients(e.v[k % 3][k / 3])) {
      out.push_back(Hex(FpBytes(c)));
    }
  }
  return out;
}

std::vector<Row> PairingRows()
{
  const G1 g1 = Generator1();
  const G2 g2 = Generator2();
  const Gt base = Pairing(g1, g2);
  Require(!(base == Gt()) && Pow(base, Order()) == Gt(), "the pairing degenerates");
  std::vector<Row> rows;
  for (const auto& [i, j] : kPairings) {
    const Int a = Scalar(i);
    const Int b = Scalar(j);
    const Gt e = Pairing(g1 * a, g2 * b);
    Require(e == Pow(base, a * b), "the pairing is not bilinear");
    const std::string note =
      "a " + std::string(kScalars.at(i).note) + ", b " + std::string(kScalars.at(j).note);
    rows.push_back(Row(note)
                     .Set("a", Hex(ScalarBytes(a)))
                     .Set("b", Hex(ScalarBytes(b)))
                     .Set("out", GtCoefficients(e)));
  }
  return rows;
}

/** @return What decoding finds at abscissa @p x of E, once RELIC's checks agree. */
std::string_view DecodeG1(const fp_t x)
{
  G1 point;
  fp_copy(point.v->x, x);
  fp_set_dig(point.v->z, 1);
  point.v->coord = EC_AFFIN;
  fp_t rhs{};
  ep_rhs(rhs, x);
  if (fp_srt(point.v->y, rhs) == 0) {
    return "not_on_curve";
  }
  const bool in = InSubgroup(point);
  Require(ep_on_curve(point.v) == 1, "a root is off the curve");
  Require(in == (g1_is_valid(point.v) == 1), "RELIC's subgroup checks disagree");
  return in ? "valid" : "not_in_subgroup";
}

std::string_view DecodeG2(const fp4_t x)
{
  G2 point;
  fp4_copy(point.v->x, x);
  fp4_set_dig(point.v->z, 1);
  point.v->coord = EC_AFFIN;
  fp4_t rhs{};
  ep4_rhs(rhs, x);
  if (fp4_srt(point.v->y, rhs) == 0) {
    return "not_on_curve";
  }
  const bool in = InSubgroup(point);
  Require(ep4_on_curve(point.v) == 1, "a root is off the curve");
  Require(in == (g2_is_valid(point.v) == 1), "RELIC's subgroup checks disagree");
  return in ? "valid" : "not_in_subgroup";
}

/** Adds @p x with the sign bit clear and set, labelled @p label. */
template <typename Field>
void PushDecode(
  std::vector<Row>& rows, const Field& x, std::string_view label, std::string_view note
)
{
  for (const uint8_t sign : {uint8_t{0}, kSign}) {
    const std::string side = sign == 0 ? ", sign clear" : ", sign set";
    rows.push_back(Row(std::string(note) + side)
                     .Set("in", Hex(Abscissa(x, kCompressed | sign)))
                     .Set("out", label));
  }
}

std::vector<Row> DecodeG1Rows()
{
  std::vector<Row> rows;
  for (const SmallFp& small : kDecodeG1) {
    fp_t x{};
    fp_set_dig(x, small.x);
    if (small.negated) {
      fp_neg(x, x);
    }
    PushDecode(rows, x, DecodeG1(x), small.note);
  }
  const G1 g1 = Generator1();
  for (const auto& [point, note] :
       {std::pair{g1, "the generator"}, {g1 + g1, "twice the generator"}}) {
    PushDecode(rows, point.v->x, DecodeG1(point.v->x), note);
  }
  return rows;
}

std::vector<Row> DecodeG2Rows()
{
  std::vector<Row> rows;
  for (const SmallFp4& small : kDecodeG2) {
    fp4_t x{};
    fp_set_dig(x[0][0], small.c[0]);
    fp_set_dig(x[0][1], small.c[1]);
    fp_set_dig(x[1][0], small.c[2]);
    fp_set_dig(x[1][1], small.c[3]);
    PushDecode(rows, x, DecodeG2(x), small.note);
  }
  const G2 g2 = Generator2();
  for (const auto& [point, note] :
       {std::pair{g2, "the generator"}, {g2 * Scalar(2), "twice the generator"}}) {
    PushDecode(rows, point.v->x, DecodeG2(point.v->x), note);
  }
  return rows;
}

int Write()
{
  Corpus corpus;
  corpus.Section("hash", "hash_to_curve of msg under dst.", HashRows());
  corpus.Section("mul_g1", "k times the generator of G1.", MultipleRows(Generator1()));
  corpus.Section("mul_g2", "k times the generator of G2.", MultipleRows(Generator2()));
  corpus.Section("sign", "SkToPk, Sign of msg and PopProve, under sk.", SignRows());
  corpus.Section(
    "aggregate", "The sum of signatures, and RELIC's verdict on pks and msgs.", AggregateRows()
  );
  corpus.Section(
    "threshold",
    "Shares at ids of the polynomial of master_pks, and the signature they recover.",
    ThresholdRows()
  );
  corpus.Section(
    "pairing", "e([a] g1, [b] g2), coefficients of w^0 to w^5, each from c0 to c3.", PairingRows()
  );
  corpus.Section("decode_g1", "A compressed point of G1, and RELIC's verdict.", DecodeG1Rows());
  corpus.Section("decode_g2", "A compressed point of G2, and RELIC's verdict.", DecodeG2Rows());
  Require(true, "RELIC failed");
  const std::string text = corpus.Text();
  const bool written = std::fwrite(text.data(), 1, text.size(), stdout) == text.size();
  return written && std::fflush(stdout) == 0 ? 0 : 1;
}
} // namespace

int main()
{
  if (core_init() != RLC_OK || ep_param_set(B24_P509) != RLC_OK) {
    std::fputs("RELIC has no BLS24-509\n", stderr);
    core_clean();
    return 1;
  }
  int code = 1;
  try {
    code = Write();
  } catch (const std::exception& e) {
    std::fprintf(stderr, "%s\n", e.what());
  }
  core_clean();
  return code;
}
