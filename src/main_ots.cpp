// SWIFFT + Ring-SIS one-time signature, the full "SWIFFT" path of the paper (Fig. 3):
//
//   integer (a + b, or the MEV experiment) in CKKS -> BFV(t = 256): SWIFFT -> CKKS: 512 bits (decompose8bits)
//   -> BFV(t = P): one-time signature sig = K m = k1 * m1 + k2  in  (Z_P[X]/(X^512 + 1))^M
//
// Steps 1-3 are main_swifft.cpp unchanged (see there). From the SWIFFT result z (BFV, t = 256) to the 512 bits in
// BFV(t = P), two ways, chosen with --dec:
//
//   --dec bridge (default): bridge depth 26 (log2 Q 1270, log2 QP 1750 at N = 2^12), the app is not used again.
//     Multi-value bootstrap in the bridge with the 8 tables x -> bit k of x (EvalMVBPrecompute once, then one
//     EvalMVBNoDecoding per table; Hermite order 2, see ORDER_BITS). Bit k of z_j comes out at slot SlotOf(16 j); one
//     mask (keeps the 64 SWIFFT outputs, drops the cross terms) and one rotation per k move it to
//     SlotOf(16 j + 2 k) = SlotOf(16 j) + 32 BitRev_8(k). Slots to coefficients then gives a BFV(t = P) encryption with
//     bit k of z_j at coefficient 2 (8 j + k) of the 1024-coefficient sub-ring: alpha = Y^2, m1 coefficient i = 8 j + k,
//     the same m1 and the same BFV position (i * N / 512) as --dec app. The bridge has ONE decoding setup (512 slots),
//     scaled for POut = P; the SWIFFT input conversion (step 2) passes postScaling P / 256 (exact) to land at t = 256.
//     No levels between the bootstrap and the decoding (the mask rides on the decoding's rescale) and 2 towers after.
//   --dec app: the 30 Nov path, bridge depth 33 (log2 Q 1599, log2 QP 2198). Identity bootstrap, back into the app
//     (BR_LEVELS_AFTER = 9 levels kept for that), reshape + decompose8bits there, then step 7a below.
//
// Measured at N = 2^12: both PASS with identical results; --dec bridge 5.0 s from z to BFV(t = P) vs 3.7 s (the 8
// series cost ~0.55 s each), BFV(t = P) noise budget 21 bits after conversion / 12.5-16.6 after signing (app: 35 /
// 26-30). BR_CLEAN_BRIDGE = true adds y^2(3 - 2y) before decoding: +2 levels, +14 bits of budget.
//
// Step 7 (--dec app only: 7a) is the one-time signature:
//
// One-time signature [LM08, Fig. 1], Sec. 3.2 of the paper. R_O = Z_P[X]/(X^512 + 1), w = 512.
//   h  in R_O^(1 x M): public hash key, uniform mod P
//   K  = [k1 | k2] in R_O^(M x 2): one-time secret key, ||k1||_inf <= b, ||k2||_inf <= w b (searcher's plaintext)
//   Kh = h K = (h k1, h k2) in R_O^(1 x 2): one-time public key
//   m  = [m1, 1]: m1 = the 512 bits of the SWIFFT digest, bit i = coefficient i (bit i = bit i % 8 of z_(i / 8))
//   sig = K m = k1 m1 + k2 in R_O^M (one ct x pt multiplication and one addition per BFV ciphertext)
//   verify: ||sig||_inf <= 2 w b and h sig = Kh_1 m1 + Kh_2 mod P (done here in the clear after decryption, as the
//   TEE builder would)
// Parameter sets (Table 1 of the paper, the two rows with SWIFFT), chosen with --ots:
//   --ots 1: M = 9,  log2 P = 40, b = 24  ("short signature, N = 512")
//   --ots 2: M = 64, log2 P = 36, b = 1   ("long signature, N = 512")
// P = 2^log2P (a power of two, like SWIFFT's q = 256 here: the paper gives only log P).
//
// 7a. (--dec app) CKKS -> BFV(t = P). The 512 bits leave decompose8bits in app slots 0..511 (others ~0). Fold N/2 -> period 512,
//     switch into the bridge (512 real values = 256 complex slots), clean y^2 (3 - 2y), slots to coefficients, modulus
//     switch into a second BFV context with t = P. The bridge context is the same as for SWIFFT, with a second
//     decoding precomputation for 256 slots set up with POut = P: decoding then outputs b Q'/P, i.e. a BFV encryption
//     of b with plaintext modulus P. Only the bits need to be exact (CKKS error < 1/2), not log2 P bits of precision.
//     That second precomputation uses levelBudget {1, 1}, i.e. the dense linear transform: slot i -> coefficient i in
//     natural order, so the bits need no permutation (the FFT version, {3, 3}, would bit-reverse them).
// 7b. BFV(t = P), sub-ring: the decoding puts m1 at Y^STEP_O with STEP_O = N / 512 (alpha = Y^STEP_O, alpha^512 = -1:
//     exactly R_O). Then S_O = STEP_O signature polynomials fit in one ciphertext:
//       ct_c = m1(alpha) * K1_c(Y) + K2_c(Y),  K1_c(Y) = sum_(u < S_O) k1_(c S_O + u)(alpha) Y^u  (same for K2_c)
//     coefficient STEP_O t + u of ct_c = coefficient t of sig_(c S_O + u). No cross terms: there is one input
//     polynomial. ceil(M / S_O) ciphertexts: at N = 2^12, S_O = 8, so 2 (set 1) or 8 (set 2); at N = 2^16, 1 and 1.
//     Depth 0, only noise budget: K1_c has coefficients <= b.
//
// Keys. h and K come from std::mt19937_64(seed + 1): h (M x 512 values, rng() % P), then k1 (rng() % (2b + 1) - b),
// then k2 (rng() % (2wb + 1) - wb), polynomial by polynomial, coefficient 0 first. The notebook ots_clear.ipynb
// draws the same ones.
//
// Security: P a power of two and SWIFFT's q = 256 are variants of the analysed schemes; FHE parameters HEStd_NotSet.
//
// Usage (from build/): ./AdvancedFHEOts [--ots 1|2] [--dec bridge|app] [--ring 12..16] [--bits 32|64] [--seed n]
//                      [--input add|mev] [--no-sqrt 1]   (all options of AdvancedFHESwifft, plus --ots and --dec)

#include "CKKSController.h"
#include "math/hermite.h"
#include "schemelet/rlwe-mp.h"

#include <chrono>
#include <cmath>
#include <cstdio>
#include <iomanip>
#include <iostream>
#include <algorithm>
#include <map>
#include <random>

using namespace lbcrypto;

// ---------------------------------------------------------------- parameters
constexpr uint32_t SW_N = 64;  // SWIFFT n: degree of alpha^n + 1
constexpr uint32_t SW_M = 16;  // SWIFFT m: number of key / input polynomials
constexpr int64_t T     = 256; // SWIFFT q = BFV plaintext modulus

constexpr int APP_LEVELS           = 14;  // the toolkit's context, as in main.cpp
constexpr int START_LEVEL          = 12;  // as in main.cpp (startinglevel)
constexpr uint32_t SLOTS           = SW_N * SW_M / 2;  // 512 bridge slots: 1024 coefficients
constexpr uint32_t NCOEF           = 2 * SLOTS;
constexpr uint32_t BR_SCALE_BITS   = 47;
constexpr uint32_t BR_LEVELS_AFTER_BRIDGE = 1;  // --dec bridge: decoding output keeps 2 towers
constexpr bool BR_CLEAN_BRIDGE          = false;  // --dec bridge: clean the bits y^2(3 - 2y) before decoding
constexpr uint32_t BR_BETWEEN_BRIDGE      = BR_CLEAN_BRIDGE ? 2 : 0;  // --dec bridge: mask + clean between bootstrap and decoding (the
// mask's rescale merges with the clean's square: 2 levels)
constexpr uint32_t BR_LEVELS_AFTER = 9;  // levels kept after the bootstrap: the bytes must land in the app low enough
// for reshape (1) + decompose8bits' Chebyshev (DEC_DEPTH) before its binboot.
// Each level here also moves the bridge's decoding level up by one, so the
// import needs more modulus: 9 fits because the reorder runs before binboot
constexpr uint32_t DEC_DEPTH       = 9;  // degree-441 Chebyshev in decompose8bits: 8 levels + 1 unrescaled product
constexpr uint32_t BR_PRE_LEVELS   = 2;  // bridge levels before decoding: clean y^2 (3 - 2y)
constexpr uint32_t ORDER           = 1;
constexpr uint32_t ORDER_BITS      = 2;   // --dec bridge: Hermite order of the bit tables. They are steep (bit 0
// alternates at every step): with order 1 the bootstrap's error comes out
// amplified ~10^4 (bits +-0.1); order 2 makes the interpolant flat at the
// integers
constexpr uint64_t LUT_SCALE       = 32;  // identity table on Z_256, outputs / 32 (as OpenFHE's 8-bit example)
const std::vector<uint32_t> LEVEL_BUDGET = {3, 3};
constexpr SecretKeyDist SECRET_DIST      = SPARSE_ENCAPSULATED;

// ---------------------------------------------------------------- one-time signature parameters
constexpr uint32_t OTS_N           = 512;            // degree of R_O = Z_P[X]/(X^512 + 1)
constexpr uint32_t OTS_W           = OTS_N;          // w: ||m1||_1 <= 512 (every binary message)
constexpr uint32_t OTS_SLOTS       = OTS_N / 2;      // 512 real values = 256 complex bridge slots
constexpr uint32_t OTS_LEVELS_AFTER = 1;             // decoding output keeps 2 towers (94 bits): BFV scale 2^54
const std::vector<uint32_t> OTS_LEVEL_BUDGET = {1, 1};  // dense linear transforms: natural coefficient order

struct OtsSet {
    const char* name;
    uint32_t M;      // signature polynomials
    uint32_t logP;   // P = 2^logP
    int64_t b;       // ||k1||_inf <= b, ||k2||_inf <= w b
};
const OtsSet OTS_SETS[2] = {{"short signature, N = 512", 9, 40, 24}, {"long signature, N = 512", 64, 36, 1}};

using Poly64 = std::vector<int64_t>;

int64_t Center(int64_t v, int64_t P) {  // representative in (-P/2, P/2]
    v %= P;
    if (v < 0)
        v += P;
    return v > P / 2 ? v - P : v;
}

// f * g mod (X^512 + 1, P); |f|, |g| < 2^40 and 512 terms: products in __int128
Poly64 OtsMul(const Poly64& f, const Poly64& g, int64_t P) {
    std::vector<__int128> h(OTS_N, 0);
    for (uint32_t u = 0; u < OTS_N; ++u) {
        if (f[u] == 0)
            continue;
        for (uint32_t v = 0; v < OTS_N; ++v) {
            const __int128 p = __int128(f[u]) * g[v];
            if (u + v < OTS_N)
                h[u + v] += p;
            else
                h[u + v - OTS_N] -= p;
        }
    }
    Poly64 out(OTS_N);
    for (uint32_t k = 0; k < OTS_N; ++k)
        out[k] = Center(int64_t(h[k] % P), P);
    return out;
}

Poly64 OtsAdd(const Poly64& f, const Poly64& g, int64_t P) {
    Poly64 out(OTS_N);
    for (uint32_t k = 0; k < OTS_N; ++k)
        out[k] = Center(f[k] + g[k], P);
    return out;
}

// FNV-1a 64 over the coefficients (each as int64, little endian), to compare with the notebook
uint64_t Fnv(const std::vector<Poly64>& polys) {
    uint64_t hsh = 1469598103934665603ULL;
    for (const auto& p : polys)
        for (int64_t c : p)
            for (int byte = 0; byte < 8; ++byte) {
                hsh ^= (uint64_t(c) >> (8 * byte)) & 0xff;
                hsh *= 1099511628211ULL;
            }
    return hsh;
}

// ---------------------------------------------------------------- key sharing (as in main_conv.cpp)

DCRTPoly CopySecret(const PrivateKey<DCRTPoly>& sk, const std::shared_ptr<DCRTPoly::Params>& params) {
    DCRTPoly s = sk->GetPrivateElement();
    s.SetFormat(Format::COEFFICIENT);
    const NativePoly& s0 = s.GetElementAtIndex(0);
    DCRTPoly out(params, Format::COEFFICIENT, true);
    for (size_t i = 0; i < out.GetNumOfElements(); ++i) {
        NativePoly tower       = out.GetElementAtIndex(i);
        const NativeInteger qi = tower.GetModulus();
        for (uint32_t k = 0; k < tower.GetLength(); ++k)
            tower[k] = (s0[k] == NativeInteger(0)) ? NativeInteger(0) :
                       (s0[k] == NativeInteger(1)) ? NativeInteger(1) : qi - NativeInteger(1);
        out.SetElementAtIndex(i, std::move(tower));
    }
    out.SetFormat(Format::EVALUATION);
    return out;
}

// The same secret key in another context, and a fresh public key for it (as PKEBase::KeyGenInternal does).
KeyPair<DCRTPoly> ShareKey(const PrivateKey<DCRTPoly>& sk, const CryptoContext<DCRTPoly>& target) {
    const auto cp       = std::dynamic_pointer_cast<CryptoParametersRLWE<DCRTPoly>>(target->GetCryptoParameters());
    const auto paramsPK = cp->GetParamsPK();
    DCRTPoly s          = CopySecret(sk, paramsPK);
    DCRTPoly::DugType dug;
    DCRTPoly a(dug, paramsPK, Format::EVALUATION);
    DCRTPoly e(cp->GetDiscreteGaussianGenerator(), paramsPK, Format::EVALUATION);
    e *= NativeInteger(cp->GetNoiseScale());
    DCRTPoly b = e - a * s;
    const size_t sizeQ = cp->GetElementParams()->GetParams().size(), sizePK = paramsPK->GetParams().size();
    if (sizePK > sizeQ)
        s.DropLastElements(sizePK - sizeQ);
    KeyPair<DCRTPoly> kp(std::make_shared<PublicKeyImpl<DCRTPoly>>(target),
                         std::make_shared<PrivateKeyImpl<DCRTPoly>>(target));
    kp.secretKey->SetPrivateElement(std::move(s));
    kp.publicKey->SetPublicElements({std::move(b), std::move(a)});
    kp.publicKey->SetKeyTag(kp.secretKey->GetKeyTag());
    return kp;
}

// ---------------------------------------------------------------- moving ciphertexts (as in main_conv.cpp)

Ciphertext<DCRTPoly> SwitchModulus(ConstCiphertext<DCRTPoly>& ct, ConstCiphertext<DCRTPoly>& shell) {
    const auto params = shell->GetElements()[0].GetParams();
    const auto polys  = SchemeletRLWEMP::ConvertCKKSToRLWE(ct, params->GetModulus());
    std::vector<DCRTPoly> elems{DCRTPoly(polys[0], params), DCRTPoly(polys[1], params)};
    for (auto& e : elems)
        e.SetFormat(Format::EVALUATION);
    auto out = shell->Clone();
    out->SetElements(std::move(elems));
    return out;
}

double Log2(const BigInteger& x) {
    if (x == BigInteger(0))
        return -INFINITY;
    const uint32_t msb = x.GetMSB(), shift = msb > 60 ? msb - 60 : 0;
    return shift + std::log2((x >> shift).ConvertToDouble());
}

double SwitchLog2(ConstCiphertext<DCRTPoly>& ct, ConstCiphertext<DCRTPoly>& shell, uint64_t factor) {
    return std::log2(shell->GetScalingFactor()) - std::log2(ct->GetScalingFactor()) +
           Log2(ct->GetElements()[0].GetModulus()) - Log2(shell->GetElements()[0].GetModulus()) +
           std::log2(double(factor));
}

Ciphertext<DCRTPoly> SwitchSlots(ConstCiphertext<DCRTPoly>& ct, ConstCiphertext<DCRTPoly>& shell,
                                 uint64_t factor = 1) {
    const double log2_c = SwitchLog2(ct, shell, factor);
    if (log2_c < 16.0 || log2_c > 1000.0)
        OPENFHE_THROW("SwitchSlots: scale ratio 2^" + std::to_string(log2_c) + " out of range");
    std::string digits(512, '\0');
    digits.resize(std::snprintf(digits.data(), digits.size(), "%.0f", std::exp2(log2_c)));
    const BigInteger c(digits);
    auto scaled                 = ct->Clone();
    std::vector<DCRTPoly> elems = scaled->GetElements();
    std::vector<NativeInteger> c_mod;
    for (const auto& tower : elems[0].GetParams()->GetParams())
        c_mod.emplace_back(c.Mod(BigInteger(tower->GetModulus().ConvertToInt())).ConvertToInt());
    for (auto& e : elems)
        e = e.Times(c_mod);
    scaled->SetElements(std::move(elems));
    return SwitchModulus(scaled, shell);
}

uint32_t BitRev(uint32_t j, uint32_t n) {
    uint32_t r = 0;
    for (uint32_t b = 1, top = n >> 1; b < n; b <<= 1, top >>= 1)
        if (j & b)
            r |= top;
    return r;
}

// the slot that slots-to-coefficients sends to coefficient k (and the functional bootstrap brings back from it)
uint32_t SlotOf(uint32_t k) {
    return k < SLOTS ? BitRev(k, SLOTS) : SLOTS + BitRev(k - SLOTS, SLOTS);
}

// ---------------------------------------------------------------- diagnostics

std::string Where(ConstCiphertext<DCRTPoly>& ct) {
    char buf[160];
    std::snprintf(buf, sizeof(buf), "level %2zu, %2zu towers, scale 2^%.1f (degree %zu), %u slots",
                  size_t(ct->GetLevel()), size_t(ct->GetElements()[0].GetNumOfElements()),
                  std::log2(ct->GetScalingFactor()), size_t(ct->GetNoiseScaleDeg()), ct->GetSlots());
    return buf;
}

double BfvBudget(ConstCiphertext<DCRTPoly>& ct, const PrivateKey<DCRTPoly>& sk, int64_t tmod = T) {
    const auto& c    = ct->GetElements();
    const DCRTPoly s = sk->GetPrivateElement();
    DCRTPoly phase = c[0], spow = s;
    for (size_t i = 1; i < c.size(); ++i) {
        phase += c[i] * spow;
        spow = spow * s;
    }
    phase.SetFormat(Format::COEFFICIENT);
    const Poly p       = phase.CRTInterpolate();
    const BigInteger Q = p.GetModulus(), half = Q >> 1, t = BigInteger(uint64_t(tmod));
    BigInteger worst(0);
    for (uint32_t k = 0; k < p.GetLength(); ++k) {
        BigInteger r = (p[k] * t).Mod(Q);
        if (r > half)
            r = Q - r;
        if (r > worst)
            worst = r;
    }
    return Log2(half) - Log2(worst);
}

double Sec(std::chrono::steady_clock::time_point t0) {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
}

// ---------------------------------------------------------------- BFV with t > 2^32
// OpenFHE's coefficient encoding refuses plaintext moduli above 32 bits (encodeVec checks t/2 <= INT32_MAX, whatever
// the values), so for t = P = 2^36 or 2^40 the plaintext operations are done on the ciphertext polynomials directly:
// ct x pt multiplies both components by the integer polynomial (what BFV EvalMult(ct, pt) does), ct + pt adds
// floor(Q/t) * pt to c0, and decryption is round(t * phase / Q) mod t. The values (K, bits) are small anyway.

// an integer polynomial (entries |v| < 2^62) in the ciphertext's RNS basis, EVALUATION format
DCRTPoly IntsToDcrt(const std::vector<int64_t>& v, const std::shared_ptr<DCRTPoly::Params>& params) {
    DCRTPoly out(params, Format::COEFFICIENT, true);
    for (size_t i = 0; i < out.GetNumOfElements(); ++i) {
        NativePoly tower       = out.GetElementAtIndex(i);
        const NativeInteger qi = tower.GetModulus();
        for (uint32_t k = 0; k < tower.GetLength() && k < v.size(); ++k) {
            const NativeInteger a(uint64_t(v[k] < 0 ? -v[k] : v[k]));
            const NativeInteger r = a.Mod(qi);
            tower[k] = (v[k] < 0 && r != NativeInteger(0)) ? qi - r : r;
        }
        out.SetElementAtIndex(i, std::move(tower));
    }
    out.SetFormat(Format::EVALUATION);
    return out;
}

// an all-zero ciphertext of a BFV context (template for SwitchModulus)
Ciphertext<DCRTPoly> BfvShell(const CryptoContext<DCRTPoly>& ctx, const PrivateKey<DCRTPoly>& sk) {
    const auto params = ctx->GetCryptoParameters()->GetElementParams();
    auto ct           = std::make_shared<CiphertextImpl<DCRTPoly>>(ctx);
    ct->SetElements({DCRTPoly(params, Format::EVALUATION, true), DCRTPoly(params, Format::EVALUATION, true)});
    ct->SetEncodingType(COEF_PACKED_ENCODING);
    ct->SetKeyTag(sk->GetKeyTag());
    return ct;
}

// ct * A (plaintext integer polynomial)
Ciphertext<DCRTPoly> BfvMulPlain(ConstCiphertext<DCRTPoly>& ct, const std::vector<int64_t>& A) {
    auto out                    = ct->Clone();
    std::vector<DCRTPoly> elems = out->GetElements();
    const DCRTPoly a            = IntsToDcrt(A, elems[0].GetParams());
    for (auto& e : elems)
        e *= a;
    out->SetElements(std::move(elems));
    return out;
}

// ct + B (plaintext integer polynomial, plaintext modulus t): c0 += floor(Q/t) B
Ciphertext<DCRTPoly> BfvAddPlain(ConstCiphertext<DCRTPoly>& ct, const std::vector<int64_t>& B, uint64_t t) {
    auto out                    = ct->Clone();
    std::vector<DCRTPoly> elems = out->GetElements();
    const BigInteger delta      = elems[0].GetModulus() / BigInteger(t);
    std::vector<NativeInteger> delta_mod;
    for (const auto& tower : elems[0].GetParams()->GetParams())
        delta_mod.emplace_back(delta.Mod(BigInteger(tower->GetModulus().ConvertToInt())).ConvertToInt());
    elems[0] += IntsToDcrt(B, elems[0].GetParams()).Times(delta_mod);
    out->SetElements(std::move(elems));
    return out;
}

// decryption: centered round(t * phase / Q) mod t, all N coefficients
std::vector<int64_t> BfvDecrypt(ConstCiphertext<DCRTPoly>& ct, const PrivateKey<DCRTPoly>& sk, uint64_t tmod) {
    const auto& c    = ct->GetElements();
    const DCRTPoly s = sk->GetPrivateElement();
    DCRTPoly phase = c[0], spow = s;
    for (size_t i = 1; i < c.size(); ++i) {
        phase += c[i] * spow;
        spow = spow * s;
    }
    phase.SetFormat(Format::COEFFICIENT);
    const Poly p       = phase.CRTInterpolate();
    const BigInteger Q = p.GetModulus(), half = Q >> 1, t = BigInteger(tmod);
    std::vector<int64_t> out(p.GetLength());
    for (uint32_t k = 0; k < p.GetLength(); ++k) {
        const BigInteger m = ((p[k] * t + half) / Q).Mod(t);  // round(t x / Q) mod t, x in [0, Q)
        int64_t v          = int64_t(m.ConvertToInt());
        out[k]             = v > int64_t(tmod / 2) ? v - int64_t(tmod) : v;
    }
    return out;
}

// ---------------------------------------------------------------- SWIFFT in the clear

// sum_i a_i * x_i mod (alpha^64 + 1, 256)
std::vector<int64_t> SwifftClear(const std::vector<std::vector<int64_t>>& a, const std::vector<std::vector<int64_t>>& x) {
    std::vector<int64_t> z(SW_N, 0);
    for (uint32_t i = 0; i < SW_M; ++i)
        for (uint32_t u = 0; u < SW_N; ++u)
            for (uint32_t v = 0; v < SW_N; ++v)
                z[(u + v) % SW_N] += (u + v < SW_N ? 1 : -1) * a[i][u] * x[i][v];
    for (auto& c : z)
        c = ((c % T) + T) % T;
    return z;
}

// ---------------------------------------------------------------- main

int main(int argc, char* argv[]) {
    std::cout << std::unitbuf;
    int ring_log  = 12;
    int BITS      = 32;  // word size of the input integers
    bool NO_SQRT  = false;  // --no-sqrt 1: MEV without the square root, (X * Y * ext * g - X) / 997
    bool MEV      = true;  // --input mev: SWIFFT input = the MEV experiment's result instead of a + b
    int OTS_SET   = 1;      // --ots 1|2: parameter set of the one-time signature (Table 1, rows with SWIFFT)
    bool DEC_BRIDGE = true; // --dec bridge|app: where the SWIFFT digest is decomposed into bits (see the header)
    uint64_t seed = std::random_device{}();
    seed = 1;
    for (int i = 1; i + 1 < argc; i += 2) {
        const std::string arg = argv[i];
        if (arg == "--ring")
            ring_log = std::stoi(argv[i + 1]);
        else if (arg == "--seed")
            seed = std::stoull(argv[i + 1]);
        else if (arg == "--bits")
            BITS = std::stoi(argv[i + 1]);
        else if (arg == "--no-sqrt")
            NO_SQRT = (std::string(argv[i + 1]) == "1");
        else if (arg == "--input")
            MEV = std::string(argv[i + 1]) == "mev";
        else if (arg == "--ots")
            OTS_SET = std::stoi(argv[i + 1]);
        else if (arg == "--dec")
            DEC_BRIDGE = std::string(argv[i + 1]) != "app";
    }
    if (ring_log < 12 || ring_log > 16 || (BITS != 32 && BITS != 64) || (OTS_SET != 1 && OTS_SET != 2)) {
        std::cerr << "--ring must be in 12..16, --bits 32 or 64, --ots 1 or 2\n";
        return 2;
    }

    const uint32_t N    = 1u << ring_log;
    const uint32_t STEP = N / NCOEF;  // BFV coefficient of sub-ring position k: k * STEP
    // one-time signature: parameter set, BFV(t = P) packing
    const OtsSet& ots      = OTS_SETS[OTS_SET - 1];
    const int64_t PO       = int64_t(1) << ots.logP;  // the OTS modulus P
    const int64_t WB       = int64_t(OTS_W) * ots.b;
    const uint32_t STEP_O  = N / OTS_N;                       // alpha = Y^STEP_O
    const uint32_t S_O     = STEP_O;                          // signature polynomials per BFV ciphertext
    const uint32_t NCT_O   = (ots.M + S_O - 1) / S_O;         // BFV ciphertexts for the signature
    std::cout << "OpenFHE " << GetOPENFHEVersion() << ", N = 2^" << ring_log << (ring_log < 16 ? " (toy size)" : "")
              << ", SWIFFT n = " << SW_N << ", m = " << SW_M << ", q = " << T << ", seed " << seed << "\n"
              << "OTS set " << OTS_SET << " (" << ots.name << "): N = " << OTS_N << ", M = " << ots.M << ", P = 2^"
              << ots.logP << ", w = " << OTS_W << ", b = " << ots.b << ", ||sig||_inf <= 2wb = " << 2 * WB << "; "
              << S_O << " signature polynomials per BFV ciphertext, " << NCT_O << " ciphertexts\n"
              << "decomposition: " << (DEC_BRIDGE ? "in the bridge (multi-value bootstrap, 8 bit tables)" :
                                       "in the app (identity bootstrap + decompose8bits)") << "\n";
    auto t0            = std::chrono::steady_clock::now();
    const auto t_start = t0;  // for the total runtime at the end

    // ---- the toolkit's context ----
    CKKSController cc;
    cc.generate_context_for_bootstrapping(N, APP_LEVELS);
    cc.generate_rotations_for_additions(BITS * 2);
    if (MEV) {  // as main.cpp sets up for multiplication, division and square root
        cc.generate_rotations_for_multiplications(BITS);
        cc.generate_rotations_for_bit_length(BITS);
        cc.generate_precomputations_for_multiplications(BITS, N);
    }
    // bit reversal inside slots 0..31: slot j -> slot BitRev_32(j) = rotation by j - BitRev_32(j) (left > 0)
    std::map<int, std::vector<uint32_t>> perm;  // shift -> source slots
    for (uint32_t j = 0; j < uint32_t(BITS); ++j)
        perm[int(j) - int(SlotOf(SW_M * j))].push_back(j);
    std::vector<int> app_rot;
    for (const auto& [shift, src] : perm)
        if (shift != 0)
            app_rot.push_back(shift);
    for (uint32_t r = NCOEF; r < N / 2; r <<= 1)  // fold N/2 slots to period 1024
        app_rot.push_back(int(r));
    for (uint32_t r = OTS_N; r < N / 2; r <<= 1)  // OTS: fold N/2 slots to period 512
        app_rot.push_back(int(r));
    // reshape for decompose8bits: z_j from slot SlotOf(16 j) to slot 8 j (shift src - dest), then copy to 8j+1..8j+7
    std::map<int, std::vector<uint32_t>> reshape;  // shift -> j
    for (uint32_t j = 0; j < SW_N; ++j)
        reshape[int(SlotOf(SW_M * j)) - int(8 * j)].push_back(j);
    for (const auto& [shift, js] : reshape)
        if (shift != 0)
            app_rot.push_back(shift);
    for (int r : {-1, -2, -4})
        app_rot.push_back(r);
    std::sort(app_rot.begin(), app_rot.end());
    app_rot.erase(std::unique(app_rot.begin(), app_rot.end()), app_rot.end());
    cc.generate_rotation_keys(app_rot);
    const auto app           = cc.get_context();
    const auto& kpApp        = cc.get_key_pair();
    const uint32_t app_depth = app->GetCryptoParameters()->GetElementParams()->GetParams().size() - 1;

    // ---- bridge CKKS context: decoding (to BFV) and functional bootstrapping ----
    // --dec app: identity table, output / 32, BR_LEVELS_AFTER levels kept for the app (decompose8bits there).
    // --dec bridge: the 8 tables x -> bit k of x (multi-value bootstrap: one precomputation, 8 series). One decoding
    // setup for 512 slots serves everything, scaled for POut = P: the SWIFFT input decoding asks postScaling P / 256
    // (exact integer) to land at t = 256. Between the bootstrap and the decoding: mask + clean = 2 levels,
    // declared as depthLeveledComputation; after the decoding 2 towers (BR_LEVELS_AFTER_BRIDGE = 1).
    const auto lut = GetHermiteTrigCoefficients([](int64_t x) { return x; }, T, ORDER, double(LUT_SCALE));
    std::vector<std::decay_t<decltype(lut)>> lut_bits;
    for (uint32_t k = 0; k < 8; ++k)
        lut_bits.push_back(GetHermiteTrigCoefficients([k](int64_t x) { return (x >> k) & 1; }, T, ORDER_BITS, 1.0));
    const auto& lut_setup     = DEC_BRIDGE ? lut_bits[0] : lut;  // the setup only reads the degree (for the depth)
    const uint32_t order_br   = DEC_BRIDGE ? ORDER_BITS : ORDER;
    const uint32_t fbt_depth  = FHECKKSRNS::GetFBTDepth(LEVEL_BUDGET, lut_setup, BigInteger(T), order_br, SECRET_DIST);
    const uint32_t lvls_after = DEC_BRIDGE ? BR_LEVELS_AFTER_BRIDGE : BR_LEVELS_AFTER;
    // depthLeveledComputation. With Hermite order > 1 the series takes one level more than GetFBTDepth counts
    // (measured): it is added here, as if it were part of the leveled computation
    const uint32_t br_dl = DEC_BRIDGE ? BR_BETWEEN_BRIDGE + (ORDER_BITS > 1 ? 1 : 0) : 0;
    const uint32_t br_depth   = lvls_after + br_dl + fbt_depth;
    const BigInteger q_in = BigInteger(1) << BR_SCALE_BITS;
    CCParams<CryptoContextCKKSRNS> pbr;
    pbr.SetSecretKeyDist(SECRET_DIST);
    pbr.SetSecurityLevel(HEStd_NotSet);
    pbr.SetRingDim(N);
    pbr.SetScalingModSize(BR_SCALE_BITS);
    pbr.SetFirstModSize(BR_SCALE_BITS);
    pbr.SetScalingTechnique(FLEXIBLEAUTO);
    pbr.SetNumLargeDigits(3);
    pbr.SetBatchSize(SLOTS);
    pbr.SetMultiplicativeDepth(br_depth);
    auto br = GenCryptoContext(pbr);
    for (auto f : {PKE, KEYSWITCH, LEVELEDSHE, ADVANCEDSHE, FHE})
        br->Enable(f);
    const auto kpBr = ShareKey(kpApp.secretKey, br);
    const BigInteger pout_br = DEC_BRIDGE ? (BigInteger(1) << ots.logP) : BigInteger(T);
    br->EvalFBTSetup(lut_setup, SLOTS, BigInteger(T), pout_br, q_in, kpBr.publicKey, {0, 0}, LEVEL_BUDGET, lvls_after,
                     br_dl, order_br);
    br->EvalBootstrapKeyGen(kpBr.secretKey, SLOTS);
    br->EvalMultKeyGen(kpBr.secretKey);
    // decoding plaintexts at level depthBT - levelBudget[1], depthBT = FBT depth + depthLeveledComputation
    const uint32_t decode_level   = fbt_depth + br_dl - LEVEL_BUDGET[1];
    const uint64_t in_post_scale  = DEC_BRIDGE ? (uint64_t(1) << (ots.logP - 8)) : 1;  // SWIFFT input: P / 256
    // --dec bridge: bit k of z_j goes from slot SlotOf(16 j) to slot SlotOf(16 j + 2 k) = SlotOf(16 j) + 32 BitRev_8(k)
    // (one rotation per k, the same for every j); the decoding then puts it at coefficient 2 (8 j + k) of the
    // 1024-coefficient sub-ring: alpha = Y^2, m1 coefficient i = 8 j + k, at BFV coefficient i * N / 512 as in --dec app
    if (DEC_BRIDGE) {
        std::vector<int32_t> br_rot;
        for (uint32_t k = 1; k < 8; ++k)
            br_rot.push_back(-int32_t(32 * BitRev(k, 8)));
        br->EvalRotateKeyGen(kpBr.secretKey, br_rot);
        for (uint32_t j = 0; j < SW_N; ++j)
            for (uint32_t k = 0; k < 8; ++k)
                if (SlotOf(SW_M * j + 2 * k) != SlotOf(SW_M * j) + 32 * BitRev(k, 8))
                    OPENFHE_THROW("bit layout: slot formula does not hold");
    }
    // --dec app: a second decoding precomputation in the same bridge, for 256 slots, scaled for POut = P (only
    // EvalHomDecoding uses it), dense {1, 1}: natural order. Decoding output: bit * Q'/P with Q' = 2 towers.
    // depthLeveledComputation (unused otherwise) moves the decoding to the bottom of the chain, so that only
    // 1 + OTS_LEVELS_AFTER towers remain and the import into the bridge is cheap.
    const uint32_t ots_fbt_depth =
            FHECKKSRNS::GetFBTDepth(OTS_LEVEL_BUDGET, lut, BigInteger(T), ORDER, SECRET_DIST);
    const uint32_t ots_dl = br_depth - ots_fbt_depth - OTS_LEVELS_AFTER;
    if (!DEC_BRIDGE) {
        br->EvalFBTSetup(lut, OTS_SLOTS, BigInteger(T), BigInteger(1) << ots.logP, q_in, kpBr.publicKey, {0, 0},
                         OTS_LEVEL_BUDGET, OTS_LEVELS_AFTER, ots_dl, ORDER);
        br->EvalBootstrapKeyGen(kpBr.secretKey, OTS_SLOTS);
    }
    const uint32_t decode_level_o = DEC_BRIDGE ? decode_level : ots_fbt_depth + ots_dl - OTS_LEVEL_BUDGET[1];

    // ---- BFV context, t = 256 (no relinearization key: the BFV part has no ct*ct) ----
    CCParams<CryptoContextBFVRNS> pbfv;
    pbfv.SetPlaintextModulus(T);
    pbfv.SetMultiplicativeDepth(1);
    pbfv.SetRingDim(N);
    pbfv.SetSecurityLevel(HEStd_NotSet);
    auto bfv = GenCryptoContext(pbfv);
    for (auto f : {PKE, KEYSWITCH, LEVELEDSHE})
        bfv->Enable(f);
    const auto kpBfv = ShareKey(kpApp.secretKey, bfv);

    // ---- BFV context for the one-time signature, t = P (coefficient encoding; no ct*ct) ----
    CCParams<CryptoContextBFVRNS> pots;
    pots.SetPlaintextModulus(uint64_t(PO));
    pots.SetMultiplicativeDepth(1);
    pots.SetRingDim(N);
    pots.SetSecurityLevel(HEStd_NotSet);
    auto bfvO = GenCryptoContext(pots);
    for (auto f : {PKE, KEYSWITCH, LEVELEDSHE})
        bfvO->Enable(f);
    const auto kpBfvO = ShareKey(kpApp.secretKey, bfvO);

    const double t_setup = Sec(t0);  // contexts + keys
    const auto br_cp = std::dynamic_pointer_cast<CryptoParametersRNS>(br->GetCryptoParameters());
    std::cout << "app depth " << app_depth << ", bridge depth " << br_depth << " (log2 Q = "
              << br->GetCryptoParameters()->GetElementParams()->GetModulus().GetMSB() << ", log2 QP = "
              << br_cp->GetParamsQP()->GetModulus().GetMSB() << "), BFV log2 Q = "
              << bfv->GetCryptoParameters()->GetElementParams()->GetModulus().GetMSB() << ", OTS BFV log2 Q = "
              << bfvO->GetCryptoParameters()->GetElementParams()->GetModulus().GetMSB() << "\nsetup " << std::fixed
              << std::setprecision(1) << t_setup << " s\n\n"
              << std::defaultfloat;

    // ---- SWIFFT key (public) and input (secret bits) ----
    std::mt19937_64 rng(seed);
    std::vector<std::vector<int64_t>> a(SW_M, std::vector<int64_t>(SW_N)), x(SW_M, std::vector<int64_t>(SW_N));
    for (auto& ai : a)
        for (auto& c : ai)
            c = int64_t(rng() % T);
    const uint128_t wmask = (uint128_t(1) << BITS) - 1;

    // MEV experiment (experiment_mev in --bits 32 or 64): result = (sqrt(X * Y * ext * g) - X) / 997, every step mod
    // 2^bits as the toolkit's integers. Values scaled down from the 128-bit experiment so that X * Y * ext * g < 2^bits.
    const uint128_t mX   = BITS == 64 ? 15187039 : 1518, mY = BITS == 64 ? 11870 : 118;
    const uint128_t mExt = BITS == 64 ? 1284 : 12, mG = 997;
    auto isqrt = [](uint128_t v) {
        uint128_t r = uint128_t(std::sqrt((long double)v));
        while (r * r > v)
            --r;
        while ((r + 1) * (r + 1) <= v)
            ++r;
        return r;
    };
    const uint128_t m_t1 = (mX * mY) & wmask, m_t2 = (mExt * mG) & wmask, m_total = (m_t1 * m_t2) & wmask;
    const uint128_t m_sqrt = NO_SQRT ? m_total : isqrt(m_total), m_diff = (m_sqrt - mX) & wmask, m_res = m_diff / 997;

    const uint128_t ia = MEV ? 110001 : uint128_t(rng()) & wmask, ib = MEV ? 92391 : uint128_t(rng()) & wmask;
    const uint128_t isum = MEV ? m_res : (ia + ib) & wmask;  // the integer that goes into SWIFFT
    for (uint32_t j = 0; j < uint32_t(BITS); ++j)  // input bit k = x_(k/64)[k%64]: s fills x_0[0..bits-1], rest 0
        x[0][j] = int64_t((isum >> j) & 1);
    const auto z_want = SwifftClear(a, x);

    // ---- 1. the input integer in the toolkit: a + b, or the MEV experiment ----
    double t_enc = 0, t_add = 0;
    Ctxt craw;
    if (!MEV) {
        std::cout << "a = " << uint128_to_string(ia) << ", b = " << uint128_to_string(ib)
                  << ", s = a + b mod 2^" << BITS << " = " << uint128_to_string(isum) << "\n";
        t0            = std::chrono::steady_clock::now();
        const auto ca = cc.encrypt_single_int(ia, BITS, START_LEVEL);
        const auto cb = cc.encrypt_single_int(ib, BITS, START_LEVEL);
        t_enc         = Sec(t0);
        t0            = std::chrono::steady_clock::now();
        craw          = cc.add_integer(ca, cb, BITS);
        t_add         = Sec(t0);
    }
    else {
        auto enc = [&](uint128_t v) {
            std::vector<uint128_t> vec{v};
            for (uint32_t i = 0; i + 1 < N / uint32_t(BITS * BITS); ++i)  // fill the other words with zeros
                vec.push_back(0);
            return cc.encrypt_multi_int(vec, BITS, 11);
        };
        auto show = [&](const char* what, const Ctxt& c, uint128_t want) {
            std::cout << "   " << std::left << std::setw(32) << what << std::right << cc.print_ints(c, BITS, 1)
                      << "  (expected " << uint128_to_string(want) << ")\n";
        };
        std::cout << "MEV: X = " << uint128_to_string(mX) << ", Y = " << uint128_to_string(mY)
                  << ", ext_price = " << uint128_to_string(mExt) << ", g = " << uint128_to_string(mG) << "\n";
        t0            = std::chrono::steady_clock::now();
        const auto cX = enc(mX), cY = enc(mY), cExt = enc(mExt), cG = enc(mG);
        t_enc         = Sec(t0);
        t0            = std::chrono::steady_clock::now();
        const auto term1 = cc.mul_integer(cX, cY, BITS, BITS, 1, 1, false);
        const auto term2 = cc.mul_integer(cExt, cG, BITS, BITS, 1, 1, false);
        const auto total = cc.mul_integer(term1, term2, BITS, BITS, 1, 1, false);
        const double t_mul = Sec(t0);
        t0 = std::chrono::steady_clock::now();
        // clean the product's bits first (3x^2 - 2x^3): square_root_integer is sensitive to their error
        const auto root  = NO_SQRT ? total : cc.square_root_integer(cc.clean(total), BITS, 1);
        const double t_sqrt = Sec(t0);
        t0 = std::chrono::steady_clock::now();
        auto diff        = cc.binboot(cc.sub_integer(root, cX, BITS));
        {  // sub_integer leaves its borrow in slot BITS; div_integer adds rot(num, -BITS), which carries that slot
            // into the quotient (as 2^(BITS - bit_width(997))): keep only bits 0..BITS-1 of the word
            std::vector<double> m(N / 2, 0.0);
            std::fill(m.begin(), m.begin() + BITS, 1.0);
            diff = cc.mult(diff, m);
        }
        const auto res   = cc.div_integer(diff, uint128_t(997), BITS, 1);
        const double t_div = Sec(t0);
        t_add = t_mul + t_sqrt + t_div;
        craw  = res;
        show("X * Y:", term1, m_t1);
        show("ext * g:", term2, m_t2);
        show("X * Y * ext * g:", total, m_total);
        if (!NO_SQRT)
            show("sqrt(X * Y * ext * g):", root, m_sqrt);
        show("sqrt(...) - X:", diff, m_diff);
        show("(sqrt(...) - X) / 997:", res, m_res);
        std::cout << "   times: 3 multiplications " << std::fixed << std::setprecision(1) << t_mul << " s, square root "
                  << t_sqrt << " s, subtraction + binboot + division " << t_div << " s" << std::defaultfloat << "\n";
    }

    // reorder for the bridge: bit j -> slot SlotOf(16 j); drops the carry and all slots >= bits (one level). Done
    // BEFORE binboot: binboot is slot-wise, so the order does not matter to it, and it gives back the level the masks
    // use. After binboot the ciphertext has 36 bits more modulus for the import into the bridge, which is what lets
    // the bridge keep BR_LEVELS_AFTER levels for the decomposition.
    t0 = std::chrono::steady_clock::now();
    Ctxt cperm;
    for (const auto& [shift, src] : perm) {
        std::vector<double> m(N / 2, 0.0);
        for (uint32_t j : src)
            m[j] = 1.0;
        auto part = cc.mult(craw, m);
        if (shift != 0)
            part = cc.rot(part, shift);
        cperm = cperm ? cc.add(cperm, part) : part;
    }
    const double t_perm = Sec(t0);

    t0              = std::chrono::steady_clock::now();
    const auto csum = cc.binboot(cperm);
    const double t_bb  = Sec(t0);
    const double add_s = t_add + t_bb;
    uint128_t got_sum = 0;  // bit j of s now sits in slot SlotOf(16 j)
    {
        const auto v = cc.decode(cc.decrypt(csum));
        for (int j = BITS - 1; j >= 0; --j)
            got_sum = (got_sum << 1) | uint128_t(v[SlotOf(SW_M * j)] > 0.5);
    }
    std::cout << "1. a + b (add_integer + reorder + binboot): " << std::fixed << std::setprecision(1)
              << add_s + t_perm << " s, " << std::defaultfloat << Where(csum) << "\n   decrypted s mod 2^" << BITS
              << " = " << uint128_to_string(got_sum) << (got_sum == isum ? " ok" : " WRONG") << "\n";

    // templates (reusable, not timed): a bridge ciphertext at the import level, a BFV ciphertext
    auto shell_br = br->Encrypt(kpBr.publicKey, br->MakeCKKSPackedPlaintext(std::vector<double>(NCOEF, 0.0), 1,
                                                                            decode_level - BR_PRE_LEVELS, nullptr,
                                                                            NCOEF));
    const auto shell_bfv = bfv->Encrypt(kpBfv.publicKey, bfv->MakeCoefPackedPlaintext(std::vector<int64_t>{0}));

    // ---- 2. CKKS -> BFV ----
    Ctxt ct_in = csum;
    t0 = std::chrono::steady_clock::now();
    for (uint32_t r = NCOEF; r < N / 2; r <<= 1)  // fold N/2 slots to period 1024
        ct_in = cc.add(ct_in, cc.rot(ct_in, int(r)));
    ct_in->SetSlots(NCOEF);
    const double t_fold = Sec(t0);

    t0                       = std::chrono::steady_clock::now();
    const double import_log2 = SwitchLog2(ct_in, shell_br, 1);
    auto y                   = SwitchSlots(ct_in, shell_br);
    const double t_import    = Sec(t0);
    const auto y_in          = y->Clone();
    t0 = std::chrono::steady_clock::now();
    {  // clean the bits at the bridge's precision: y^2 (3 - 2y)
        auto sq = br->EvalSquare(y);
        auto t  = br->EvalAdd(br->EvalNegate(br->EvalAdd(y, y)), 3.0);
        y       = br->EvalMult(sq, t);
    }
    const double t_clean = Sec(t0);
    if (y->GetLevel() != decode_level - 1 || y->GetNoiseScaleDeg() != 2)
        OPENFHE_THROW("bridge: expected level " + std::to_string(decode_level - 1) + " degree 2 before decoding, got " +
                      Where(y));
    y->SetSlots(SLOTS);
    t0                    = std::chrono::steady_clock::now();
    const auto coeffs     = br->EvalHomDecoding(y, in_post_scale, 0);
    const double t_decode = Sec(t0);
    t0                    = std::chrono::steady_clock::now();
    const auto ct_x       = SwitchModulus(coeffs, shell_bfv);  // BFV, t = 256: x_i at offset i
    const double t_tobfv  = Sec(t0);
    const double to_bfv   = t_fold + t_import + t_clean + t_decode + t_tobfv;

    // ---- 3. BFV: z = x * P, P(Y) = sum_i a_i(Y^16) Y^(-i) ----
    t0 = std::chrono::steady_clock::now();
    std::vector<int64_t> P(N, 0);
    for (uint32_t i = 0; i < SW_M; ++i)
        for (uint32_t j = 0; j < SW_N; ++j) {
            const int64_t e = int64_t(SW_M * j) - int64_t(i);  // exponent of Y; Y^(-i) = -Y^(1024 - i)
            const uint32_t k = uint32_t((e + NCOEF) % NCOEF);
            const int64_t v  = (e < 0) ? (T - a[i][j]) % T : a[i][j];
            P[k * STEP]      = (P[k * STEP] + v) % T;
        }
    for (auto& v : P)  // coefficient encoding takes centered values
        if (v > T / 2)
            v -= T;
    const auto ptP        = bfv->MakeCoefPackedPlaintext(P);  // depends only on the public key a_i: reusable
    const double t_encode = Sec(t0);
    t0                    = std::chrono::steady_clock::now();
    const auto ct_z       = bfv->EvalMult(ct_x, ptP);
    const double mult_s   = Sec(t0);

    // ---- 7 (offline). one-time signature keys, in the clear: h (public), K = [k1 | k2] (secret), Kh = h K (public)
    std::mt19937_64 rng_o(seed + 1);
    std::vector<Poly64> h(ots.M, Poly64(OTS_N)), k1(ots.M, Poly64(OTS_N)), k2(ots.M, Poly64(OTS_N));
    for (auto& hi : h)
        for (auto& c : hi)
            c = Center(int64_t(rng_o() % uint64_t(PO)), PO);
    for (auto& ki : k1)
        for (auto& c : ki)
            c = int64_t(rng_o() % uint64_t(2 * ots.b + 1)) - ots.b;
    for (auto& ki : k2)
        for (auto& c : ki)
            c = int64_t(rng_o() % uint64_t(2 * WB + 1)) - WB;
    Poly64 kh1(OTS_N, 0), kh2(OTS_N, 0);
    for (uint32_t i = 0; i < ots.M; ++i) {
        kh1 = OtsAdd(kh1, OtsMul(h[i], k1[i], PO), PO);
        kh2 = OtsAdd(kh2, OtsMul(h[i], k2[i], PO), PO);
    }
    // the message: m1 = bits of z, coefficient i = bit i % 8 of z_(i / 8)
    Poly64 m1(OTS_N);
    for (uint32_t i = 0; i < OTS_N; ++i)
        m1[i] = (z_want[i / 8] >> (i % 8)) & 1;
    std::vector<Poly64> sig_want(ots.M);
    for (uint32_t i = 0; i < ots.M; ++i)
        sig_want[i] = OtsAdd(OtsMul(k1[i], m1, PO), k2[i], PO);
    // plaintexts K1_c(Y) = sum_u k1_(c S_O + u)(Y^STEP_O) Y^u, K2_c likewise: depend only on K, offline
    t0 = std::chrono::steady_clock::now();
    std::vector<std::vector<int64_t>> ptK1, ptK2;
    for (uint32_t c = 0; c < NCT_O; ++c) {
        std::vector<int64_t> A(N, 0), B(N, 0);
        for (uint32_t u = 0; u < S_O && c * S_O + u < ots.M; ++u)
            for (uint32_t t = 0; t < OTS_N; ++t) {
                A[t * STEP_O + u] = k1[c * S_O + u][t];
                B[t * STEP_O + u] = k2[c * S_O + u][t];
            }
        ptK1.push_back(std::move(A));
        ptK2.push_back(std::move(B));
    }
    const double t_encode_o = Sec(t0);
    const auto shell_bfv_o  = BfvShell(bfvO, kpBfvO.secretKey);  // template, not timed

    // ---- 4. lift the BFV result into the bridge (both modes) ----
    t0                  = std::chrono::steady_clock::now();
    const auto rlwe     = SchemeletRLWEMP::ConvertCKKSToRLWE(ct_z, q_in);
    const auto lifted   = SchemeletRLWEMP::ConvertRLWEToCKKS(*br, rlwe, kpBr.publicKey, q_in, SLOTS, br_depth);
    const double t_lift = Sec(t0);
    const auto q0       = SchemeletRLWEMP::GetElementParams(kpBr.secretKey, br_depth)->GetModulus();

    // filled by --dec app (steps 4-6, 7a)
    Ciphertext<DCRTPoly> boot, shell_app, back, ct_out, ct_bits, cm, yo;
    std::vector<double> keep(NCOEF, 0.0);
    double fbt_s = 0, t_toapp = 0, t_mask = 0, back_s = 0, t_reshape = 0, t_dec = 0;
    double t_fold_o = 0, t_import_o = 0, import_o_log2 = 0, t_clean_o = 0;
    std::string rs_where, cm_where, yo_where;
    // filled by --dec bridge
    double t_mvb_pre = 0, t_mvb = 0, t_layout = 0;
    Ciphertext<DCRTPoly> lay_check;  // the bits in the bridge, before decoding (1024-slot view)
    std::string mvb_where;
    // both
    Ciphertext<DCRTPoly> coeffs_o, ct_m;
    double t_decode_o = 0, t_tobfv_o = 0;

    if (!DEC_BRIDGE) {
        // ---- 4. BFV -> CKKS: functional bootstrap (identity mod 256, / 32), into the toolkit's context (x 32) ----
        t0    = std::chrono::steady_clock::now();
        boot  = br->EvalFBTNoDecoding(lifted, lut, 8, q0, ORDER);
        fbt_s = Sec(t0);

        // template in the app (not timed): the level with the most towers that still gives a >= 2^24 multiplier
        // the decomposition path needs reshape (1) + DEC_DEPTH levels and then binboot, which takes inputs up to
        // level depth - (levelBudget[1] + 1): so land at most at depth - 4 - 1 - DEC_DEPTH
        const uint32_t max_level = app_depth - LEVEL_BUDGET[1] - 1 - 1 - DEC_DEPTH;
        for (uint32_t level = 0; level <= max_level; ++level) {
            shell_app = app->Encrypt(kpApp.publicKey, app->MakeCKKSPackedPlaintext(std::vector<double>(NCOEF, 0.0), 1,
                                                                                   level, nullptr, NCOEF));
            if (SwitchLog2(boot, shell_app, LUT_SCALE) >= 24)
                break;
        }
        if (SwitchLog2(boot, shell_app, LUT_SCALE) < 24)
            OPENFHE_THROW("BFV -> CKKS: the bridge output has too little modulus for the app; increase BR_LEVELS_AFTER");
        t0      = std::chrono::steady_clock::now();
        back    = SwitchSlots(boot, shell_app, LUT_SCALE);
        t_toapp = Sec(t0);

        // ---- 5. the final ciphertext: keep the 64 output slots (offset 0), zero the cross terms ----
        for (uint32_t j = 0; j < SW_N; ++j)
            keep[SlotOf(SW_M * j)] = 1.0;
        t0     = std::chrono::steady_clock::now();
        ct_out = cc.mult(back, keep);
        t_mask = Sec(t0);
        back_s = t_toapp + t_mask;

        // ---- 6. bits of z in CKKS: reshape to 8 copies of y_j = 2 z_j / 255 - 1, then decompose8bits ----
        t0        = std::chrono::steady_clock::now();
        auto wide = back->Clone();
        wide->SetSlots(N / 2);  // the 1024 values repeat; the masks read the first copy only
        Ctxt rs;
        for (const auto& [shift, js] : reshape) {
            std::vector<double> m(N / 2, 0.0);
            for (uint32_t j : js)
                m[SlotOf(SW_M * j)] = 2.0 / 255.0;  // the scaling to [-1, 1] rides on the mask
            auto part = cc.mult(wide, m);
            if (shift != 0)
                part = cc.rot(part, shift);
            rs = rs ? cc.add(rs, part) : part;
        }
        for (int r : {-1, -2, -4})  // slot 8j -> slots 8j..8j+7
            rs = cc.add(rs, cc.rot(rs, r));
        rs        = app->EvalAdd(rs, -1.0);  // y = 2z/255 - 1; unused slots become -1, i.e. z = 0, bits 0
        t_reshape = Sec(t0);
        rs_where  = Where(rs);
        t0        = std::chrono::steady_clock::now();
        ct_bits   = cc.decompose8bits(rs, int(N / 2 / 8));
        t_dec     = Sec(t0);

        // ---- 7a. CKKS -> BFV(t = P): fold, switch into the bridge, clean, decode (natural order, POut = P) ----
        auto shell_br_o = br->Encrypt(kpBr.publicKey, br->MakeCKKSPackedPlaintext(std::vector<double>(OTS_N, 0.0), 1,
                                                                                  decode_level_o - BR_PRE_LEVELS,
                                                                                  nullptr, OTS_N));
        t0 = std::chrono::steady_clock::now();
        cm = ct_bits;
        for (uint32_t r = OTS_N; r < N / 2; r <<= 1)  // the other slots are ~0: period 512, slot i = bit i
            cm = cc.add(cm, cc.rot(cm, int(r)));
        cm->SetSlots(OTS_N);
        t_fold_o      = Sec(t0);
        cm_where      = Where(cm);
        t0            = std::chrono::steady_clock::now();
        import_o_log2 = SwitchLog2(cm, shell_br_o, 1);
        yo            = SwitchSlots(cm, shell_br_o);
        t_import_o    = Sec(t0);
        yo_where      = Where(yo);
        t0            = std::chrono::steady_clock::now();
        {  // y^2 (3 - 2y)
            auto sq = br->EvalSquare(yo);
            auto tt = br->EvalAdd(br->EvalNegate(br->EvalAdd(yo, yo)), 3.0);
            yo      = br->EvalMult(sq, tt);
        }
        t_clean_o = Sec(t0);
        if (yo->GetLevel() != decode_level_o - 1 || yo->GetNoiseScaleDeg() != 2)
            OPENFHE_THROW("OTS bridge: expected level " + std::to_string(decode_level_o - 1) +
                          " degree 2 before decoding, got " + Where(yo));
        yo->SetSlots(OTS_SLOTS);
        t0         = std::chrono::steady_clock::now();
        coeffs_o   = br->EvalHomDecoding(yo, 1, 0);
        t_decode_o = Sec(t0);
    }
    else {
        // ---- 4-6 (--dec bridge). multi-value bootstrap: the 8 tables bit_k share the precomputation ----
        t0               = std::chrono::steady_clock::now();
        const auto pows  = br->EvalMVBPrecompute(lifted, lut_bits[0], 8, q0, ORDER_BITS);
        t_mvb_pre        = Sec(t0);
        t0               = std::chrono::steady_clock::now();
        std::vector<Ciphertext<DCRTPoly>> bk;
        for (uint32_t k = 0; k < 8; ++k)
            bk.push_back(br->EvalMVBNoDecoding(pows, lut_bits[k], 8, ORDER_BITS));
        t_mvb     = Sec(t0);
        mvb_where = Where(bk[0]);
        // layout: keep the 64 slots SlotOf(16 j) (offset 0: the SWIFFT outputs; the rest are bits of cross terms)
        // and rotate bit k by 32 BitRev_8(k): slot SlotOf(16 j + 2 k). One level, 7 rotations
        t0 = std::chrono::steady_clock::now();
        std::vector<double> src(NCOEF, 0.0);
        for (uint32_t j = 0; j < SW_N; ++j)
            src[SlotOf(SW_M * j)] = 1.0;
        Ciphertext<DCRTPoly> lay;
        for (uint32_t k = 0; k < 8; ++k) {
            auto c = bk[k]->Clone();
            c->SetSlots(NCOEF);  // the bootstrap's 1024 real values, as SwitchSlots reads them in --dec app
            auto part = br->EvalMult(c, br->MakeCKKSPackedPlaintext(src, 1, c->GetLevel(), nullptr, NCOEF));
            const int32_t d = int32_t(32 * BitRev(k, 8));
            if (d != 0)
                part = br->EvalRotate(part, -d);
            lay = lay ? br->EvalAdd(lay, part) : part;
        }
        t_layout = Sec(t0);
        t0 = std::chrono::steady_clock::now();
        if (BR_CLEAN_BRIDGE) {  // y^2 (3 - 2y): bits to full precision, zeros stay zeros
            auto sq = br->EvalSquare(lay);
            auto tt = br->EvalAdd(br->EvalNegate(br->EvalAdd(lay, lay)), 3.0);
            lay     = br->EvalMult(sq, tt);
        }
        t_clean_o = Sec(t0);
        if (lay->GetLevel() != decode_level - 1 || lay->GetNoiseScaleDeg() != 2)
            OPENFHE_THROW("bridge bits: expected level " + std::to_string(decode_level - 1) +
                          " degree 2 before decoding, got " + Where(lay));
        lay_check = lay->Clone();
        yo_where  = Where(lay);
        lay->SetSlots(SLOTS);
        t0         = std::chrono::steady_clock::now();
        coeffs_o   = br->EvalHomDecoding(lay, 1, 0);  // POut = P: BFV(t = P), bit at coefficient 2 (8 j + k)
        t_decode_o = Sec(t0);
    }
    t0                    = std::chrono::steady_clock::now();
    ct_m                  = SwitchModulus(coeffs_o, shell_bfv_o);  // BFV, t = P: m1(Y^STEP_O)
    t_tobfv_o             = Sec(t0);
    const double to_bfv_o = t_fold_o + t_import_o + t_clean_o + t_decode_o + t_tobfv_o;

    // 7b. the signature: per ciphertext one ct x pt multiplication and one ct + pt addition
    t0 = std::chrono::steady_clock::now();
    std::vector<Ciphertext<DCRTPoly>> ct_sig;
    for (uint32_t c = 0; c < NCT_O; ++c)
        ct_sig.push_back(BfvAddPlain(BfvMulPlain(ct_m, ptK1[c]), ptK2[c], uint64_t(PO)));
    const double t_sign = Sec(t0);

    // ---- report ----
    auto bfv_coef = [&](ConstCiphertext<DCRTPoly>& ct, uint32_t k) {
        Plaintext pt;
        bfv->Decrypt(kpBfv.secretKey, ct, &pt);
        pt->SetLength(N);
        return ((pt->GetCoefPackedValue()[k] % T) + T) % T;
    };
    std::cout << "2. CKKS -> BFV: " << std::fixed << std::setprecision(2) << to_bfv << " s" << std::defaultfloat
              << " (switch multiplier 2^" << std::setprecision(4) << import_log2 << ")\n"
              << "   app, reordered + folded:   " << Where(ct_in) << "\n"
              << "   bridge, imported:          " << Where(y_in) << "\n"
              << "   bridge, after decoding:    " << Where(coeffs) << "\n";
    size_t in_ok = 0;
    for (uint32_t i = 0; i < SW_M; ++i)
        for (uint32_t j = 0; j < SW_N; ++j)
            in_ok += (bfv_coef(ct_x, (SW_M * j + i) * STEP) == x[i][j]);
    std::cout << "   BFV: " << in_ok << "/" << SW_N * SW_M << " input bits at their coefficients, noise budget "
              << std::setprecision(3) << BfvBudget(ct_x, kpBfv.secretKey) << " bits\n";

    size_t z_bfv_ok = 0;
    for (uint32_t j = 0; j < SW_N; ++j)
        z_bfv_ok += (bfv_coef(ct_z, SW_M * j * STEP) == z_want[j]);
    std::cout << "3. BFV x P (all 16 products + sum): " << std::setprecision(3) << mult_s * 1000 << " ms, "
              << z_bfv_ok << "/" << SW_N << " outputs correct, noise budget " << BfvBudget(ct_z, kpBfv.secretKey)
              << " bits\n";

    size_t z_ok = 0, garbage = 0, bits_ok = 0;
    double tail = 0;
    std::vector<int> bitvec(1024, 0);  // the final bit vector: slot / position 8j + k = bit k of z_j
    if (!DEC_BRIDGE) {
        Plaintext pt_out;
        {
            auto c = ct_out->Clone();
            app->Decrypt(kpApp.secretKey, c, &pt_out);
            pt_out->SetLength(NCOEF);
        }
        const auto out = pt_out->GetRealPackedValue();
        std::cout << "4. BFV -> CKKS: " << std::fixed << std::setprecision(2) << t_lift + fbt_s + back_s << " s"
                  << std::defaultfloat << "\n"
                  << "   bridge, after bootstrap:   " << Where(boot) << "\n"
                  << "   app, after switch:         " << Where(back) << " (multiplier 2^" << std::setprecision(4)
                  << SwitchLog2(boot, shell_app, LUT_SCALE) << ")\n\n";

        double max_err = 0, max_zero = 0;
        for (uint32_t j = 0; j < SW_N; ++j) {
            const double v = out[SlotOf(SW_M * j)];
            z_ok += (std::llround(v) == z_want[j]);
            max_err = std::max(max_err, std::abs(v - double(z_want[j])));
        }
        for (uint32_t s = 0; s < NCOEF; ++s)
            if (keep[s] == 0.0) {
                max_zero = std::max(max_zero, std::abs(out[s]));
                garbage += (std::abs(out[s]) > 0.5);
            }

        std::cout << "final CKKS ciphertext (toolkit context): " << Where(ct_out) << "\n"
                  << "z_j = SWIFFT output byte j, decrypted from slot OutSlot(j); expected in brackets\n";
        for (uint32_t j = 0; j < SW_N; ++j) {
            std::cout << "  z[" << std::setw(2) << j << "] slot " << std::setw(4) << SlotOf(SW_M * j) << ": "
                      << std::fixed << std::setprecision(4) << std::setw(9) << out[SlotOf(SW_M * j)] << " ["
                      << std::setw(3) << z_want[j] << "]" << std::defaultfloat << ((j % 4 == 3) ? "\n" : "   ");
        }
        std::cout << "\n" << z_ok << "/" << SW_N << " bytes round to the cleartext SWIFFT, max error " << std::scientific
                  << std::setprecision(1) << max_err << "; other " << NCOEF - SW_N << " slots: max |value| " << max_zero
                  << std::defaultfloat << "\n";
        // bits: slot 8j + k = bit k of z_j
        const auto bitv = cc.decode(cc.decrypt(ct_bits));
        double bit_err = 0;
        for (uint32_t j = 0; j < SW_N; ++j)
            for (uint32_t k = 0; k < 8; ++k) {
                const double v    = bitv[8 * j + k];
                const int64_t bit = (z_want[j] >> k) & 1;
                bits_ok += (std::llround(v) == bit);
                bit_err = std::max(bit_err, std::abs(v - double(bit)));
            }
        // slots after the 512 bits
        for (size_t sl = 8 * SW_N; sl < bitv.size(); ++sl)
            tail = std::max(tail, std::abs(bitv[sl]));
        std::cout << "\nbits of z (decompose8bits): reshaped input " << rs_where << "\n  output " << Where(ct_bits)
                  << "\n  slot 8j+k = bit k of z_j (LSB first); first 4 bytes:\n";
        for (uint32_t j = 0; j < 4; ++j) {
            std::cout << "  z[" << j << "] = " << std::setw(3) << z_want[j] << ": ";
            for (uint32_t k = 0; k < 8; ++k)
                std::cout << std::fixed << std::setprecision(3) << bitv[8 * j + k] << " ";
            std::cout << std::defaultfloat << "\n";
        }
        std::cout << "  " << bits_ok << "/" << 8 * SW_N << " bits correct, max error " << std::scientific
                  << std::setprecision(1) << bit_err << ", other slots max |value| " << tail << std::defaultfloat << "\n\n";

    }
    else {
        // the bits in the bridge before decoding: bit k of z_j at slot SlotOf(16 j + 2 k), all other slots 0
        Plaintext pt;
        auto c = lay_check->Clone();
        br->Decrypt(kpBr.secretKey, c, &pt);
        pt->SetLength(NCOEF);
        const auto v = pt->GetRealPackedValue();
        std::vector<bool> used(NCOEF, false);
        double bit_err = 0;
        for (uint32_t j = 0; j < SW_N; ++j)
            for (uint32_t k = 0; k < 8; ++k) {
                const uint32_t sl = SlotOf(SW_M * j + 2 * k);
                const int64_t bit = (z_want[j] >> k) & 1;
                used[sl]          = true;
                bits_ok += (std::llround(v[sl]) == bit);
                bit_err = std::max(bit_err, std::abs(v[sl] - double(bit)));
            }
        for (uint32_t sl = 0; sl < NCOEF; ++sl)
            if (!used[sl])
                tail = std::max(tail, std::abs(v[sl]));
        z_ok = SW_N;  // no byte stage in this mode
        std::cout << "4. BFV -> bits in the bridge (multi-value bootstrap, 8 tables): "
                  << std::fixed << std::setprecision(2) << t_lift + t_mvb_pre + t_mvb << " s" << std::defaultfloat
                  << "\n   bridge, after bootstrap:   " << mvb_where << "\n   bridge, bits laid out + clean: "
                  << yo_where << "\n   " << bits_ok << "/" << 8 * SW_N << " bits correct, max error "
                  << std::scientific << std::setprecision(1) << bit_err << ", other slots max |value| " << tail
                  << std::defaultfloat << "\n";
    }
    {  // the final bit vector, from the BFV(t = P) message: same print as the notebook's
        const auto v = BfvDecrypt(ct_m, kpBfvO.secretKey, uint64_t(PO));
        for (uint32_t i = 0; i < OTS_N; ++i)
            bitvec[i] = int(v[i * STEP_O]);
        std::cout << "\nfinal bit vector (slots 0..1023, rounded):\n";
        for (uint32_t sl = 0; sl < 1024; ++sl)
            std::cout << bitvec[sl] << ((sl + 1) % 64 == 0 ? "\n" : "");
        std::cout << "\n";
    }

    // ---- 7. report: the message in BFV(t = P), the signature, and its verification ----
    auto bfvO_coefs = [&](ConstCiphertext<DCRTPoly>& ct) { return BfvDecrypt(ct, kpBfvO.secretKey, uint64_t(PO)); };
    size_t m_ok = 0, m_stray = 0;  // bits at coefficients i * STEP_O; any nonzero coefficient elsewhere
    {
        const auto v = bfvO_coefs(ct_m);
        for (uint32_t k = 0; k < N; ++k) {
            if (k % STEP_O == 0)
                m_ok += (v[k] == m1[k / STEP_O]);
            else
                m_stray += (v[k] != 0);
        }
    }
    std::vector<Poly64> sig_got(ots.M, Poly64(OTS_N));
    double budget_sig = 1e9;
    for (uint32_t c = 0; c < NCT_O; ++c) {
        const auto v = bfvO_coefs(ct_sig[c]);
        for (uint32_t u = 0; u < S_O && c * S_O + u < ots.M; ++u)
            for (uint32_t t = 0; t < OTS_N; ++t)
                sig_got[c * S_O + u][t] = v[t * STEP_O + u];
        budget_sig = std::min(budget_sig, BfvBudget(ct_sig[c], kpBfvO.secretKey, PO));
    }
    size_t sig_ok = 0;
    for (uint32_t i = 0; i < ots.M; ++i)
        sig_ok += (sig_got[i] == sig_want[i]);
    // verification, as the TEE builder does after decryption: ||sig||_inf <= 2wb and h sig = Kh_1 m1 + Kh_2 mod P
    int64_t sig_norm = 0;
    for (const auto& p : sig_got)
        for (int64_t c : p)
            sig_norm = std::max(sig_norm, std::abs(c));
    Poly64 lhs(OTS_N, 0);
    for (uint32_t i = 0; i < ots.M; ++i)
        lhs = OtsAdd(lhs, OtsMul(h[i], sig_got[i], PO), PO);
    const Poly64 rhs  = OtsAdd(OtsMul(kh1, m1, PO), kh2, PO);
    const bool verify = (lhs == rhs) && sig_norm <= 2 * WB;
    // and a forgery check of the verifier itself: flipping one message bit must make it reject
    Poly64 m1x = m1;
    m1x[0] ^= 1;
    const bool reject_other = (OtsAdd(OtsMul(kh1, m1x, PO), kh2, PO) != lhs);

    std::cout << "7. one-time signature, set " << OTS_SET << " (" << ots.name << "): M = " << ots.M << ", P = 2^"
              << ots.logP << ", b = " << ots.b << "\n"
              << (DEC_BRIDGE ? "" : "   app, bits folded:          " + cm_where + "\n")
              << (DEC_BRIDGE ? "" : "   bridge, imported:          " + yo_where + " (switch multiplier 2^" +
                                    std::to_string(int(std::lround(import_o_log2))) + ")\n")
              << "   bridge, after decoding:    " << Where(coeffs_o) << "\n"
              << "   BFV(t = 2^" << ots.logP << "): " << m_ok << "/" << OTS_N << " message bits at coefficients i * "
              << STEP_O << ", " << m_stray << " stray nonzero coefficients, noise budget " << std::setprecision(3)
              << BfvBudget(ct_m, kpBfvO.secretKey, PO) << " bits\n"
              << "   sign (" << NCT_O << " x [ct x pt + pt]): " << std::setprecision(3) << t_sign * 1000 << " ms, "
              << sig_ok << "/" << ots.M << " signature polynomials equal to K m in the clear, noise budget "
              << budget_sig << " bits\n"
              << "   verify (decrypted sig): ||sig||_inf = " << sig_norm << " (bound 2wb = " << 2 * WB
              << "), h sig == Kh (m1, 1): " << ((lhs == rhs) ? "yes" : "NO") << " -> " << (verify ? "ACCEPT" : "REJECT")
              << "; same sig on m1 with bit 0 flipped: " << (reject_other ? "rejected" : "ACCEPTED (!)") << "\n"
              << "   sig_0, first 8 coefficients:";
    for (uint32_t t = 0; t < 8; ++t)
        std::cout << " " << sig_got[0][t];
    std::cout << "\n   fingerprints (FNV-1a 64 over the coefficients, as in ots_clear.ipynb):\n"
              << "     m1  " << std::hex << std::setw(16) << std::setfill('0') << Fnv({m1}) << "\n"
              << "     Kh  " << std::setw(16) << Fnv({kh1, kh2}) << "\n"
              << "     sig " << std::setw(16) << Fnv(sig_got) << std::dec << std::setfill(' ') << "\n";

    const bool ok = (got_sum == isum && in_ok == SW_N * SW_M && z_bfv_ok == SW_N && z_ok == SW_N && garbage == 0 &&
                     bits_ok == 8 * SW_N && tail < 0.5 && m_ok == OTS_N && m_stray == 0 && sig_ok == ots.M && verify &&
                     reject_other);
    auto row = [](const char* what, double sec) {
        std::cout << "  " << std::left << std::setw(46) << what << std::right << std::fixed << std::setprecision(1)
                  << std::setw(9) << sec * 1000 << " ms\n"
                  << std::defaultfloat;
    };
    std::cout << "\ntimings (ms)\n";
    row(MEV ? "1. encrypt X, Y, ext_price, g" : "1. encrypt a, b (encrypt_single_int x2)", t_enc);
    row(MEV ? "1. MEV experiment (3 mul, sqrt, sub, div)" : "1. add_integer", t_add);
    row("1. reorder bits for the bridge (masks + rotations)", t_perm);
    row("1. binboot", t_bb);
    row(MEV ? "   total input (MEV + reorder + binboot)" : "   total addition (add_integer + reorder + binboot)",
        add_s + t_perm);
    row("2. fold N/2 -> 1024 slots", t_fold);
    row("2. switch into the bridge", t_import);
    row("2. clean y^2(3-2y)", t_clean);
    row("2. slots to coefficients (EvalHomDecoding)", t_decode);
    row("2. modulus switch into BFV", t_tobfv);
    row("   total CKKS -> BFV", to_bfv);
    row("3. encode P (public, reusable)", t_encode);
    row("3. ct x P (16 products + sum)", mult_s);
    row("4. lift BFV into the bridge", t_lift);
    if (!DEC_BRIDGE) {
        row("4. functional bootstrap", fbt_s);
        row("4. switch into the app", t_toapp);
        row("4. mask the cross terms", t_mask);
        row("   total BFV -> CKKS", t_lift + fbt_s + back_s);
        row("5. reshape (masks + rotations, x 2/255 - 1)", t_reshape);
        row("5. decompose8bits (Chebyshev + binboot + clean)", t_dec);
        row("   total decomposition", t_reshape + t_dec);
        row("7. fold N/2 -> 512 slots", t_fold_o);
        row("7. switch into the bridge", t_import_o);
        row("7. clean y^2(3-2y)", t_clean_o);
        row("7. slots to coefficients (dense, POut = P)", t_decode_o);
        row("7. modulus switch into BFV(t = P)", t_tobfv_o);
        row("   total CKKS -> BFV(t = P)", to_bfv_o);
        row("== BFV(256) -> BFV(t = P), total (4-7a)", t_lift + fbt_s + back_s + t_reshape + t_dec + to_bfv_o);
    }
    else {
        row("4. multi-value bootstrap: precomputation", t_mvb_pre);
        row("4. multi-value bootstrap: 8 bit tables", t_mvb);
        row("5. lay out the bits (mask + 7 rotations)", t_layout);
        row("5. clean y^2(3-2y)", t_clean_o);
        row("6. slots to coefficients (POut = P)", t_decode_o);
        row("6. modulus switch into BFV(t = P)", t_tobfv_o);
        row("== BFV(256) -> BFV(t = P), total (4-6)",
            t_lift + t_mvb_pre + t_mvb + t_layout + t_clean_o + t_decode_o + t_tobfv_o);
    }
    row("7. lay out K1_c, K2_c (offline, per key)", t_encode_o);
    row("7. sign: ct x K1_c + K2_c", t_sign);
    // totals: the timed steps above (from the encrypted inputs to the encrypted signature), and the whole program
    const double t_steps =
            t_enc + add_s + t_perm + to_bfv + t_encode + mult_s + t_lift + t_encode_o + t_sign +
            (DEC_BRIDGE ? t_mvb_pre + t_mvb + t_layout + t_clean_o + t_decode_o + t_tobfv_o :
             fbt_s + back_s + t_reshape + t_dec + to_bfv_o);
    std::cout << "\n";
    row("TOTAL computation (all timed steps above)", t_steps);
    row("setup (contexts, keys, precomputations)", t_setup);
    row("TOTAL runtime (wall clock, everything)", Sec(t_start));
    std::cout << (ok ? "PASS" : "FAIL") << "\n";
    return ok ? 0 : 1;
}