// SWIFFT (n = 64, m = 16, q = 256) evaluated in BFV, between two CKKS ciphertexts of the toolkit's context.
//
//   z = sum_{i<16} a_i * x_i  in  Z_256[alpha] / (alpha^64 + 1)
//   a_i: public key polynomials (plaintexts), x_i: 16 secret binary polynomials (1024 encrypted bits)
//
//   1. input: s = a + b on two integers of --bits 32 or 64 bits with the toolkit (add_integer + binboot); the bits
//      of s (carry dropped) are input bits 0..bits-1, i.e. x_0 coefficients 0..bits-1; the other input bits are 0
//   2. CKKS -> BFV(t = 256) through the bridge: reorder the bits for the bridge (app), clean them, slots to
//      coefficients, modulus switch
//   3. BFV: ONE ciphertext x plaintext multiplication computes all 16 products and their sum
//   4. BFV -> CKKS: functional bootstrap with the identity table on Z_256, back into the toolkit's context
//   5. the final CKKS ciphertext: the 64 output bytes, every other slot zeroed
//
// Packing. The bridge has SLOTS = 512, so BFV works in the sub-ring Z_256[Y]/(Y^1024 + 1), Y = X^(N/1024), and
// alpha = Y^16 (alpha^64 = Y^1024 = -1: exactly the SWIFFT ring). Bit j of x_i sits at Y^(16j + i): input i at
// offset i. The plaintext P(Y) = sum_i a_i(Y^16) * Y^(-i) moves every a_i * x_i to offset 0, where they add up:
// coefficient 16j of x * P is z_j. The cross terms a_i * x_k (k != i) land at offsets k - i != 0 and are masked
// out at the end. No ct*ct: the multiplicative depth of the BFV part is 0, it costs only noise budget.
//
// Output layout. The functional bootstrap returns coefficient k in slot BitRev(k) (inside each half of 1024 slots),
// so z_j comes back in slot OutSlot(j): j < 32 -> slot BitRev_512(16 j), j >= 32 -> 512 + BitRev_512(16 (j - 32)).
// That is slots 0..31 and 512..543, in bit-reversed order; the program prints them in z order.
//
// Input layout. Input bit k is coefficient k % 64 of x_(k / 64). Slots-to-coefficients puts slot s at coefficient
// BitRev(s) (inside each half), so bit j of x_0 (coefficient 16 j) must sit in slot SlotOf(16 j) = BitRev_32(j) for
// j < 32 and 512 + BitRev_32(j - 32) for 32 <= j < 64: the toolkit's bits (bit j in slot j) need a permutation.
// It is one level (masks) plus a rotation per distinct shift; the masks also drop the carry and every slot >= bits.
// Then the N/2 slots are folded to period 1024 and read as a 1024-slot ciphertext.
//
// Keys. Same secret key as the toolkit, copied into the bridge and BFV contexts, each with its own public key; the
// secret key is used only to generate keys and to check the results, never by the conversion itself.
//
// q = 256 instead of SWIFFT's prime 257: a power-of-two variant, the published SWIFFT security analysis does not
// apply as is. Security of the FHE parameters not checked either (HEStd_NotSet, as in the toolkit).
//
// Usage (from build/): ./AdvancedFHESwifft [--ring 12..16] [--bits 32|64] [--seed n] [--input add|mev]
//   --input mev: the SWIFFT input is the result of the MEV experiment (experiment_mev in --bits 32 or 64, values
//   scaled down so that X * Y * ext * g < 2^bits): (sqrt(X * Y * ext * g) - X) / 997, instead of a + b.
//   --no-sqrt 1 skips the square root: (X * Y * ext * g - X) / 997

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
constexpr uint32_t BR_LEVELS_AFTER = 9;  // levels kept after the bootstrap: the bytes must land in the app low enough
// for reshape (1) + decompose8bits' Chebyshev (DEC_DEPTH) before its binboot.
// Each level here also moves the bridge's decoding level up by one, so the
// import needs more modulus: 9 fits because the reorder runs before binboot
constexpr uint32_t DEC_DEPTH       = 9;  // degree-441 Chebyshev in decompose8bits: 8 levels + 1 unrescaled product
constexpr uint32_t BR_PRE_LEVELS   = 2;  // bridge levels before decoding: clean y^2 (3 - 2y)
constexpr uint32_t ORDER           = 1;
constexpr uint64_t LUT_SCALE       = 32;  // identity table on Z_256, outputs / 32 (as OpenFHE's 8-bit example)
const std::vector<uint32_t> LEVEL_BUDGET = {3, 3};
constexpr SecretKeyDist SECRET_DIST      = SPARSE_ENCAPSULATED;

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

double BfvBudget(ConstCiphertext<DCRTPoly>& ct, const PrivateKey<DCRTPoly>& sk) {
    const auto& c    = ct->GetElements();
    const DCRTPoly s = sk->GetPrivateElement();
    DCRTPoly phase = c[0], spow = s;
    for (size_t i = 1; i < c.size(); ++i) {
        phase += c[i] * spow;
        spow = spow * s;
    }
    phase.SetFormat(Format::COEFFICIENT);
    const Poly p       = phase.CRTInterpolate();
    const BigInteger Q = p.GetModulus(), half = Q >> 1, t(T);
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
    bool MEV      = false;  // --input mev: SWIFFT input = the MEV experiment's result instead of a + b
    uint64_t seed = std::random_device{}();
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
    }
    if (ring_log < 12 || ring_log > 16 || (BITS != 32 && BITS != 64)) {
        std::cerr << "--ring must be in 12..16, --bits 32 or 64\n";
        return 2;
    }

    ring_log = 12;
    NO_SQRT = false;
    MEV = true;
    seed = 1;
    BITS = 32;

    const uint32_t N    = 1u << ring_log;
    const uint32_t STEP = N / NCOEF;  // BFV coefficient of sub-ring position k: k * STEP
    std::cout << "OpenFHE " << GetOPENFHEVersion() << ", N = 2^" << ring_log << (ring_log < 16 ? " (toy size)" : "")
              << ", SWIFFT n = " << SW_N << ", m = " << SW_M << ", q = " << T << ", seed " << seed << "\n";
    auto t0 = std::chrono::steady_clock::now();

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

    // ---- bridge CKKS context: decoding (to BFV) and functional bootstrapping with the identity table ----
    const auto lut = GetHermiteTrigCoefficients([](int64_t x) { return x; }, T, ORDER, double(LUT_SCALE));
    const uint32_t br_depth =
            BR_LEVELS_AFTER + FHECKKSRNS::GetFBTDepth(LEVEL_BUDGET, lut, BigInteger(T), ORDER, SECRET_DIST);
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
    br->EvalFBTSetup(lut, SLOTS, BigInteger(T), BigInteger(T), q_in, kpBr.publicKey, {0, 0}, LEVEL_BUDGET,
                     BR_LEVELS_AFTER, 0, ORDER);
    br->EvalBootstrapKeyGen(kpBr.secretKey, SLOTS);
    br->EvalMultKeyGen(kpBr.secretKey);
    const uint32_t decode_level = br_depth - LEVEL_BUDGET[1] - BR_LEVELS_AFTER;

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

    std::cout << "app depth " << app_depth << ", bridge depth " << br_depth << " (log2 Q = "
              << br->GetCryptoParameters()->GetElementParams()->GetModulus().GetMSB() << "), BFV log2 Q = "
              << bfv->GetCryptoParameters()->GetElementParams()->GetModulus().GetMSB() << "\nsetup " << std::fixed
              << std::setprecision(1) << Sec(t0) << " s\n\n"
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
    const auto coeffs     = br->EvalHomDecoding(y, 1, 0);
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

    // ---- 4. BFV -> CKKS: functional bootstrap (identity mod 256, / 32), into the toolkit's context (x 32) ----
    t0                  = std::chrono::steady_clock::now();
    const auto rlwe     = SchemeletRLWEMP::ConvertCKKSToRLWE(ct_z, q_in);
    const auto lifted   = SchemeletRLWEMP::ConvertRLWEToCKKS(*br, rlwe, kpBr.publicKey, q_in, SLOTS, br_depth);
    const double t_lift = Sec(t0);
    const auto q0       = SchemeletRLWEMP::GetElementParams(kpBr.secretKey, br_depth)->GetModulus();
    t0                  = std::chrono::steady_clock::now();
    const auto boot     = br->EvalFBTNoDecoding(lifted, lut, 8, q0, ORDER);
    const double fbt_s  = Sec(t0);

    // template in the app (not timed): the level with the most towers that still gives a >= 2^24 multiplier
    Ciphertext<DCRTPoly> shell_app;
    // the decomposition path needs reshape (1) + DEC_DEPTH levels and then binboot, which takes inputs up to
    // level depth - (levelBudget[1] + 1): so land at most at depth - 4 - 1 - DEC_DEPTH
    const uint32_t max_level = app_depth - LEVEL_BUDGET[1] - 1 - 1 - DEC_DEPTH;
    for (uint32_t level = 0; level <= max_level; ++level) {
        shell_app = app->Encrypt(kpApp.publicKey,
                                 app->MakeCKKSPackedPlaintext(std::vector<double>(NCOEF, 0.0), 1, level, nullptr, NCOEF));
        if (SwitchLog2(boot, shell_app, LUT_SCALE) >= 24)
            break;
    }
    if (SwitchLog2(boot, shell_app, LUT_SCALE) < 24)
        OPENFHE_THROW("BFV -> CKKS: the bridge output has too little modulus for the app; increase BR_LEVELS_AFTER");
    t0                    = std::chrono::steady_clock::now();
    const auto back       = SwitchSlots(boot, shell_app, LUT_SCALE);
    const double t_toapp  = Sec(t0);

    // ---- 5. the final ciphertext: keep the 64 output slots (offset 0), zero the cross terms ----
    std::vector<double> keep(NCOEF, 0.0);
    for (uint32_t j = 0; j < SW_N; ++j)
        keep[SlotOf(SW_M * j)] = 1.0;
    t0                   = std::chrono::steady_clock::now();
    const auto ct_out    = cc.mult(back, keep);
    const double t_mask  = Sec(t0);
    const double back_s  = t_toapp + t_mask;

    // ---- 6. bits of z in CKKS: reshape to 8 copies of y_j = 2 z_j / 255 - 1, then decompose8bits ----
    t0 = std::chrono::steady_clock::now();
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
    rs = app->EvalAdd(rs, -1.0);  // y = 2z/255 - 1; unused slots become -1, i.e. z = 0, bits 0
    const double t_reshape = Sec(t0);
    const auto rs_where    = Where(rs);
    t0                     = std::chrono::steady_clock::now();
    const auto ct_bits     = cc.decompose8bits(rs, int(N / 2 / 8));
    const double t_dec     = Sec(t0);

    // ---- report ----
    auto bfv_coef = [&](ConstCiphertext<DCRTPoly>& ct, uint32_t k) {
        Plaintext pt;
        bfv->Decrypt(kpBfv.secretKey, ct, &pt);
        pt->SetLength(N);
        return ((pt->GetCoefPackedValue()[k] % T) + T) % T;
    };
    Plaintext pt_out;
    {
        auto c = ct_out->Clone();
        app->Decrypt(kpApp.secretKey, c, &pt_out);
        pt_out->SetLength(NCOEF);
    }
    const auto out = pt_out->GetRealPackedValue();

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

    std::cout << "4. BFV -> CKKS: " << std::fixed << std::setprecision(2) << t_lift + fbt_s + back_s << " s"
              << std::defaultfloat << "\n"
              << "   bridge, after bootstrap:   " << Where(boot) << "\n"
              << "   app, after switch:         " << Where(back) << " (multiplier 2^" << std::setprecision(4)
              << SwitchLog2(boot, shell_app, LUT_SCALE) << ")\n\n";

    size_t z_ok = 0, garbage = 0;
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
    size_t bits_ok = 0;
    double bit_err = 0;
    for (uint32_t j = 0; j < SW_N; ++j)
        for (uint32_t k = 0; k < 8; ++k) {
            const double v    = bitv[8 * j + k];
            const int64_t bit = (z_want[j] >> k) & 1;
            bits_ok += (std::llround(v) == bit);
            bit_err = std::max(bit_err, std::abs(v - double(bit)));
        }
    double tail = 0;  // slots after the 512 bits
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

    // the final bit vector, slots 0..1023 rounded (slot 8j + k = bit k of z_j; slots >= 512 are 0), 64 per line:
    // same format as the notebook's last cell, so the two outputs can be diffed
    std::cout << "final bit vector (slots 0..1023, rounded):\n";
    for (uint32_t sl = 0; sl < 1024; ++sl)
        std::cout << (bitv[sl] > 0.5 ? '1' : '0') << ((sl + 1) % 64 == 0 ? "\n" : "");
    std::cout << "\n";

    const bool ok = (got_sum == isum && in_ok == SW_N * SW_M && z_bfv_ok == SW_N && z_ok == SW_N && garbage == 0 &&
                     bits_ok == 8 * SW_N && tail < 0.5);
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
    row("4. functional bootstrap", fbt_s);
    row("4. switch into the app", t_toapp);
    row("4. mask the cross terms", t_mask);
    row("   total BFV -> CKKS", t_lift + fbt_s + back_s);
    row("5. reshape (masks + rotations, x 2/255 - 1)", t_reshape);
    row("5. decompose8bits (Chebyshev + binboot + clean)", t_dec);
    row("   total decomposition", t_reshape + t_dec);
    std::cout << (ok ? "PASS" : "FAIL") << "\n";
    return ok ? 0 : 1;
}