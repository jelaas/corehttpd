/* mlkem.c — ML-KEM-768 (FIPS 203) and the Keccak functions it needs
 * (FIPS 202: SHA3-256, SHA3-512, SHAKE128, SHAKE256).
 *
 * Used by tls.c for the hybrid group X25519MLKEM768: the server parses
 * the client's encapsulation key and encapsulates (mlkem768_encaps).
 * KeyGen and Decaps exist for the known-answer tests only.
 *
 * Arithmetic: coefficients are uint16_t, always fully reduced to
 * [0, q).  Products are reduced with a Barrett multiply-shift and a
 * masked conditional subtraction (red/csubq), so nothing here divides
 * at run time and nothing that depends on a secret takes a branch or
 * indexes a table.  The only data-dependent loop is the rejection
 * sampling in SampleNTT, which runs on the public seed rho.  Compress
 * (Encaps: u and v before rounding are secret) uses a multiply-shift
 * instead of a division (the KyberSlash class of bug).
 *
 * References in the comments are to FIPS 203 (August 2024) and FIPS 202.
 */
#define _GNU_SOURCE
#include "mlkem.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

#define Q 3329
#define KK 3                         /* k: ML-KEM-768 */
#define ETA 2                        /* eta1 = eta2 = 2 for ML-KEM-768 */
#define DU 10
#define DV 4
#define POLY_BYTES 384               /* ByteEncode12 of one polynomial */
#define PKE_SK_BYTES (KK * POLY_BYTES)            /* 1152 */
#define C1_BYTES (KK * 32 * DU)                   /* 960 */
#define C2_BYTES (32 * DV)                       /* 128 */

#if MLKEM768_PK_BYTES != KK * POLY_BYTES + 32 || \
    MLKEM768_CT_BYTES != C1_BYTES + C2_BYTES || \
    MLKEM768_SK_BYTES != PKE_SK_BYTES + MLKEM768_PK_BYTES + 64
#error "ML-KEM-768 sizes do not match the parameters"
#endif

static void secure_zero(void *p, size_t n) {
    volatile unsigned char *v = p;
    while (n--) *v++ = 0;
}

static int random_bytes(void *buf, size_t n) {
#if defined(__linux__)
    ssize_t r = getrandom(buf, n, 0);
    if (r == (ssize_t)n) return 0;
#endif
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t got = 0;
    while (got < n) {
        ssize_t k = read(fd, (unsigned char *)buf + got, n - got);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) break;
        got += (size_t)k;
    }
    close(fd);
    return got == n ? 0 : -1;
}

/* =====================================================================
 * Keccak-f[1600] and the sponge (FIPS 202)
 * ===================================================================== */
typedef struct {
    uint64_t s[25];
    unsigned rate;                   /* bytes: 168, 136 or 72 */
    unsigned pos;                    /* byte offset within the rate */
} Keccak;

#define SHAKE128_RATE 168
#define SHAKE256_RATE 136
#define SHA3_256_RATE 136
#define SHA3_512_RATE 72

static const uint64_t keccak_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};
/* rho offsets and pi lane order, walked along the pi permutation */
static const unsigned keccak_rot[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
};
static const unsigned keccak_pi[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
};

static uint64_t rotl64(uint64_t x, unsigned n) {   /* 0 < n < 64 */
    return (x << n) | (x >> (64 - n));
}

/* bc[] holds the five column (or row) lanes twice, so bc[i + 1],
 * bc[i + 2] and bc[i + 4] need no "% 5" (no division anywhere in this
 * file, not even on public indices: easy to audit in the assembly) */
static void keccakf(uint64_t s[25]) {
    uint64_t bc[10], t;
    for (int round = 0; round < 24; round++) {
        /* theta */
        for (int i = 0; i < 5; i++)
            bc[i + 5] = bc[i] = s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20];
        for (int i = 0; i < 5; i++) {
            t = bc[i + 4] ^ rotl64(bc[i + 1], 1);
            for (int j = 0; j < 25; j += 5) s[j + i] ^= t;
        }
        /* rho and pi */
        t = s[1];
        for (int i = 0; i < 24; i++) {
            unsigned j = keccak_pi[i];
            uint64_t u = s[j];
            s[j] = rotl64(t, keccak_rot[i]);
            t = u;
        }
        /* chi */
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i + 5] = bc[i] = s[j + i];
            for (int i = 0; i < 5; i++)
                s[j + i] ^= ~bc[i + 1] & bc[i + 2];
        }
        /* iota */
        s[0] ^= keccak_rc[round];
    }
}

static void keccak_init(Keccak *k, unsigned rate) {
    memset(k->s, 0, sizeof k->s);
    k->rate = rate;
    k->pos = 0;
}

/* lanes are little-endian: byte i of the state is byte (i % 8) of
 * lane i / 8 */
static void keccak_absorb(Keccak *k, const unsigned char *in, size_t n) {
    while (n--) {
        k->s[k->pos >> 3] ^= (uint64_t)*in++ << (8 * (k->pos & 7));
        if (++k->pos == k->rate) {
            keccakf(k->s);
            k->pos = 0;
        }
    }
}

/* pad10*1 with the domain bits folded into the first padding byte:
 * 0x06 for SHA3 ("01" || pad), 0x1f for SHAKE ("1111" || pad) */
static void keccak_finish(Keccak *k, unsigned char ds) {
    k->s[k->pos >> 3] ^= (uint64_t)ds << (8 * (k->pos & 7));
    k->s[(k->rate - 1) >> 3] ^= (uint64_t)0x80 << (8 * ((k->rate - 1) & 7));
    keccakf(k->s);
    k->pos = 0;
}

static void keccak_squeeze(Keccak *k, unsigned char *out, size_t n) {
    while (n--) {
        if (k->pos == k->rate) {
            keccakf(k->s);
            k->pos = 0;
        }
        *out++ = (unsigned char)(k->s[k->pos >> 3] >> (8 * (k->pos & 7)));
        k->pos++;
    }
}

/* one-shot helpers; each wipes its state (inputs may be secret) */
static void sha3_256(unsigned char out[32], const unsigned char *in, size_t n) {
    Keccak k;
    keccak_init(&k, SHA3_256_RATE);
    keccak_absorb(&k, in, n);
    keccak_finish(&k, 0x06);
    keccak_squeeze(&k, out, 32);
    secure_zero(&k, sizeof k);
}

static void sha3_512(unsigned char out[64], const unsigned char *in, size_t n) {
    Keccak k;
    keccak_init(&k, SHA3_512_RATE);
    keccak_absorb(&k, in, n);
    keccak_finish(&k, 0x06);
    keccak_squeeze(&k, out, 64);
    secure_zero(&k, sizeof k);
}

static void shake256(unsigned char *out, size_t olen,
                     const unsigned char *in1, size_t n1,
                     const unsigned char *in2, size_t n2) {
    Keccak k;
    keccak_init(&k, SHAKE256_RATE);
    keccak_absorb(&k, in1, n1);
    keccak_absorb(&k, in2, n2);
    keccak_finish(&k, 0x1f);
    keccak_squeeze(&k, out, olen);
    secure_zero(&k, sizeof k);
}

/* =====================================================================
 * arithmetic in Z_q, q = 3329
 * ===================================================================== */

/* r mod q for 0 <= r < 2q, without a branch */
static uint16_t csubq(uint32_t r) {
    r -= Q;                               /* wraps (top bit set) if r < q */
    r += Q & (0u - (r >> 31));
    return (uint16_t)r;
}

/* x mod q for any 32-bit x (Barrett): t = floor(x * floor(2^32/q) / 2^32)
 * is floor(x/q) or one less, so x - t*q is in [0, 2q) */
static uint16_t red(uint32_t x) {
    uint32_t t = (uint32_t)(((uint64_t)x * 1290167u) >> 32);
    return csubq(x - t * Q);
}

static uint16_t addq(uint16_t a, uint16_t b) { return csubq((uint32_t)a + b); }
static uint16_t subq(uint16_t a, uint16_t b) { return csubq((uint32_t)a + Q - b); }
static uint16_t mulq(uint16_t a, uint16_t b) { return red((uint32_t)a * b); }

typedef struct { uint16_t c[256]; } Poly;     /* coefficients in [0, q) */

/* zeta^BitRev7(i) mod q, zeta = 17 (FIPS 203 Appendix A) */
static const uint16_t zetas[128] = {
       1, 1729, 2580, 3289, 2642,  630, 1897,  848, 1062, 1919,
     193,  797, 2786, 3260,  569, 1746,  296, 2447, 1339, 1476,
    3046,   56, 2240, 1333, 1426, 2094,  535, 2882, 2393, 2879,
    1974,  821,  289,  331, 3253, 1756, 1197, 2304, 2277, 2055,
     650, 1977, 2513,  632, 2865,   33, 1320, 1915, 2319, 1435,
     807,  452, 1438, 2868, 1534, 2402, 2647, 2617, 1481,  648,
    2474, 3110, 1227,  910,   17, 2761,  583, 2649, 1637,  723,
    2288, 1100, 1409, 2662, 3281,  233,  756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847,  952, 1461, 2687,  939, 2308,
    2437, 2388,  733, 2337,  268,  641, 1584, 2298, 2037, 3220,
     375, 2549, 2090, 1645, 1063,  319, 2773,  757, 2099,  561,
    2466, 2594, 2804, 1092,  403, 1026, 1143, 2150, 2775,  886,
    1722, 1212, 1874, 1029, 2110, 2935,  885, 2154,
};

/* zeta^(2*BitRev7(i)+1) mod q, the BaseCaseMultiply moduli (Appendix A) */
static const uint16_t gammas[128] = {
      17, 3312, 2761,  568,  583, 2746, 2649,  680, 1637, 1692,
     723, 2606, 2288, 1041, 1100, 2229, 1409, 1920, 2662,  667,
    3281,   48,  233, 3096,  756, 2573, 2156, 1173, 3015,  314,
    3050,  279, 1703, 1626, 1651, 1678, 2789,  540, 1789, 1540,
    1847, 1482,  952, 2377, 1461, 1868, 2687,  642,  939, 2390,
    2308, 1021, 2437,  892, 2388,  941,  733, 2596, 2337,  992,
     268, 3061,  641, 2688, 1584, 1745, 2298, 1031, 2037, 1292,
    3220,  109,  375, 2954, 2549,  780, 2090, 1239, 1645, 1684,
    1063, 2266,  319, 3010, 2773,  556,  757, 2572, 2099, 1230,
     561, 2768, 2466,  863, 2594,  735, 2804,  525, 1092, 2237,
     403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775,  554,
     886, 2443, 1722, 1607, 1212, 2117, 1874, 1455, 1029, 2300,
    2110, 1219, 2935,  394,  885, 2444, 2154, 1175,
};

/* Algorithm 9.  Layer l has len = 2^l and 128 / len blocks; the loops
 * are written with shifts so no compiler turns the block count into a
 * division. */
static void ntt(Poly *f) {
    unsigned i = 1;
    for (unsigned l = 7; l >= 1; l--) {
        unsigned len = 1u << l;
        for (unsigned b = 0; b < (128u >> l); b++) {
            unsigned start = b << (l + 1);
            uint16_t z = zetas[i++];
            for (unsigned j = start; j < start + len; j++) {
                uint16_t t = mulq(z, f->c[j + len]);
                f->c[j + len] = subq(f->c[j], t);
                f->c[j] = addq(f->c[j], t);
            }
        }
    }
}

/* Algorithm 10; 3303 = 128^-1 mod q */
static void invntt(Poly *f) {
    unsigned i = 127;
    for (unsigned l = 1; l <= 7; l++) {
        unsigned len = 1u << l;
        for (unsigned b = 0; b < (128u >> l); b++) {
            unsigned start = b << (l + 1);
            uint16_t z = zetas[i--];
            for (unsigned j = start; j < start + len; j++) {
                uint16_t t = f->c[j];
                f->c[j] = addq(t, f->c[j + len]);
                f->c[j + len] = mulq(z, subq(f->c[j + len], t));
            }
        }
    }
    for (unsigned j = 0; j < 256; j++) f->c[j] = mulq(f->c[j], 3303);
}

/* h += f * g in the NTT domain (Algorithms 11 and 12) */
static void basemul_acc(Poly *h, const Poly *f, const Poly *g) {
    for (unsigned i = 0; i < 128; i++) {
        uint16_t a0 = f->c[2 * i], a1 = f->c[2 * i + 1];
        uint16_t b0 = g->c[2 * i], b1 = g->c[2 * i + 1];
        uint16_t c0 = addq(mulq(a0, b0), mulq(mulq(a1, b1), gammas[i]));
        uint16_t c1 = addq(mulq(a0, b1), mulq(a1, b0));
        h->c[2 * i] = addq(h->c[2 * i], c0);
        h->c[2 * i + 1] = addq(h->c[2 * i + 1], c1);
    }
}

static void poly_add(Poly *r, const Poly *a) {
    for (unsigned i = 0; i < 256; i++) r->c[i] = addq(r->c[i], a->c[i]);
}

/* =====================================================================
 * encoding, compression (FIPS 203 §4.2.1, Algorithms 5 and 6)
 * ===================================================================== */

/* ByteEncode_d: 256 d-bit values (each < 2^d), little-endian bit order */
static void byte_encode(unsigned char *out, const Poly *f, unsigned d) {
    uint32_t acc = 0;
    unsigned bits = 0;
    for (unsigned i = 0; i < 256; i++) {
        acc |= (uint32_t)f->c[i] << bits;
        bits += d;
        while (bits >= 8) {
            *out++ = (unsigned char)acc;
            acc >>= 8;
            bits -= 8;
        }
    }
}

/* ByteDecode_d without the mod-q step: raw d-bit values */
static void byte_decode(Poly *f, const unsigned char *in, unsigned d) {
    uint32_t acc = 0;
    unsigned bits = 0;
    for (unsigned i = 0; i < 256; i++) {
        while (bits < d) {
            acc |= (uint32_t)*in++ << bits;
            bits += 8;
        }
        f->c[i] = (uint16_t)(acc & ((1u << d) - 1));
        acc >>= d;
        bits -= d;
    }
}

/* ByteDecode_12 (values mod q).  Returns nonzero if any raw value was
 * >= q, i.e. ByteEncode12(ByteDecode12(in)) != in: the §7.2 modulus
 * check. */
static uint32_t byte_decode12(Poly *f, const unsigned char in[POLY_BYTES]) {
    uint32_t bad = 0;
    byte_decode(f, in, 12);
    for (unsigned i = 0; i < 256; i++) {
        uint32_t x = f->c[i];
        bad |= ((uint32_t)Q - 1 - x) >> 31;       /* 1 if x >= q */
        f->c[i] = csubq(x);                       /* x < 4096 < 2q */
    }
    return bad;
}

/* Compress_d(x) = round(2^d / q * x) mod 2^d, rounding half up, for
 * x in [0, q) and d <= 11.  floor((x * 2^(d+1) + q) / 2q), with the
 * division done as a multiply-shift: 20642679 = ceil(2^37 / 2q); the
 * numerator is below 2^24, where this is exact (mlkem_test.c checks
 * every input). */
static uint16_t compress(uint16_t x, unsigned d) {
    uint64_t n = ((uint64_t)x << (d + 1)) + Q;
    uint32_t r = (uint32_t)((n * 20642679u) >> 37);
    return (uint16_t)(r & ((1u << d) - 1));
}

/* Decompress_d(y) = round(q / 2^d * y), rounding half up */
static uint16_t decompress(uint16_t y, unsigned d) {
    return (uint16_t)(((uint32_t)y * Q + (1u << (d - 1))) >> d);
}

static void poly_compress(unsigned char *out, const Poly *f, unsigned d) {
    Poly t;
    for (unsigned i = 0; i < 256; i++) t.c[i] = compress(f->c[i], d);
    byte_encode(out, &t, d);
    secure_zero(&t, sizeof t);
}

static void poly_decompress(Poly *f, const unsigned char *in, unsigned d) {
    byte_decode(f, in, d);
    for (unsigned i = 0; i < 256; i++) f->c[i] = decompress(f->c[i], d);
}

/* =====================================================================
 * sampling (Algorithms 7 and 8)
 * ===================================================================== */

/* SampleNTT(rho || b32 || b33): rejection sampling from SHAKE128.
 * The loop count depends on rho only, which is public. */
static void sample_ntt(Poly *a, const unsigned char rho[32],
                       unsigned char b32, unsigned char b33) {
    Keccak k;
    unsigned char seed[34], buf[SHAKE128_RATE];
    memcpy(seed, rho, 32);
    seed[32] = b32;
    seed[33] = b33;
    keccak_init(&k, SHAKE128_RATE);
    keccak_absorb(&k, seed, sizeof seed);
    keccak_finish(&k, 0x1f);
    unsigned n = 0;
    while (n < 256) {
        keccak_squeeze(&k, buf, sizeof buf);
        for (unsigned p = 0; p + 3 <= sizeof buf && n < 256; p += 3) {
            uint16_t d1 = (uint16_t)(buf[p] | ((buf[p + 1] & 0x0f) << 8));
            uint16_t d2 = (uint16_t)((buf[p + 1] >> 4) | (buf[p + 2] << 4));
            if (d1 < Q) a->c[n++] = d1;
            if (d2 < Q && n < 256) a->c[n++] = d2;
        }
    }
}

/* SamplePolyCBD_2(PRF_2(s, nonce)): PRF_eta(s, b) = SHAKE256(s || b)
 * for 64 * eta = 128 bytes.  Coefficient i uses bits 4i..4i+3:
 * (b0 + b1) - (b2 + b3) mod q. */
static void sample_cbd2(Poly *f, const unsigned char s[32], unsigned char nonce) {
    unsigned char buf[64 * ETA];
    shake256(buf, sizeof buf, s, 32, &nonce, 1);
    for (unsigned i = 0; i < 128; i++) {
        uint32_t b = buf[i];
        uint32_t x0 = (b & 1) + ((b >> 1) & 1), y0 = ((b >> 2) & 1) + ((b >> 3) & 1);
        uint32_t x1 = ((b >> 4) & 1) + ((b >> 5) & 1), y1 = ((b >> 6) & 1) + ((b >> 7) & 1);
        f->c[2 * i] = csubq(x0 + Q - y0);
        f->c[2 * i + 1] = csubq(x1 + Q - y1);
    }
    secure_zero(buf, sizeof buf);
}

/* The matrix A-hat: A[i][j] = SampleNTT(rho || j || i) (Algorithms 13
 * and 14, steps 3-7).  KeyGen uses A; Encrypt uses its transpose, so
 * with transposed set this fills At[i][j] = A[j][i] =
 * SampleNTT(rho || i || j).  Getting this backwards still round-trips;
 * only the KATs catch it. */
static void gen_matrix(Poly A[KK][KK], const unsigned char rho[32], int transposed) {
    for (unsigned i = 0; i < KK; i++)
        for (unsigned j = 0; j < KK; j++) {
            if (transposed)
                sample_ntt(&A[i][j], rho, (unsigned char)i, (unsigned char)j);
            else
                sample_ntt(&A[i][j], rho, (unsigned char)j, (unsigned char)i);
        }
}

/* =====================================================================
 * K-PKE (Algorithms 13-15)
 * ===================================================================== */

/* Algorithm 13 from step 2 on, given (rho, sigma).  Split off so that
 * mlkem_test.c can also run the FIPS 203 draft KeyGen (rho, sigma) =
 * G(d), which the C2SP accumulated vectors still use. */
static void pke_keygen_rs(unsigned char ek[MLKEM768_PK_BYTES],
                          unsigned char dk_pke[PKE_SK_BYTES],
                          const unsigned char rs[64]) {
    const unsigned char *rho = rs, *sigma = rs + 32;
    Poly A[KK][KK], s[KK], e[KK], t;
    gen_matrix(A, rho, 0);
    unsigned char nonce = 0;
    for (unsigned i = 0; i < KK; i++) sample_cbd2(&s[i], sigma, nonce++);
    for (unsigned i = 0; i < KK; i++) sample_cbd2(&e[i], sigma, nonce++);
    for (unsigned i = 0; i < KK; i++) { ntt(&s[i]); ntt(&e[i]); }
    for (unsigned i = 0; i < KK; i++) {
        memset(&t, 0, sizeof t);
        for (unsigned j = 0; j < KK; j++) basemul_acc(&t, &A[i][j], &s[j]);
        poly_add(&t, &e[i]);
        byte_encode(ek + i * POLY_BYTES, &t, 12);
    }
    memcpy(ek + KK * POLY_BYTES, rho, 32);
    for (unsigned i = 0; i < KK; i++) byte_encode(dk_pke + i * POLY_BYTES, &s[i], 12);

    secure_zero(s, sizeof s);
    secure_zero(e, sizeof e);
    secure_zero(&t, sizeof t);
}

/* Algorithm 13: (rho, sigma) = G(d || k), with the one-byte domain
 * separator k = 3 that FIPS 203 added over the draft */
static void pke_keygen(unsigned char ek[MLKEM768_PK_BYTES],
                       unsigned char dk_pke[PKE_SK_BYTES],
                       const unsigned char d[32]) {
    unsigned char in[33], rs[64];
    memcpy(in, d, 32);
    in[32] = KK;
    sha3_512(rs, in, sizeof in);
    pke_keygen_rs(ek, dk_pke, rs);
    secure_zero(in, sizeof in);
    secure_zero(rs, sizeof rs);
}

/* Algorithm 14, with t-hat already decoded (and checked) from ek */
static void pke_encrypt(unsigned char ct[MLKEM768_CT_BYTES], const Poly that[KK],
                        const unsigned char rho[32], const unsigned char m[32],
                        const unsigned char r[32]) {
    struct {
        Poly y[KK], e1[KK], e2, mu, u, v;
    } w;
    Poly At[KK][KK];
    gen_matrix(At, rho, 1);

    unsigned char nonce = 0;
    for (unsigned i = 0; i < KK; i++) sample_cbd2(&w.y[i], r, nonce++);
    for (unsigned i = 0; i < KK; i++) sample_cbd2(&w.e1[i], r, nonce++);
    sample_cbd2(&w.e2, r, nonce);
    for (unsigned i = 0; i < KK; i++) ntt(&w.y[i]);

    /* u = NTT^-1(A^T o y) + e1 */
    for (unsigned i = 0; i < KK; i++) {
        memset(&w.u, 0, sizeof w.u);
        for (unsigned j = 0; j < KK; j++) basemul_acc(&w.u, &At[i][j], &w.y[j]);
        invntt(&w.u);
        poly_add(&w.u, &w.e1[i]);
        poly_compress(ct + i * 32 * DU, &w.u, DU);
    }

    /* v = NTT^-1(t^T o y) + e2 + Decompress_1(ByteDecode_1(m)) */
    memset(&w.v, 0, sizeof w.v);
    for (unsigned j = 0; j < KK; j++) basemul_acc(&w.v, &that[j], &w.y[j]);
    invntt(&w.v);
    poly_add(&w.v, &w.e2);
    for (unsigned i = 0; i < 256; i++) {
        uint32_t bit = (m[i >> 3] >> (i & 7)) & 1;
        w.mu.c[i] = (uint16_t)(bit * ((Q + 1) / 2));
    }
    poly_add(&w.v, &w.mu);
    poly_compress(ct + C1_BYTES, &w.v, DV);

    secure_zero(&w, sizeof w);
}

/* Algorithm 15 */
static void pke_decrypt(unsigned char m[32], const unsigned char dk_pke[PKE_SK_BYTES],
                        const unsigned char ct[MLKEM768_CT_BYTES]) {
    struct {
        Poly u[KK], s[KK], v, w;
    } w;
    for (unsigned i = 0; i < KK; i++) {
        poly_decompress(&w.u[i], ct + i * 32 * DU, DU);
        ntt(&w.u[i]);
        (void)byte_decode12(&w.s[i], dk_pke + i * POLY_BYTES);
    }
    poly_decompress(&w.v, ct + C1_BYTES, DV);
    memset(&w.w, 0, sizeof w.w);
    for (unsigned j = 0; j < KK; j++) basemul_acc(&w.w, &w.s[j], &w.u[j]);
    invntt(&w.w);
    for (unsigned i = 0; i < 256; i++) w.w.c[i] = subq(w.v.c[i], w.w.c[i]);
    memset(m, 0, 32);
    for (unsigned i = 0; i < 256; i++)
        m[i >> 3] |= (unsigned char)(compress(w.w.c[i], 1) << (i & 7));
    secure_zero(&w, sizeof w);
}

/* decode t-hat from ek; returns -1 if the modulus check fails */
static int ek_decode(Poly that[KK], const unsigned char ek[MLKEM768_PK_BYTES]) {
    uint32_t bad = 0;
    for (unsigned i = 0; i < KK; i++)
        bad |= byte_decode12(&that[i], ek + i * POLY_BYTES);
    return bad ? -1 : 0;
}

/* =====================================================================
 * ML-KEM (Algorithms 16-18)
 * ===================================================================== */

/* Algorithm 16 */
static void mlkem_keygen_internal(unsigned char ek[MLKEM768_PK_BYTES],
                                  unsigned char dk[MLKEM768_SK_BYTES],
                                  const unsigned char d[32],
                                  const unsigned char z[32]) {
    pke_keygen(ek, dk, d);
    memcpy(dk + PKE_SK_BYTES, ek, MLKEM768_PK_BYTES);
    sha3_256(dk + PKE_SK_BYTES + MLKEM768_PK_BYTES, ek, MLKEM768_PK_BYTES);
    memcpy(dk + PKE_SK_BYTES + MLKEM768_PK_BYTES + 32, z, 32);
}

/* Algorithm 17 plus the §7.2 input check on ek.  Returns -1 if ek fails
 * the modulus check (nothing is written then). */
static int mlkem_encaps_internal(unsigned char ct[MLKEM768_CT_BYTES],
                                 unsigned char ss[MLKEM768_SS_BYTES],
                                 const unsigned char ek[MLKEM768_PK_BYTES],
                                 const unsigned char m[32]) {
    Poly that[KK];
    if (ek_decode(that, ek) < 0) return -1;
    unsigned char in[64], kr[64];            /* (K, r) = G(m || H(ek)) */
    memcpy(in, m, 32);
    sha3_256(in + 32, ek, MLKEM768_PK_BYTES);
    sha3_512(kr, in, sizeof in);
    pke_encrypt(ct, that, ek + KK * POLY_BYTES, m, kr + 32);
    memcpy(ss, kr, 32);
    secure_zero(in, sizeof in);
    secure_zero(kr, sizeof kr);
    return 0;
}

/* Algorithm 18 plus the §7.3 hash check on dk.  The comparison of the
 * re-encryption and the selection of the rejection key are constant
 * time. */
static int mlkem_decaps_internal(unsigned char ss[MLKEM768_SS_BYTES],
                                 const unsigned char dk[MLKEM768_SK_BYTES],
                                 const unsigned char ct[MLKEM768_CT_BYTES]) {
    const unsigned char *ek = dk + PKE_SK_BYTES;
    const unsigned char *h = ek + MLKEM768_PK_BYTES;
    const unsigned char *z = h + 32;
    unsigned char hh[32];
    sha3_256(hh, ek, MLKEM768_PK_BYTES);
    unsigned char hd = 0;
    for (unsigned i = 0; i < 32; i++) hd |= (unsigned char)(hh[i] ^ h[i]);
    if (hd) return -1;                       /* public input check */

    unsigned char in[64], kr[64], kbar[32], ct2[MLKEM768_CT_BYTES];
    Poly that[KK];
    pke_decrypt(in, dk, ct);                 /* m' */
    memcpy(in + 32, h, 32);
    sha3_512(kr, in, sizeof in);             /* (K', r') = G(m' || h) */
    shake256(kbar, 32, z, 32, ct, MLKEM768_CT_BYTES);   /* J(z || c) */
    (void)ek_decode(that, ek);               /* reduced mod q regardless */
    pke_encrypt(ct2, that, ek + KK * POLY_BYTES, in, kr + 32);

    uint32_t diff = 0;
    for (unsigned i = 0; i < MLKEM768_CT_BYTES; i++) diff |= ct[i] ^ ct2[i];
    /* mask = 0xff if c != c' (reject), 0 if equal */
    unsigned char mask = (unsigned char)(0u - ((diff | (0u - diff)) >> 31));
    for (unsigned i = 0; i < 32; i++)
        ss[i] = (unsigned char)(kr[i] ^ (mask & (kr[i] ^ kbar[i])));

    secure_zero(in, sizeof in);
    secure_zero(kr, sizeof kr);
    secure_zero(kbar, sizeof kbar);
    secure_zero(ct2, sizeof ct2);
    return 0;
}

/* =====================================================================
 * public API (Algorithms 19-21)
 * ===================================================================== */
int mlkem768_encaps(unsigned char ct[MLKEM768_CT_BYTES],
                    unsigned char ss[MLKEM768_SS_BYTES],
                    const unsigned char ek[MLKEM768_PK_BYTES]) {
    unsigned char m[32];
    if (random_bytes(m, sizeof m) < 0) return -2;
    int rc = mlkem_encaps_internal(ct, ss, ek, m);
    secure_zero(m, sizeof m);
    return rc;
}

int mlkem768_keygen(unsigned char ek[MLKEM768_PK_BYTES],
                    unsigned char dk[MLKEM768_SK_BYTES]) {
    unsigned char dz[64];
    if (random_bytes(dz, sizeof dz) < 0) return -1;
    mlkem_keygen_internal(ek, dk, dz, dz + 32);
    secure_zero(dz, sizeof dz);
    return 0;
}

int mlkem768_decaps(unsigned char ss[MLKEM768_SS_BYTES],
                    const unsigned char dk[MLKEM768_SK_BYTES],
                    const unsigned char ct[MLKEM768_CT_BYTES]) {
    return mlkem_decaps_internal(ss, dk, ct);
}
