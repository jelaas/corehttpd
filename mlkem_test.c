/* mlkem_test.c — development harness for mlkem.c (not part of `make all`).
 *
 *   make mlkem_test
 *   ./mlkem_test                     built-in tests, no files needed
 *   ./mlkem_test --acvp DIR          + NIST ACVP ML-KEM-768 vectors: DIR holds
 *                                      ML-KEM-keyGen-FIPS203/ and
 *                                      ML-KEM-encapDecap-FIPS203/ from
 *                                      github.com/usnistgov/ACVP-Server
 *                                      (gen-val/json-files/), each with its
 *                                      internalProjection.json
 *   ./mlkem_test --cctv DIR          + C2SP CCTV vectors: DIR is the ML-KEM/
 *                                      directory of github.com/C2SP/CCTV
 *                                      (gunzip modulus/ML-KEM-768.txt.gz first)
 *   ./mlkem_test --million           accumulated test with 1,000,000 runs
 *                                      instead of 10,000 (takes minutes)
 *
 * It #includes mlkem.c to reach the deterministic internal functions
 * (KeyGen from d and z, Encaps from m).  Exit status 0 only if every
 * test ran and passed.
 */
#include "mlkem.c"

#include <jansson.h>
#include <stdio.h>
#include <stdlib.h>

static int failures, checks;

#define CHECK(cond, ...) do {                                   \
        checks++;                                               \
        if (!(cond)) {                                          \
            failures++;                                         \
            if (failures <= 20) {                               \
                fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
                fprintf(stderr, __VA_ARGS__);                   \
                fputc('\n', stderr);                            \
            }                                                   \
        }                                                       \
    } while (0)

/* ---- helpers ---- */
static size_t unhex(unsigned char *out, size_t cap, const char *hex) {
    size_t n = strlen(hex);
    if (n % 2 || n / 2 > cap) return (size_t)-1;
    for (size_t i = 0; i < n / 2; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return (size_t)-1;
        out[i] = (unsigned char)v;
    }
    return n / 2;
}

/* parse "hex" into exactly n bytes; 0 on success */
static int unhex_n(unsigned char *out, size_t n, const char *hex) {
    return hex && unhex(out, n, hex) == n ? 0 : -1;
}

static void tohex(char *out, const unsigned char *in, size_t n) {
    for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", in[i]);
}

/* test RNG: SHAKE128 over a fixed label, so failures reproduce */
static Keccak trng;
static void trng_init(const char *label) {
    keccak_init(&trng, SHAKE128_RATE);
    keccak_absorb(&trng, (const unsigned char *)label, strlen(label));
    keccak_finish(&trng, 0x1f);
}
static void trng_bytes(void *out, size_t n) { keccak_squeeze(&trng, out, n); }
static uint32_t trng_u32(void) { uint32_t v; trng_bytes(&v, sizeof v); return v; }

/* ---- FIPS 202 ---- */
static void test_keccak(void) {
    static const struct {
        const char *alg;
        int msg;                    /* 0 = "", 1 = "abc", n = n bytes of 0xa3 */
        size_t olen;
        const char *hex;
    } v[] = {
        { "sha3-256", 0, 32, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a" },
        { "sha3-256", 1, 32, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532" },
        { "sha3-256", 200, 32, "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787" },
        { "sha3-256", 136, 32, "0adf6bfb359ae40019b67d8c49c361574b70242a6b752de6f9e0d426ca177f7a" },
        { "sha3-512", 0, 64, "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
                             "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26" },
        { "sha3-512", 1, 64, "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
                             "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0" },
        { "sha3-512", 200, 64, "e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca8"
                               "1b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00" },
        { "sha3-512", 136, 64, "6cc1423fe516548bd7311ec35e9c47ef08034d2d61c80d7f6118da48ed0ca6a4"
                               "49ab2002ab0d895914c772407dfe020cfe240c13ccf44046eb20c6db376ae9a8" },
        { "shake128", 0, 32, "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26" },
        { "shake128", 200, 32, "131ab8d2b594946b9c81333f9bb6e0ce75c3b93104fa3469d3917457385da037" },
        { "shake128", 168, 32, "4d24ec06f7d2b3a71ca0a1b0f3ac5ce970beebd83008e7497dd72cfc34c967aa" },
        { "shake256", 0, 64, "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
                             "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be" },
        { "shake256", 200, 64, "cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d"
                               "2d700caae7396ece96604440577da4f3aa22aeb8857f961c4cd8e06f0ae6610b" },
    };
    unsigned char msg[200], out[64];
    char hex[129];
    for (size_t t = 0; t < sizeof v / sizeof v[0]; t++) {
        size_t mlen = v[t].msg == 0 ? 0 : v[t].msg == 1 ? 3 : (size_t)v[t].msg;
        if (v[t].msg == 1) memcpy(msg, "abc", 3);
        else memset(msg, 0xa3, mlen);
        if (!strcmp(v[t].alg, "sha3-256")) sha3_256(out, msg, mlen);
        else if (!strcmp(v[t].alg, "sha3-512")) sha3_512(out, msg, mlen);
        else if (!strcmp(v[t].alg, "shake256")) shake256(out, v[t].olen, msg, mlen, NULL, 0);
        else {
            Keccak k;
            keccak_init(&k, SHAKE128_RATE);
            keccak_absorb(&k, msg, mlen);
            keccak_finish(&k, 0x1f);
            keccak_squeeze(&k, out, v[t].olen);
        }
        tohex(hex, out, v[t].olen);
        CHECK(!strcmp(hex, v[t].hex), "%s(%d) = %s", v[t].alg, v[t].msg, hex);
    }
    /* multi-block squeeze, checked via SHA3-256 of the output:
     * SHAKE128("") 400 bytes and SHAKE256("abc") 300 bytes */
    unsigned char big[400], h[32];
    Keccak k;
    keccak_init(&k, SHAKE128_RATE);
    keccak_finish(&k, 0x1f);
    keccak_squeeze(&k, big, 150);           /* in two pieces across a block */
    keccak_squeeze(&k, big + 150, 250);
    sha3_256(h, big, 400);
    tohex(hex, h, 32);
    CHECK(!strcmp(hex, "a25edcc2a8a5c5a92dab4f5200bf0812144dc2444eac8f7b2f78786a6ec7e3c4"),
          "shake128 400-byte squeeze: %s", hex);
    shake256(big, 300, (const unsigned char *)"ab", 2, (const unsigned char *)"c", 1);
    sha3_256(h, big, 300);
    tohex(hex, h, 32);
    CHECK(!strcmp(hex, "d48924be3319fe23c155504a2a923fd7fe65ee1688be80edacf65841bf4876d7"),
          "shake256 300-byte squeeze: %s", hex);
}

/* ---- Z_q arithmetic, tables, encoding ---- */
static unsigned bitrev7(unsigned i) {
    unsigned r = 0;
    for (int b = 0; b < 7; b++) r |= ((i >> b) & 1) << (6 - b);
    return r;
}
static unsigned powq(unsigned b, unsigned e) {
    unsigned r = 1;
    while (e--) r = r * b % Q;
    return r;
}

static void test_arith(void) {
    int bad = 0;
    for (uint32_t x = 0; x < (1u << 24); x++)
        if (red(x) != x % Q) bad++;
    trng_init("red");
    for (int i = 0; i < 1000000; i++) {
        uint32_t x = trng_u32();
        if (red(x) != x % Q) bad++;
    }
    CHECK(red(0xffffffffu) == 0xffffffffu % Q, "red(2^32-1)");
    for (uint32_t x = 0; x < 2 * Q; x++)
        if (csubq(x) != x % Q) bad++;
    CHECK(bad == 0, "red/csubq: %d wrong", bad);

    /* Compress_d = round half up of 2^d x / q, mod 2^d, for every x and
     * every d used (1, 4, 10) and the other FIPS 203 sizes (5, 11) */
    static const unsigned ds[] = { 1, 4, 5, 10, 11 };
    bad = 0;
    for (size_t k = 0; k < sizeof ds / sizeof ds[0]; k++) {
        unsigned d = ds[k];
        for (uint32_t x = 0; x < Q; x++) {
            uint32_t want = (((x << (d + 1)) + Q) / (2 * Q)) & ((1u << d) - 1);
            if (compress((uint16_t)x, d) != want) bad++;
        }
        for (uint32_t y = 0; y < (1u << d); y++) {
            /* round half up of q y / 2^d */
            uint32_t want = (2 * Q * y + (1u << d)) / (1u << (d + 1));
            if (decompress((uint16_t)y, d) != want) bad++;
        }
    }
    CHECK(bad == 0, "compress/decompress: %d wrong", bad);

    bad = 0;
    for (unsigned i = 0; i < 128; i++) {
        if (zetas[i] != powq(17, bitrev7(i))) bad++;
        if (gammas[i] != powq(17, 2 * bitrev7(i) + 1)) bad++;
    }
    CHECK(bad == 0, "zeta/gamma tables: %d wrong", bad);
    CHECK(3303 * 128 % Q == 1, "128^-1");

    /* ByteEncode/ByteDecode round trips */
    static const unsigned es[] = { 1, 4, 10, 12 };
    trng_init("encode");
    bad = 0;
    for (int rep = 0; rep < 200; rep++)
        for (size_t k = 0; k < sizeof es / sizeof es[0]; k++) {
            unsigned d = es[k];
            Poly f, g;
            unsigned char buf[384];
            for (int i = 0; i < 256; i++)
                f.c[i] = (uint16_t)(trng_u32() % (d == 12 ? Q : (1u << d)));
            byte_encode(buf, &f, d);
            byte_decode(&g, buf, d);
            if (memcmp(&f, &g, sizeof f)) bad++;
        }
    CHECK(bad == 0, "ByteEncode/ByteDecode: %d wrong", bad);
    /* bit order: coefficient 0 = 1 sets bit 0 of byte 0; 12-bit value 0xabc
     * at index 1 lands in the high nibble of byte 1 and all of byte 2 */
    {
        Poly f;
        unsigned char buf[384];
        memset(&f, 0, sizeof f);
        f.c[0] = 1; f.c[1] = 0xabc;
        byte_encode(buf, &f, 12);
        CHECK(buf[0] == 0x01 && buf[1] == 0xc0 && buf[2] == 0xab && buf[3] == 0,
              "ByteEncode12 bit order: %02x %02x %02x", buf[0], buf[1], buf[2]);
    }
}

/* schoolbook product in Z_q[X]/(X^256 + 1) */
static void schoolbook(Poly *r, const Poly *a, const Poly *b) {
    int64_t t[512] = {0};
    for (int i = 0; i < 256; i++)
        for (int j = 0; j < 256; j++) t[i + j] += (int64_t)a->c[i] * b->c[j];
    for (int i = 0; i < 256; i++) {
        int64_t v = (t[i] - t[i + 256]) % Q;
        r->c[i] = (uint16_t)(v < 0 ? v + Q : v);
    }
}

static void test_ntt(void) {
    trng_init("ntt");
    int bad = 0;
    for (int rep = 0; rep < 300; rep++) {
        Poly a, b, a2, p, s;
        for (int i = 0; i < 256; i++) {
            switch (rep) {
            case 0: a.c[i] = 0; b.c[i] = 0; break;
            case 1: a.c[i] = Q - 1; b.c[i] = Q - 1; break;
            case 2: a.c[i] = (uint16_t)(i == 0); b.c[i] = (uint16_t)(i == 255); break;
            case 3: a.c[i] = (uint16_t)(i & 1 ? Q - 1 : 0); b.c[i] = 1; break;
            default:
                a.c[i] = (uint16_t)(trng_u32() % Q);
                b.c[i] = (uint16_t)(trng_u32() % Q);
            }
        }
        a2 = a;
        ntt(&a2);
        Poly back = a2;
        invntt(&back);
        if (memcmp(&back, &a, sizeof a)) bad++;
        /* NTT-domain multiplication equals the negacyclic product */
        Poly b2 = b;
        ntt(&b2);
        memset(&p, 0, sizeof p);
        basemul_acc(&p, &a2, &b2);
        invntt(&p);
        schoolbook(&s, &a, &b);
        if (memcmp(&p, &s, sizeof p)) bad++;
        for (int i = 0; i < 256; i++) if (a2.c[i] >= Q || p.c[i] >= Q) bad++;
    }
    CHECK(bad == 0, "NTT round trip / multiplication: %d wrong", bad);
}

/* ---- ML-KEM: accumulated vectors (C2SP CCTV) ----
 * The C2SP vectors that start from KeyGen (accumulated, intermediate,
 * unluckysample) were made with the FIPS 203 draft KeyGen: (rho, sigma) =
 * G(d), without the domain-separator byte of the final standard.  For
 * them the harness swaps in that one step and keeps everything else
 * (K-PKE.KeyGen from step 2, Encaps, Decaps) as is.  The final KeyGen
 * is covered by the NIST ACVP vectors and the OpenSSL comparison. */
static void keygen_draft(unsigned char ek[MLKEM768_PK_BYTES],
                         unsigned char dk[MLKEM768_SK_BYTES],
                         const unsigned char d[32], const unsigned char z[32]) {
    unsigned char rs[64];
    sha3_512(rs, d, 32);
    pke_keygen_rs(ek, dk, rs);
    memcpy(dk + PKE_SK_BYTES, ek, MLKEM768_PK_BYTES);
    sha3_256(dk + PKE_SK_BYTES + MLKEM768_PK_BYTES, ek, MLKEM768_PK_BYTES);
    memcpy(dk + PKE_SK_BYTES + MLKEM768_PK_BYTES + 32, z, 32);
}

static void test_accumulated(long n, const char *want) {
    Keccak rng, o;
    keccak_init(&rng, SHAKE128_RATE);
    keccak_finish(&rng, 0x1f);
    keccak_init(&o, SHAKE128_RATE);
    static unsigned char ek[MLKEM768_PK_BYTES], dk[MLKEM768_SK_BYTES];
    static unsigned char ct[MLKEM768_CT_BYTES], ct1[MLKEM768_CT_BYTES];
    unsigned char d[32], z[32], m[32], k[32], kk[32], k1[32];
    int bad = 0;
    for (long i = 0; i < n; i++) {
        keccak_squeeze(&rng, d, 32);
        keccak_squeeze(&rng, z, 32);
        keygen_draft(ek, dk, d, z);
        keccak_absorb(&o, ek, sizeof ek);
        keccak_absorb(&o, dk, sizeof dk);
        keccak_squeeze(&rng, m, 32);
        if (mlkem_encaps_internal(ct, k, ek, m) < 0) bad++;
        keccak_absorb(&o, ct, sizeof ct);
        keccak_absorb(&o, k, sizeof k);
        if (mlkem_decaps_internal(kk, dk, ct) < 0 || memcmp(k, kk, 32)) bad++;
        keccak_squeeze(&rng, ct1, sizeof ct1);
        if (mlkem_decaps_internal(k1, dk, ct1) < 0) bad++;
        keccak_absorb(&o, k1, sizeof k1);
    }
    keccak_finish(&o, 0x1f);
    unsigned char h[32];
    char hex[65];
    keccak_squeeze(&o, h, 32);
    tohex(hex, h, 32);
    CHECK(bad == 0, "accumulated: %d decapsulation mismatches", bad);
    CHECK(!strcmp(hex, want), "accumulated %ld: %s, want %s", n, hex, want);
    printf("accumulated %ld: %s\n", n, hex);
}

/* ---- ML-KEM: round trips, negative cases, edge inputs ---- */
static void test_roundtrip(int n) {
    static unsigned char ek[MLKEM768_PK_BYTES], dk[MLKEM768_SK_BYTES];
    static unsigned char ct[MLKEM768_CT_BYTES], ct2[MLKEM768_CT_BYTES];
    static unsigned char dk2[MLKEM768_SK_BYTES];
    unsigned char ss[32], ss2[32], want[32];
    int bad_rt = 0, bad_ct = 0, bad_dk = 0, bad_api = 0;
    int n_sk = 0, n_ek = 0, n_h = 0, n_z = 0;
    trng_init("negative");
    for (int i = 0; i < n; i++) {
        /* the public API, with the system RNG */
        if (mlkem768_keygen(ek, dk) != 0 || mlkem768_encaps(ct, ss, ek) != 0 ||
            mlkem768_decaps(ss2, dk, ct) != 0) { bad_api++; continue; }
        if (memcmp(ss, ss2, 32)) bad_rt++;

        /* one byte of the ciphertext changed: implicit rejection gives
         * exactly J(z || c'), which is not the real key */
        memcpy(ct2, ct, sizeof ct);
        size_t pos = trng_u32() % sizeof ct2;
        unsigned char x = (unsigned char)(1 + trng_u32() % 255);
        ct2[pos] ^= x;
        if (mlkem768_decaps(ss2, dk, ct2) != 0) bad_ct++;
        shake256(want, 32, dk + MLKEM768_SK_BYTES - 32, 32, ct2, sizeof ct2);
        if (memcmp(ss2, want, 32) || !memcmp(ss2, ss, 32)) bad_ct++;

        /* one byte of dk changed: the expected effect depends on where */
        memcpy(dk2, dk, sizeof dk);
        pos = trng_u32() % sizeof dk2;
        dk2[pos] ^= x;
        int rc = mlkem768_decaps(ss2, dk2, ct);
        if (pos < PKE_SK_BYTES) {               /* s-hat: decrypts wrong */
            n_sk++;
            shake256(want, 32, dk + MLKEM768_SK_BYTES - 32, 32, ct, sizeof ct);
            if (rc != 0 || !memcmp(ss2, ss, 32) || memcmp(ss2, want, 32)) bad_dk++;
        } else if (pos < MLKEM768_SK_BYTES - 32) {  /* ek or H(ek): refused */
            if (pos < PKE_SK_BYTES + MLKEM768_PK_BYTES) n_ek++; else n_h++;
            if (rc != -1) bad_dk++;
        } else {                                 /* z: unused for a valid ct */
            n_z++;
            if (rc != 0 || memcmp(ss2, ss, 32)) bad_dk++;
        }
    }
    CHECK(bad_api == 0, "API calls failed %d times", bad_api);
    CHECK(bad_rt == 0, "round trip: %d of %d mismatched", bad_rt, n);
    CHECK(bad_ct == 0, "modified ciphertext: %d of %d wrong", bad_ct, n);
    CHECK(bad_dk == 0, "modified dk: %d of %d wrong", bad_dk, n);
    printf("round trips %d; modified ct %d; modified dk %d "
           "(s %d, ek %d, H(ek) %d, z %d)\n", n, n, n, n_sk, n_ek, n_h, n_z);
}

static void test_edges(void) {
    static unsigned char ek[MLKEM768_PK_BYTES], dk[MLKEM768_SK_BYTES];
    static unsigned char ct[MLKEM768_CT_BYTES];
    unsigned char ss[32], ss2[32], want[32];

    /* all-zero ek: every coefficient 0 < q, valid */
    memset(ek, 0, sizeof ek);
    CHECK(mlkem768_encaps(ct, ss, ek) == 0, "all-zero ek refused");
    /* all-0xff ek: coefficients 4095 >= q */
    memset(ek, 0xff, sizeof ek);
    CHECK(mlkem768_encaps(ct, ss, ek) == -1, "all-0xff ek accepted");
    /* exactly one coefficient at q (refused) or q-1 (accepted), at every
     * position; rho bytes are never checked */
    int bad = 0;
    for (unsigned c = 0; c < 768; c++) {
        Poly t;
        for (int v = 0; v < 2; v++) {
            memset(ek, 0, sizeof ek);
            memset(&t, 0, sizeof t);
            t.c[c % 256] = (uint16_t)(v ? Q : Q - 1);
            byte_encode(ek + (c / 256) * POLY_BYTES, &t, 12);
            if (mlkem768_encaps(ct, ss, ek) != (v ? -1 : 0)) bad++;
        }
    }
    memset(ek, 0, sizeof ek);
    memset(ek + KK * POLY_BYTES, 0xff, 32);
    if (mlkem768_encaps(ct, ss, ek) != 0) bad++;
    CHECK(bad == 0, "modulus check: %d wrong", bad);

    /* all-zero and all-0xff ciphertexts are rejected implicitly */
    CHECK(mlkem768_keygen(ek, dk) == 0, "keygen");
    for (int v = 0; v < 2; v++) {
        memset(ct, v ? 0xff : 0, sizeof ct);
        CHECK(mlkem768_decaps(ss2, dk, ct) == 0, "decaps edge ct");
        shake256(want, 32, dk + MLKEM768_SK_BYTES - 32, 32, ct, sizeof ct);
        CHECK(!memcmp(ss2, want, 32), "edge ct %d not rejected implicitly", v);
    }
    /* all-zero and all-0xff dk: the hash check refuses both */
    memset(dk, 0, sizeof dk);
    CHECK(mlkem768_decaps(ss2, dk, ct) == -1, "all-zero dk accepted");
    memset(dk, 0xff, sizeof dk);
    CHECK(mlkem768_decaps(ss2, dk, ct) == -1, "all-0xff dk accepted");
}

/* ---- NIST ACVP vectors ---- */
static const char *jstr(json_t *o, const char *k) {
    return json_string_value(json_object_get(o, k));
}

static json_t *load_json(const char *dir, const char *sub) {
    char path[4096];
    snprintf(path, sizeof path, "%s/%s/internalProjection.json", dir, sub);
    json_error_t err;
    json_t *j = json_load_file(path, 0, &err);
    if (!j) fprintf(stderr, "%s: %s\n", path, err.text);
    return j;
}

static void test_acvp(const char *dir) {
    static unsigned char ek[MLKEM768_PK_BYTES], dk[MLKEM768_SK_BYTES];
    static unsigned char ct[MLKEM768_CT_BYTES], ek2[MLKEM768_PK_BYTES];
    static unsigned char dk2[MLKEM768_SK_BYTES], ct2[MLKEM768_CT_BYTES];
    unsigned char d[32], z[32], m[32], k[32], k2[32];
    int n_kg = 0, n_enc = 0, n_dec = 0, n_ekc = 0, n_dkc = 0;

    json_t *kg = load_json(dir, "ML-KEM-keyGen-FIPS203");
    json_t *ed = load_json(dir, "ML-KEM-encapDecap-FIPS203");
    CHECK(kg && ed, "ACVP files missing under %s", dir);
    if (!kg || !ed) goto out;

    size_t gi, ti;
    json_t *g, *t;
    json_array_foreach(json_object_get(kg, "testGroups"), gi, g) {
        if (strcmp(jstr(g, "parameterSet"), "ML-KEM-768")) continue;
        json_array_foreach(json_object_get(g, "tests"), ti, t) {
            int ok = !unhex_n(d, 32, jstr(t, "d")) && !unhex_n(z, 32, jstr(t, "z")) &&
                     !unhex_n(ek, sizeof ek, jstr(t, "ek")) &&
                     !unhex_n(dk, sizeof dk, jstr(t, "dk"));
            CHECK(ok, "keyGen tc %lld: bad vector", json_integer_value(json_object_get(t, "tcId")));
            mlkem_keygen_internal(ek2, dk2, d, z);
            CHECK(!memcmp(ek, ek2, sizeof ek) && !memcmp(dk, dk2, sizeof dk),
                  "keyGen tc %lld", json_integer_value(json_object_get(t, "tcId")));
            n_kg++;
        }
    }
    json_array_foreach(json_object_get(ed, "testGroups"), gi, g) {
        if (strcmp(jstr(g, "parameterSet"), "ML-KEM-768")) continue;
        const char *fn = jstr(g, "function");
        json_array_foreach(json_object_get(g, "tests"), ti, t) {
            long long tc = json_integer_value(json_object_get(t, "tcId"));
            if (!strcmp(fn, "encapsulation")) {
                int ok = !unhex_n(ek, sizeof ek, jstr(t, "ek")) && !unhex_n(m, 32, jstr(t, "m")) &&
                         !unhex_n(ct, sizeof ct, jstr(t, "c")) && !unhex_n(k, 32, jstr(t, "k"));
                CHECK(ok, "encapsulation tc %lld: bad vector", tc);
                CHECK(mlkem_encaps_internal(ct2, k2, ek, m) == 0 &&
                      !memcmp(ct, ct2, sizeof ct) && !memcmp(k, k2, 32),
                      "encapsulation tc %lld", tc);
                n_enc++;
            } else if (!strcmp(fn, "decapsulation")) {
                int ok = !unhex_n(dk, sizeof dk, jstr(t, "dk")) &&
                         !unhex_n(ct, sizeof ct, jstr(t, "c")) && !unhex_n(k, 32, jstr(t, "k"));
                CHECK(ok, "decapsulation tc %lld: bad vector", tc);
                CHECK(mlkem_decaps_internal(k2, dk, ct) == 0 && !memcmp(k, k2, 32),
                      "decapsulation tc %lld (%s)", tc, jstr(t, "reason"));
                n_dec++;
            } else if (!strcmp(fn, "encapsulationKeyCheck")) {
                int ok = !unhex_n(ek, sizeof ek, jstr(t, "ek"));
                CHECK(ok, "encapsulationKeyCheck tc %lld: bad vector", tc);
                int want = json_is_true(json_object_get(t, "testPassed"));
                Poly that[KK];
                CHECK((ek_decode(that, ek) == 0) == want,
                      "encapsulationKeyCheck tc %lld (%s)", tc, jstr(t, "reason"));
                /* and the production entry point agrees */
                CHECK((mlkem768_encaps(ct2, k2, ek) == 0) == want,
                      "mlkem768_encaps on tc %lld", tc);
                n_ekc++;
            } else if (!strcmp(fn, "decapsulationKeyCheck")) {
                int ok = !unhex_n(dk, sizeof dk, jstr(t, "dk"));
                CHECK(ok, "decapsulationKeyCheck tc %lld: bad vector", tc);
                int want = json_is_true(json_object_get(t, "testPassed"));
                memset(ct, 0, sizeof ct);
                CHECK((mlkem_decaps_internal(k2, dk, ct) == 0) == want,
                      "decapsulationKeyCheck tc %lld (%s)", tc, jstr(t, "reason"));
                n_dkc++;
            } else {
                CHECK(0, "unknown ACVP function %s", fn);
            }
        }
    }
    printf("ACVP ML-KEM-768: keyGen %d, encapsulation %d, decapsulation %d, "
           "encapsulationKeyCheck %d, decapsulationKeyCheck %d\n",
           n_kg, n_enc, n_dec, n_ekc, n_dkc);
    CHECK(n_kg == 25 && n_enc == 25 && n_dec == 10 && n_ekc == 10 && n_dkc == 10,
          "unexpected ACVP vector counts");
out:
    json_decref(kg);
    json_decref(ed);
}

/* ---- C2SP CCTV vectors ---- */

/* read "name = hex" lines into a small table, blank line = end of record */
typedef struct { char name[16]; char *hex; } Kv;

static int read_record(FILE *f, Kv *kv, int cap) {
    static char line[1 << 16];
    int n = 0;
    while (fgets(line, sizeof line, f)) {
        size_t l = strcspn(line, "\r\n");
        line[l] = 0;
        if (!l) { if (n) break; else continue; }
        char *eq = strstr(line, " = ");
        if (!eq || n == cap) continue;
        *eq = 0;
        if (strlen(line) >= sizeof kv[n].name) continue;
        memcpy(kv[n].name, line, strlen(line) + 1);
        kv[n].hex = strdup(eq + 3);
        if (!kv[n].hex) { perror("strdup"); exit(2); }
        n++;
    }
    return n;
}

static const char *kv_get(Kv *kv, int n, const char *name) {
    for (int i = 0; i < n; i++) if (!strcmp(kv[i].name, name)) return kv[i].hex;
    return NULL;
}

static void kv_free(Kv *kv, int n) {
    for (int i = 0; i < n; i++) free(kv[i].hex);
}

static FILE *cctv_open(const char *dir, const char *sub) {
    char path[4096];
    snprintf(path, sizeof path, "%s/%s/ML-KEM-768.txt", dir, sub);
    FILE *f = fopen(path, "r");
    if (!f) fprintf(stderr, "%s: cannot open (%s)\n", path,
                    !strcmp(sub, "modulus") ? "gunzip the .gz first" : "missing");
    return f;
}

/* a full deterministic KeyGen (draft)/Encaps/Decaps record: d z ek dk m K c */
static int cctv_full(Kv *kv, int n) {
    static unsigned char ek[MLKEM768_PK_BYTES], dk[MLKEM768_SK_BYTES];
    static unsigned char ct[MLKEM768_CT_BYTES], ek2[MLKEM768_PK_BYTES];
    static unsigned char dk2[MLKEM768_SK_BYTES], ct2[MLKEM768_CT_BYTES];
    unsigned char d[32], z[32], m[32], k[32], k2[32];
    if (unhex_n(d, 32, kv_get(kv, n, "d")) || unhex_n(z, 32, kv_get(kv, n, "z")) ||
        unhex_n(ek, sizeof ek, kv_get(kv, n, "ek")) ||
        unhex_n(dk, sizeof dk, kv_get(kv, n, "dk")) ||
        unhex_n(m, 32, kv_get(kv, n, "m")) || unhex_n(k, 32, kv_get(kv, n, "K")) ||
        unhex_n(ct, sizeof ct, kv_get(kv, n, "c")))
        return -1;
    keygen_draft(ek2, dk2, d, z);
    if (memcmp(ek, ek2, sizeof ek) || memcmp(dk, dk2, sizeof dk)) return -1;
    if (mlkem_encaps_internal(ct2, k2, ek, m) != 0 || memcmp(ct, ct2, sizeof ct) ||
        memcmp(k, k2, 32)) return -1;
    if (mlkem_decaps_internal(k2, dk, ct) != 0 || memcmp(k, k2, 32)) return -1;
    return 0;
}

static void test_cctv(const char *dir) {
    Kv kv[64];
    int n;
    FILE *f;
    static unsigned char ek[MLKEM768_PK_BYTES], dk[MLKEM768_SK_BYTES];
    static unsigned char ct[MLKEM768_CT_BYTES];
    unsigned char k[32], k2[32];

    if ((f = cctv_open(dir, "intermediate"))) {
        n = read_record(f, kv, 64);
        CHECK(n > 0 && cctv_full(kv, n) == 0, "CCTV intermediate");
        kv_free(kv, n);
        fclose(f);
    } else CHECK(0, "CCTV intermediate missing");

    int units = 0;
    if ((f = cctv_open(dir, "unluckysample"))) {
        while ((n = read_record(f, kv, 64)) > 0) {
            CHECK(cctv_full(kv, n) == 0, "CCTV unluckysample #%d", units);
            kv_free(kv, n);
            units++;
        }
        fclose(f);
    }
    CHECK(units > 0, "CCTV unluckysample missing");

    int strs = 0;
    if ((f = cctv_open(dir, "strcmp"))) {
        while ((n = read_record(f, kv, 64)) > 0) {
            int ok = !unhex_n(dk, sizeof dk, kv_get(kv, n, "dk")) &&
                     !unhex_n(ct, sizeof ct, kv_get(kv, n, "c")) &&
                     !unhex_n(k, 32, kv_get(kv, n, "K"));
            CHECK(ok && mlkem_decaps_internal(k2, dk, ct) == 0 && !memcmp(k, k2, 32),
                  "CCTV strcmp #%d", strs);
            kv_free(kv, n);
            strs++;
        }
        fclose(f);
    }
    CHECK(strs > 0, "CCTV strcmp missing");

    int mods = 0, accepted = 0;
    if ((f = cctv_open(dir, "modulus"))) {
        static char line[8192];
        while (fgets(line, sizeof line, f)) {
            line[strcspn(line, "\r\n")] = 0;
            if (!*line) continue;
            if (unhex_n(ek, sizeof ek, line)) { CHECK(0, "CCTV modulus: bad line"); continue; }
            if (mlkem768_encaps(ct, k, ek) != -1) accepted++;
            mods++;
        }
        fclose(f);
    }
    CHECK(mods > 0, "CCTV modulus missing");
    CHECK(accepted == 0, "CCTV modulus: %d invalid keys accepted", accepted);
    printf("CCTV ML-KEM-768: intermediate 1, unluckysample %d, strcmp %d, "
           "modulus %d (all refused)\n", units, strs, mods);
}

int main(int argc, char **argv) {
    const char *acvp = NULL, *cctv = NULL;
    int million = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--acvp") && i + 1 < argc) acvp = argv[++i];
        else if (!strcmp(argv[i], "--cctv") && i + 1 < argc) cctv = argv[++i];
        else if (!strcmp(argv[i], "--million")) million = 1;
        else {
            fprintf(stderr, "usage: %s [--acvp DIR] [--cctv DIR] [--million]\n", argv[0]);
            return 2;
        }
    }
    test_keccak();
    test_arith();
    test_ntt();
    test_edges();
    test_roundtrip(10000);
    if (million)
        test_accumulated(1000000,
            "70090cc5842aad0ec43d5042c783fae9bc320c047b5dafcb6e134821db02384d");
    else
        test_accumulated(10000,
            "f7db260e1137a742e05fe0db9525012812b004d29040a5b606aad3d134b548d3");
    if (acvp) test_acvp(acvp);
    if (cctv) test_cctv(cctv);
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
