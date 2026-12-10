/* mlkem.h — ML-KEM-768 (FIPS 203), in-process, for the TLS 1.3 hybrid
 * key exchange X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem).
 *
 * The server only encapsulates: the client sends a fresh encapsulation
 * key in its ClientHello, the server answers with a ciphertext.  KeyGen
 * and Decaps are here for the self-tests and known-answer tests
 * (mlkem_test.c); the server never calls them.
 */
#ifndef MLKEM_H
#define MLKEM_H

#define MLKEM768_PK_BYTES 1184     /* encapsulation key: ByteEncode12(t) || rho */
#define MLKEM768_SK_BYTES 2400     /* decapsulation key */
#define MLKEM768_CT_BYTES 1088     /* ciphertext */
#define MLKEM768_SS_BYTES 32       /* shared secret */

/* Server production path: check ek (FIPS 203 §7.2 modulus check) and
 * encapsulate to it with a fresh random m.  Fills ct and ss.
 * Returns 0; -1 if ek is malformed (a coefficient outside Z_q); -2 if
 * the system RNG failed.  On any failure the caller must abort the
 * handshake, never fall back to a classical-only key exchange. */
int mlkem768_encaps(unsigned char ct[MLKEM768_CT_BYTES],
                    unsigned char ss[MLKEM768_SS_BYTES],
                    const unsigned char ek[MLKEM768_PK_BYTES]);

/* Self-test / KAT only.  dk = ByteEncode12(s) || ek || H(ek) || z.
 * Returns 0, or -1 if the system RNG failed. */
int mlkem768_keygen(unsigned char ek[MLKEM768_PK_BYTES],
                    unsigned char dk[MLKEM768_SK_BYTES]);

/* Self-test / KAT only.  Returns 0 with ss set (the implicit-rejection
 * key if ct is not a valid encapsulation), or -1 if dk fails the
 * FIPS 203 §7.3 hash check. */
int mlkem768_decaps(unsigned char ss[MLKEM768_SS_BYTES],
                    const unsigned char dk[MLKEM768_SK_BYTES],
                    const unsigned char ct[MLKEM768_CT_BYTES]);

#endif
