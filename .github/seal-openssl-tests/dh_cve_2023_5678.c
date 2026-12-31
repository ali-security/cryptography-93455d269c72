/*
 * seal: CVE-2023-5678 exploit check (OpenSSL X9.42 DH keys and parameters
 * with an excessively large modulus p or subgroup order q).
 *
 * DH_generate_key() and DH_compute_key() put no bound on q, and
 * DH_check_pub_key() computed pub_key^q mod p whatever the size of p and
 * even for q > p, so attacker-supplied DH parameters could make them run
 * for a very long time. The fix rejects, before any big-number work:
 *   - q above OPENSSL_DH_MAX_MODULUS_BITS in DH_generate_key() and
 *     DH_compute_key() (DH_R_Q_TOO_LARGE),
 *   - p above OPENSSL_DH_CHECK_MAX_MODULUS_BITS in DH_check_pub_key()
 *     (DH_MODULUS_TOO_LARGE),
 *   - q > p in DH_check_pub_key() (DH_CHECK_INVALID_Q_VALUE).
 *
 * Built against the include/ and libcrypto.a of a built OpenSSL tree.
 * Exit status: 0 = every input rejected up front (fixed),
 *              1 = every input processed (vulnerable),
 *              2 = mixed results or harness error.
 */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <openssl/bn.h>
#include <openssl/dh.h>
#include <openssl/err.h>

/* DH_R_Q_TOO_LARGE, which the fix adds; spelled out so unpatched headers build */
#define SEAL_DH_R_Q_TOO_LARGE 130
#if defined(DH_R_Q_TOO_LARGE) && DH_R_Q_TOO_LARGE != SEAL_DH_R_Q_TOO_LARGE
# error "DH_R_Q_TOO_LARGE is not 130"
#endif

static int n_fixed, n_vulnerable;

static double now(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void verdict(const char *what, int fixed, double secs,
                    const char *detail)
{
    printf("%s: %s in %.2fs (%s)\n", what, fixed ? "FIXED" : "VULNERABLE",
           secs, detail);
    if (fixed)
        n_fixed++;
    else
        n_vulnerable++;
}

static void die(const char *what)
{
    fprintf(stderr, "harness error: %s\n", what);
    ERR_print_errors_fp(stderr);
    exit(2);
}

/* 2^bits + add, add being +1 or -1 */
static BIGNUM *pow2_add(int bits, int add)
{
    BIGNUM *b = BN_new();

    if (b == NULL || !BN_set_bit(b, bits)
        || !(add > 0 ? BN_add_word(b, 1) : BN_sub_word(b, 1)))
        die("BN arithmetic");
    return b;
}

static BIGNUM *word(BN_ULONG w)
{
    BIGNUM *b = BN_new();

    if (b == NULL || !BN_set_word(b, w))
        die("BN_set_word");
    return b;
}

static DH *new_dh(BIGNUM *p, BIGNUM *q, BIGNUM *g)
{
    DH *dh = DH_new();

    if (dh == NULL || !DH_set0_pqg(dh, p, q, g))
        die("DH_set0_pqg");
    return dh;
}

static int last_reason(void)
{
    unsigned long e = ERR_peek_last_error();

    ERR_clear_error();
    return e == 0 ? 0 : ERR_GET_REASON(e);
}

/* RFC 3526 2048-bit MODP group, g = 2, with a 10241-bit q */
static DH *dh_with_huge_q(void)
{
    BIGNUM *p = BN_get_rfc3526_prime_2048(NULL);

    if (p == NULL)
        die("BN_get_rfc3526_prime_2048");
    return new_dh(p, pow2_add(10240, 1), word(2));
}

static void check_generate_key(void)
{
    const char *what = "DH_generate_key, q of 10241 bits";
    DH *dh = dh_with_huge_q();
    double t;
    int ok, reason;

    if (!DH_set0_key(dh, NULL, word(0x123456789abcdefULL)))
        die("DH_set0_key");
    t = now();
    ok = DH_generate_key(dh);
    reason = last_reason();
    t = now() - t;
    if (ok)
        verdict(what, 0, t, "public key computed");
    else
        verdict(what, reason == SEAL_DH_R_Q_TOO_LARGE, t,
                reason == SEAL_DH_R_Q_TOO_LARGE ? "rejected: q too large"
                                                : "failed, but not on the q bound");
    DH_free(dh);
}

static void check_compute_key(void)
{
    const char *what = "DH_compute_key, q of 10241 bits";
    DH *dh = dh_with_huge_q();
    BIGNUM *peer = word(3);
    unsigned char *secret;
    double t;
    int n, reason;

    if (!DH_set0_key(dh, word(4), word(0x123456789abcdefULL)))
        die("DH_set0_key");
    if ((secret = malloc(DH_size(dh))) == NULL)
        die("malloc");
    t = now();
    n = DH_compute_key(secret, peer, dh);
    reason = last_reason();
    t = now() - t;
    if (n > 0)
        verdict(what, 0, t, "shared secret computed");
    else
        verdict(what, reason == SEAL_DH_R_Q_TOO_LARGE, t,
                reason == SEAL_DH_R_Q_TOO_LARGE ? "rejected: q too large"
                                                : "failed, but not on the q bound");
    free(secret);
    BN_free(peer);
    DH_free(dh);
}

static void check_pub_key_huge_p(void)
{
    const char *what = "DH_check_pub_key, p of 33000 bits";
    /* p = 2^33000 - 1, q = 2^32999 - 1 < p, g = 2 */
    DH *dh = new_dh(pow2_add(33000, -1), pow2_add(32999, -1), word(2));
    BIGNUM *pub = pow2_add(64, 1);
    int ok, codes = 0;
    double t;

    t = now();
    ok = DH_check_pub_key(dh, pub, &codes);
    t = now() - t;
    ERR_clear_error();
    verdict(what, !ok && (codes & DH_MODULUS_TOO_LARGE) != 0, t,
            (codes & DH_MODULUS_TOO_LARGE) != 0
                ? "rejected: modulus too large"
                : "computed pub_key^q mod p over the oversized modulus");
    BN_free(pub);
    DH_free(dh);
}

static void check_pub_key_q_above_p(void)
{
    const char *what = "DH_check_pub_key, q > p";
    BIGNUM *p = BN_get_rfc3526_prime_2048(NULL), *q;
    BIGNUM *pub = pow2_add(64, 1);
    DH *dh;
    int codes = 0;
    double t;

    if (p == NULL || (q = BN_dup(p)) == NULL || !BN_add_word(q, 2))
        die("BN arithmetic");
    dh = new_dh(p, q, word(2));
    t = now();
    (void)DH_check_pub_key(dh, pub, &codes);
    t = now() - t;
    ERR_clear_error();
    verdict(what, (codes & DH_CHECK_INVALID_Q_VALUE) != 0, t,
            (codes & DH_CHECK_INVALID_Q_VALUE) != 0
                ? "rejected: invalid q"
                : "computed pub_key^q mod p with q > p");
    BN_free(pub);
    DH_free(dh);
}

int main(void)
{
    check_generate_key();
    check_compute_key();
    check_pub_key_huge_p();
    check_pub_key_q_above_p();

    if (n_vulnerable == 0) {
        printf("FIXED: all %d CVE-2023-5678 inputs rejected up front\n", n_fixed);
        return 0;
    }
    if (n_fixed == 0) {
        printf("VULNERABLE: all %d CVE-2023-5678 inputs processed\n", n_vulnerable);
        return 1;
    }
    printf("MIXED: %d fixed, %d vulnerable\n", n_fixed, n_vulnerable);
    return 2;
}
