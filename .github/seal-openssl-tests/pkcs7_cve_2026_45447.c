/*
 * seal: CVE-2026-45447 exploit check (OpenSSL PKCS7_verify() use-after-free
 * of the caller's indata BIO).
 *
 * When a PKCS#7 SignedData carries an empty digestAlgorithms SET,
 * PKCS7_dataInit() pushes no digest BIOs and hands back the caller's indata
 * BIO itself. PKCS7_verify() then ran BIO_free_all() on it in its cleanup,
 * freeing a BIO the caller still owns (and frees): a use-after-free / double
 * free. That path is taken whenever PKCS7_verify() works on indata directly,
 * i.e. for any non-memory BIO and for an empty memory BIO. The fix frees
 * only the BIOs PKCS7_verify() itself pushed, stopping at indata.
 *
 * The harness signs a detached message with a throwaway EC key, re-encodes
 * it with an empty digestAlgorithms SET (the attacker's message), and
 * verifies it with indata BIOs carrying a BIO_CB_FREE callback, so the
 * premature free is observed without touching freed memory. A genuine
 * message verified the same way is the control: it must verify and leave
 * indata alone on both the fixed and the vulnerable code.
 *
 * Built against the include/ and libcrypto.a of a built OpenSSL tree.
 * Exit status: 0 = the caller's BIO survives every crafted message (fixed),
 *              1 = PKCS7_verify() frees it every time (vulnerable),
 *              2 = mixed results or harness error.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>

static const char content[] = "seal: CVE-2026-45447 detached content\n";

static int n_fixed, n_vulnerable;

/* the BIO under watch and whether OpenSSL has freed it */
static BIO *watched;
static int watched_freed;

static void die(const char *what)
{
    fprintf(stderr, "harness error: %s\n", what);
    ERR_print_errors_fp(stderr);
    exit(2);
}

static long free_watch(BIO *b, int oper, const char *argp, size_t len,
                       int argi, long argl, int ret, size_t *processed)
{
    (void)argp;
    (void)len;
    (void)argi;
    (void)argl;
    (void)processed;
    if (oper == BIO_CB_FREE && b == watched)
        watched_freed = 1;
    return ret;
}

static void watch(BIO *b)
{
    watched = b;
    watched_freed = 0;
    BIO_set_callback_ex(b, free_watch);
}

static X509 *self_signed(EVP_PKEY *pkey)
{
    X509 *x = X509_new();
    X509_NAME *name;

    if (x == NULL || !X509_set_version(x, X509_VERSION_3)
        || !ASN1_INTEGER_set(X509_get_serialNumber(x), 1)
        || X509_gmtime_adj(X509_getm_notBefore(x), 0) == NULL
        || X509_gmtime_adj(X509_getm_notAfter(x), 86400L) == NULL
        || !X509_set_pubkey(x, pkey)
        || (name = X509_get_subject_name(x)) == NULL
        || !X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                       (const unsigned char *)"seal CVE-2026-45447",
                                       -1, -1, 0)
        || !X509_set_issuer_name(x, name)
        || !X509_sign(x, pkey, EVP_sha256()))
        die("cannot create the signer certificate");
    return x;
}

/* DER round trip: the message as a peer would deliver it */
static PKCS7 *reparse(PKCS7 *p7)
{
    unsigned char *der = NULL;
    const unsigned char *p;
    PKCS7 *ret;
    int len = i2d_PKCS7(p7, &der);

    if (len <= 0)
        die("i2d_PKCS7");
    p = der;
    if ((ret = d2i_PKCS7(NULL, &p, len)) == NULL)
        die("d2i_PKCS7");
    OPENSSL_free(der);
    return ret;
}

/* a filter BIO over the content: PKCS7_verify() reads it in place */
static BIO *buffered_content(BIO **mem)
{
    BIO *buf = BIO_new(BIO_f_buffer());

    *mem = BIO_new_mem_buf(content, (int)strlen(content));
    if (buf == NULL || *mem == NULL)
        die("BIO_new");
    return BIO_push(buf, *mem);
}

static int verify(PKCS7 *p7, X509_STORE *store, BIO *indata)
{
    int ret;

    watch(indata);
    ret = PKCS7_verify(p7, NULL, store, indata, NULL,
                       PKCS7_NOVERIFY | PKCS7_BINARY);
    ERR_clear_error();
    return ret;
}

/* the genuine message verifies and leaves indata alone on any tree */
static void control(PKCS7 *p7, X509_STORE *store)
{
    BIO *mem, *indata = buffered_content(&mem);

    if (verify(p7, store, indata) != 1)
        die("control: the genuine message does not verify");
    if (watched_freed)
        die("control: PKCS7_verify() freed indata on a genuine message");
    printf("control: genuine message verified, indata intact\n");
    BIO_free_all(indata);
}

static void crafted_buffered(PKCS7 *p7, X509_STORE *store)
{
    const char *what = "empty digestAlgorithms, filter BIO indata";
    BIO *mem, *indata = buffered_content(&mem);
    int ret = verify(p7, store, indata);

    if (ret == 1)
        die("the crafted message verified");
    if (watched_freed) {
        /* indata is gone; the vulnerable cleanup popped mem off it first */
        printf("%s: VULNERABLE (PKCS7_verify() freed the caller's BIO)\n", what);
        n_vulnerable++;
        BIO_free(mem);
        return;
    }
    if (BIO_next(indata) != mem)
        die("indata survived but lost the BIO chained below it");
    printf("%s: FIXED (rejected, the caller's BIO chain intact)\n", what);
    n_fixed++;
    BIO_free_all(indata);
}

static void crafted_empty_mem(PKCS7 *p7, X509_STORE *store)
{
    const char *what = "empty digestAlgorithms, empty memory BIO indata";
    BIO *indata = BIO_new(BIO_s_mem());
    int ret;

    if (indata == NULL)
        die("BIO_new");
    ret = verify(p7, store, indata);
    if (ret == 1)
        die("the crafted message verified");
    if (watched_freed) {
        printf("%s: VULNERABLE (PKCS7_verify() freed the caller's BIO)\n", what);
        n_vulnerable++;
        return;
    }
    if (BIO_puts(indata, "still usable") <= 0)
        die("indata survived but is no longer writable");
    printf("%s: FIXED (rejected, the caller's BIO intact and usable)\n", what);
    n_fixed++;
    BIO_free(indata);
}

int main(void)
{
    EVP_PKEY *pkey = EVP_EC_gen("P-256");
    X509 *cert;
    X509_STORE *store = X509_STORE_new();
    BIO *data;
    PKCS7 *signed_p7, *genuine, *crafted;

    if (pkey == NULL || store == NULL)
        die("key or store setup");
    cert = self_signed(pkey);
    if ((data = BIO_new_mem_buf(content, (int)strlen(content))) == NULL)
        die("BIO_new_mem_buf");
    signed_p7 = PKCS7_sign(cert, pkey, NULL, data,
                           PKCS7_DETACHED | PKCS7_BINARY);
    if (signed_p7 == NULL)
        die("PKCS7_sign");
    BIO_free(data);

    genuine = reparse(signed_p7);
    if (sk_X509_ALGOR_num(genuine->d.sign->md_algs) <= 0)
        die("the genuine message has no digestAlgorithms");

    /* the attacker's message: same signature, digestAlgorithms = SET {} */
    sk_X509_ALGOR_pop_free(signed_p7->d.sign->md_algs, X509_ALGOR_free);
    if ((signed_p7->d.sign->md_algs = sk_X509_ALGOR_new_null()) == NULL)
        die("sk_X509_ALGOR_new_null");
    crafted = reparse(signed_p7);
    if (!PKCS7_type_is_signed(crafted)
        || sk_X509_ALGOR_num(crafted->d.sign->md_algs) != 0)
        die("the crafted message does not carry an empty digestAlgorithms");

    control(genuine, store);
    crafted_buffered(crafted, store);
    crafted_empty_mem(crafted, store);

    PKCS7_free(crafted);
    PKCS7_free(genuine);
    PKCS7_free(signed_p7);
    X509_STORE_free(store);
    X509_free(cert);
    EVP_PKEY_free(pkey);

    if (n_vulnerable == 0) {
        printf("FIXED: the caller's BIO survives all %d CVE-2026-45447 messages\n",
               n_fixed);
        return 0;
    }
    if (n_fixed == 0) {
        printf("VULNERABLE: PKCS7_verify() freed the caller's BIO in all %d cases\n",
               n_vulnerable);
        return 1;
    }
    printf("MIXED: %d fixed, %d vulnerable\n", n_fixed, n_vulnerable);
    return 2;
}
