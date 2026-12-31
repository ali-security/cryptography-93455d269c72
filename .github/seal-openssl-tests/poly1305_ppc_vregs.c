/*
 * seal: CVE-2023-6129 exploit check (OpenSSL POLY1305 MAC on PowerPC).
 *
 * The POWER8+/VSX path of poly1305-ppc.pl (__poly1305_blocks_vsx, taken for
 * inputs of 128 bytes or more) saved the caller's non-volatile vector
 * registers v20-v31 to one set of stack slots and restored them from
 * another, so the caller got them back scrambled: corrupted application
 * state on PowerPC.
 *
 * Built for ppc64le together with the poly1305-ppc.s that poly1305-ppc.pl
 * generates (no libcrypto needed) and run under qemu-ppc64le: loads a
 * distinct sentinel into each of v20-v31, MACs a 1031-byte message through
 * poly1305_blocks_vsx and checks that every register comes back intact.
 *
 * Exit status: 0 = v20-v31 preserved and the MACs are right (fixed),
 *              1 = v20-v31 clobbered (vulnerable), 2 = harness error.
 */
#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* poly1305-ppc.pl entry points, as crypto/poly1305/poly1305_ppc.c declares them */
void poly1305_init_int(void *ctx, const unsigned char key[16]);
void poly1305_blocks(void *ctx, const unsigned char *inp, size_t len,
                     unsigned int padbit);
void poly1305_blocks_vsx(void *ctx, const unsigned char *inp, size_t len,
                         unsigned int padbit);
void poly1305_emit(void *ctx, unsigned char mac[16],
                   const unsigned int nonce[4]);

/* poly1305_ppc_vregs_call.S */
void seal_call_blocks_vsx(void *ctx, const unsigned char *inp, size_t len,
                          unsigned int padbit, const unsigned char *vin,
                          unsigned char *vout);

#define NVREGS 12 /* v20-v31 */

static unsigned char vin[NVREGS * 16] __attribute__((aligned(16)));
static unsigned char vout[NVREGS * 16] __attribute__((aligned(16)));

/*
 * One-shot POLY1305 the way crypto/poly1305/poly1305.c drives the assembly:
 * whole blocks with padbit 1, then the final partial block padded with 0x01
 * and zeros with padbit 0. With vsx set the whole-block call goes through
 * seal_call_blocks_vsx, which loads vin into v20-v31 before it and stores
 * v20-v31 to vout after it.
 */
static void poly1305(int vsx, const unsigned char key[32],
                     const unsigned char *msg, size_t len,
                     unsigned char mac[16])
{
    /* POLY1305's opaque[24] state, with slack */
    double ctx[32] __attribute__((aligned(16)));
    unsigned int nonce[4];
    size_t full = len & ~(size_t)15;
    int i;

    for (i = 0; i < 4; i++)
        nonce[i] = (unsigned int)key[16 + 4 * i]
                   | (unsigned int)key[17 + 4 * i] << 8
                   | (unsigned int)key[18 + 4 * i] << 16
                   | (unsigned int)key[19 + 4 * i] << 24;

    memset(ctx, 0, sizeof(ctx));
    poly1305_init_int(ctx, key);
    if (full > 0) {
        if (vsx)
            seal_call_blocks_vsx(ctx, msg, full, 1, vin, vout);
        else
            poly1305_blocks(ctx, msg, full, 1);
    }
    if (len > full) {
        unsigned char buf[16] = { 0 };

        memcpy(buf, msg + full, len - full);
        buf[len - full] = 1;
        if (vsx)
            poly1305_blocks_vsx(ctx, buf, 16, 0);
        else
            poly1305_blocks(ctx, buf, 16, 0);
    }
    poly1305_emit(ctx, mac, nonce);
}

int main(void)
{
    /* RFC 8439, section 2.5.2 */
    static const unsigned char rfc_key[32] = {
        0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33,
        0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8,
        0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd,
        0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b
    };
    static const char rfc_msg[] = "Cryptographic Forum Research Group";
    static const unsigned char rfc_tag[16] = {
        0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6,
        0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01, 0x27, 0xa9
    };
    unsigned char key[32], msg[1031], mac[16], mac_scalar[16], mac_vsx[16];
    int i, r, clobbered = 0;

    poly1305(0, rfc_key, (const unsigned char *)rfc_msg, strlen(rfc_msg), mac);
    if (memcmp(mac, rfc_tag, sizeof(mac)) != 0) {
        fprintf(stderr, "harness error: scalar POLY1305 does not match RFC 8439 2.5.2\n");
        return 2;
    }

    for (i = 0; i < (int)sizeof(key); i++)
        key[i] = (unsigned char)(i * 7 + 1);
    for (i = 0; i < (int)sizeof(msg); i++)
        msg[i] = (unsigned char)(i * 31 + 5);
    /* a different 16-byte pattern in each of v20-v31 */
    for (i = 0; i < (int)sizeof(vin); i++)
        vin[i] = (unsigned char)(0xa5 ^ ((i / 16) * 17) ^ (i % 16));
    memset(vout, 0, sizeof(vout));

    poly1305(0, key, msg, sizeof(msg), mac_scalar);
    poly1305(1, key, msg, sizeof(msg), mac_vsx);

    for (r = 0; r < NVREGS; r++) {
        if (memcmp(vin + 16 * r, vout + 16 * r, 16) != 0) {
            printf("v%d clobbered by poly1305_blocks_vsx\n", 20 + r);
            clobbered++;
        }
    }
    if (clobbered > 0) {
        printf("VULNERABLE: poly1305_blocks_vsx returned %d of the non-volatile vector registers v20-v31 corrupted\n",
               clobbered);
        return 1;
    }
    if (memcmp(mac_scalar, mac_vsx, sizeof(mac_vsx)) != 0) {
        fprintf(stderr, "harness error: VSX and scalar POLY1305 disagree\n");
        return 2;
    }
    printf("FIXED: poly1305_blocks_vsx preserved v20-v31 and its MAC over %u bytes matches the scalar code\n",
           (unsigned int)sizeof(msg));
    return 0;
}
