/*
 * seal: CVE-2023-6129 exploit check helper, ppc64le (ELFv2 ABI).
 *
 * void seal_call_blocks_vsx(void *ctx, const unsigned char *inp, size_t len,
 *                           unsigned int padbit, const unsigned char vin[192],
 *                           unsigned char vout[192]);
 *
 * Loads v20-v31 from vin, calls poly1305_blocks_vsx(ctx, inp, len, padbit)
 * and stores v20-v31, exactly as the callee left them, to vout. Both buffers
 * must be 16-byte aligned. v20-v31 are non-volatile in the ELFv2 ABI, so a
 * conforming callee hands them back unchanged. The caller's own v20-v31 are
 * saved and restored around the whole sequence.
 *
 * Frame (272 bytes): 0-31 ABI header, 32 saved r31, 48-239 caller's v20-v31.
 */
	.abiversion	2
	.machine	power8
	.text
	.align	4
	.globl	seal_call_blocks_vsx
	.type	seal_call_blocks_vsx,@function
seal_call_blocks_vsx:
	mflr	0
	std	0,16(1)
	stdu	1,-272(1)
	std	31,32(1)
	mr	31,8

	li	11,48
	stvx	20,11,1
	li	11,64
	stvx	21,11,1
	li	11,80
	stvx	22,11,1
	li	11,96
	stvx	23,11,1
	li	11,112
	stvx	24,11,1
	li	11,128
	stvx	25,11,1
	li	11,144
	stvx	26,11,1
	li	11,160
	stvx	27,11,1
	li	11,176
	stvx	28,11,1
	li	11,192
	stvx	29,11,1
	li	11,208
	stvx	30,11,1
	li	11,224
	stvx	31,11,1

	li	11,0
	lvx	20,11,7
	li	11,16
	lvx	21,11,7
	li	11,32
	lvx	22,11,7
	li	11,48
	lvx	23,11,7
	li	11,64
	lvx	24,11,7
	li	11,80
	lvx	25,11,7
	li	11,96
	lvx	26,11,7
	li	11,112
	lvx	27,11,7
	li	11,128
	lvx	28,11,7
	li	11,144
	lvx	29,11,7
	li	11,160
	lvx	30,11,7
	li	11,176
	lvx	31,11,7

	bl	poly1305_blocks_vsx
	nop

	li	11,0
	stvx	20,11,31
	li	11,16
	stvx	21,11,31
	li	11,32
	stvx	22,11,31
	li	11,48
	stvx	23,11,31
	li	11,64
	stvx	24,11,31
	li	11,80
	stvx	25,11,31
	li	11,96
	stvx	26,11,31
	li	11,112
	stvx	27,11,31
	li	11,128
	stvx	28,11,31
	li	11,144
	stvx	29,11,31
	li	11,160
	stvx	30,11,31
	li	11,176
	stvx	31,11,31

	li	11,48
	lvx	20,11,1
	li	11,64
	lvx	21,11,1
	li	11,80
	lvx	22,11,1
	li	11,96
	lvx	23,11,1
	li	11,112
	lvx	24,11,1
	li	11,128
	lvx	25,11,1
	li	11,144
	lvx	26,11,1
	li	11,160
	lvx	27,11,1
	li	11,176
	lvx	28,11,1
	li	11,192
	lvx	29,11,1
	li	11,208
	lvx	30,11,1
	li	11,224
	lvx	31,11,1

	ld	31,32(1)
	addi	1,1,272
	ld	0,16(1)
	mtlr	0
	blr
	.size	seal_call_blocks_vsx,.-seal_call_blocks_vsx

	.section	.note.GNU-stack,"",@progbits
