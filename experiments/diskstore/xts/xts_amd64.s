// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build amd64 && !purego

#include "textflag.h"

// gf128Mask holds the little-endian 128-bit constant {0x87, 0x01} used by
// MUL2 to fold bit 127 into the low qword (GF(2^128) polynomial
// x^128 + x^7 + x^2 + x + 1) and carry bit 63 into the high qword.
DATA gf128Mask<>+0(SB)/8, $0x0000000000000087
DATA gf128Mask<>+8(SB)/8, $0x0000000000000001
GLOBL gf128Mask<>(SB), RODATA|NOPTR, $16

// EXPAND_KEY_STEP derives one 16-byte AES round key into state using
// AESKEYGENASSIST on genSrc, writes it to (BX), and advances BX by 16.
#define EXPAND_KEY_STEP(genSrc, rcon, shufImm, state) \
	AESKEYGENASSIST rcon, genSrc, X1; \
	PSHUFD          shufImm, X1, X1;  \
	MOVO            state, X4;        \
	PSLLDQ          $4, X4;           \
	PXOR            X4, state;        \
	MOVO            state, X4;        \
	PSLLDQ          $8, X4;           \
	PXOR            X4, state;        \
	PXOR            X1, state;        \
	MOVOU           state, (BX);      \
	ADDQ            $16, BX

// MUL2 multiplies the 128-bit little-endian tweak in t by x in GF(2^128)
// modulo x^128 + x^7 + x^2 + x + 1 using scratch tmp and gf128Mask in mask.
// PSHUFD $0x13 places dword 3 (bit 127) in lane 0 and dword 1 (bit 63) in
// lane 2; PSRAL $31 broadcasts each sign bit across its dword; PAND selects
// 0x87 in lane 0 and 1 in lane 2; PADDQ doubles both 64-bit lanes.
#define MUL2(t, tmp, mask) \
	PSHUFD $0x13, t, tmp; \
	PSRAL  $31, tmp;      \
	PAND   mask, tmp;     \
	PADDQ  t, t;          \
	PXOR   tmp, t

// PRE_BLOCK saves tweak X8 to stack offset off(SP), loads source block
// off(SI) into reg, XORs it with tweak X8 and initial round key X10, and
// advances X8 to the next tweak.
#define PRE_BLOCK(off, reg) \
	MOVOU X8, off(SP);  \
	MOVOU off(SI), reg; \
	PXOR  X8, reg;      \
	PXOR  X10, reg;     \
	MUL2(X8, X9, X11)

// AES_ROUND8 loads one 16-byte round key at off(ptr) into X15 and applies
// op (AESENC, AESENCLAST, AESDEC, or AESDECLAST) to all eight state blocks
// X0..X7.
#define AES_ROUND8(op, off, ptr) \
	MOVOU off(ptr), X15; \
	op    X15, X0;       \
	op    X15, X1;       \
	op    X15, X2;       \
	op    X15, X3;       \
	op    X15, X4;       \
	op    X15, X5;       \
	op    X15, X6;       \
	op    X15, X7

// expandKeyAESNI expands a 128-bit or 256-bit AES key into encryption round
// keys and, when dec is non-nil, Equivalent Inverse Cipher decryption round
// keys.
//
// Arguments:
//   rounds+0(FP): AES round count, 10 for AES-128 or 14 for AES-256.
//   key+8(FP):    pointer to the 16-byte or 32-byte raw AES key.
//   enc+16(FP):   pointer to 44 or 60 uint32 words for encryption round keys.
//   dec+24(FP):   pointer to 44 or 60 uint32 words for decryption round keys,
//                 or nil to populate enc only.
//
// Registers:
//   AX: pointer to the raw AES key.
//   BX: advancing write pointer into enc, then reverse read pointer for dec.
//   CX: round count, reused as the remaining-rounds counter for dec.
//   DX: advancing write pointer into dec, or 0 when dec is nil.
//   X0: current round key (AES-128) or even round key (AES-256), and temp in
//       the inverse key loop.
//   X1: AESKEYGENASSIST output.
//   X2: odd round key (AES-256).
//   X4: prefix-XOR temporary register.
//
// Loops:
//   expand_dec_loop: walks enc backward from round (rounds-1) down to round 1,
//   applies AESIMC to each middle round key, and stores it into dec.
TEXT ·expandKeyAESNI(SB), NOSPLIT, $0-32
	MOVQ  rounds+0(FP), CX
	MOVQ  key+8(FP), AX
	MOVQ  enc+16(FP), BX
	MOVQ  dec+24(FP), DX
	MOVOU 0(AX), X0
	MOVOU X0, 0(BX)
	ADDQ  $16, BX

	CMPQ CX, $10
	JE   expand_enc128

	// AES-256 encryption key expansion: 15 round keys (rounds 0..14).
	MOVOU 16(AX), X2
	MOVOU X2, 0(BX)
	ADDQ  $16, BX
	EXPAND_KEY_STEP(X2, $0x01, $0xff, X0)
	EXPAND_KEY_STEP(X0, $0x00, $0xaa, X2)
	EXPAND_KEY_STEP(X2, $0x02, $0xff, X0)
	EXPAND_KEY_STEP(X0, $0x00, $0xaa, X2)
	EXPAND_KEY_STEP(X2, $0x04, $0xff, X0)
	EXPAND_KEY_STEP(X0, $0x00, $0xaa, X2)
	EXPAND_KEY_STEP(X2, $0x08, $0xff, X0)
	EXPAND_KEY_STEP(X0, $0x00, $0xaa, X2)
	EXPAND_KEY_STEP(X2, $0x10, $0xff, X0)
	EXPAND_KEY_STEP(X0, $0x00, $0xaa, X2)
	EXPAND_KEY_STEP(X2, $0x20, $0xff, X0)
	EXPAND_KEY_STEP(X0, $0x00, $0xaa, X2)
	EXPAND_KEY_STEP(X2, $0x40, $0xff, X0)
	JMP   expand_dec

expand_enc128:
	// AES-128 encryption key expansion: 11 round keys (rounds 0..10).
	EXPAND_KEY_STEP(X0, $0x01, $0xff, X0)
	EXPAND_KEY_STEP(X0, $0x02, $0xff, X0)
	EXPAND_KEY_STEP(X0, $0x04, $0xff, X0)
	EXPAND_KEY_STEP(X0, $0x08, $0xff, X0)
	EXPAND_KEY_STEP(X0, $0x10, $0xff, X0)
	EXPAND_KEY_STEP(X0, $0x20, $0xff, X0)
	EXPAND_KEY_STEP(X0, $0x40, $0xff, X0)
	EXPAND_KEY_STEP(X0, $0x80, $0xff, X0)
	EXPAND_KEY_STEP(X0, $0x1b, $0xff, X0)
	EXPAND_KEY_STEP(X0, $0x36, $0xff, X0)

expand_dec:
	TESTQ DX, DX
	JZ    expand_done

	// First decryption round key is the final encryption round key without AESIMC.
	SUBQ  $16, BX
	MOVOU (BX), X0
	MOVOU X0, (DX)
	DECQ  CX

expand_dec_loop:
	SUBQ   $16, BX
	ADDQ   $16, DX
	MOVOU  (BX), X0
	AESIMC X0, X0
	MOVOU  X0, (DX)
	DECQ   CX
	JNZ    expand_dec_loop

	// Final decryption round key is round key 0 without AESIMC.
	MOVOU -16(BX), X0
	MOVOU X0, 16(DX)

expand_done:
	RET

// xtsEncryptAESNI encrypts numBlocks 16-byte blocks from src into dst using
// IEEE 1619 AES-XTS with AES-NI, pipelining 8 blocks per batch and finishing
// any remaining 1..7 blocks one at a time.
//
// Arguments:
//   rounds+0(FP):    AES round count, 10 for AES-128 or 14 for AES-256.
//   dataEnc+8(FP):   pointer to expanded data encryption round keys.
//   tweakEnc+16(FP): pointer to expanded tweak encryption round keys.
//   dst+24(FP):      destination buffer pointer (disjoint from or equal to src).
//   src+32(FP):      source buffer pointer.
//   numBlocks+40(FP): number of 16-byte blocks to encrypt (must be >= 1).
//   sectorNum+48(FP): 64-bit little-endian sector number for the initial tweak.
//
// Registers:
//   AX:     rounds count (10 or 14).
//   BX:     base pointer to dataEnc round keys (rounds 0..4 for AES-256).
//   CX:     pointer to tweakEnc during initial tweak encryption.
//   DX:     pointer to the final 10 dataEnc round keys (BX for AES-128, BX+64
//           for AES-256).
//   SI:     advancing pointer into src.
//   DI:     advancing pointer into dst.
//   R8:     remaining block count.
//   X0..X7: eight AES state blocks in enc_loop8 (X0 only in enc_loop1).
//   X8:     current 128-bit tweak for the next unprocessed block.
//   X9:     scratch register for GF(2^128) tweak doubling.
//   X10:    dataEnc round key 0.
//   X11:    gf128Mask constant for tweak doubling.
//   X12..X15: saved tweaks reloaded from 0(SP)..112(SP) for post-AES XOR;
//           X15 also holds the current round key during AES rounds.
//
// Loops:
//   enc_loop8: processes 8 blocks (128 bytes) per iteration. It saves tweaks
//   T_0..T_7 to 0(SP)..112(SP), loads src[0..127] into X0..X7 with pre-XOR
//   (tweak ^ rk[0]), runs 10 or 14 AES-NI encryption rounds across all 8
//   blocks, reloads T_0..T_7 for post-XOR, and stores dst[0..127].
//   enc_loop1: encrypts the remaining 1..7 blocks one block per iteration
//   using X0 and advancing tweak X8 after each block.
TEXT ·xtsEncryptAESNI(SB), NOSPLIT, $128-56
	MOVQ rounds+0(FP), AX
	MOVQ dataEnc+8(FP), BX
	MOVQ tweakEnc+16(FP), CX
	MOVQ dst+24(FP), DI
	MOVQ src+32(FP), SI
	MOVQ numBlocks+40(FP), R8
	MOVQ sectorNum+48(FP), X8

	// Encrypt the 128-bit little-endian sector number to produce T_0 in X8.
	MOVOU 0(CX), X15
	PXOR  X15, X8
	CMPQ  AX, $10
	JE    enc_tweak128
	MOVOU 16(CX), X15; AESENC X15, X8
	MOVOU 32(CX), X15; AESENC X15, X8
	MOVOU 48(CX), X15; AESENC X15, X8
	MOVOU 64(CX), X15; AESENC X15, X8
	ADDQ  $64, CX

enc_tweak128:
	MOVOU      16(CX), X15; AESENC X15, X8
	MOVOU      32(CX), X15; AESENC X15, X8
	MOVOU      48(CX), X15; AESENC X15, X8
	MOVOU      64(CX), X15; AESENC X15, X8
	MOVOU      80(CX), X15; AESENC X15, X8
	MOVOU      96(CX), X15; AESENC X15, X8
	MOVOU      112(CX), X15; AESENC X15, X8
	MOVOU      128(CX), X15; AESENC X15, X8
	MOVOU      144(CX), X15; AESENC X15, X8
	MOVOU      160(CX), X15; AESENCLAST X15, X8

	MOVQ  BX, DX
	CMPQ  AX, $10
	JE    enc_keys_ready
	ADDQ  $64, DX

enc_keys_ready:
	MOVOU 0(BX), X10
	MOVOU gf128Mask<>+0(SB), X11

enc_loop8:
	CMPQ R8, $8
	JB   enc_tail_check

	PRE_BLOCK(0, X0)
	PRE_BLOCK(16, X1)
	PRE_BLOCK(32, X2)
	PRE_BLOCK(48, X3)
	PRE_BLOCK(64, X4)
	PRE_BLOCK(80, X5)
	PRE_BLOCK(96, X6)
	PRE_BLOCK(112, X7)

	CMPQ AX, $10
	JE   enc_round8_128
	AES_ROUND8(AESENC, 16, BX)
	AES_ROUND8(AESENC, 32, BX)
	AES_ROUND8(AESENC, 48, BX)
	AES_ROUND8(AESENC, 64, BX)

enc_round8_128:
	AES_ROUND8(AESENC, 16, DX)
	AES_ROUND8(AESENC, 32, DX)
	AES_ROUND8(AESENC, 48, DX)
	AES_ROUND8(AESENC, 64, DX)
	AES_ROUND8(AESENC, 80, DX)
	AES_ROUND8(AESENC, 96, DX)
	AES_ROUND8(AESENC, 112, DX)
	AES_ROUND8(AESENC, 128, DX)
	AES_ROUND8(AESENC, 144, DX)
	AES_ROUND8(AESENCLAST, 160, DX)

	MOVOU 0(SP), X12
	MOVOU 16(SP), X13
	MOVOU 32(SP), X14
	MOVOU 48(SP), X15
	PXOR  X12, X0
	PXOR  X13, X1
	PXOR  X14, X2
	PXOR  X15, X3
	MOVOU X0, 0(DI)
	MOVOU X1, 16(DI)
	MOVOU X2, 32(DI)
	MOVOU X3, 48(DI)

	MOVOU 64(SP), X12
	MOVOU 80(SP), X13
	MOVOU 96(SP), X14
	MOVOU 112(SP), X15
	PXOR  X12, X4
	PXOR  X13, X5
	PXOR  X14, X6
	PXOR  X15, X7
	MOVOU X4, 64(DI)
	MOVOU X5, 80(DI)
	MOVOU X6, 96(DI)
	MOVOU X7, 112(DI)

	ADDQ $128, SI
	ADDQ $128, DI
	SUBQ $8, R8
	JMP  enc_loop8

enc_tail_check:
	TESTQ R8, R8
	JZ    enc_done

enc_loop1:
	MOVOU 0(SI), X0
	PXOR  X8, X0
	PXOR  X10, X0

	CMPQ AX, $10
	JE   enc_round1_128
	MOVOU 16(BX), X15; AESENC X15, X0
	MOVOU 32(BX), X15; AESENC X15, X0
	MOVOU 48(BX), X15; AESENC X15, X0
	MOVOU 64(BX), X15; AESENC X15, X0

enc_round1_128:
	MOVOU 16(DX), X15; AESENC X15, X0
	MOVOU 32(DX), X15; AESENC X15, X0
	MOVOU 48(DX), X15; AESENC X15, X0
	MOVOU 64(DX), X15; AESENC X15, X0
	MOVOU 80(DX), X15; AESENC X15, X0
	MOVOU 96(DX), X15; AESENC X15, X0
	MOVOU 112(DX), X15; AESENC X15, X0
	MOVOU 128(DX), X15; AESENC X15, X0
	MOVOU 144(DX), X15; AESENC X15, X0
	MOVOU 160(DX), X15; AESENCLAST X15, X0

	PXOR  X8, X0
	MOVOU X0, 0(DI)

	DECQ R8
	JZ   enc_done
	MUL2(X8, X9, X11)
	ADDQ $16, SI
	ADDQ $16, DI
	JMP  enc_loop1

enc_done:
	RET

// xtsDecryptAESNI decrypts numBlocks 16-byte blocks from src into dst using
// IEEE 1619 AES-XTS with AES-NI, pipelining 8 blocks per batch and finishing
// any remaining 1..7 blocks one at a time.
//
// Arguments:
//   rounds+0(FP):    AES round count, 10 for AES-128 or 14 for AES-256.
//   dataDec+8(FP):   pointer to expanded data decryption round keys.
//   tweakEnc+16(FP): pointer to expanded tweak encryption round keys.
//   dst+24(FP):      destination buffer pointer (disjoint from or equal to src).
//   src+32(FP):      source buffer pointer.
//   numBlocks+40(FP): number of 16-byte blocks to decrypt (must be >= 1).
//   sectorNum+48(FP): 64-bit little-endian sector number for the initial tweak.
//
// Registers:
//   AX:     rounds count (10 or 14).
//   BX:     base pointer to dataDec round keys (rounds 0..4 for AES-256).
//   CX:     pointer to tweakEnc during initial tweak encryption.
//   DX:     pointer to the final 10 dataDec round keys (BX for AES-128, BX+64
//           for AES-256).
//   SI:     advancing pointer into src.
//   DI:     advancing pointer into dst.
//   R8:     remaining block count.
//   X0..X7: eight AES state blocks in dec_loop8 (X0 only in dec_loop1).
//   X8:     current 128-bit tweak for the next unprocessed block.
//   X9:     scratch register for GF(2^128) tweak doubling.
//   X10:    dataDec round key 0.
//   X11:    gf128Mask constant for tweak doubling.
//   X12..X15: saved tweaks reloaded from 0(SP)..112(SP) for post-AES XOR;
//           X15 also holds the current round key during AES rounds.
//
// Loops:
//   dec_loop8: processes 8 blocks (128 bytes) per iteration. It saves tweaks
//   T_0..T_7 to 0(SP)..112(SP), loads src[0..127] into X0..X7 with pre-XOR
//   (tweak ^ rk[0]), runs 10 or 14 AES-NI decryption rounds across all 8
//   blocks, reloads T_0..T_7 for post-XOR, and stores dst[0..127].
//   dec_loop1: decrypts the remaining 1..7 blocks one block per iteration
//   using X0 and advancing tweak X8 after each block.
TEXT ·xtsDecryptAESNI(SB), NOSPLIT, $128-56
	MOVQ rounds+0(FP), AX
	MOVQ dataDec+8(FP), BX
	MOVQ tweakEnc+16(FP), CX
	MOVQ dst+24(FP), DI
	MOVQ src+32(FP), SI
	MOVQ numBlocks+40(FP), R8
	MOVQ sectorNum+48(FP), X8

	// Encrypt the 128-bit little-endian sector number to produce T_0 in X8.
	MOVOU 0(CX), X15
	PXOR  X15, X8
	CMPQ  AX, $10
	JE    dec_tweak128
	MOVOU 16(CX), X15; AESENC X15, X8
	MOVOU 32(CX), X15; AESENC X15, X8
	MOVOU 48(CX), X15; AESENC X15, X8
	MOVOU 64(CX), X15; AESENC X15, X8
	ADDQ  $64, CX

dec_tweak128:
	MOVOU      16(CX), X15; AESENC X15, X8
	MOVOU      32(CX), X15; AESENC X15, X8
	MOVOU      48(CX), X15; AESENC X15, X8
	MOVOU      64(CX), X15; AESENC X15, X8
	MOVOU      80(CX), X15; AESENC X15, X8
	MOVOU      96(CX), X15; AESENC X15, X8
	MOVOU      112(CX), X15; AESENC X15, X8
	MOVOU      128(CX), X15; AESENC X15, X8
	MOVOU      144(CX), X15; AESENC X15, X8
	MOVOU      160(CX), X15; AESENCLAST X15, X8

	MOVQ  BX, DX
	CMPQ  AX, $10
	JE    dec_keys_ready
	ADDQ  $64, DX

dec_keys_ready:
	MOVOU 0(BX), X10
	MOVOU gf128Mask<>+0(SB), X11

dec_loop8:
	CMPQ R8, $8
	JB   dec_tail_check

	PRE_BLOCK(0, X0)
	PRE_BLOCK(16, X1)
	PRE_BLOCK(32, X2)
	PRE_BLOCK(48, X3)
	PRE_BLOCK(64, X4)
	PRE_BLOCK(80, X5)
	PRE_BLOCK(96, X6)
	PRE_BLOCK(112, X7)

	CMPQ AX, $10
	JE   dec_round8_128
	AES_ROUND8(AESDEC, 16, BX)
	AES_ROUND8(AESDEC, 32, BX)
	AES_ROUND8(AESDEC, 48, BX)
	AES_ROUND8(AESDEC, 64, BX)

dec_round8_128:
	AES_ROUND8(AESDEC, 16, DX)
	AES_ROUND8(AESDEC, 32, DX)
	AES_ROUND8(AESDEC, 48, DX)
	AES_ROUND8(AESDEC, 64, DX)
	AES_ROUND8(AESDEC, 80, DX)
	AES_ROUND8(AESDEC, 96, DX)
	AES_ROUND8(AESDEC, 112, DX)
	AES_ROUND8(AESDEC, 128, DX)
	AES_ROUND8(AESDEC, 144, DX)
	AES_ROUND8(AESDECLAST, 160, DX)

	MOVOU 0(SP), X12
	MOVOU 16(SP), X13
	MOVOU 32(SP), X14
	MOVOU 48(SP), X15
	PXOR  X12, X0
	PXOR  X13, X1
	PXOR  X14, X2
	PXOR  X15, X3
	MOVOU X0, 0(DI)
	MOVOU X1, 16(DI)
	MOVOU X2, 32(DI)
	MOVOU X3, 48(DI)

	MOVOU 64(SP), X12
	MOVOU 80(SP), X13
	MOVOU 96(SP), X14
	MOVOU 112(SP), X15
	PXOR  X12, X4
	PXOR  X13, X5
	PXOR  X14, X6
	PXOR  X15, X7
	MOVOU X4, 64(DI)
	MOVOU X5, 80(DI)
	MOVOU X6, 96(DI)
	MOVOU X7, 112(DI)

	ADDQ $128, SI
	ADDQ $128, DI
	SUBQ $8, R8
	JMP  dec_loop8

dec_tail_check:
	TESTQ R8, R8
	JZ    dec_done

dec_loop1:
	MOVOU 0(SI), X0
	PXOR  X8, X0
	PXOR  X10, X0

	CMPQ AX, $10
	JE   dec_round1_128
	MOVOU 16(BX), X15; AESDEC X15, X0
	MOVOU 32(BX), X15; AESDEC X15, X0
	MOVOU 48(BX), X15; AESDEC X15, X0
	MOVOU 64(BX), X15; AESDEC X15, X0

dec_round1_128:
	MOVOU 16(DX), X15; AESDEC X15, X0
	MOVOU 32(DX), X15; AESDEC X15, X0
	MOVOU 48(DX), X15; AESDEC X15, X0
	MOVOU 64(DX), X15; AESDEC X15, X0
	MOVOU 80(DX), X15; AESDEC X15, X0
	MOVOU 96(DX), X15; AESDEC X15, X0
	MOVOU 112(DX), X15; AESDEC X15, X0
	MOVOU 128(DX), X15; AESDEC X15, X0
	MOVOU 144(DX), X15; AESDEC X15, X0
	MOVOU 160(DX), X15; AESDECLAST X15, X0

	PXOR  X8, X0
	MOVOU X0, 0(DI)

	DECQ R8
	JZ   dec_done
	MUL2(X8, X9, X11)
	ADDQ $16, SI
	ADDQ $16, DI
	JMP  dec_loop1

dec_done:
	RET
