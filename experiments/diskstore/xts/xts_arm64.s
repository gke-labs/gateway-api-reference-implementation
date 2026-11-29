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

//go:build arm64 && !purego

#include "textflag.h"

// MUL2 advances the 128-bit tweak in (R6=low, R7=high) by multiplying by x in
// GF(2^128) modulo x^128 + x^7 + x^2 + x + 1, using R8 as scratch and R9=0x87.
#define MUL2 \
	ASR	$63, R7, R8; \
	LSL	$1, R7, R7; \
	ORR	R6>>63, R7, R7; \
	AND	R9, R8, R8; \
	EOR	R6<<1, R8, R6

// ROUND4 applies one AES round (AESOP followed by MIXOP) across V0..V3.
#define ROUND4(AESOP, MIXOP, KEY) \
	AESOP	KEY, V0.B16; MIXOP	V0.B16, V0.B16; \
	AESOP	KEY, V1.B16; MIXOP	V1.B16, V1.B16; \
	AESOP	KEY, V2.B16; MIXOP	V2.B16, V2.B16; \
	AESOP	KEY, V3.B16; MIXOP	V3.B16, V3.B16

// ROUND1 applies one AES round (AESOP followed by MIXOP) to V0.
#define ROUND1(AESOP, MIXOP, KEY) \
	AESOP	KEY, V0.B16; MIXOP	V0.B16, V0.B16

// XTS_SECTOR implements the shared arm64 AES-XTS sector loop for encryption
// (AESE/AESMC) and decryption (AESD/AESIMC).
//
// Registers:
//   R0: rounds (10 for AES-128, 14 for AES-256)
//   R1: dataKeys pointer (consumed while preloading V16..V30)
//   R2: tweakKeys pointer (consumed while encrypting the initial tweak)
//   R3, R4: dst and src pointers (advance by 64 in loop4, 16 in tail)
//   R5: remaining 16-byte block count
//   R6, R7: current 128-bit tweak (little-endian low and high 64-bit halves)
//   R8: scratch register (tweak round counter, then MUL2 carry mask)
//   R9: constant 0x87 for MUL2 GF(2^128) feedback reduction
//   V0..V3: active AES block states
//   V4..V7: per-block tweaks for pre-XOR and post-XOR
//   V8..V9: temporary tweak round keys during initial tweak encryption
//   V16..V30: preloaded data round keys (V16..V30 for AES-256, V20..V30 for AES-128)
//
// Loops:
//   tweakLoop: encrypts the little-endian 128-bit sectorNum with tweakKeys.
//   loop4: processes four 16-byte blocks in parallel while R5 >= 4.
//   tail: processes the remaining 0..3 blocks one at a time.
#define XTS_SECTOR(AESOP, MIXOP) \
	MOVD	rounds+0(FP), R0; \
	MOVD	dataKeys+8(FP), R1; \
	MOVD	tweakKeys+16(FP), R2; \
	MOVD	dst+24(FP), R3; \
	MOVD	src+32(FP), R4; \
	MOVD	numBlocks+40(FP), R5; \
	MOVD	sectorNum+48(FP), R6; \
	VMOV	R6, V0.D[0]; \
	VMOV	ZR, V0.D[1]; \
	SUB	$1, R0, R8; \
tweakLoop: \
	VLD1.P	16(R2), [V8.B16]; \
	AESE	V8.B16, V0.B16; \
	AESMC	V0.B16, V0.B16; \
	SUBS	$1, R8; \
	BNE	tweakLoop; \
	VLD1.P	32(R2), [V8.B16, V9.B16]; \
	AESE	V8.B16, V0.B16; \
	VEOR	V0.B16, V9.B16, V0.B16; \
	VMOV	V0.D[0], R6; \
	VMOV	V0.D[1], R7; \
	MOVD	$0x87, R9; \
	CMP	$14, R0; \
	BNE	load128; \
	VLD1.P	64(R1), [V16.B16, V17.B16, V18.B16, V19.B16]; \
load128: \
	VLD1.P	64(R1), [V20.B16, V21.B16, V22.B16, V23.B16]; \
	VLD1.P	64(R1), [V24.B16, V25.B16, V26.B16, V27.B16]; \
	VLD1	(R1), [V28.B16, V29.B16, V30.B16]; \
loop4: \
	CMP	$4, R5; \
	BLT	tail; \
	VMOV	R6, V4.D[0]; VMOV	R7, V4.D[1]; MUL2; \
	VMOV	R6, V5.D[0]; VMOV	R7, V5.D[1]; MUL2; \
	VMOV	R6, V6.D[0]; VMOV	R7, V6.D[1]; MUL2; \
	VMOV	R6, V7.D[0]; VMOV	R7, V7.D[1]; MUL2; \
	VLD1.P	64(R4), [V0.B16, V1.B16, V2.B16, V3.B16]; \
	VEOR	V0.B16, V4.B16, V0.B16; VEOR	V1.B16, V5.B16, V1.B16; \
	VEOR	V2.B16, V6.B16, V2.B16; VEOR	V3.B16, V7.B16, V3.B16; \
	CMP	$14, R0; \
	BNE	rounds4_128; \
	ROUND4(AESOP, MIXOP, V16.B16); ROUND4(AESOP, MIXOP, V17.B16); \
	ROUND4(AESOP, MIXOP, V18.B16); ROUND4(AESOP, MIXOP, V19.B16); \
rounds4_128: \
	ROUND4(AESOP, MIXOP, V20.B16); ROUND4(AESOP, MIXOP, V21.B16); \
	ROUND4(AESOP, MIXOP, V22.B16); ROUND4(AESOP, MIXOP, V23.B16); \
	ROUND4(AESOP, MIXOP, V24.B16); ROUND4(AESOP, MIXOP, V25.B16); \
	ROUND4(AESOP, MIXOP, V26.B16); ROUND4(AESOP, MIXOP, V27.B16); \
	ROUND4(AESOP, MIXOP, V28.B16); \
	AESOP	V29.B16, V0.B16; AESOP	V29.B16, V1.B16; \
	AESOP	V29.B16, V2.B16; AESOP	V29.B16, V3.B16; \
	VEOR	V4.B16, V30.B16, V4.B16; VEOR	V5.B16, V30.B16, V5.B16; \
	VEOR	V6.B16, V30.B16, V6.B16; VEOR	V7.B16, V30.B16, V7.B16; \
	VEOR	V0.B16, V4.B16, V0.B16; VEOR	V1.B16, V5.B16, V1.B16; \
	VEOR	V2.B16, V6.B16, V2.B16; VEOR	V3.B16, V7.B16, V3.B16; \
	VST1.P	[V0.B16, V1.B16, V2.B16, V3.B16], 64(R3); \
	SUB	$4, R5; \
	B	loop4; \
tail: \
	CBZ	R5, done; \
	VMOV	R6, V4.D[0]; VMOV	R7, V4.D[1]; MUL2; \
	VLD1.P	16(R4), [V0.B16]; \
	VEOR	V0.B16, V4.B16, V0.B16; \
	CMP	$14, R0; \
	BNE	rounds1_128; \
	ROUND1(AESOP, MIXOP, V16.B16); ROUND1(AESOP, MIXOP, V17.B16); \
	ROUND1(AESOP, MIXOP, V18.B16); ROUND1(AESOP, MIXOP, V19.B16); \
rounds1_128: \
	ROUND1(AESOP, MIXOP, V20.B16); ROUND1(AESOP, MIXOP, V21.B16); \
	ROUND1(AESOP, MIXOP, V22.B16); ROUND1(AESOP, MIXOP, V23.B16); \
	ROUND1(AESOP, MIXOP, V24.B16); ROUND1(AESOP, MIXOP, V25.B16); \
	ROUND1(AESOP, MIXOP, V26.B16); ROUND1(AESOP, MIXOP, V27.B16); \
	ROUND1(AESOP, MIXOP, V28.B16); \
	AESOP	V29.B16, V0.B16; \
	VEOR	V4.B16, V30.B16, V4.B16; \
	VEOR	V0.B16, V4.B16, V0.B16; \
	VST1.P	[V0.B16], 16(R3); \
	SUB	$1, R5; \
	B	tail; \
done: \
	RET

// func aesInvertKeysArm64(rounds int, decryptKeys, encryptKeys *byte)
// Derives equivalent inverse cipher round keys for AESD/AESIMC from encryptKeys.
// Registers: R0=rounds, R1=decryptKeys, R2=encryptKeys, R3=reverse pointer, R4=counter, V0=round key.
// Loop invLoop reverses interior round keys encryptKeys[rounds-1..1] and applies AESIMC.
TEXT ·aesInvertKeysArm64(SB), NOSPLIT, $0-24
	MOVD	rounds+0(FP), R0
	MOVD	decryptKeys+8(FP), R1
	MOVD	encryptKeys+16(FP), R2

	ADD	R0<<4, R2, R3
	VLD1	(R3), [V0.B16]
	VST1.P	[V0.B16], 16(R1)
	SUB	$1, R0, R4
invLoop:
	SUB	$16, R3
	VLD1	(R3), [V0.B16]
	AESIMC	V0.B16, V0.B16
	VST1.P	[V0.B16], 16(R1)
	SUBS	$1, R4
	BNE	invLoop

	VLD1	(R2), [V0.B16]
	VST1	[V0.B16], (R1)
	RET

// func xtsEncryptArm64(rounds int, dataKeys, tweakKeys, dst, src *byte, numBlocks int, sectorNum uint64)
// Encrypts numBlocks 16-byte blocks from src into dst using ARMv8 AESE/AESMC.
// See XTS_SECTOR for register allocation and loop structure.
TEXT ·xtsEncryptArm64(SB), NOSPLIT, $0-56
	XTS_SECTOR(AESE, AESMC)

// func xtsDecryptArm64(rounds int, dataKeys, tweakKeys, dst, src *byte, numBlocks int, sectorNum uint64)
// Decrypts numBlocks 16-byte blocks from src into dst using ARMv8 AESD/AESIMC.
// See XTS_SECTOR for register allocation and loop structure.
TEXT ·xtsDecryptArm64(SB), NOSPLIT, $0-56
	XTS_SECTOR(AESD, AESIMC)
