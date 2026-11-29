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

package xts

import "golang.org/x/sys/cpu"

var hasAESNI = cpu.X86.HasAES

type archState struct {
	rounds   int
	dataEnc  [60]uint32
	dataDec  [60]uint32
	tweakEnc [60]uint32
}

func init() {
	if hasAESNI {
		encryptBlocks = encryptBlocksAESNI
		decryptBlocks = decryptBlocksAESNI
	}
}

func (a *archState) init(key []byte) {
	if !hasAESNI {
		return
	}
	halfKeySize := len(key) / 2
	dataKey := key[:halfKeySize]
	tweakKey := key[halfKeySize:]
	rounds := 10
	if len(dataKey) == 32 {
		rounds = 14
	}
	a.rounds = rounds
	expandKeyAESNI(rounds, &dataKey[0], &a.dataEnc[0], &a.dataDec[0])
	expandKeyAESNI(rounds, &tweakKey[0], &a.tweakEnc[0], nil)
}

func encryptBlocksAESNI(c *Cipher, dst, src []byte, sectorNum uint64) {
	xtsEncryptAESNI(
		c.arch.rounds,
		&c.arch.dataEnc[0],
		&c.arch.tweakEnc[0],
		&dst[0],
		&src[0],
		len(src)/blockSize,
		sectorNum,
	)
}

func decryptBlocksAESNI(c *Cipher, dst, src []byte, sectorNum uint64) {
	xtsDecryptAESNI(
		c.arch.rounds,
		&c.arch.dataDec[0],
		&c.arch.tweakEnc[0],
		&dst[0],
		&src[0],
		len(src)/blockSize,
		sectorNum,
	)
}

//go:noescape
func expandKeyAESNI(rounds int, key *byte, enc *uint32, dec *uint32)

//go:noescape
func xtsEncryptAESNI(rounds int, dataEnc *uint32, tweakEnc *uint32, dst *byte, src *byte, numBlocks int, sectorNum uint64)

//go:noescape
func xtsDecryptAESNI(rounds int, dataDec *uint32, tweakEnc *uint32, dst *byte, src *byte, numBlocks int, sectorNum uint64)
