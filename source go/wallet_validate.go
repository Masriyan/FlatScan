package main

import (
	"crypto/sha256"
	"math/big"
	"strings"
)

// Bitcoin address validation. The extraction regexes only describe an alphabet
// and a length, which random base58-looking tokens in ordinary binaries satisfy
// easily. Both address formats carry a checksum, so checking it removes that
// noise without discarding any real address.

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// validBitcoinBase58 reports whether value is a well-formed P2PKH ("1…") or
// P2SH ("3…") address: 25 decoded bytes ending in a double-SHA-256 checksum.
func validBitcoinBase58(value string) bool {
	if len(value) < 26 || len(value) > 35 {
		return false
	}
	n := new(big.Int)
	radix := big.NewInt(58)
	for i := 0; i < len(value); i++ {
		digit := strings.IndexByte(base58Alphabet, value[i])
		if digit < 0 {
			return false
		}
		n.Mul(n, radix)
		n.Add(n, big.NewInt(int64(digit)))
	}
	if n.BitLen() > 25*8 {
		return false
	}
	raw := n.FillBytes(make([]byte, 25))
	if raw[0] != 0x00 && raw[0] != 0x05 {
		return false
	}
	first := sha256.Sum256(raw[:21])
	second := sha256.Sum256(first[:])
	return string(second[:4]) == string(raw[21:])
}

const bech32Alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// validBitcoinBech32 reports whether value is a mainnet SegWit address
// ("bc1…") with a valid Bech32 (BIP-173) or Bech32m (BIP-350) checksum.
func validBitcoinBech32(value string) bool {
	value = strings.ToLower(value)
	if len(value) < 14 || len(value) > 74 || !strings.HasPrefix(value, "bc1") {
		return false
	}
	generator := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	checksum := uint32(1)
	feed := func(v byte) {
		top := checksum >> 25
		checksum = (checksum&0x1ffffff)<<5 ^ uint32(v)
		for i, g := range generator {
			if top>>i&1 == 1 {
				checksum ^= g
			}
		}
	}
	// Human-readable part "bc", expanded as the specification requires.
	for _, v := range []byte{'b' >> 5, 'c' >> 5, 0, 'b' & 31, 'c' & 31} {
		feed(v)
	}
	for i := 3; i < len(value); i++ {
		digit := strings.IndexByte(bech32Alphabet, value[i])
		if digit < 0 {
			return false
		}
		feed(byte(digit)) //nolint:gosec // G115: an index into a 32-character alphabet
	}
	return checksum == 1 || checksum == 0x2bc830a3
}

func isBitcoinAddress(value string) bool {
	return validBitcoinBase58(value) || validBitcoinBech32(value)
}

func normalizeBitcoinAddress(value string) string {
	value = cleanToken(value)
	if isBitcoinAddress(value) {
		return value
	}
	return ""
}
