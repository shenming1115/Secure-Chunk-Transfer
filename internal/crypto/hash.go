package transfercrypto

import (
	"encoding/hex"
	"io"

	"github.com/zeebo/blake3"
)

const BLAKE3HexSize = 64

func BLAKE3Hex(data []byte) string {
	sum := blake3.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func BLAKE3ReaderHex(r io.Reader) (string, error) {
	h := blake3.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func VerifyBLAKE3Hex(data []byte, expected string) bool {
	if len(expected) != BLAKE3HexSize {
		return false
	}
	return BLAKE3Hex(data) == expected
}
