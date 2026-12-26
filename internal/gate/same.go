package gate

import (
	"crypto/sha256"
	"crypto/subtle"
)

// Same compares secrets without telling how much of them is right.
func Same(a, b string) bool {
	x, y := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(x[:], y[:]) == 1
}
