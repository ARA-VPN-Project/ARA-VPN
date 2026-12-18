package transportprofile

import (
	"crypto/rand"
	"math/big"
)

// Only named TLS sites may replace the exit's own handshake service.
// Configuration never accepts a URL, an arbitrary dial target or a detour.
func RealitySite(provider string) (string, error) {
	switch provider {
	case "", "local":
		return "", nil
	case "google":
		return "www.google.com", nil
	case "microsoft":
		return "www.microsoft.com", nil
	case "apple":
		return "www.apple.com", nil
	default:
		return "", invalid("неизвестный сайт REALITY / unknown REALITY site")
	}
}

// PickRealitySite resolves the random option once, before an operator saves
// a profile. No randomized choices remain in storage or rendered configs.
func PickRealitySite() (string, error) {
	choices := [...]string{"google", "microsoft", "apple"}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(choices))))
	if err != nil {
		return "", err
	}
	return choices[n.Int64()], nil
}
