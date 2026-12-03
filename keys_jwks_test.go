package auth_test

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	auth "github.com/hostryhq/go-auth"
)

// Fixed P-256 public points (scalar 379 and 43) chosen because one coordinate has a leading zero byte, so
// a trimmed 31-byte JWK coordinate is possible. They are public test vectors, not secrets.
const (
	xLeadingZeroX = "005543894af3d00ed7d740abdbd75c96b06877b787db5f70eea78b90a8d7c00a"
	xLeadingZeroY = "bb4c85a3d8ea29efaafa24406912dd84d5b14dc32bf656ef6c6bd58a5d943f92"
	yLeadingZeroX = "986ae2506f1ff104d04230861d8f4b498f4bc4c6d009b30f7544dc129b82d28d"
	yLeadingZeroY = "003cccc0a6460e0ae328a4d97d3c7b61d86fc6289c189f2525110c441bb07e97"
)

func TestParseJWKSAcceptsLeadingZeroCoordinates(t *testing.T) {
	tests := []struct {
		name         string
		x, y         string
		trimX, trimY bool
	}{
		{"x leading zero, full 32 bytes", xLeadingZeroX, xLeadingZeroY, false, false},
		{"x leading zero, trimmed to 31 bytes", xLeadingZeroX, xLeadingZeroY, true, false},
		{"y leading zero, full 32 bytes", yLeadingZeroX, yLeadingZeroY, false, false},
		{"y leading zero, trimmed to 31 bytes", yLeadingZeroX, yLeadingZeroY, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc := jwksWith(t, tc.x, tc.y, tc.trimX, tc.trimY)
			keys, err := auth.ParseJWKS(doc)
			if err != nil {
				t.Fatalf("ParseJWKS: %v", err)
			}
			pub := keys["k1"]
			if pub == nil {
				t.Fatal("key k1 missing")
			}
			raw, err := pub.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(raw[1:33]); got != tc.x {
				t.Fatalf("x = %s, want %s", got, tc.x)
			}
			if got := hex.EncodeToString(raw[33:]); got != tc.y {
				t.Fatalf("y = %s, want %s", got, tc.y)
			}
		})
	}
}

func jwksWith(t *testing.T, xHex, yHex string, trimX, trimY bool) []byte {
	t.Helper()
	enc := func(h string, trim bool) string {
		b, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		if trim {
			b = b[1:]
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return []byte(fmt.Sprintf(`{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","x":%q,"y":%q}]}`, enc(xHex, trimX), enc(yHex, trimY)))
}

func TestParseJWKSRefusesOffCurvePoint(t *testing.T) {
	// Last byte of y flipped: x is unchanged, so the point is no longer on P-256.
	badY := strings.TrimSuffix(xLeadingZeroY, "92") + "93"
	for _, trim := range []bool{false, true} {
		doc := jwksWith(t, xLeadingZeroX, badY, trim, false)
		if _, err := auth.ParseJWKS(doc); err == nil {
			t.Fatalf("off-curve point accepted (trimmed x = %v)", trim)
		}
	}
}
