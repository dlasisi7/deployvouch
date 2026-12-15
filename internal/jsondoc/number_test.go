package jsondoc

import (
	"strings"
	"testing"
)

func TestDecimal(t *testing.T) {
	for key, want := range map[string]string{"10": "10", "-0.7": "-7/10", "1.2500e+3": "1250", ".5": "1/2", "00.1": "1/10", "9007199254740993": "9007199254740993"} {
		n, err := Decimal(key)
		if err != nil || n.RatString() != want {
			t.Errorf("%s: %v, %v", key, n, err)
		}
	}
	for _, s := range []string{"", "NaN", "-Inf", "1/2", "0x3p99", "1e1025", "1e-1025", "1e99999999999999999999999", strings.Repeat("1", 1025)} {
		if _, err := Decimal(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}
