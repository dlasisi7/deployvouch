package jsondoc

import (
	"errors"
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

var decimalSyntax = regexp.MustCompile(`^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$`)

// Decimal keeps numeric evidence exact and bounds the cost of expanding exponents.
// Callers pass decimal tokens from JSON, YAML or a command result.
func Decimal(s string) (*big.Rat, error) {
	if len(s) > 1024 {
		return nil, errors.New("number is too long")
	}
	// Rat.SetString also supports fractions and non-decimal exponents.
	if !decimalSyntax.MatchString(s) {
		return nil, errors.New("invalid decimal")
	}
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		exp, err := strconv.Atoi(s[i+1:])
		if err != nil || exp < -1024 || exp > 1024 {
			return nil, errors.New("exponent is too large")
		}
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		return nil, errors.New("invalid decimal")
	}
	return r, nil
}
