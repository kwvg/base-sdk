//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

// The BLS24-317 corpus program over gnark-crypto.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"

	bls "github.com/consensys/gnark-crypto/ecc/bls24-317"
	"github.com/consensys/gnark-crypto/ecc/bls24-317/fp"
	"github.com/consensys/gnark-crypto/ecc/bls24-317/fr"
)

// Scalars the generators are multiplied by, in hex, and what each pins.
var multiples = [][2]string{
	{"1", "one"},
	{"2", "two"},
	{"123456789abcdef1", "64 bits"},
	{"2216065a381942afc25bcca114f8928d77cf886ed0ce2a2ca91071e74441d081", "picked once"},
}

// Pairs of scalars whose multiples of the generators pair, in hex, and what
// each pins.
var pairs = [][3]string{
	{"1", "1", "the generators"},
	{"2", "3", "small multiples"},
	{
		"1f67c682e442f2d92f94732536b9891238703e319682672d0e44503c9c70d9cc",
		"304a9ae2f05e15df074c4e5e3ea0973f6b5a675caed6e324779e003b561f5f19",
		"picked once",
	},
}

// multiple is `k` times the generators of gnark-crypto, as affine coordinates.
// An element of `Fp4` is the coefficients of `(c0 + c1 u) + (c2 + c3 u) v`.
type multiple struct {
	Comment string      `json:"comment"`
	K       string      `json:"k"`
	G1      [2]string   `json:"g1"`
	G2      [2][]string `json:"g2"`
}

// pairing is `e([a] g1, [b] g2)`, as the coefficients in the base field of
// its coefficients of `w^0` to `w^5`.
type pairing struct {
	Comment string   `json:"comment"`
	A       string   `json:"a"`
	B       string   `json:"b"`
	Out     []string `json:"out"`
}

type corpus struct {
	Mul     []multiple `json:"mul"`
	Pairing []pairing  `json:"pairing"`
}

// scalar reads hex and returns the number with its 32 big-endian bytes.
func scalar(digits string) (*big.Int, string) {
	k, ok := new(big.Int).SetString(digits, 16)
	if !ok || k.Cmp(fr.Modulus()) >= 0 {
		panic("a scalar is hex below the group order")
	}
	return k, hex.EncodeToString(k.FillBytes(make([]byte, fr.Bytes)))
}

// coefficients returns the big-endian hex of each element.
func coefficients(elements ...*fp.Element) []string {
	out := make([]string, len(elements))
	for i, e := range elements {
		bytes := e.Bytes()
		out[i] = hex.EncodeToString(bytes[:])
	}
	return out
}

// list returns its arguments, which may be of a type gnark-crypto keeps
// internal.
func list[T any](elements ...T) []T {
	return elements
}

func main() {
	_, _, g1, g2 := bls.Generators()
	var out corpus
	for _, entry := range multiples {
		k, digits := scalar(entry[0])
		var p1 bls.G1Affine
		var p2 bls.G2Affine
		p1.ScalarMultiplication(&g1, k)
		p2.ScalarMultiplication(&g2, k)
		var twisted [2][]string
		for i, c := range list(&p2.X, &p2.Y) {
			twisted[i] = coefficients(&c.B0.A0, &c.B0.A1, &c.B1.A0, &c.B1.A1)
		}
		out.Mul = append(out.Mul, multiple{
			Comment: entry[1],
			K:       digits,
			G1:      [2]string(coefficients(&p1.X, &p1.Y)),
			G2:      twisted,
		})
	}
	for _, entry := range pairs {
		a, aDigits := scalar(entry[0])
		b, bDigits := scalar(entry[1])
		var p1 bls.G1Affine
		var p2 bls.G2Affine
		p1.ScalarMultiplication(&g1, a)
		p2.ScalarMultiplication(&g2, b)
		e, err := bls.Pair([]bls.G1Affine{p1}, []bls.G2Affine{p2})
		if err != nil {
			panic(err)
		}
		// With `w^2` the generator of the cubic extension, `D0` holds the
		// coefficients of the even powers of `w` and `D1` those of the odd.
		var flat []string
		for _, c := range list(&e.D0.C0, &e.D1.C0, &e.D0.C1, &e.D1.C1, &e.D0.C2, &e.D1.C2) {
			flat = append(flat, coefficients(&c.B0.A0, &c.B0.A1, &c.B1.A0, &c.B1.A1)...)
		}
		out.Pairing = append(out.Pairing, pairing{Comment: entry[2], A: aDigits, B: bDigits, Out: flat})
	}

	document, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		panic(err)
	}
	if _, err := fmt.Fprintf(os.Stdout, "%s\n", document); err != nil {
		panic(err)
	}
}
