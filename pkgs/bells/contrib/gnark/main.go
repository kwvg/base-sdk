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
	"slices"
	"strings"

	bls "github.com/consensys/gnark-crypto/ecc/bls24-317"
	"github.com/consensys/gnark-crypto/ecc/bls24-317/fp"
	"github.com/consensys/gnark-crypto/ecc/bls24-317/fr"
)

// curve is the constants of `gen_bls24_curve.py` that gnark-crypto shows, and
// those the decoding of abscissas takes. An element of `Fp4` is the
// coefficients of `(c0 + c1 u) + (c2 + c3 u) v`.
type curve struct {
	P      string      `json:"p"`
	R      string      `json:"r"`
	B      uint64      `json:"b"`
	TwistB []string    `json:"twist_b"`
	G1     []string    `json:"g1"`
	G2     [2][]string `json:"g2"`
}

type scalar struct {
	Comment string `json:"comment"`
	K       string `json:"k"`
}

type pair struct {
	Comment string `json:"comment"`
	A       string `json:"a"`
	B       string `json:"b"`
}

// abscissa is an encoding of `x`, beside its coefficients.
type abscissa struct {
	Comment string   `json:"comment"`
	In      string   `json:"in"`
	X       []string `json:"x"`
}

// inputs is the inputs of `gen_bls24_curve.py` that gnark-crypto answers.
type inputs struct {
	Mul      []scalar   `json:"mul"`
	Pairing  []pair     `json:"pairing"`
	DecodeG1 []abscissa `json:"decode_g1"`
	DecodeG2 []abscissa `json:"decode_g2"`
}

// multiple is `k` times the generators, as affine coordinates. The point at
// infinity has none.
type multiple struct {
	scalar
	G1 []string     `json:"g1"`
	G2 *[2][]string `json:"g2"`
}

// pairing is `e([a] g1, [b] g2)`, as the coefficients in the base field of
// its coefficients of `w^0` to `w^5`.
type pairing struct {
	pair
	Out []string `json:"out"`
}

// decoded is what decoding finds at an abscissa.
type decoded struct {
	Comment string `json:"comment"`
	In      string `json:"in"`
	Out     string `json:"out"`
}

type corpus struct {
	Mul      []multiple `json:"mul"`
	Pairing  []pairing  `json:"pairing"`
	DecodeG1 []decoded  `json:"decode_g1"`
	DecodeG2 []decoded  `json:"decode_g2"`
}

// require stops the program unless the condition holds.
func require(ok bool, what string) {
	if !ok {
		panic(what)
	}
}

// read parses JSON whose comments fill lines of their own.
func read(path string, out any) {
	text, err := os.ReadFile(path)
	require(err == nil, "a file of the derivation is unreadable")
	lines := slices.DeleteFunc(strings.Split(string(text), "\n"), func(line string) bool {
		return strings.HasPrefix(strings.TrimSpace(line), "//")
	})
	require(json.Unmarshal([]byte(strings.Join(lines, "\n")), out) == nil, "a file of the derivation is no JSON")
}

// number reads big-endian hex.
func number(digits string) *big.Int {
	n, ok := new(big.Int).SetString(digits, 16)
	require(ok, "a number is hex")
	return n
}

// element reads the big-endian hex of an element below the prime.
func element(digits string) fp.Element {
	var out fp.Element
	bytes, err := hex.DecodeString(digits)
	require(err == nil && out.SetBytesCanonical(bytes) == nil, "an element is hex below the prime")
	return out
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

// label names what decoding finds at a point, or at no point.
func label(onCurve, inSubgroup bool) string {
	switch {
	case !onCurve:
		return "not_on_curve"
	case inSubgroup:
		return "valid"
	default:
		return "not_in_subgroup"
	}
}

func main() {
	require(len(os.Args) == 3, "usage: gen_gnark <curve.json5> <inputs.json5>")
	var constants curve
	var in inputs
	read(os.Args[1], &constants)
	read(os.Args[2], &in)

	_, _, g1, g2 := bls.Generators()
	twisted := func(p *bls.G2Affine) [2][]string {
		var out [2][]string
		for i, c := range list(&p.X, &p.Y) {
			out[i] = coefficients(&c.B0.A0, &c.B0.A1, &c.B1.A0, &c.B1.A1)
		}
		return out
	}
	// Elements of the field of the twist, whose type gnark-crypto keeps
	// internal.
	b2, x2 := g2.X, g2.X

	// gnark-crypto shows no `b`. Its generators lie on the curves of the
	// derivation, which one point of each decides.
	require(fp.Modulus().Cmp(number(constants.P)) == 0, "p differs")
	require(fr.Modulus().Cmp(number(constants.R)) == 0, "r differs")
	require(slices.Equal(coefficients(&g1.X, &g1.Y), constants.G1), "the generator of G1 differs")
	require(slices.Equal(twisted(&g2)[0], constants.G2[0]), "the generator of G2 differs")
	require(slices.Equal(twisted(&g2)[1], constants.G2[1]), "the generator of G2 differs")
	var b, rhs, y fp.Element
	b.SetUint64(constants.B)
	rhs.Square(&g1.X).Mul(&rhs, &g1.X).Add(&rhs, &b)
	require(y.Square(&g1.Y).Equal(&rhs), "b differs")
	for i, c := range list(&b2.B0.A0, &b2.B0.A1, &b2.B1.A0, &b2.B1.A1) {
		*c = element(constants.TwistB[i])
	}
	rhs2, y2 := g2.X, g2.Y
	rhs2.Square(&g2.X).Mul(&rhs2, &g2.X).Add(&rhs2, &b2)
	require(y2.Square(&g2.Y).Equal(&rhs2), "b' differs")

	var out corpus
	for _, entry := range in.Mul {
		k := number(entry.K)
		var p1 bls.G1Affine
		var p2 bls.G2Affine
		p1.ScalarMultiplication(&g1, k)
		p2.ScalarMultiplication(&g2, k)
		row := multiple{scalar: entry}
		if !p1.IsInfinity() {
			row.G1 = coefficients(&p1.X, &p1.Y)
		}
		if !p2.IsInfinity() {
			both := twisted(&p2)
			row.G2 = &both
		}
		out.Mul = append(out.Mul, row)
	}
	for _, entry := range in.Pairing {
		var p1 bls.G1Affine
		var p2 bls.G2Affine
		p1.ScalarMultiplication(&g1, number(entry.A))
		p2.ScalarMultiplication(&g2, number(entry.B))
		e, err := bls.Pair([]bls.G1Affine{p1}, []bls.G2Affine{p2})
		require(err == nil, "the pairing fails")
		// With `w^2` the generator of the cubic extension, `D0` holds the
		// coefficients of the even powers of `w` and `D1` those of the odd.
		var flat []string
		for _, c := range list(&e.D0.C0, &e.D1.C0, &e.D0.C1, &e.D1.C1, &e.D0.C2, &e.D1.C2) {
			flat = append(flat, coefficients(&c.B0.A0, &c.B0.A1, &c.B1.A0, &c.B1.A1)...)
		}
		out.Pairing = append(out.Pairing, pairing{pair: entry, Out: flat})
	}
	for _, entry := range in.DecodeG1 {
		var point bls.G1Affine
		point.X = element(entry.X[0])
		rhs.Square(&point.X).Mul(&rhs, &point.X).Add(&rhs, &b)
		onCurve := rhs.Legendre() != -1
		if onCurve {
			point.Y.Sqrt(&rhs)
			require(point.IsOnCurve(), "a root is off the curve")
		}
		verdict := label(onCurve, onCurve && point.IsInSubGroup())
		out.DecodeG1 = append(out.DecodeG1, decoded{entry.Comment, entry.In, verdict})
	}
	for _, entry := range in.DecodeG2 {
		var point bls.G2Affine
		for i, c := range list(&x2.B0.A0, &x2.B0.A1, &x2.B1.A0, &x2.B1.A1) {
			*c = element(entry.X[i])
		}
		point.X = x2
		rhs2.Square(&x2).Mul(&rhs2, &x2).Add(&rhs2, &b2)
		onCurve := rhs2.Legendre() != -1
		if onCurve {
			point.Y.Sqrt(&rhs2)
			require(point.IsOnCurve(), "a root is off the twist")
		}
		verdict := label(onCurve, onCurve && point.IsInSubGroup())
		out.DecodeG2 = append(out.DecodeG2, decoded{entry.Comment, entry.In, verdict})
	}

	document, err := json.MarshalIndent(out, "", "  ")
	require(err == nil, "the corpus is no JSON")
	_, err = fmt.Fprintf(os.Stdout, "%s\n", document)
	require(err == nil, "the corpus is unwritten")
}
