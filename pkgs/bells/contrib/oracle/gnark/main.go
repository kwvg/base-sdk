//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

// Command gnark prints gnark-crypto's BLS24-317 values that bells compares
// itself against: multiples of the generators and pairings of them.
//
// Every number is big-endian hex. Points are affine, `Fp4` elements their
// four coefficients c0 + c1 u + (c2 + c3 u) v, and pairing values their
// twenty-four coefficients in the order bells flattens its tower.
package main

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"

	bls "github.com/consensys/gnark-crypto/ecc/bls24-317"
	"github.com/consensys/gnark-crypto/ecc/bls24-317/fp"
	"github.com/consensys/gnark-crypto/ecc/bls24-317/fr"
)

func hexOf(e *fp.Element) string {
	b := e.Bytes()
	return fmt.Sprintf("%x", b[:])
}

// coordinates returns the four coefficients of each coordinate of a point.
func coordinates(p *bls.G2Affine) [2][]string {
	return [2][]string{
		{hexOf(&p.X.B0.A0), hexOf(&p.X.B0.A1), hexOf(&p.X.B1.A0), hexOf(&p.X.B1.A1)},
		{hexOf(&p.Y.B0.A0), hexOf(&p.Y.B0.A1), hexOf(&p.Y.B1.A0), hexOf(&p.Y.B1.A1)},
	}
}

func gt(e *bls.GT) []string {
	return []string{
		hexOf(&e.D0.C0.B0.A0),
		hexOf(&e.D0.C0.B0.A1),
		hexOf(&e.D0.C0.B1.A0),
		hexOf(&e.D0.C0.B1.A1),
		hexOf(&e.D0.C1.B0.A0),
		hexOf(&e.D0.C1.B0.A1),
		hexOf(&e.D0.C1.B1.A0),
		hexOf(&e.D0.C1.B1.A1),
		hexOf(&e.D0.C2.B0.A0),
		hexOf(&e.D0.C2.B0.A1),
		hexOf(&e.D0.C2.B1.A0),
		hexOf(&e.D0.C2.B1.A1),
		hexOf(&e.D1.C0.B0.A0),
		hexOf(&e.D1.C0.B0.A1),
		hexOf(&e.D1.C0.B1.A0),
		hexOf(&e.D1.C0.B1.A1),
		hexOf(&e.D1.C1.B0.A0),
		hexOf(&e.D1.C1.B0.A1),
		hexOf(&e.D1.C1.B1.A0),
		hexOf(&e.D1.C1.B1.A1),
		hexOf(&e.D1.C2.B0.A0),
		hexOf(&e.D1.C2.B0.A1),
		hexOf(&e.D1.C2.B1.A0),
		hexOf(&e.D1.C2.B1.A1),
	}
}

// mul is one multiple of both generators.
type mul struct {
	K  string      `json:"k"`
	G1 [2]string   `json:"g1"`
	G2 [2][]string `json:"g2"`
}

// pair is the pairing of `[a]G1` with `[b]G2`.
type pair struct {
	A int64    `json:"a"`
	B int64    `json:"b"`
	E []string `json:"e"`
}

// corpus is the whole printed document.
type corpus struct {
	Mul  []mul  `json:"mul"`
	Pair []pair `json:"pair"`
}

func main() {
	_, _, g1, g2 := bls.Generators()
	order := fr.Modulus()
	scalars := []*big.Int{
		big.NewInt(1),
		big.NewInt(2),
		big.NewInt(0x1234_5678_9abc_def1),
		new(big.Int).Sub(order, big.NewInt(1)),
		new(big.Int).Rsh(order, 3),
	}

	var out corpus
	for _, k := range scalars {
		var p1 bls.G1Affine
		var p2 bls.G2Affine
		p1.ScalarMultiplication(&g1, k)
		p2.ScalarMultiplication(&g2, k)
		out.Mul = append(out.Mul, mul{
			K:  fmt.Sprintf("%x", k),
			G1: [2]string{hexOf(&p1.X), hexOf(&p1.Y)},
			G2: coordinates(&p2),
		})
	}
	for _, ab := range [][2]int64{{1, 1}, {2, 3}, {0x1234_5678, 0x0fed_cba9}} {
		var p1 bls.G1Affine
		var p2 bls.G2Affine
		p1.ScalarMultiplication(&g1, big.NewInt(ab[0]))
		p2.ScalarMultiplication(&g2, big.NewInt(ab[1]))
		e, err := bls.Pair([]bls.G1Affine{p1}, []bls.G2Affine{p2})
		if err != nil {
			panic(err)
		}
		out.Pair = append(out.Pair, pair{A: ab[0], B: ab[1], E: gt(&e)})
	}

	doc, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		panic(err)
	}
	fmt.Println("// BLS24-317 values of gnark-crypto v0.19.2, printed by contrib/oracle/gnark.")
	if _, err := os.Stdout.Write(append(doc, '\n')); err != nil {
		panic(err)
	}
}
