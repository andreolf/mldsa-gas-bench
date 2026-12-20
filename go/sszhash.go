package main

// One SSZ Merkle parent node in Go: SHA-256 (64 bytes in, 32 out) against
// SHAKE256/320 (80 bytes in, 40 out, EIP-8526). SHA-256 through the standard
// library and through gohashtree (what Prysm uses, several nodes per call);
// SHAKE256 through the standard library and golang.org/x/crypto.

import (
	"bytes"
	"crypto/sha256"
	stdsha3 "crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"runtime"
	"sort"
	"time"

	"github.com/prysmaticlabs/gohashtree"
	xsha3 "golang.org/x/crypto/sha3"
)

func sszhash() {
	const n, reps, rounds, warm = 1024, 20, 31, 3
	type impl struct {
		hash, name string
		sha        bool
		f          func(in, out []byte)
	}
	std := stdsha3.NewSHAKE256()
	x := xsha3.NewShake256()
	impls := []impl{
		{"SHA-256 64->32", "crypto/sha256, one node per call", true, func(in, out []byte) {
			for i := 0; i < len(in)/64; i++ {
				d := sha256.Sum256(in[i*64 : i*64+64])
				copy(out[i*32:], d[:])
			}
		}},
		{"SHA-256 64->32", "gohashtree (several nodes per call)", true, func(in, out []byte) {
			if err := gohashtree.HashByteSlice(out, in); err != nil {
				panic(err)
			}
		}},
		{"SHAKE256/320 80->40", "crypto/sha3 SHAKE256, one node per call", false, func(in, out []byte) {
			for i := 0; i < len(in)/80; i++ {
				std.Reset()
				std.Write(in[i*80 : i*80+80])
				std.Read(out[i*40 : i*40+40])
			}
		}},
		{"SHAKE256/320 80->40", "golang.org/x/crypto/sha3 SHAKE256, one node per call", false, func(in, out []byte) {
			for i := 0; i < len(in)/80; i++ {
				x.Reset()
				x.Write(in[i*80 : i*80+80])
				x.Read(out[i*40 : i*40+40])
			}
		}},
	}
	// Gate 1: node hashes from EIP-8526's test cases.
	h := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	r80 := make([]byte, 80)
	for i := range r80 {
		r80[i] = byte(i)
	}
	vin := append(append([]byte{}, r80...), make([]byte, 80)...)
	vout := append(h("c2a11a26513bc86d6251bb14da1e7dd654e1072daa0bc8f06eadc4e6bf0d5a50ca54790545b0f2f9"), h("e23705e003f45d695b63c3e87ab8fdc8226b493e61c42df923cc0f03b553aaafeb3e73f6eebbc399")...)
	// Gate 2: implementations of the same hash agree on the timed layer.
	rng := rand.New(rand.NewSource(8526))
	inSha, inShake := make([]byte, n*64), make([]byte, n*80)
	rng.Read(inSha)
	rng.Read(inShake)
	var refSha, refShake []byte
	for _, im := range impls {
		if im.sha {
			o := make([]byte, n*32)
			im.f(inSha, o)
			if refSha == nil {
				refSha = o
			} else if !bytes.Equal(o, refSha) {
				panic(im.name + ": disagrees")
			}
			continue
		}
		v := make([]byte, 80)
		im.f(vin, v)
		if !bytes.Equal(v, vout) {
			panic(im.name + ": EIP-8526 vector mismatch")
		}
		o := make([]byte, n*40)
		im.f(inShake, o)
		if refShake == nil {
			refShake = o
		} else if !bytes.Equal(o, refShake) {
			panic(im.name + ": disagrees")
		}
	}
	ns := make([][]float64, len(impls))
	oSha, oShake := make([]byte, n*32), make([]byte, n*40)
	for r := 0; r < rounds+warm; r++ {
		for i, im := range impls {
			in, out := inShake, oShake
			if im.sha {
				in, out = inSha, oSha
			}
			t := time.Now()
			for k := 0; k < reps; k++ {
				im.f(in, out)
			}
			d := float64(time.Since(t).Nanoseconds()) / float64(reps*n)
			if r >= warm {
				ns[i] = append(ns[i], d)
			}
		}
	}
	med := func(v []float64) float64 {
		s := append([]float64{}, v...)
		sort.Float64s(s)
		return s[len(s)/2]
	}
	ratio := func(a, b int) float64 {
		q := make([]float64, len(ns[a]))
		for i := range q {
			q[i] = ns[a][i] / ns[b][i]
		}
		return med(q)
	}
	var rows []map[string]any
	for i, im := range impls {
		rows = append(rows, map[string]any{"hash": im.hash, "impl": im.name, "ns_per_node": med(ns[i]), "ratio_to_sha256_single": ratio(i, 0), "ratio_to_gohashtree": ratio(i, 1)})
	}
	j, _ := json.MarshalIndent(map[string]any{"arch": runtime.GOARCH, "os": runtime.GOOS, "go": runtime.Version(), "nodes_per_layer": n, "layers_per_sample": reps, "rounds": rounds, "rows": rows}, "", "  ")
	fmt.Println(string(j))
}
