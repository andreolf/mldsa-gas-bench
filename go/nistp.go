package main

// Go crypto/ecdsa verification on P-256, P-384 and P-521 against ECRECOVER, for the
// gas of the P-384 and P-521 proof-frame verifiers in ethereum/EIPs pull request
// 12955. Each verification decodes the uncompressed public key, hashes the message
// (SHA-256, SHA-384, SHA-512) and checks a fixed-width r || s signature.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"fmt"
	"math/big"
	"runtime"
)

type pvec struct{ msg, pk, sig []byte }

func nistp(ec []ecvec) {
	const n, rounds, warm = 20, 30, 3
	curves := []struct {
		name string
		c    elliptic.Curve
		hash func([]byte) []byte
	}{
		{"P-256", elliptic.P256(), func(m []byte) []byte { h := sha256.Sum256(m); return h[:] }},
		{"P-384", elliptic.P384(), func(m []byte) []byte { h := sha512.Sum384(m); return h[:] }},
		{"P-521", elliptic.P521(), func(m []byte) []byte { h := sha512.Sum512(m); return h[:] }},
	}
	var out []map[string]any
	type job struct {
		vecs   []pvec
		verify func(pvec) bool
	}
	var jobs []job
	for _, cv := range curves {
		cv := cv
		w := (cv.c.Params().BitSize + 7) / 8
		verify := func(v pvec) bool {
			pub, err := ecdsa.ParseUncompressedPublicKey(cv.c, v.pk)
			if err != nil {
				return false
			}
			return ecdsa.Verify(pub, cv.hash(v.msg), new(big.Int).SetBytes(v.sig[:w]), new(big.Int).SetBytes(v.sig[w:]))
		}
		var vecs []pvec
		for i := 0; i < n; i++ {
			sk, _ := ecdsa.GenerateKey(cv.c, rand.Reader)
			msg := make([]byte, 32)
			rand.Read(msg)
			r, s, _ := ecdsa.Sign(rand.Reader, sk, cv.hash(msg))
			sig := make([]byte, 2*w)
			r.FillBytes(sig[:w])
			s.FillBytes(sig[w:])
			pk, _ := sk.PublicKey.Bytes()
			v := pvec{msg, pk, sig}
			// Gate: accepted as is, rejected with a message bit or a signature bit flipped.
			if !verify(v) {
				panic(cv.name + ": valid signature rejected")
			}
			bad := append([]byte{}, msg...)
			bad[0] ^= 1
			badSig := append([]byte{}, sig...)
			badSig[len(badSig)-1] ^= 1
			if verify(pvec{bad, pk, sig}) || verify(pvec{msg, pk, badSig}) {
				panic(cv.name + ": altered input accepted")
			}
			vecs = append(vecs, v)
		}
		jobs = append(jobs, job{vecs, verify})
	}
	tEC := []float64{}
	t := make([][]float64, len(jobs))
	g := make([][]float64, len(jobs))
	for r := 0; r < rounds+warm; r++ {
		e := timeRound(len(ec), 5, func(i int) bool { return ecrecoverCgo(&ec[i]) }, true)
		if r >= warm {
			tEC = append(tEC, e)
		}
		for j, jb := range jobs {
			jb := jb
			x := timeRound(n, 1, func(i int) bool { return jb.verify(jb.vecs[i]) }, true)
			if r >= warm {
				t[j], g[j] = append(t[j], x), append(g[j], 3000*x/e)
			}
		}
	}
	for j, cv := range curves {
		q := quantiles(g[j])
		out = append(out, map[string]any{
			"lib": "Go crypto/ecdsa (" + runtime.Version() + ")", "curve": cv.name, "verify_ns": quantiles(t[j])["median"],
			"implied_gas": map[string]float64{"p05": q["p05"], "median": q["median"], "p95": q["p95"]},
		})
	}
	j, _ := json.MarshalIndent(map[string]any{
		"mode": "nistp", "stack": "go", "arch": runtime.GOARCH, "os": runtime.GOOS,
		"rounds": rounds, "vectors_per_curve": n, "ecrecover_ns": quantiles(tEC)["median"], "results": out,
	}, "", "  ")
	fmt.Println(string(j))
}
