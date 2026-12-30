package main

// leanSPHINCS verification (parameter set "leanSPHINCS:160-v1"), written from
// evm/sphincs.py of github.com/ethereum/lean-sphincs. Verification only, for
// timing; not reviewed and not for production use. The Rust harness has the
// same verifier (rust/src/leansphincs.rs); both must agree on every vector.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"

	gethcrypto "github.com/ethereum/go-ethereum/crypto"
	"golang.org/x/crypto/sha3"
)

const (
	lsN, lsK, lsA, lsV, lsW, lsT = 20, 17, 10, 40, 16, 375
	lsMsg                        = 40
	lsSig                        = lsN + lsK*(lsA+1)*lsN + 3*(4+lsV*lsN) + 30*lsN
)

var lsLayers = [3]uint32{5, 5, 20}
var lsFrame = []byte("\x00\x12leanSPHINCS:160-v1")

type kstate interface {
	Reset()
	Write([]byte) (int, error)
	Read([]byte) (int, error)
}

type lsCtx struct {
	h     kstate
	p     []byte
	calls int
	out   [32]byte
}

func lsAdrs(layer byte, tree uint64, typ byte, keypair, w2, w3 uint32) (a [22]byte) {
	a[0] = layer
	binary.BigEndian.PutUint64(a[1:], tree)
	a[9] = typ
	binary.BigEndian.PutUint32(a[10:], keypair)
	binary.BigEndian.PutUint32(a[14:], w2)
	binary.BigEndian.PutUint32(a[18:], w3)
	return
}

// th hashes P || address || x || y and leaves the 32-byte output in c.out.
func (c *lsCtx) th(a [22]byte, x, y []byte) []byte {
	c.h.Reset()
	c.h.Write(c.p)
	c.h.Write(a[:])
	c.h.Write(x)
	c.h.Write(y)
	c.h.Read(c.out[:])
	c.calls++
	return c.out[:lsN]
}

func (c *lsCtx) climb(value []byte, index uint32, path []byte, node func(z, i uint32) [22]byte) {
	for k := 0; k*lsN < len(path); k++ {
		z, sib := uint32(k+1), path[k*lsN:(k+1)*lsN]
		if (index>>(z-1))&1 == 0 {
			copy(value, c.th(node(z, index>>z), value, sib))
		} else {
			copy(value, c.th(node(z, index>>z), sib, value))
		}
	}
}

func lsPosition(index uint32, layer int) (uint64, uint32) {
	var below uint32
	for _, h := range lsLayers[:layer] {
		below += h
	}
	e := index >> below
	return uint64(e >> lsLayers[layer]), e % (1 << lsLayers[layer])
}

// lsVerify returns (accepted, Keccak-256 calls made).
func lsVerify(h kstate, pk, m, sig []byte) (bool, int) {
	if len(pk) != 2*lsN || len(m) != lsMsg || len(sig) != lsSig {
		return false, 0
	}
	c := &lsCtx{h: h, p: pk[:lsN]}
	root := pk[lsN:]
	var d [32]byte
	h.Reset()
	h.Write(sig[:lsN])
	h.Write(pk)
	h.Write(lsFrame)
	h.Write(m)
	h.Read(d[:])
	c.calls++
	md := (lsK*lsA + 7) / 8
	index := (binary.BigEndian.Uint32(d[md:])%(1<<25))<<5 | uint32(d[md+4])%32

	tree, leaf := lsPosition(index, 0)
	var roots [lsK * lsN]byte
	at := lsN
	var value [lsN]byte
	for t := uint32(0); t < lsK; t++ {
		var s uint32
		for b := uint32(0); b < lsA; b++ {
			pos := lsA*t + b
			s = s<<1 | uint32(d[pos/8]>>(7-pos%8))&1
		}
		node := func(z, i uint32) [22]byte { return lsAdrs(0, tree, 3, leaf, z, t<<(lsA-z)+i) }
		opening := sig[at : at+(lsA+1)*lsN]
		copy(value[:], c.th(node(0, s), opening[:lsN], nil))
		c.climb(value[:], s, opening[lsN:], node)
		copy(roots[t*lsN:], value[:])
		at += (lsA + 1) * lsN
	}
	var msg [lsN]byte
	copy(msg[:], c.th(lsAdrs(0, tree, 4, leaf, 0, 0), roots[:], nil))

	var ends [lsV * lsN]byte
	for layer, height := range lsLayers {
		tree, leaf := lsPosition(index, layer)
		l := byte(layer)
		wots := sig[at : at+4+lsV*lsN]
		var e [32]byte
		c.th(lsAdrs(l, tree, 7, leaf, 0, 0), msg[:], wots[:4])
		e = c.out
		digit := func(i int) uint32 { return uint32(e[i/2]>>(4*(1-uint(i)%2))) & 15 }
		var sum uint32
		for i := 0; i < lsV; i++ {
			sum += digit(i)
		}
		if sum != lsT {
			return false, c.calls
		}
		for i := 0; i < lsV; i++ {
			copy(value[:], wots[4+i*lsN:4+(i+1)*lsN])
			for j := digit(i); j < lsW-1; j++ {
				copy(value[:], c.th(lsAdrs(l, tree, 0, leaf, uint32(i), j), value[:], nil))
			}
			copy(ends[i*lsN:], value[:])
		}
		at += 4 + lsV*lsN
		copy(msg[:], c.th(lsAdrs(l, tree, 1, leaf, 0, 0), ends[:], nil))
		c.climb(msg[:], leaf, sig[at:at+int(height)*lsN], func(z, i uint32) [22]byte { return lsAdrs(l, tree, 2, 0, z, i) })
		at += int(height) * lsN
	}
	return bytes.Equal(msg[:], root), c.calls
}

type lsVec struct {
	name         string
	accept       bool
	pk, msg, sig []byte
}

func loadLsFile(path string) []lsVec {
	f, err := os.Open(path)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	var all []lsVec
	var cur lsVec
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), " = ")
		if !ok {
			continue
		}
		switch k {
		case "name":
			cur = lsVec{name: v}
		case "expect":
			cur.accept = v == "accept"
		case "pk":
			cur.pk, _ = hex.DecodeString(v)
		case "msg":
			cur.msg, _ = hex.DecodeString(v)
		case "sm":
			cur.sig, _ = hex.DecodeString(v)
			all = append(all, cur)
		}
	}
	return all
}

func lean(dir string, ec []ecvec) {
	all := loadLsFile(dir + "/leansphincs_160.rsp")
	backends := []struct {
		name string
		h    kstate
	}{
		{"go-ethereum crypto.NewKeccakState", gethcrypto.NewKeccakState()},
		{"golang.org/x/crypto/sha3 NewLegacyKeccak256", sha3.NewLegacyKeccak256().(kstate)},
	}
	var valid, late []lsVec
	for bi, b := range backends {
		for _, v := range all {
			ok, n := lsVerify(b.h, v.pk, v.msg, v.sig)
			if ok != v.accept {
				panic(b.name + ": wrong result on " + v.name)
			}
			if bi == 0 && v.accept {
				if n != 900 {
					panic("unexpected call count")
				}
				valid = append(valid, v)
			} else if bi == 0 && n == 900 {
				late = append(late, v) // rejected only at the final root comparison
			}
		}
	}
	const rounds = 30
	var out []map[string]any
	for _, b := range backends {
		b := b
		var tEC, tOK, tBad, gas, gasBad []float64
		for r := 0; r < rounds+3; r++ {
			e := timeRound(len(ec), 10, func(i int) bool { return ecrecoverCgo(&ec[i]) }, true)
			a := timeRound(len(valid), 10, func(i int) bool { ok, _ := lsVerify(b.h, valid[i].pk, valid[i].msg, valid[i].sig); return ok }, true)
			x := timeRound(len(late), 5, func(i int) bool { ok, _ := lsVerify(b.h, late[i].pk, late[i].msg, late[i].sig); return ok }, false)
			if r < 3 {
				continue
			}
			tEC, tOK, tBad = append(tEC, e), append(tOK, a), append(tBad, x)
			gas, gasBad = append(gas, 3000*a/e), append(gasBad, 3000*x/e)
		}
		out = append(out, map[string]any{
			"keccak": b.name, "rounds": rounds,
			"ecrecover_ns": quantiles(tEC), "verify_valid_ns": quantiles(tOK), "verify_rejected_ns": quantiles(tBad),
			"implied_gas_valid": quantiles(gas), "implied_gas_rejected": quantiles(gasBad),
			"ns_per_permutation_median": quantiles(tOK)["median"] / 920,
		})
	}
	j, _ := json.Marshal(map[string]any{
		"mode": "leansphincs", "stack": "go", "goos": runtime.GOOS, "goarch": runtime.GOARCH, "go": runtime.Version(),
		"anchor": "go-ethereum crypto/secp256k1 (C libsecp256k1)", "vectors": len(all), "valid": len(valid),
		"rejected_after_full_work": len(late), "keccak_calls_per_verify": 900, "keccak_permutations_per_verify": 920,
		"results": out,
	})
	fmt.Println(string(j))
}
