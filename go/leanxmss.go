package main

// leanXMSS verification (parameter set "leanXMSS:160-v1": one Merkle tree of
// height 32, WOTS+C with v = 80, w = 4, T = 160, 20-byte hashes), written from
// evm/xmss.py of github.com/ethereum/lean-xmss-specs. Verification only, for
// timing; not reviewed and not for production use. The Rust harness has the
// same verifier (rust/src/leanxmss.rs); both must agree on every vector.

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"runtime"

	gethcrypto "github.com/ethereum/go-ethereum/crypto"
	"golang.org/x/crypto/sha3"
)

const (
	lxN, lxV, lxW, lxT, lxH = 20, 80, 4, 160, 32
	lxMsg                   = 40
	lxSig                   = 4 + lxN + lxV*lxN + lxH*lxN
	lxCalls                 = 114 // 1 digest + 80 chain steps + 1 WOTS public key + 32 tree nodes
	lxPerms                 = 126 // the WOTS public key hash absorbs 1,642 bytes: 13 blocks
)

var lxFrame = []byte("\x00\x12leanXMSS:160-v1\x00\x00\x00")

func lxAdrs(typ byte, keypair, w2, w3 uint32) (a [22]byte) {
	a[9] = typ
	binary.BigEndian.PutUint32(a[10:], keypair)
	binary.BigEndian.PutUint32(a[14:], w2)
	binary.BigEndian.PutUint32(a[18:], w3)
	return
}

// lxVerify returns (accepted, Keccak-256 calls made).
func lxVerify(h kstate, pk, m, sig []byte) (bool, int) {
	if len(pk) != 2*lxN || len(m) != lxMsg || len(sig) != lxSig {
		return false, 0
	}
	p, root := pk[:lxN], pk[lxN:]
	e := binary.BigEndian.Uint32(sig[:4])
	values := sig[4+lxN : 4+lxN+lxV*lxN]
	path := sig[4+lxN+lxV*lxN:]
	calls := 0
	var out [32]byte
	th := func(a [22]byte, x, y []byte) []byte {
		h.Reset()
		h.Write(p)
		h.Write(a[:])
		h.Write(x)
		h.Write(y)
		h.Read(out[:])
		calls++
		return out[:lxN]
	}

	// The digest: R || P || root || FRAME || m || e, read as 80 two-bit digits.
	var d [32]byte
	h.Reset()
	h.Write(sig[4 : 4+lxN])
	h.Write(pk)
	h.Write(lxFrame)
	h.Write(m)
	h.Write(sig[:4])
	h.Read(d[:])
	calls++
	digit := func(i int) uint32 { return uint32(d[i/4]>>(6-2*(uint(i)%4))) & 3 }
	var sum uint32
	for i := 0; i < lxV; i++ {
		sum += digit(i)
	}
	if sum != lxT {
		return false, calls
	}

	var ends [lxV * lxN]byte
	var value [lxN]byte
	for i := 0; i < lxV; i++ {
		copy(value[:], values[i*lxN:(i+1)*lxN])
		for j := digit(i); j < lxW-1; j++ {
			copy(value[:], th(lxAdrs(0, e, uint32(i), j), value[:], nil))
		}
		copy(ends[i*lxN:], value[:])
	}
	copy(value[:], th(lxAdrs(1, e, 0, 0), ends[:], nil))
	for k := 0; k < lxH; k++ {
		z, sib := uint32(k+1), path[k*lxN:(k+1)*lxN]
		a := lxAdrs(2, 0, z, uint32(uint64(e)>>z))
		if (e>>(z-1))&1 == 0 {
			copy(value[:], th(a, value[:], sib))
		} else {
			copy(value[:], th(a, sib, value[:]))
		}
	}
	return bytes.Equal(value[:], root), calls
}

func xmssMode(dir string, ec []ecvec) {
	reference := loadLsFile(dir + "/leanxmss_160.rsp")
	slot := loadLsFile(dir + "/leanxmss_160_slot.rsp")
	if len(slot) != 256 {
		panic("expected 256 slot signatures")
	}
	backends := []struct {
		name string
		h    kstate
	}{
		{"go-ethereum crypto.NewKeccakState", gethcrypto.NewKeccakState()},
		{"golang.org/x/crypto/sha3 NewLegacyKeccak256", sha3.NewLegacyKeccak256().(kstate)},
	}
	// Rejected after the full work: the last byte of the path flipped. Rejected at the
	// digit sum, after one hash: one bit of the message flipped.
	var late, early []lsVec
	for _, v := range slot {
		s := append([]byte{}, v.sig...)
		s[len(s)-1] ^= 1
		late = append(late, lsVec{name: v.name, pk: v.pk, msg: v.msg, sig: s})
		m := append([]byte{}, v.msg...)
		m[0] ^= 1
		if ok, n := lxVerify(backends[0].h, v.pk, m, v.sig); !ok && n == 1 {
			early = append(early, lsVec{name: v.name, pk: v.pk, msg: m, sig: v.sig})
		}
	}
	valid := 0
	for bi, b := range backends {
		for _, v := range reference {
			ok, n := lxVerify(b.h, v.pk, v.msg, v.sig)
			if ok != v.accept || (ok && n != lxCalls) {
				panic(b.name + ": wrong result on " + v.name)
			}
			if bi == 0 && ok {
				valid++
			}
		}
		for i := range slot {
			if ok, n := lxVerify(b.h, slot[i].pk, slot[i].msg, slot[i].sig); !ok || n != lxCalls {
				panic(b.name + ": slot set")
			}
			if ok, n := lxVerify(b.h, late[i].pk, late[i].msg, late[i].sig); ok || n != lxCalls {
				panic(b.name + ": late set")
			}
		}
		for _, v := range early {
			if ok, n := lxVerify(b.h, v.pk, v.msg, v.sig); ok || n != 1 {
				panic(b.name + ": early set")
			}
		}
	}
	const rounds = 30
	var out []map[string]any
	for _, b := range backends {
		b := b
		var tEC, tOK, tLate, tEarly, gas []float64
		for r := 0; r < rounds+3; r++ {
			e := timeRound(len(ec), 10, func(i int) bool { return ecrecoverCgo(&ec[i]) }, true)
			a := timeRound(len(slot), 4, func(i int) bool { ok, _ := lxVerify(b.h, slot[i].pk, slot[i].msg, slot[i].sig); return ok }, true)
			x := timeRound(len(late), 2, func(i int) bool { ok, _ := lxVerify(b.h, late[i].pk, late[i].msg, late[i].sig); return ok }, false)
			y := timeRound(len(early), 20, func(i int) bool { ok, _ := lxVerify(b.h, early[i].pk, early[i].msg, early[i].sig); return ok }, false)
			if r < 3 {
				continue
			}
			tEC, tOK, tLate, tEarly, gas = append(tEC, e), append(tOK, a), append(tLate, x), append(tEarly, y), append(gas, 3000*a/e)
		}
		m := quantiles(tOK)["median"]
		out = append(out, map[string]any{
			"keccak": b.name, "ecrecover_ns": quantiles(tEC), "verify_valid_ns": quantiles(tOK),
			"verify_rejected_full_work_ns": quantiles(tLate), "verify_rejected_at_digit_sum_ns": quantiles(tEarly),
			"implied_gas_valid": quantiles(gas), "ns_per_permutation": m / lxPerms,
			"slot_256_ms": m * 256 / 1e6, "block_1024_ms": m * 1024 / 1e6,
		})
	}
	j, _ := json.Marshal(map[string]any{
		"mode": "leanxmss", "stack": "go", "goos": runtime.GOOS, "goarch": runtime.GOARCH, "go": runtime.Version(),
		"anchor": "go-ethereum crypto/secp256k1 (C libsecp256k1)", "rounds": rounds, "threads": 1,
		"reference_vectors": len(reference), "reference_valid": valid, "slot_signatures": len(slot),
		"rejected_after_full_work": len(late), "rejected_at_digit_sum": len(early),
		"keccak_calls_per_valid": lxCalls, "keccak_permutations_per_valid": lxPerms, "signature_bytes": lxSig,
		"results": out,
	})
	fmt.Println(string(j))
}
