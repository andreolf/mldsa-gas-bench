package main

// One-block Keccak-256 against ECRECOVER, for the gas of the proposed KECCAKF1600
// opcode (ethereum/EIPs pull request 12961). Go libraries do not export the bare
// permutation, so this times a 135-byte Keccak-256 (one permutation plus the sponge)
// through the hashers a Go client has: go-ethereum's and golang.org/x/crypto's.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"runtime"

	gethcrypto "github.com/ethereum/go-ethereum/crypto"
	"golang.org/x/crypto/sha3"
)

func keccakf(ec []ecvec) {
	backends := []struct {
		name string
		h    kstate
	}{
		{"go-ethereum crypto.NewKeccakState, Keccak-256 of 135 bytes", gethcrypto.NewKeccakState()},
		{"golang.org/x/crypto/sha3 NewLegacyKeccak256, Keccak-256 of 135 bytes", sha3.NewLegacyKeccak256().(kstate)},
	}
	// Gate: Keccak-256 of the empty string, and both hashers agree on 1,000 chained inputs.
	want, _ := hex.DecodeString("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
	var a, b [200]byte
	for _, be := range backends {
		var out [32]byte
		be.h.Reset()
		be.h.Read(out[:])
		if !bytes.Equal(out[:], want) {
			panic(be.name + ": wrong Keccak-256 of the empty string")
		}
	}
	for i := 0; i < 1000; i++ {
		backends[0].h.Reset()
		backends[0].h.Write(a[:135])
		backends[0].h.Read(a[:32])
		backends[1].h.Reset()
		backends[1].h.Write(b[:135])
		backends[1].h.Read(b[:32])
		if a != b {
			panic("hashers disagree")
		}
	}
	const rounds, n = 30, 20000
	var out []map[string]any
	var buf [200]byte
	for _, be := range backends {
		be := be
		var tEC, tP, gas []float64
		for r := 0; r < rounds+3; r++ {
			e := timeRound(len(ec), 5, func(i int) bool { return ecrecoverCgo(&ec[i]) }, true)
			p := timeRound(n, 1, func(int) bool {
				be.h.Reset()
				be.h.Write(buf[:135])
				be.h.Read(buf[:32])
				return true
			}, true)
			if r >= 3 {
				tEC, tP, gas = append(tEC, e), append(tP, p), append(gas, 3000*p/e)
			}
		}
		q := quantiles(gas)
		out = append(out, map[string]any{
			"impl": be.name, "what": "one-block hash",
			"ecrecover_ns": quantiles(tEC)["median"], "ns": quantiles(tP)["median"],
			"implied_gas": map[string]float64{"p05": q["p05"], "median": q["median"], "p95": q["p95"]},
		})
	}
	j, _ := json.MarshalIndent(map[string]any{
		"mode": "keccakf", "stack": "go", "arch": runtime.GOARCH, "os": runtime.GOOS, "go": runtime.Version(),
		"rounds": rounds, "calls_per_round": n, "results": out,
	}, "", "  ")
	fmt.Println(string(j))
}
