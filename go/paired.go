package main

import (
	"encoding/json"
	"fmt"
	"runtime"
	"sort"
	"time"
)

// Paired mode, after pipavlo82's request in the EIP-8051 thread (post #21):
// ECRECOVER and ML-DSA verification are timed back to back inside every round,
// so machine noise hits both sides of the ratio, and every round's timings are
// kept. Tampered signatures (one message bit flipped, so verification runs to
// the final challenge comparison and fails there) are timed separately.

func timeRound(n, reps int, f func(i int) bool, want bool) float64 {
	t := time.Now()
	for k := 0; k < reps; k++ {
		for i := 0; i < n; i++ {
			if f(i) != want {
				panic("unexpected verification result")
			}
		}
	}
	return float64(time.Since(t).Nanoseconds()) / float64(n*reps)
}

func quantiles(x []float64) map[string]float64 {
	s := append([]float64{}, x...)
	sort.Float64s(s)
	q := func(p float64) float64 { return s[int(p*float64(len(s)-1)+0.5)] }
	return map[string]float64{"min": s[0], "p05": q(0.05), "p25": q(0.25), "median": q(0.5), "p75": q(0.75), "p95": q(0.95), "max": s[len(s)-1]}
}

func paired(schemes []scheme, ec []ecvec, rounds int) {
	// EIP-8051 gas divided by ECRECOVER's 3000.
	mult := map[string]float64{"ML-DSA-65": 17000.0 / 3000, "ML-DSA-87": 27000.0 / 3000}
	var out []map[string]any
	for _, sc := range schemes {
		m, ok := mult[sc.name]
		if !ok {
			continue
		}
		sc := sc
		bad := make([]vec, len(sc.vecs))
		for i, v := range sc.vecs {
			bad[i] = vec{append([]byte{}, v.msg...), v.sig, v.pk}
			bad[i].msg[0] ^= 1
		}
		var tEC, tOK, tBad, gas, gasBad, slack []float64
		over := 0
		for r := 0; r < rounds+3; r++ {
			e := timeRound(len(ec), 10, func(i int) bool { return ecrecoverCgo(&ec[i]) }, true)
			a := timeRound(len(sc.vecs), 1, func(i int) bool { return sc.verify(sc.vecs[i]) }, true)
			b := timeRound(len(bad), 1, func(i int) bool { return sc.verify(bad[i]) }, false)
			if r < 3 { // warm-up
				continue
			}
			tEC, tOK, tBad = append(tEC, e), append(tOK, a), append(tBad, b)
			gas, gasBad = append(gas, 3000*a/e), append(gasBad, 3000*b/e)
			slack = append(slack, a-m*e)
			if a > m*e {
				over++
			}
		}
		out = append(out, map[string]any{
			"scheme": sc.name, "lib": sc.lib, "rounds": rounds, "eip8051_multiple_of_ecrecover": m,
			"implied_gas_valid": quantiles(gas), "implied_gas_tampered": quantiles(gasBad),
			"verify_minus_multiple_times_ecrecover_ns": quantiles(slack),
			"rounds_over_eip_gas":                      over,
			"per_round_ns":                             map[string]any{"ecrecover": tEC, "verify_valid": tOK, "verify_tampered": tBad},
		})
	}
	b, _ := json.Marshal(map[string]any{
		"mode": "paired", "stack": "go", "goos": runtime.GOOS, "goarch": runtime.GOARCH, "go": runtime.Version(),
		"anchor": "go-ethereum crypto/secp256k1 (C libsecp256k1)", "results": out,
	})
	fmt.Println(string(b))
}
