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

// crossings counts, for the rounds in idx, how often the valid batch, the
// tampered batch, both or neither took longer than m times ECRECOVER.
func crossings(idx []int, tEC, tOK, tBad []float64, m float64) map[string]any {
	c := map[string]int{"valid_only": 0, "tampered_only": 0, "both": 0, "neither": 0}
	var g, gb []float64
	for _, i := range idx {
		a, b := tOK[i] > m*tEC[i], tBad[i] > m*tEC[i]
		switch {
		case a && b:
			c["both"]++
		case a:
			c["valid_only"]++
		case b:
			c["tampered_only"]++
		default:
			c["neither"]++
		}
		g, gb = append(g, 3000*tOK[i]/tEC[i]), append(gb, 3000*tBad[i]/tEC[i])
	}
	return map[string]any{"rounds": len(idx), "over_eip_gas": c,
		"implied_gas_valid_median": quantiles(g)["median"], "implied_gas_tampered_median": quantiles(gb)["median"]}
}

// paired with alternate=true is the "paired-alt" mode, after pipavlo82's
// request in post #26: odd rounds time the tampered batch before the valid
// one, and the threshold crossings are reported by order.
func paired(schemes []scheme, ec []ecvec, rounds int, alternate bool) {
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
		var idxOKFirst, idxBadFirst []int
		var order []string
		for r := 0; r < rounds+3; r++ {
			e := timeRound(len(ec), 10, func(i int) bool { return ecrecoverCgo(&ec[i]) }, true)
			var a, b float64
			tamperedFirst := alternate && r%2 == 1
			if tamperedFirst {
				b = timeRound(len(bad), 1, func(i int) bool { return sc.verify(bad[i]) }, false)
				a = timeRound(len(sc.vecs), 1, func(i int) bool { return sc.verify(sc.vecs[i]) }, true)
			} else {
				a = timeRound(len(sc.vecs), 1, func(i int) bool { return sc.verify(sc.vecs[i]) }, true)
				b = timeRound(len(bad), 1, func(i int) bool { return sc.verify(bad[i]) }, false)
			}
			if r < 3 { // warm-up
				continue
			}
			if tamperedFirst {
				idxBadFirst = append(idxBadFirst, len(tEC))
			} else {
				idxOKFirst = append(idxOKFirst, len(tEC))
			}
			order = append(order, map[bool]string{false: "valid_first", true: "tampered_first"}[tamperedFirst])
			tEC, tOK, tBad = append(tEC, e), append(tOK, a), append(tBad, b)
			gas, gasBad = append(gas, 3000*a/e), append(gasBad, 3000*b/e)
			slack = append(slack, a-m*e)
			if a > m*e {
				over++
			}
		}
		res := map[string]any{
			"scheme": sc.name, "lib": sc.lib, "rounds": rounds, "eip8051_multiple_of_ecrecover": m,
			"implied_gas_valid": quantiles(gas), "implied_gas_tampered": quantiles(gasBad),
			"verify_minus_multiple_times_ecrecover_ns": quantiles(slack),
			"rounds_over_eip_gas":                      over,
			"per_round_ns":                             map[string]any{"ecrecover": tEC, "verify_valid": tOK, "verify_tampered": tBad},
		}
		if alternate {
			res["per_round_order"] = order
			res["by_order"] = map[string]any{
				"valid_first":    crossings(idxOKFirst, tEC, tOK, tBad, m),
				"tampered_first": crossings(idxBadFirst, tEC, tOK, tBad, m),
			}
		}
		out = append(out, res)
	}
	b, _ := json.Marshal(map[string]any{
		"mode": map[bool]string{false: "paired", true: "paired-alt"}[alternate], "stack": "go", "goos": runtime.GOOS, "goarch": runtime.GOARCH, "go": runtime.Version(),
		"anchor": "go-ethereum crypto/secp256k1 (C libsecp256k1)", "results": out,
	})
	fmt.Println(string(b))
}
