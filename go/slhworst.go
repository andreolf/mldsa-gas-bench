package main

// circl SLH-DSA on the built worst-case vectors (vectors/*_worst.rsp), next to the
// valid vectors they were made from, paired with ECRECOVER in every round. The Go
// counterpart of the Rust harness's slh-worst mode; used for the price check of
// EIP-8562 (SLH-DSA-SHAKE-256s and 256f protocol verifiers).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"runtime"

	"github.com/cloudflare/circl/sign/slhdsa"
)

func slhWorst(dir string, ec []ecvec) {
	sets := []struct {
		name, file string
		id         slhdsa.ID
		sigLen     int
	}{
		{"SLH-DSA-SHA2-128s", "slhdsa_sha2_128s_32", slhdsa.SHA2_128s, 7856},
		{"SLH-DSA-SHA2-128f", "slhdsa_sha2_128f_32", slhdsa.SHA2_128f, 17088},
		{"SLH-DSA-SHA2-192s", "slhdsa_sha2_192s_32", slhdsa.SHA2_192s, 16224},
		{"SLH-DSA-SHA2-192f", "slhdsa_sha2_192f_32", slhdsa.SHA2_192f, 35664},
		{"SLH-DSA-SHA2-256s", "slhdsa_sha2_256s_32", slhdsa.SHA2_256s, 29792},
		{"SLH-DSA-SHA2-256f", "slhdsa_sha2_256f_32", slhdsa.SHA2_256f, 49856},
		{"SLH-DSA-SHAKE-128s", "slhdsa_shake_128s_32", slhdsa.SHAKE_128s, 7856},
		{"SLH-DSA-SHAKE-128f", "slhdsa_shake_128f_32", slhdsa.SHAKE_128f, 17088},
		{"SLH-DSA-SHAKE-192s", "slhdsa_shake_192s_32", slhdsa.SHAKE_192s, 16224},
		{"SLH-DSA-SHAKE-192f", "slhdsa_shake_192f_32", slhdsa.SHAKE_192f, 35664},
		{"SLH-DSA-SHAKE-256s", "slhdsa_shake_256s_32", slhdsa.SHAKE_256s, 29792},
		{"SLH-DSA-SHAKE-256f", "slhdsa_shake_256f_32", slhdsa.SHAKE_256f, 49856},
	}
	const rounds, warm = 20, 2
	var out []map[string]any
	for _, s := range sets {
		worst := load(dir+"/"+s.file+"_worst.rsp", s.sigLen)
		valid := load(dir+"/"+s.file+".rsp", s.sigLen)[:len(worst)]
		f := slhVerify(s.id)
		// Gate: same keys and messages, valid accepted, worst-case rejected.
		for i := range worst {
			if !bytes.Equal(valid[i].pk, worst[i].pk) || !bytes.Equal(valid[i].msg, worst[i].msg) || bytes.Equal(valid[i].sig, worst[i].sig) {
				panic(s.name + ": vector sets do not line up")
			}
			if !f(valid[i]) || f(worst[i]) {
				panic(s.name + ": gate failed")
			}
		}
		var tEC, tV, tW, gV, gW, ratio []float64
		for r := 0; r < rounds+warm; r++ {
			e := timeRound(len(ec), 5, func(i int) bool { return ecrecoverCgo(&ec[i]) }, true)
			v := timeRound(len(valid), 2, func(i int) bool { return f(valid[i]) }, true)
			w := timeRound(len(worst), 2, func(i int) bool { return f(worst[i]) }, false)
			if r >= warm {
				tEC, tV, tW = append(tEC, e), append(tV, v), append(tW, w)
				gV, gW, ratio = append(gV, 3000*v/e), append(gW, 3000*w/e), append(ratio, w/v)
			}
		}
		qv, qw := quantiles(gV), quantiles(gW)
		out = append(out, map[string]any{
			"scheme": s.name, "lib": circlVersion, "vectors": len(worst),
			"ecrecover_ns": quantiles(tEC)["median"], "valid_verify_ns": quantiles(tV)["median"], "worst_verify_ns": quantiles(tW)["median"],
			"worst_over_valid": quantiles(ratio)["median"],
			"valid_gas":        map[string]float64{"p05": qv["p05"], "median": qv["median"], "p95": qv["p95"]},
			"worst_gas":        map[string]float64{"p05": qw["p05"], "median": qw["median"], "p95": qw["p95"]},
		})
	}
	j, _ := json.MarshalIndent(map[string]any{
		"mode": "slh-worst", "stack": "go", "arch": runtime.GOARCH, "os": runtime.GOOS, "go": runtime.Version(),
		"rounds": rounds, "results": out,
	}, "", "  ")
	fmt.Println(string(j))
}
