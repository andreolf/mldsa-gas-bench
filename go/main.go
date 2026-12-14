// Times ML-DSA-65/87 verification (EIP-8051 input format: 32-byte message,
// raw FIPS-204 signature and public key decoded on every call) against
// ECRECOVER as go-ethereum computes it, and derives implied gas.
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	dsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	decdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"

	gethsecp "github.com/ethereum/go-ethereum/crypto/secp256k1"
)

type vec struct{ msg, sig, pk []byte }

func load(path string, sigLen int) []vec {
	f, err := os.Open(path)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	var out []vec
	var cur vec
	for sc.Scan() {
		l := sc.Text()
		kv := strings.SplitN(l, " = ", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "msg":
			cur.msg, _ = hex.DecodeString(kv[1])
		case "pk":
			cur.pk, _ = hex.DecodeString(kv[1])
		case "sm":
			sm, _ := hex.DecodeString(kv[1])
			cur.sig = sm[:sigLen]
			out = append(out, cur)
			cur = vec{}
		}
	}
	return out
}

func verify65(v vec) bool {
	var pk mldsa65.PublicKey
	if len(v.pk) != mldsa65.PublicKeySize || len(v.sig) != mldsa65.SignatureSize {
		return false
	}
	var b [mldsa65.PublicKeySize]byte
	copy(b[:], v.pk)
	pk.Unpack(&b)
	return mldsa65.Verify(&pk, v.msg, nil, v.sig)
}

func verify87(v vec) bool {
	var pk mldsa87.PublicKey
	if len(v.pk) != mldsa87.PublicKeySize || len(v.sig) != mldsa87.SignatureSize {
		return false
	}
	var b [mldsa87.PublicKeySize]byte
	copy(b[:], v.pk)
	pk.Unpack(&b)
	return mldsa87.Verify(&pk, v.msg, nil, v.sig)
}

type ecvec struct {
	hash [32]byte
	sig  [65]byte // R || S || V, geth layout
	addr [20]byte
}

func keccakAddr(pub65 []byte) (a [20]byte) {
	h := sha3.NewLegacyKeccak256()
	h.Write(pub65[1:])
	copy(a[:], h.Sum(nil)[12:])
	return
}

func genEC(n int) []ecvec {
	out := make([]ecvec, n)
	for i := range out {
		priv, err := dsecp.GeneratePrivateKey()
		if err != nil {
			panic(err)
		}
		rand.Read(out[i].hash[:])
		c := decdsa.SignCompact(priv, out[i].hash[:], false) // V(27+recid) || R || S
		copy(out[i].sig[:64], c[1:])
		out[i].sig[64] = c[0] - 27
		out[i].addr = keccakAddr(priv.PubKey().SerializeUncompressed())
	}
	return out
}

// ecrecover as geth's precompile computes it with cgo libsecp256k1.
func ecrecoverCgo(v *ecvec) bool {
	pub, err := gethsecp.RecoverPubkey(v.hash[:], v.sig[:])
	if err != nil {
		return false
	}
	return keccakAddr(pub) == v.addr
}

// ecrecover as geth computes it in a build without cgo (decred, pure Go).
func ecrecoverPureGo(v *ecvec) bool {
	var c [65]byte
	c[0] = v.sig[64] + 27
	copy(c[1:], v.sig[:64])
	pub, _, err := decdsa.RecoverCompact(c[:], v.hash[:])
	if err != nil {
		return false
	}
	return keccakAddr(pub.SerializeUncompressed()) == v.addr
}

// bench returns the median ns/op over `rounds` rounds; each round runs every
// vector `reps` times.
func bench(n int, f func(i int) bool, rounds, reps int) float64 {
	res := make([]float64, 0, rounds)
	for r := 0; r < rounds; r++ {
		t := time.Now()
		for k := 0; k < reps; k++ {
			for i := 0; i < n; i++ {
				if !f(i) {
					panic("verification failed")
				}
			}
		}
		res = append(res, float64(time.Since(t).Nanoseconds())/float64(n*reps))
	}
	sort.Float64s(res)
	return res[len(res)/2]
}

func main() {
	dir := "../vectors"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	v65 := load(dir+"/mldsa65_32.rsp", mldsa65.SignatureSize)
	v87 := load(dir+"/mldsa87_32.rsp", mldsa87.SignatureSize)
	if len(v65) != 100 || len(v87) != 100 {
		panic("expected 100 vectors per file")
	}
	// Correctness first: all vectors verify, and a flipped bit is rejected.
	for i := range v65 {
		if !verify65(v65[i]) || !verify87(v87[i]) {
			panic(fmt.Sprintf("vector %d failed", i))
		}
		bad := vec{append([]byte{}, v65[i].msg...), v65[i].sig, v65[i].pk}
		bad.msg[0] ^= 1
		bad87 := vec{append([]byte{}, v87[i].msg...), v87[i].sig, v87[i].pk}
		bad87.msg[0] ^= 1
		if verify65(bad) || verify87(bad87) {
			panic("tampered vector accepted")
		}
	}
	ec := genEC(100)
	for i := range ec {
		if !ecrecoverCgo(&ec[i]) || !ecrecoverPureGo(&ec[i]) {
			panic("ecrecover self-check failed")
		}
	}
	const rounds = 15
	tCgo := bench(100, func(i int) bool { return ecrecoverCgo(&ec[i]) }, rounds, 20)
	tPure := bench(100, func(i int) bool { return ecrecoverPureGo(&ec[i]) }, rounds, 10)
	t65 := bench(100, func(i int) bool { return verify65(v65[i]) }, rounds, 10)
	t87 := bench(100, func(i int) bool { return verify87(v87[i]) }, rounds, 10)
	out := map[string]any{
		"stack": "go", "goos": runtime.GOOS, "goarch": runtime.GOARCH, "go": runtime.Version(),
		"mldsa_lib":            "cloudflare/circl v1.6.1",
		"ecrecover_cgo_ns":     tCgo,
		"ecrecover_purego_ns":  tPure,
		"mldsa65_verify_ns":    t65,
		"mldsa87_verify_ns":    t87,
		"gas65_vs_cgo":         3000 * t65 / tCgo,
		"gas87_vs_cgo":         3000 * t87 / tCgo,
		"gas65_vs_purego":      3000 * t65 / tPure,
		"gas87_vs_purego":      3000 * t87 / tPure,
		"vectors_verified":     200,
		"tampered_rejected":    200,
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
}
