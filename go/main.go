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

	"crypto/mldsa"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
	dsecp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	decdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"

	gethcrypto "github.com/ethereum/go-ethereum/crypto"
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

func verify44(v vec) bool {
	var pk mldsa44.PublicKey
	if len(v.pk) != mldsa44.PublicKeySize || len(v.sig) != mldsa44.SignatureSize {
		return false
	}
	var b [mldsa44.PublicKeySize]byte
	copy(b[:], v.pk)
	pk.Unpack(&b)
	return mldsa44.Verify(&pk, v.msg, nil, v.sig)
}

// Go standard library ML-DSA (crypto/mldsa, Go 1.26+): decode the key, verify
// with an empty context.
func stdVerify(p mldsa.Parameters) func(vec) bool {
	return func(v vec) bool {
		pk, err := mldsa.NewPublicKey(p, v.pk)
		if err != nil {
			return false
		}
		return mldsa.Verify(pk, v.msg, v.sig, nil) == nil
	}
}

// circl SLH-DSA: decode the key, verify the pure (not pre-hashed) message with
// an empty context.
func slhVerify(id slhdsa.ID) func(vec) bool {
	return func(v vec) bool {
		pk := slhdsa.PublicKey{ID: id}
		if pk.UnmarshalBinary(v.pk) != nil {
			return false
		}
		return slhdsa.Verify(&pk, slhdsa.NewMessage(v.msg), v.sig, nil)
	}
}

// loadOpt returns nil when the vector file is absent, so the extra schemes are
// skipped on a checkout without generated vectors.
func loadOpt(path string, sigLen int) []vec {
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	return load(path, sigLen)
}

type scheme struct {
	name, lib string
	vecs      []vec
	verify    func(vec) bool
	reps      int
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

const circlVersion = "cloudflare/circl v1.6.5"

func main() {
	dir := "../vectors"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	if len(os.Args) > 2 && os.Args[2] == "sszhash" {
		sszhash()
		return
	}
	if len(os.Args) > 2 && os.Args[2] == "keccakf" {
		ec := genEC(100)
		for i := range ec {
			if !ecrecoverCgo(&ec[i]) {
				panic("ecrecover self-check failed")
			}
		}
		keccakf(ec)
		return
	}
	if len(os.Args) > 2 && os.Args[2] == "nistp" {
		ec := genEC(100)
		for i := range ec {
			if !ecrecoverCgo(&ec[i]) {
				panic("ecrecover self-check failed")
			}
		}
		nistp(ec)
		return
	}
	if len(os.Args) > 2 && os.Args[2] == "slh-worst" {
		ec := genEC(100)
		for i := range ec {
			if !ecrecoverCgo(&ec[i]) {
				panic("ecrecover self-check failed")
			}
		}
		slhWorst(dir, ec)
		return
	}
	if len(os.Args) > 2 && os.Args[2] == "leanxmss" {
		ec := genEC(100)
		for i := range ec {
			if !ecrecoverCgo(&ec[i]) {
				panic("ecrecover self-check failed")
			}
		}
		xmssMode(dir, ec)
		return
	}
	if len(os.Args) > 2 && os.Args[2] == "leansphincs" {
		ec := genEC(100)
		for i := range ec {
			if !ecrecoverCgo(&ec[i]) {
				panic("ecrecover self-check failed")
			}
		}
		lean(dir, ec)
		return
	}
	v65 := load(dir+"/mldsa65_32.rsp", mldsa65.SignatureSize)
	v87 := load(dir+"/mldsa87_32.rsp", mldsa87.SignatureSize)
	if len(v65) != 100 || len(v87) != 100 {
		panic("expected 100 vectors per file")
	}
	std := "Go crypto/mldsa (" + runtime.Version() + ")"
	schemes := []scheme{
		{"ML-DSA-65", circlVersion, v65, verify65, 10},
		{"ML-DSA-87", circlVersion, v87, verify87, 10},
		{"ML-DSA-65", std, v65, stdVerify(mldsa.MLDSA65()), 10},
		{"ML-DSA-87", std, v87, stdVerify(mldsa.MLDSA87()), 10},
	}
	// Generated vectors (see vectors/README.md); skipped when absent.
	if v44 := loadOpt(dir+"/mldsa44_32.rsp", mldsa44.SignatureSize); v44 != nil {
		schemes = append(schemes,
			scheme{"ML-DSA-44", circlVersion, v44, verify44, 10},
			scheme{"ML-DSA-44", std, v44, stdVerify(mldsa.MLDSA44()), 10})
	}
	for _, x := range []struct {
		name, file string
		id         slhdsa.ID
		sigLen     int
	}{
		{"SLH-DSA-SHA2-128s", "slhdsa_sha2_128s_32.rsp", slhdsa.SHA2_128s, 7856},
		{"SLH-DSA-SHA2-128f", "slhdsa_sha2_128f_32.rsp", slhdsa.SHA2_128f, 17088},
		{"SLH-DSA-SHA2-192s", "slhdsa_sha2_192s_32.rsp", slhdsa.SHA2_192s, 16224},
		{"SLH-DSA-SHA2-192f", "slhdsa_sha2_192f_32.rsp", slhdsa.SHA2_192f, 35664},
		{"SLH-DSA-SHA2-256s", "slhdsa_sha2_256s_32.rsp", slhdsa.SHA2_256s, 29792},
		{"SLH-DSA-SHA2-256f", "slhdsa_sha2_256f_32.rsp", slhdsa.SHA2_256f, 49856},
		{"SLH-DSA-SHAKE-128s", "slhdsa_shake_128s_32.rsp", slhdsa.SHAKE_128s, 7856},
		{"SLH-DSA-SHAKE-128f", "slhdsa_shake_128f_32.rsp", slhdsa.SHAKE_128f, 17088},
		{"SLH-DSA-SHAKE-192s", "slhdsa_shake_192s_32.rsp", slhdsa.SHAKE_192s, 16224},
		{"SLH-DSA-SHAKE-192f", "slhdsa_shake_192f_32.rsp", slhdsa.SHAKE_192f, 35664},
		{"SLH-DSA-SHAKE-256s", "slhdsa_shake_256s_32.rsp", slhdsa.SHAKE_256s, 29792},
		{"SLH-DSA-SHAKE-256f", "slhdsa_shake_256f_32.rsp", slhdsa.SHAKE_256f, 49856},
	} {
		if vs := loadOpt(dir+"/"+x.file, x.sigLen); vs != nil {
			schemes = append(schemes, scheme{x.name, circlVersion, vs, slhVerify(x.id), 3})
		}
	}
	// Correctness first: every vector verifies, and a flipped message bit is rejected.
	checked := 0
	for _, sc := range schemes {
		for i, v := range sc.vecs {
			if !sc.verify(v) {
				panic(fmt.Sprintf("%s %s: vector %d failed", sc.name, sc.lib, i))
			}
			bad := vec{append([]byte{}, v.msg...), v.sig, v.pk}
			bad.msg[0] ^= 1
			if sc.verify(bad) {
				panic(fmt.Sprintf("%s %s: tampered vector %d accepted", sc.name, sc.lib, i))
			}
			checked++
		}
	}
	ec := genEC(100)
	for i := range ec {
		if !ecrecoverCgo(&ec[i]) || !ecrecoverPureGo(&ec[i]) {
			panic("ecrecover self-check failed")
		}
	}
	if len(os.Args) > 2 && (os.Args[2] == "paired" || os.Args[2] == "paired-alt") {
		paired(schemes, ec, 200, os.Args[2] == "paired-alt")
		return
	}
	const rounds = 15
	tCgo := bench(100, func(i int) bool { return ecrecoverCgo(&ec[i]) }, rounds, 20)
	tPure := bench(100, func(i int) bool { return ecrecoverPureGo(&ec[i]) }, rounds, 10)
	var res []map[string]any
	for _, sc := range schemes {
		sc := sc
		t := bench(len(sc.vecs), func(i int) bool { return sc.verify(sc.vecs[i]) }, rounds, sc.reps)
		res = append(res, map[string]any{
			"scheme": sc.name, "lib": sc.lib, "vectors": len(sc.vecs), "verify_ns": t,
			"gas_vs_cgo": 3000 * t / tCgo, "gas_vs_purego": 3000 * t / tPure,
		})
	}
	// One Keccak-f[1600] permutation as clients run it (go-ethereum Keccak256 on a
	// 100-byte input). EIP-8141 prices its leanSPHINCS verifier as 830 of these;
	// this is a proxy for that work, not a leanSPHINCS implementation.
	kin := make([][]byte, 100)
	for i := range kin {
		kin[i] = make([]byte, 100)
		kin[i][0] = byte(i)
	}
	var sink byte
	tKeccak := bench(100, func(i int) bool { sink ^= gethcrypto.Keccak256(kin[i])[0]; return true }, rounds, 200)
	_ = sink
	out := map[string]any{
		"keccak256_one_permutation_ns":       tKeccak,
		"keccak_830_permutations_gas_vs_cgo": 3000 * 830 * tKeccak / tCgo,
		"stack":                              "go", "goos": runtime.GOOS, "goarch": runtime.GOARCH, "go": runtime.Version(),
		"ecrecover_cgo_ns":          tCgo,
		"ecrecover_purego_ns":       tPure,
		"results":                   res,
		"vectors_verified":          checked,
		"tampered_vectors_rejected": checked,
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
}
