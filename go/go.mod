module mldsabench

go 1.27

// Pinned to the versions used for the x86 run. go-ethereum and golang.org/x/crypto
// are added by `go mod tidy` (run.sh does this).
require (
	github.com/cloudflare/circl v1.6.5
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.0
	github.com/ethereum/go-ethereum v1.17.11
	github.com/prysmaticlabs/gohashtree v0.0.5-beta
	golang.org/x/crypto v0.55.0
)

require (
	github.com/0xPolygonHermez/zisk/ziskasm/lang/go v0.0.0-20261103142117-f557332704da // indirect
	github.com/ProjectZKM/Ziren/crates/go-runtime/zkvm_runtime v0.0.0-20251001021608-1fe7b43fc4d6 // indirect
	github.com/holiman/uint256 v1.3.2 // indirect
	github.com/klauspost/cpuid/v2 v2.3.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
)
