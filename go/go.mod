module mldsabench

go 1.25.0

// Pinned to the versions used for the x86 run. go-ethereum and golang.org/x/crypto
// are added by `go mod tidy` (run.sh does this).
require (
	github.com/cloudflare/circl v1.6.1
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.0
)

require (
	github.com/ethereum/go-ethereum v1.17.11
	golang.org/x/crypto v0.55.0
)

require golang.org/x/sys v0.47.0 // indirect
