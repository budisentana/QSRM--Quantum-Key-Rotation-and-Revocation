module github.com/budisentana/qsrm/experiments

go 1.27

toolchain go1.27.4

// Upstream CIRCL only: scripts/run.sh refuses a replaced one.
replace (
	github.com/budisentana/qsam => ../../qsam
	github.com/budisentana/qsrm => ..
	github.com/budisentana/qsrm/adapters/qsam => ../adapters/qsam
	github.com/budisentana/qtim/verifier => ../../qtim/verifier
)

require (
	github.com/budisentana/qsam v0.0.0
	github.com/budisentana/qsrm v0.0.0
	github.com/budisentana/qsrm/adapters/qsam v0.0.0
	google.golang.org/grpc v1.85.0
)

require (
	github.com/budisentana/qtim/verifier v0.0.0-00010101000000-000000000000 // indirect
	github.com/cloudflare/circl v1.6.4 // indirect
	golang.org/x/net v0.60.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
	golang.org/x/text v0.42.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260817212433-ac3dfec99bb1 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
