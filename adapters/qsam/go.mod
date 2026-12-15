module github.com/budisentana/qsrm/adapters/qsam

go 1.27

toolchain go1.27.4

// A module of its own because QSAM needs Go 1.27 and the rest of QSRM does
// not.
replace (
	github.com/budisentana/qsam => ../../../qsam
	github.com/budisentana/qsrm => ../..
	github.com/budisentana/qtim/verifier => ../../../qtim/verifier
)

require (
	github.com/budisentana/qsam v0.0.0
	github.com/budisentana/qsrm v0.0.0
	google.golang.org/grpc v1.85.0
)

require (
	github.com/cloudflare/circl v1.6.4 // indirect
	golang.org/x/net v0.60.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
	golang.org/x/text v0.42.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260817212433-ac3dfec99bb1 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
