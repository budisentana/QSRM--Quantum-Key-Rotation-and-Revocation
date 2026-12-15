# QSRM

Quantum-Safe Rotation and Revocation for Microservices: signed, hash-chained
revocation epochs that take effect on gRPC channels that are already open.
Protocol: [`docs/protocol.md`](docs/protocol.md) (v0.1, draft). Departures
from it: [`docs/spec-notes.md`](docs/spec-notes.md).

| Path | Contents |
| --- | --- |
| `epoch` | Entries, epochs, snapshots, signatures, hash chain (no gRPC) |
| `controlplane`, `cmd/qsrm-cp` | Batching, persistent chain, key set, the three services |
| `interceptor` | Local state, per-RPC check, stream cancellation, sync, GOAWAY, client refresh |
| `adapters/qtim` | QTIM tokens (verified with `../qtim/verifier`, upstream CIRCL) |
| `adapters/qsam` | QSAM sessions (`../qsam`, unmodified); own module, Go 1.27 |
| `experiments` | QSRM1 to QSRM7; own module, Go 1.27 |

The sibling checkouts `../qtim` and `../qsam` are required.

```sh
go test -race ./...                                                  # Go 1.24
(cd adapters/qsam && GOTOOLCHAIN=go1.27.4 go test -race ./...)       # Go 1.27
./scripts/gen_proto.sh                                               # after editing proto/
```
