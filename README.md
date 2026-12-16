# QSRM

Quantum-Safe Rotation and Revocation for Microservices: signed, hash-chained
revocation epochs that take effect on gRPC channels that are already open.
Protocol: [`docs/protocol.md`](docs/protocol.md) (v0.4, draft). Departures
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

## Experiments

```sh
QUICK=1 REPS=3 scripts/run.sh qsrm4    # small grid, to test the harness
scripts/run.sh qsrm4                   # measurement run, 30 repetitions
```

| ID | Question |
| --- | --- |
| `qsrm1` | Cost of the revocation check per RPC |
| `qsrm2` | Emergency issuer-key rotation under load (QTIM, single key, QSAM) |
| `qsrm2b` | The same with tokens pre-issued under the next key (QTIM, single key) |
| `qsrm3` | Cost of distributing epochs and key sets |
| `qsrm4` | Time to rejection on open channels, strategies V1 to V5 |
| `qsrm5` | Revocation rate, batching and fleet size |
| `qsrm6` | New channel (R3) against in-band credential rotation (R4) |
| `qsrm7` | Partitions, control plane restart, clock skew |

A measurement run needs a clean work tree and all CPUs fixed at 2.0 GHz; the
script refuses to start otherwise and prints the commands. Results go to
`results/<id>/<UTC timestamp>/` with a `VALID` or `DEV` marker. Only `VALID`
runs are results. `qsrm4`, `qsrm6` and `qsrm7` emulate the network inside a
container (`tc` on its own loopback), so they need Docker but no root.
