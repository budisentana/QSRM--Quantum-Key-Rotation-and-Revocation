# QSRM Protocol Specification

**QSRM: Quantum-Safe Rotation and Revocation for Microservices**
Version: 0.4 (draft for review). Status: Phase 1, not frozen.
Changes are listed in Section 15.

QSRM makes key rotation and credential revocation take effect on gRPC
channels that are already open. A control plane publishes signed
**revocation epochs**: small batches of revocations, hash-chained, with
one post-quantum signature per batch instead of one per entry. An
interceptor in every service applies each epoch to the open channels:
it rejects revoked bearer tokens, evicts QSAM sessions bound to revoked
credentials, and closes streams that depend on them. Heartbeat epochs
let every service bound how stale its view is, so a revoked credential
is rejected within a known time Δ.

QSRM needs no change to TLS, grpc-go, QTIM or QSAM.

---

## 1. Scope and assumptions

- **Relation to QTIM and QSAM.** QSRM is standalone. It protects two
  kinds of credential:
  - **Bearer tokens**: compact JWS (ML-DSA) with `kid` in the header and
    `jti`, `exp` in the claims, as issued by QTIM or any single-key
    ML-DSA issuer.
  - **QSAM sessions**: the `sid` of a QSAM channel, bound to the peer's
    QSAM credential (QSAM protocol.md, Sections 3 and 4).

  Neither QTIM nor QSAM is required; each is plugged in through an
  adapter (Section 12).
- **Problem.** A QTIM token stays valid until `exp` (default 300 s, at
  most 3,600 s). A QSAM session stays valid until the TLS connection
  closes or rekeys (`T_max` = 1 h). Neither has a way to revoke early.
  QSAM's Section 1 leaves "credential revocation and rotation across
  long-lived channels" to this work.
- **Planned rotation is not new here.** Rotating an issuer key with an
  overlap window (publish, then activate, then retire) was measured in
  QTIM T5. QSRM reuses that procedure as R1 and as a baseline only.
- **Transport.** TLS 1.3 with hybrid key exchange `X25519MLKEM768`, as
  in QSAM. QSRM adds no transport security of its own.
- **Control plane.** Trusted. It holds the epoch-signing key
  (`cp_sk`). Services hold `cp_pk` from configuration.
- **Clocks.** Loosely synchronised. **Assumption:** every service's clock
  is at most `skew` (default 2 s) behind the control plane's. The bound
  on Δ for a partitioned service (Section 6.5) depends on it: a service
  whose clock is `k` behind notices a stale view `k` late. A clock that
  runs ahead costs availability, not security. A service that can see
  that its own clock breaks the assumption fails closed (Section 6.6).
  QSRM7 varies the clock offset, also beyond the assumption.
- **Out of scope.** Proactive share refresh for threshold keys (Mithril
  has none). Compromise of the control plane itself. Denial of service
  against the control plane beyond the partition cases in QSRM7.

## 2. Notation and primitives

| Symbol | Meaning |
| --- | --- |
| `SIG` | Epoch signature. Default ML-DSA-65 (FIPS 204); ML-DSA-44 and Ed25519 in QSRM3 |
| `H` | SHA-256 |
| `||` | Byte concatenation |
| `lp(x)` | `x` prefixed with its length as a 4-byte big-endian integer |
| `u8`, `u32`, `u64` | Unsigned big-endian integers of 1, 4 and 8 bytes |
| `now` | Local Unix time in seconds |

Sizes: ML-DSA-44 public key 1,312 B, signature 2,420 B. ML-DSA-65
public key 1,952 B, signature 3,309 B. Ed25519 32 B and 64 B.

## 3. Revocation entries

An entry says that one thing must no longer be accepted.

| Field | Type | Notes |
| --- | --- | --- |
| `type` | uint8 | `1` TOKEN, `2` CRED, `3` KEY |
| `id` | bytes | TOKEN: the token's `jti`. CRED: `H(cred.tbs || lp(cred.sig))` of a QSAM credential. KEY: the issuer key id (`kid` or QSAM `issuer_id`) |
| `not_after` | uint64 | Unix time after which the entry may be dropped: the token's `exp`, the credential's `not_after`, or for KEY the latest expiry of anything the key signed |

Encoding, used inside signed bytes:

```
enc(entry) = u8(type) || lp(id) || u64(not_after)
```

A KEY entry revokes everything signed by that key: every token whose
header `kid` matches, and every QSAM credential whose `issuer_id`
matches.

Entries are dropped from local state once `now > not_after + skew`,
because the revoked object would be rejected as expired anyway. This
keeps the revocation set bounded by the token lifetime.

## 4. Revocation epochs

### 4.1 Contents

The control plane collects revocations into numbered epochs. An epoch
with no entries is a **heartbeat**.

| Field | Type | Notes |
| --- | --- | --- |
| `epoch` | uint64 | Starts at 1, increases by 1 |
| `prev` | 32 B | `epoch_hash` of epoch − 1 (32 zero bytes for epoch 1) |
| `issued_at` | uint64 | Unix time up to which the epoch is complete: when it was closed, or earlier if accepted entries were left for the next epoch (Section 4.3) |
| `entries` | list | Zero or more entries, sorted by `(type, id)` |
| `signer_kid` | string | Identifies `cp_pk` (allows control-plane key rotation) |
| `sig_alg` | string | `ML-DSA-65` by default |
| `sig` | bytes | Signature over `tbs` |

### 4.2 Signed bytes

```
tbs = "QSRM-EPOCH-v1"
   || u64(epoch) || prev || u64(issued_at)
   || u32(n) || enc(entry_1) || ... || enc(entry_n)
   || lp(signer_kid) || lp(sig_alg)

sig        = SIG.Sign(cp_sk, tbs)
epoch_hash = H(tbs || lp(sig))
```

One signature covers the whole batch. With ML-DSA-65 that is 3,309 B
per epoch, however many entries it holds. The hash chain lets a service
detect a missing epoch.

### 4.3 Closing an epoch

The control plane closes the open epoch when either holds:

- it holds `B_max` entries (default 64); or
- `T_batch` has passed since the first entry arrived (default 100 ms).

With no revocations, it closes a heartbeat every `T_hb` (default 1 s).

**Completeness.** Every entry accepted before an epoch's `issued_at` is in
that epoch or an earlier one. Freshness (Section 6.2) and the bound for a
partitioned service (Section 6.5) rely on this: a service whose last epoch
has `issued_at = t` knows every revocation accepted before `t`.

Normally an epoch takes all accepted entries, and `issued_at` is the time it
is closed. When one request brings the open epoch above `B_max` entries, the
control plane closes full epochs one after the other, and each but the last
leaves accepted entries pending. Such an epoch has

```
issued_at = min(now, floor(acceptance time of the oldest entry left pending))
```

in whole seconds. The control plane therefore keeps the acceptance time of
every pending entry. After a restart it may use any time that is not later,
such as the `issued_at` of the last epoch stored before the entry. The
earlier `issued_at` only makes a view look older than it is, until the next
epoch arrives.

### 4.4 Snapshots

A snapshot is the full live revocation set at some epoch, for services
that start up or fall too far behind:

```
tbs_snap = "QSRM-SNAP-v1"
        || u64(epoch) || epoch_hash
        || u32(n) || enc(entry_1) || ... || enc(entry_n)
        || lp(signer_kid) || lp(sig_alg)
```

Entries are sorted by `(type, id)`. Expired entries are left out.

A snapshot carries no issue time, so it does not prove that the view is
fresh. After a snapshot a service stays stale (Section 6.2) until it
accepts the next epoch, which takes at most about `T_hb`.

### 4.5 Verification by a service

A service accepts epoch `e` only if all hold:

1. `signer_kid` names a trusted control-plane key and
   `SIG.Verify(cp_pk, tbs, sig)` succeeds.
2. `e == last_epoch + 1` and `prev == last_epoch_hash`.
3. `issued_at <= now + skew`.

If check 2 fails because epochs are missing, the service calls
`Revocation.Range` for the gap, or `Revocation.Snapshot` if the gap is
larger than `G_max` (default 256 epochs). It never skips an epoch.

If only check 3 fails, the epoch is authentic and the next one, but lies
in the future of the service's clock. That shows that the clock is more
than `skew` behind, so the assumption of Section 1 is broken: the service
enters a **clock fault** (Section 6.6). It keeps the epoch and applies it
once check 3 holds. Check 3 is evaluated last, so a forged or replayed
epoch cannot cause a clock fault.

## 5. Key sets

QSRM reuses QTIM's key-set document (a JSON list of public keys by
`kid`) and adds a `status` per key:

| Status | Meaning |
| --- | --- |
| `published` | Verifiers accept tokens under it; the issuer does not sign with it yet |
| `active` | The issuer signs new tokens with it |
| `retiring` | Verifiers still accept it; the issuer no longer signs with it |
| `revoked` | Must not be accepted. Always paired with a KEY entry in an epoch, and set only after that epoch is closed |

The KEY entry in an epoch is what makes revocation take effect. The key
set only tells clients which key to expect next.

Key sets are delivered either by pull (`GET` on the key-set URL, as in
QTIM: timer plus refresh on unknown `kid`) or by push
(`KeySet.Watch`). Push versus pull is compared in QSRM3.

## 6. Enforcement in the service

### 6.1 Local state

Each service's QSRM interceptor keeps:

- `last_epoch`, `last_epoch_hash`, `last_issued` (the signed `issued_at`
  of the last accepted epoch; unset until the first one, and not changed
  by a snapshot);
- three revocation sets: TOKEN by `jti`, CRED by credential hash, KEY by
  key id. Each is a hash set by default; QSRM1 also measures a Bloom
  filter in front of the hash set;
- a **binding index** from each revocable object to what depends on
  it:
  - `cred_hash → {sid}` for QSAM sessions on this service;
  - `issuer_id → {cred_hash}` and `kid → {jti}` for credentials and
    tokens seen recently;
  - `sid` or `jti → {stream}` for open server streams, each held as its
    `context.CancelFunc`.

### 6.2 Per-RPC check

On every incoming RPC, after the normal token or QSAM check succeeds (and
before step 1, the clock fault of Section 6.6, if there is one):

1. **Freshness.** If `last_issued` is unset or `now − last_issued > S`
   (staleness bound, default 5 s), the service's view is too old, or
   *stale*. Under `fail-closed` (default) the RPC is rejected; under
   `fail-open` it is accepted and counted. The arrival time of an epoch
   must not be used here: an attacker who delays every epoch by `D`
   would keep epochs arriving once per `T_hb`, and the view would look
   fresh while it is `D` old.
2. **Bearer token.** Reject if `kid` is in KEY or `jti` is in TOKEN.
3. **QSAM session.** Look up the `sid`'s peer credential. Reject if its
   hash is in CRED or its `issuer_id` is in KEY.

The check is local: no network call on the request path.

**Open streams.** This check runs only when an RPC starts. Under
`fail-closed` the service therefore also cancels every open stream at
the moment its view becomes stale, with status `UNAUTHENTICATED` and
reason `stale`. It needs a timer for this, set from `last_issued + S`,
because no epoch arrives to trigger it. Under `fail-open` streams stay
open.

### 6.3 Applying an epoch

When a new epoch is accepted, for each entry:

1. Add it to its revocation set.
2. Follow the binding index:
   - evict every QSAM `sid` bound to a revoked credential or issuer
     key, so the next RPC on it fails and a new handshake with that
     credential also fails;
   - cancel every open stream bound to a revoked `jti`, `sid` or key,
     with status `UNAUTHENTICATED`;
   - if every session on a TLS connection is now revoked, optionally
     send GOAWAY so the client reconnects (strategy V5).
3. Update `last_epoch`, `last_epoch_hash`, `last_issued`.

A heartbeat only updates step 3.

### 6.4 Error signalling

A rejected RPC returns `UNAUTHENTICATED`. To let honest clients recover
quickly, the trailer `qsrm-reason` carries one of `revoked`, `stale` or
`unknown-key`. A client that sees `revoked` fetches a new token or
re-enrols; one that sees `stale` retries after a short backoff. The same
trailer ends a cancelled stream. A clock fault is reported to clients as
`stale`; that the service's clock is wrong goes to its operator only.

This reveals more than QSAM's single failure code. Whether to keep it
is open question 3 (Section 14).

### 6.5 Revocation window

The security goal: a credential revoked at control-plane time `T` is
not accepted by any service after `T + Δ`.

- **Push, connected service.** `Δ ≤ T_batch + d_prop + d_apply`, where
  `d_prop` is the delivery delay of the epoch stream and `d_apply` the
  time to apply it (Section 6.3).
- **Pull with period `p`.** `Δ ≤ T_batch + p + d_fetch + d_apply`.
- **Partitioned or delayed service.** Under `fail-closed`, it rejects
  every RPC and has closed every stream once its clock passes
  `last_issued + S`. By completeness (Section 4.3), the last epoch without
  the revocation has `issued_at ≤ T`. If the service's
  clock is `k` behind the control plane's, then `Δ ≤ S + k`, and with
  the assumption `k ≤ skew`:

  ```
  Δ ≤ S + skew
  ```

  This holds whatever happens to the network, for RPCs and for open
  streams, at the cost of availability. Under `fail-open`, Δ is
  unbounded during the partition.
- **Clock more than `skew` behind.** The first epoch that arrives starts
  a clock fault, and the epoch that carries the revocation is itself such
  an epoch. So a connected service keeps the bound of push or pull above.
  One case remains: if the clock falls behind and *no* epoch arrives
  afterwards, the service cannot know, and only `Δ ≤ S + k` holds.
- **Clock ahead.** A service whose clock is `k` ahead rejects valid RPCs
  in normal operation unless `S` exceeds `T_hb + d_prop + k`, plus up to
  1 s because `issued_at` has whole seconds.

QSRM4 measures Δ against these bounds; QSRM7 measures the
availability cost of `S`.

### 6.6 Clock fault

A clock fault starts when an epoch fails only check 3 of Section 4.5,
`issued_at > now + skew`.

1. **Alarm.** The service raises an alarm once per fault: a log record at
   error level with the epoch number and how far the clock is behind at
   least, and metrics: the number of faults, the number of RPCs rejected
   because of them, and whether a fault is present.
2. **Reject.** With `clock-fault mode = fail-closed` (default) it rejects
   every RPC and cancels every open stream, with reason `stale`. With
   `fail-open` it goes on with the checks of Section 6.2 and only the
   alarm remains. This mode is independent of the failure mode for stale
   views: a service that is `fail-open` during partitions still fails
   closed on a clock fault unless configured otherwise.
3. **End.** The epoch is a lower bound on the control plane's time. The
   service carries it forward with its monotonic clock:

   ```
   cp_time ≥ issued_at + (mono_now − mono_at_arrival)
   ```

   The fault lasts while `now + skew` is below this bound, so it ends only
   when the clock is corrected. From then on the checks of Section 6.2
   decide alone. The view can still be stale for a moment, until the
   waiting epochs are applied. The end of the fault is logged when the
   next epoch is accepted.

That the waiting epoch becomes acceptable must not end the fault. A clock
that is `k` behind accepts each epoch `k − skew` late; in a partition the
last one would make the view look fresh for another `S`.

Because `issued_at` has whole seconds, a clock up to 1 s more than `skew`
behind (plus the delivery delay) may go unnoticed. A clock at most `skew`
behind never causes a fault. A control plane whose clock jumps ahead puts
all services into a clock fault at once; its clock must be monitored.

## 7. Revocation strategies compared

All strategies use the same interceptor; they differ in configuration.

| ID | Strategy | Configuration |
| --- | --- | --- |
| V1 | Short TTL only | No epochs. Token TTL varied (30 s to 300 s). QSAM sessions live until `T_max` |
| V2 | Pull | Services call `Revocation.Range` every `p` (1 s, 5 s, 30 s) |
| V3 | Push | Services hold one `Revocation.Subscribe` stream |
| V4 | Remote check | Every RPC asks the control plane `Revocation.Check` (introspection-style baseline), with an optional cache of `c` seconds |
| V5 | Push + teardown | V3 plus GOAWAY on connections whose sessions are all revoked |

## 8. Rotation

| ID | Mechanism | Procedure |
| --- | --- | --- |
| R1 | Planned issuer-key rotation | QTIM T5: publish new key, activate after the key-set refresh interval, retire after the longest token lifetime. Reference only |
| R2 | Emergency issuer-key rotation | One control-plane action, in the order below. Clients holding old tokens get `qsrm-reason: revoked` and fetch new ones. QSAM services whose credential was signed by the old key re-enrol |
| R3 | Channel re-establishment | The server sends GOAWAY; the client drains its streams and reconnects with a new credential (new TLS and QSAM handshake) |
| R4 | In-band credential rotation (QSAM) | The client enrols a new ML-KEM key, then runs a QSAM rekey handshake on the open TLS connection with the new credential. The old `sid` stays valid for QSAM's 5 s grace period, then the old credential is revoked with a CRED entry |

**Order of R2.** Each step starts only when the one before is complete:

1. Generate the new key. In the key set, the new key becomes `active`
   and the old one `retiring`. Verifiers now accept both.
2. The issuer switches to the new key and confirms it.
3. The control plane accepts the KEY entry for the old key and closes
   its epoch. This is the revocation; `T` (Section 6.5) is the time the
   entry was accepted.
4. In the key set, the old key becomes `revoked`.

Revoking before step 2 is complete would make rejected clients fetch
another token under the old key and fail again. Setting `revoked`
before step 3 would let the key set, which is not signed, act ahead of
the signed epoch. If step 1 or 2 fails, nothing is revoked and the
operator is told; the operator can still revoke the old key alone with
`Admin.Revoke`, at the cost of an outage until the issuer has a new
key. With a QSAM credential issuer the order is the same.

R4 depends on the QSAM implementation accepting a different credential
on rekey; see open question 1.

## 9. Service definition (sketch)

```proto
syntax = "proto3";
package qsrm.v1;

service Revocation {
  // Server stream of epochs from from_epoch (inclusive). Heartbeats included.
  rpc Subscribe(SubscribeRequest) returns (stream Epoch);
  // Epochs [from_epoch, to_epoch]. Used by pull (V2) and to fill gaps.
  rpc Range(RangeRequest) returns (EpochList);
  // Full live set at the latest epoch.
  rpc Snapshot(SnapshotRequest) returns (SnapshotMsg);
  // Remote per-RPC check (V4 baseline only).
  rpc Check(CheckRequest) returns (CheckResponse);
}

service KeySet {
  rpc Get(KeySetRequest) returns (KeySetDoc);
  rpc Watch(KeySetRequest) returns (stream KeySetDoc);
}

service Admin {  // control-plane operator / experiment driver only
  rpc Revoke(RevokeRequest) returns (RevokeResponse);
  rpc RotateEmergency(RotateRequest) returns (RotateResponse);
}

message Entry {
  uint32 type      = 1;  // 1 TOKEN, 2 CRED, 3 KEY
  bytes  id        = 2;
  uint64 not_after = 3;
}

message Epoch {
  uint64 epoch      = 1;
  bytes  prev       = 2;
  uint64 issued_at  = 3;
  repeated Entry entries = 4;
  string signer_kid = 5;
  string sig_alg    = 6;
  bytes  sig        = 7;
}

message SubscribeRequest { uint64 from_epoch = 1; }
message RangeRequest     { uint64 from_epoch = 1; uint64 to_epoch = 2; }
message EpochList        { repeated Epoch epochs = 1; }
message SnapshotRequest  {}
message SnapshotMsg {
  uint64 epoch      = 1;
  bytes  epoch_hash = 2;
  repeated Entry entries = 3;
  string signer_kid = 4;
  string sig_alg    = 5;
  bytes  sig        = 6;
}
message CheckRequest  { repeated Entry candidates = 1; }  // id + type only
message CheckResponse { repeated bool revoked = 1; }

message KeySetRequest {}
message KeySetDoc     { bytes json = 1; uint64 version = 2; }

message RevokeRequest  { repeated Entry entries = 1; }
message RevokeResponse { uint64 accepted_at_unix_nano = 1; }
message RotateRequest  { string old_kid = 1; }
message RotateResponse { string new_kid = 1; uint64 epoch = 2; uint64 accepted_at_unix_nano = 3; }
```

The `Revocation` and `KeySet` services are exempt from QSRM's own
freshness check (otherwise a stale service could never catch up).
`Admin` is protected by mTLS to the operator only; its security is out
of scope.

## 10. Parameters

| Parameter | Default | Varied in |
| --- | --- | --- |
| Epoch signature | ML-DSA-65 | QSRM3, QSRM5 (ML-DSA-44, ML-DSA-65, Ed25519) |
| `B_max` | 64 entries | QSRM5 (1, 16, 64, 256) |
| `T_batch` | 100 ms | QSRM4, QSRM5 (10 ms, 100 ms, 1 s) |
| `T_hb` | 1 s | QSRM5, QSRM7 |
| `S` (staleness bound) | 5 s | QSRM7 (2 s, 5 s, 30 s) |
| Failure mode | fail-closed | QSRM7 (vs fail-open) |
| Clock-fault mode | fail-closed | QSRM7 (vs fail-open) |
| `skew` (largest assumed clock lag of a service) | 2 s | fixed; QSRM7 varies the real clock offset (−10 s to +10 s) |
| `G_max` | 256 epochs | fixed |
| Pull period `p` (V2) | 5 s | QSRM4 (1 s, 5 s, 30 s) |
| Token TTL (V1) | 300 s | QSRM4 (30 s, 60 s, 300 s) |
| Revocation set size | 0 | QSRM1 (0 to 100,000) |
| Services `M` | 10 | QSRM3, QSRM5 (5, 10, 20, 50) |

## 11. Experiments

Common rules (as in QTIM and QSAM): no sudo from automated tooling (the user
runs any sudo step); fixed CPU frequency of 2.0 GHz set by the user
before timing runs; a clean git tree for every recorded run; warm-up,
then 30 repetitions per configuration; report the median and a 95%
confidence interval. Every token used in a run is also verified with
upstream CIRCL. Output goes to `results/qsrmN/<UTC timestamp>/` with
the config, raw data and a `summary.csv`. Commit and push after each
experiment.

Load is generated with ghz (unary) and a small Go driver for streaming
RPCs. Latency and loss are emulated with `tc netem` inside Docker
containers (needs the user's sudo for Docker setup only).

| ID | Question | Setup | Metrics |
| --- | --- | --- | --- |
| QSRM1 | What does the revocation check add per RPC? | One client, one server. Revocation set size 0, 1k, 10k, 100k; hash set vs Bloom + hash set; QTIM token vs QSAM tag | Check time (ns), p50/p99 RPC latency, memory of the sets |
| QSRM2 | What does emergency rotation (R2) cost under load? | 10 services, 25% and 75% of max load, QTIM 3-of-5 and single-key ML-DSA issuers; R1 numbers from QTIM T5 as reference | Rejected RPCs, time until every service is back on valid credentials, token reissue burst at the issuer |
| QSRM2b | How much of R2's recovery time is token issuance? | QSRM2's mesh, loads and token issuers. Before the rotation the next key is published and every client holds one token under it, which it takes when its token is rejected as revoked | As QSRM2, plus the time to pre-issue all tokens |
| QSRM3 | What does distributing epochs and key sets cost? | M = 5, 10, 20, 50; push (Subscribe/Watch) vs pull; ML-DSA-44, ML-DSA-65, Ed25519 epoch signatures | Bytes per service per hour (idle and at 10 revocations/s), time until all M services hold an update, CPU on the control plane |
| QSRM4 | How long until a revoked credential is rejected on an open channel? | V1–V5; QTIM token and QSAM session; unary and long-lived server stream; netem RTT 0, 10, 50 ms | Δ from `Admin.Revoke` to first rejected RPC or cancelled stream (median, p99, max), compared with the bounds in Section 6.5 |
| QSRM5 | How does revocation scale? | Revocation rate 1 to 1,000 per s; `B_max` and `T_batch` swept; M = 10 and 50 | Epochs per s, signatures per s, control-plane CPU and bandwidth, added Δ from batching |
| QSRM6 | What does rotating a credential on a long-lived stream cost? | R3 vs R4; unary load and one long server stream per channel; classical vs hybrid TLS | Rotation time, failed or retried RPCs, stream interruptions |
| QSRM7 | What happens when things fail? | Partition a service from the control plane for 1 to 60 s; control plane restart; service clock 0 to 10 s behind or ahead; service clock set back by 3 s and 10 s while running, then corrected, with clock-fault mode fail-closed vs fail-open; fail-closed vs fail-open; `S` swept | Wrongly accepted RPCs (revoked but accepted), wrongly rejected RPCs (valid but rejected), recovery time after the partition heals or the clock is corrected, time until the clock alarm |

## 12. Implementation notes

- **Language and libraries.** Go 1.24, grpc-go, CIRCL for ML-DSA, the
  same versions as QTIM. Single-key ML-DSA signing uses upstream CIRCL,
  never the Mithril fork.
- **Repository layout (suggested).**
  - `proto/qsrm/v1/` — the service definition above.
  - `epoch/` — entry and epoch encoding, signing, verification, hash
    chain, snapshots. No gRPC dependency.
  - `controlplane/` and `cmd/qsrm-cp/` — epoch builder, batching,
    `Revocation`, `KeySet` and `Admin` services.
  - `interceptor/` — unary and stream server interceptors, local
    state, binding index, error trailers; client helper that refreshes
    tokens on `revoked`.
  - `adapters/qtim/` — reads `kid`/`jti`/`exp` from QTIM tokens and
    uses QTIM's verifier module (local `replace` to `../qtim/verifier`).
  - `adapters/qsam/` — reads the peer credential and `sid` from the
    QSAM server state and evicts sessions (local `replace` to
    `../qsam`). If QSAM has no eviction hook, add a minimal one there
    and note it.
  - `experiments/qsrm1` … `experiments/qsrm7`, `scripts/`, `results/`.
- **Tests before experiments.** Encoding round trips; a tampered epoch,
  a wrong key, a reordered epoch and a missing epoch are all rejected;
  a gap triggers `Range` then `Snapshot`; an expired entry is dropped;
  a revoked `jti`, credential and key are each rejected, and a bound
  stream is cancelled; a request of more than `B_max` entries keeps every
  epoch complete (Section 4.3), also after a restart; a constantly
  delayed epoch stream makes the view stale; a stale view closes open streams; a clock up to `skew` behind
  keeps the bound and raises no alarm; an epoch from the future raises
  one alarm, stops RPCs and streams, and the service recovers only when
  its clock is corrected; R2 runs in the order of Section 8.

## 13. Security notes

- **Hash chain.** A service never accepts epoch `e + 1` without `e`, so
  an attacker who can drop messages cannot silently hide one
  revocation; it can only make the service stale, which `S` bounds.
- **Delay.** Freshness counts from the signed `issued_at`, so holding
  epochs back is no better for the attacker than dropping them.
- **Time source.** An attacker who can set a service's clock back by
  more than `skew` causes a clock fault with the next epoch, so only an
  outage. If the attacker also withholds every epoch from then on, Δ
  grows by the amount the clock was set back. The clocks of services
  therefore remain part of the trusted base.
- **Replay.** An old epoch is rejected by the epoch number and chain.
  A replayed snapshot older than the service's state is ignored.
- **Fail-open.** Gives availability during a partition but no bound on
  Δ. Reported, not recommended.
- **One signature per epoch.** A forged epoch requires forging
  `SIG`. Batching does not weaken this; it only adds up to `T_batch`
  to Δ.
- **Control-plane key.** Its rotation uses the same epoch mechanism
  (`signer_kid`); its compromise is out of scope. A threshold
  control-plane key (QTIM-style) is a natural extension, not in this
  version.
- **Binding index memory.** Bounded by live tokens and sessions, and
  cleaned when entries pass `not_after`.

## 14. Open questions for review

1. Can the QSAM implementation rekey with a different credential on
   the same TLS connection (needed for R4), or does that need a QSAM
   change?
2. Default staleness bound `S`: 5 s (strict) or 30 s (more available)?
3. Keep the `qsrm-reason` trailer, or return a single failure code like
   QSAM and let clients refresh on any `UNAUTHENTICATED`?
4. Should KEY revocation of a QSAM issuer evict all its sessions at
   once (current), or rate-limit the eviction to avoid a re-handshake
   storm? QSRM2 will show whether the storm matters.
5. Is a Bloom filter worth it at the set sizes we expect, given that
   entries expire with the token lifetime?
6. *Closed in 0.3.* Should a service that receives an epoch from the
   future fail closed and raise an alarm? Yes, by default; see
   Section 6.6.

## 15. Changes

**0.4**

- Completeness is stated as an invariant of `issued_at`: every entry accepted
  before it is in that epoch or an earlier one. An epoch that leaves accepted
  entries pending is stamped with the acceptance time of the oldest of them,
  not with the time it was closed (4.1, 4.3, 6.5, 12). Before, a request of
  more than `B_max` entries broke this.
- New experiment QSRM2b, emergency rotation with pre-issued tokens (11).

**0.3**

- New: clock fault. An epoch with `issued_at > now + skew` raises an alarm
  and, by default, makes the service fail closed until its clock is
  corrected (1, 4.5, 6.2, 6.4, 6.5, 6.6, 10, 11, 12, 13). Closes open
  question 6.

**0.2**

- Freshness is measured from the signed `issued_at` of the last epoch,
  not from its arrival; a snapshot does not make a view fresh (4.4, 6.1,
  6.2, 6.3, 13).
- Under `fail-closed`, a service closes its open streams when its view
  becomes stale (6.2, 6.5).
- The clock assumption is explicit, with what happens when it is broken
  (1, 4.5, 6.5, 10, 13, open question 6).
- R2 has a fixed order: the issuer switches before the old key is
  revoked, and the key set says `revoked` only after the epoch (5, 8).
