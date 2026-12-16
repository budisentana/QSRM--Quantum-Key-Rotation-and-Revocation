# Notes on protocol.md from the implementation

Points found while implementing v0.1. **Points 1, 2, 3, 13 and 15 are part
of the spec since v0.2 or v0.3, and point 17 since v0.4,** and the code
follows them; they are kept here for the reasons and the tests. The other points are still departures or additions of the code,
to be accepted or rejected for a later version. Numbers do not change.

## Changes needed for the claimed bound on Δ

1. *In v0.2.* **Freshness must use `issued_at`, not arrival time (6.1, 6.2).** v0.1
   set `last_update` to the local time an epoch was accepted. An
   attacker, or a slow queue, that delays every epoch by D keeps epochs
   arriving once per `T_hb`, so the service looks fresh while its view is D
   old, and Δ has no bound. The code measures `now - issued_at` of the last
   epoch. This is also what makes the `skew` in `Δ <= S + skew` meaningful.
   `TestDelayedStreamIsStale` shows both behaviours;
   `Config.ArrivalFreshness` keeps the v0.1 rule for comparison.
2. *In v0.2.* **A stale service must close its open streams (6.2, 6.5).** The freshness
   check runs per RPC, so a stream opened before a partition would survive
   it, and `Δ <= S + skew` would not hold for streams. Under fail-closed the
   code cancels open streams with reason `stale` when S runs out
   (`TestStaleClosesStreams`). The cost is availability for streams.
3. *In v0.2.* **A snapshot does not prove freshness (4.4).** `tbs_snap` has no issue
   time. After a snapshot the code stays stale until the next epoch is
   accepted (at most `T_hb`). Alternative: add `issued_at` to it.
4. **CRED and KEY entries must be kept longer (3).** The spec drops an entry
   at `not_after + skew` (2 s) because the object is then expired anyway.
   QSAM accepts credentials until `not_after + 60 s`, so a revoked
   credential would be accepted again for about 58 s. The code keeps CRED
   and KEY entries until `not_after + 60 s + skew`. The control plane adds
   another `skew`, since its clock may run ahead of a service's.
5. **A KEY entry for a compromised key must not expire (3, 8).** "The latest
   expiry of anything the key signed" is unbounded if the key is stolen:
   the thief picks `exp`. `RotateEmergency` uses `not_after = 2^64 - 1`.

## Behaviour the spec leaves open

6. **The control plane persists its chain** and every acknowledged entry.
   Otherwise a restart begins at epoch 1 again and every service rejects it.
7. **Pull needs a larger S (7, 10).** With the defaults `p = 5 s` and
   `S = 5 s` a pulling service is stale just before every pull, and with
   `p = 30 s` most of the time. The experiments use `S = p + 5 s` for V2.
8. **`issued_at` has whole seconds**, so a view looks up to 1 s older than it
   is. This is on the safe side, but `S = 2 s` with `T_hb = 1 s` leaves
   almost no margin.
9. **Tokens without `jti` are rejected**; they could not be revoked.
10. **`Range`/`Subscribe` answer `OUT_OF_RANGE`** for epochs no longer kept
    (the last `G_max`); the service then takes a snapshot.
11. **Streams are indexed directly by `jti`, credential and key**, instead of
    through `kid -> {jti}`. The effect is the same with less state.
12. **GOAWAY on one connection (V5, R3)** does not exist in grpc-go. The code
    inserts the frame into the server's writes at an HTTP/2 frame boundary
    (`interceptor/goaway.go`); grpc-go itself is unchanged.
13. *In v0.2.* **Order inside `RotateEmergency` (8, R2).** New key `active` and old key
    `retiring` in the key set, then the issuer switches, then the KEY epoch,
    then the old key `revoked` in the key set. Refusing the old key before
    the issuer has switched makes clients fetch another token under the old
    key and fail. Marking it `revoked` before the epoch closes would let the
    pushed key set, which is not signed, act ahead of the epoch.
14. **Clients do not check server credentials against the revocation set.**
    Section 6 covers incoming RPCs only. A QSAM client still accepts a
    server whose credential was revoked. The spec should say whether clients run
    QSRM too.

15. *In v0.2 and v0.3.* **A slow service clock broke the bound silently
    (6.5).** `S + skew` holds only while a service's clock is at most `skew`
    behind. Under v0.2 a clock 10 s behind rejected nothing in normal
    operation, applied every epoch about 8 s late, and accepted a revoked
    token for up to `S + 10 s` in a partition (QSRM7). v0.2 states the
    assumption (`TestSlowClock`); v0.3 adds the clock fault, 6.6
    (`TestClockFault*`, `TestNoFalseClockAlarm`). The v0.2 behaviour is
    `Config.ClockFailOpen`. The fault ends on evidence from the monotonic
    clock and not when the waiting epoch becomes acceptable, which would
    reopen the gap in a partition.
16. **All load comes from the Go driver (11).** ghz cannot compute QSAM's
    per-RPC tags, and one generator keeps tokens and sessions comparable.
17. *In v0.4.* **An epoch could claim to be complete when it was not (4.3,
    6.5).** When one request carried more than `B_max` entries, every full
    epoch was stamped with the time it was closed, although accepted entries
    were still waiting for the next one. A service cut off between the two
    epochs then counted its staleness from a time after the acceptance of a
    revocation it did not have, so `Δ ≤ S + skew` could be exceeded by the
    time between acceptance and closing. `issued_at` is now at most the
    acceptance time of the oldest entry left pending (`TestCompleteness`).
    The store keeps no acceptance times; after a restart the `issued_at` of
    the last epoch stored before the entry stands in, which is never later
    (`TestCompletenessAfterRestart`).
18. **Pre-issued tokens (QSRM2b) need an issuer that signs with a published
    key.** QTIM's issuer signs with the active key only. The experiment uses
    it unmodified and activates the next key for the duration of the
    pre-issuance, before any load. A deployment needs a way to request a
    token under a given key. Held tokens help only if the compromise did not
    reach the next key, and they must be renewed before they expire.

## Open questions (Section 14)

1. **Rekey with another credential on the same TLS connection: works, no
   QSAM change.** The server never ties a connection to one credential
   (`TestInBandRotation`). The client part is in `adapters/qsam`. No
   eviction hook was needed in QSAM either: QSRM sees the credential and the
   sid in the `Establish` RPC and rejects evicted sids after QSAM's check.

Also found: a QSAM server does not enforce `T_max` or the credential's
`not_after` on an existing session; only the client rekeys. For V1, a
compromised client that does not rekey keeps its session as long as the TLS
connection, so V1 has no bound for QSAM sessions.

A second QSAM limit: its replay window holds 1,024 sequence numbers, so a
session with more than about 1,000 RPCs in flight sees honest RPCs rejected
as replays (plain QSAM without QSRM: 81 of 2,000 and 12,104 of 20,000
concurrent RPCs). A revocation storm makes such backlogs more likely. The
experiments cap a session at 512 RPCs in flight.

V1 and V4 only decide when an RPC starts. Without the interceptor's stream
cancellation (6.3) a stream opened before the revocation, or before the token
expired, stays open under both; QSRM4 reports these as unbounded (+Inf).
