# Next experiments (review round)

Run these only after the QSAM experiments on this machine have finished.
Do one task at a time, in the order given unless told otherwise.
Only tasks 1 and 2 are planned; task 3 is skipped for now.

Keep the usual rules: clean tree, CPU at
2.0 GHz, 30 repetitions, no other containers, results under results/,
commit and push after each task.

1. Completeness fix in the control plane (protocol v0.4).
   Invariant: every entry accepted before an epoch's issued_at is in that
   epoch or an earlier one. Today, when one request carries more than
   B_max entries, closeEpoch(B_max) closes a full epoch stamped "now" while
   older accepted entries stay pending for the next epoch, so that epoch is
   issued after their acceptance without containing them. Fix: when an
   epoch leaves accepted entries pending, set its issued_at to the
   acceptance time of the oldest entry left pending (rounded down to the
   second), never later than now. Keep acceptance times per pending entry.
   Add a unit test (request of 2*B_max+5 entries; check the invariant for
   every epoch) and update protocol.md (Section 4.3, completeness) as v0.4.
   No rerun of earlier experiments is needed: none of them depends on this
   case, but say so in the commit message.

2. QSRM2b: emergency rotation with pre-issued tokens.
   Same mesh, loads and issuers as QSRM2. Before the rotation, the issuer
   pre-issues one token per caller-callee pair under the next (published,
   not yet active) key, and clients hold it. At R2, clients switch to the
   held token instead of requesting a new one. Measure recover_first,
   recover_all, rejected_revoked, failed, p99_after for QTIM 3-of-5 and
   single-key. Expected: QTIM recovery close to the single-key ~0.1 s.

3. QSRM8: control-plane fan-out at larger fleets.
   SKIPPED for this submission; do not run. Kept here for a later revision.
   Push subscribers M = 50, 100, 200, 500 (lightweight subscribers that
   verify and apply epochs, not full services), idle and at 10 and 100
   revocations/s, ML-DSA-65. Measure: time until all M hold a revocation
   (median, p99, max), control-plane CPU and memory, bytes per second, and
   the time until all M have resubscribed and caught up after a control
   plane restart (SIGKILL, 2 s down). Report where the single machine
   becomes the bottleneck.
