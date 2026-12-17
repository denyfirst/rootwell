# ADR 0103: What is removed leaves the vault file at once

## Status

Accepted on 17 December 2026, for findings A-F1 and A-F2 of the independent
review of 16 December. It amends the vault of
[ADR 0088](0088-keybash-foundation.md): how records are kept is
unchanged; what the file keeps after a write is new.

## Context

- bbolt never overwrites a page in place. A write puts the records it
  changes on new pages and frees the old ones, which keep their bytes until
  bbolt reuses them, often much later.
- So a deleted certificate key, a replaced mail password or bot token, an
  old password hash or phone seed, and a removed passkey stayed in
  `rootwell.db`, still sealed under the instance key. Anyone holding the key
  and a copy of the file, such as a host backup, a snapshot, `cp -a` of the
  file as the recovery documents show, or the upgrade copy `install.sh`
  makes, could open them again. The page said the key "leaves Rootwell".
- Backups from the Installation page and key rotation already compacted the
  file, so they were not affected; the live file was.
- A backup and a compaction write a whole copy of the vault beside it. One
  whose process was killed, such as by a stop during a backup, stayed in
  the data directory for good. rootwelld did not catch SIGTERM, so
  `docker stop` never closed the vault.

## Decision

- After a write that deletes a record or replaces one, the vault rewrites
  its file with its live records only before `Update` returns: bbolt's
  compaction into `rootwell.db.compact`, then a rename over `rootwell.db`.
  What was removed is gone from the file when the page hears it is done.
- On Linux the compacted copy is opened, and so locked by bbolt, before it
  is renamed over the vault, so no other process can open the vault in
  between; the old file goes when its last handle closes. Elsewhere, where
  a file in use cannot be renamed over, the vault is closed and opened
  again. Production runs on Linux only.
- A write may say it is routine: what it replaces holds nothing that must
  leave at once. Only the scheduled ones do: a watched site's check and its
  "told" mark, and the alerts' record of what was sent. They run every hour
  and would otherwise rewrite the file each time. What they leave is taken
  out by the next rewrite, at the latest when the vault closes.
- Every open rewrites the file, so what a killed process left is taken out
  at the next start, and removes what a killed rewrite or backup left beside
  the vault: `rootwell.db.compact` and `rootwell.db.backup-<16 hex>`, and
  nothing else. It does so only after bbolt holds the file's lock.
- Close rewrites the file when a routine write left pages since the last
  rewrite. `rootwelld serve` now ends normally on SIGTERM and on an
  interrupt: it takes no new connection, lets requests under way finish for
  up to five seconds, and closes the vault. Both compose files give a stop
  30 seconds before Docker kills.
- Key rotation rewrites right after its transaction, so the old key opens
  nothing in the file from that moment; the command still compacts once
  more and says whether it could.
- A rewrite that cannot be made, such as on a full disk, leaves the change
  made, and the vault stays as it was. The next write, Close or open tries
  again.
- The certificate delete and request cancel dialogs add that backups made
  before still hold the key.

## Consequences

- A copy of `rootwell.db` taken while Rootwell runs holds no record removed
  or replaced by the owner, and at most the scheduled checks' earlier
  results. A copy taken with the service stopped holds the live records only.
- A copy, backup or snapshot made before a removal still holds what it held;
  Rootwell cannot reach it. Blocks the file system freed may still hold the
  old file until reused: this is about copies of the file, not of the disk.
- Each such write costs one compaction of the whole vault, during which
  reads and writes wait. Measured on the lab VM on 17 December 2026, a
  delete took about 4 milliseconds with a handful of records, 45 with 200
  certificates and 130 with 2,000 (a 16 MiB file). It needs free space for
  one more copy; without it, the rewrite waits for the next try.
- A start rewrites the file once more, so it takes a little longer.

## Rejected alternatives

- Rewriting only at stop and start: a host backup or snapshot taken while
  Rootwell runs would still hold a key the owner had just deleted.
- Rewriting after every write: the hourly checks would rewrite the whole
  file every hour for results that are not secret.
- Overwriting freed pages in place: bbolt offers no way to, and a page also
  holds other records.
- Telling callers whose rewrite failed that their change failed: it was
  made, and the page would say otherwise; the next write tries again.

## Verified by

`TestWhatAWriteRemovesLeavesTheVaultFileAtOnce`,
`TestARoutineWriteWaitsForCloseOrTheNextOpen`,
`TestARewriteThatCouldNotBeMadeIsTriedAgain`,
`TestWhatAKilledRewriteOrBackupLeftGoesAtTheNextOpen`,
`TestReadersAndWritersGoOnWhileTheFileIsRewritten`,
`TestLinuxARewriteKeepsTheVaultLockedAndPrivate`,
`TestNothingSealedBeforeARotationStaysInTheFileOrItsBackups`,
`TestLinuxWhatTheOwnerRemovesIsRewrittenAtOnceAndChecksWait`,
`TestAStopSignalLetsRequestsFinishAndEndsServe`,
`scripts/test-container-config.mjs` and `scripts/test-certificates.mjs`.
