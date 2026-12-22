# ADR 0111: A vault file is locked, then checked, then opened

## Status

Accepted on 20 December 2026, for findings RA-B1 to RA-B6 of the re-review of
18 December. It amends [ADR 0103](0103-what-is-removed-leaves-the-vault-file.md),
which made the vault rewrite its file, and the restore of
[ADR 0105](0105-forwarding-for-one-account-and-a-restore-that-opens-every-record.md).
[ADR 0115](0115-what-the-second-re-review-changed.md) amends it: the check also
says whether bbolt may write into the file, records may not share bytes, and a
full disk no longer fails a command that did its work.

## Context

- **The lock went with the old file.** Since ADR 0103 a write that removes a
  record puts a new file in the place of `rootwell.db`. The lock that keeps a
  second process out belongs to a file, not to its name. A process that
  opened the old file and waited for its lock got it when the vault let the
  old file go. It had checked that its file was the vault before it waited,
  not after. So `key-export`, `key-rotate` or a second `rootwelld` could open
  the old file while the service ran, and put its copy back over the vault.
  What the service wrote then was lost. After a `key-rotate` the vault could
  end under the old key while the key file held the new one. With the real
  commands, `key-export` got in about 290 of 340 times beside a process that
  held the vault and kept deleting records.
- **A stop could miss a delete.** A write said that a rewrite was due only
  after it let go of the vault. A stop in between closed the file with the
  deleted record in it.
- **A damaged file ended in a crash.** bbolt trusts its file. A damaged page
  makes it panic, read outside the file, which ends the process, or go round
  in a circle, and since ADR 0103 every open reads every page.
  `rootwelld serve` ended in a stack trace, and `restore` left the damaged
  copy in a directory it says it leaves empty.
- **The paths judged were not always the paths opened.** The check that the
  key file lies outside the data directory cleans both paths first. A `..`
  after a link then names another file than the one the system opens, so a
  key inside the data directory could pass.
- A rewrite whose directory could not be synced counted as done, though a
  power cut could bring the old file back.
- A rotation that failed removed the new key when that key did not open the
  vault. But the vault may also not open because something else holds it.
- `Check` passed over whatever lay beside the meta record, and ADR 0105 said
  that it refuses a kind Rootwell does not name, which it never did.

## Decision

- **Lock, then look, then open.** An open takes the file's lock itself, the
  same one bbolt takes. Only with the lock held does it check that
  `rootwell.db` still names that file, and that the file is whole. Only then
  does bbolt get it. Otherwise it lets the file go, having changed nothing.
- **The file's structure is checked first.** `checkStructure` reads every page
  in use: each must say it is the page asked for, be of the type its place
  needs, keep its records inside itself and its keys in order, and belong to
  one thing only; the list of free pages may name no page in use. bbolt keeps
  these rules in every file it writes, so a whole vault passes. A file that
  fails is refused as damaged, `ErrDamaged`.
- **Damage is named.** Every command says that `rootwell.db` is damaged and
  that a backup is the way back, and does not blame the key. `restore` says
  that the backup is damaged. Whatever goes wrong before every record has
  opened, `restore` leaves the directory empty.
- A write marks the rewrite it needs before it lets go of the vault, so a
  Close that waits for it sees the mark.
- A rewrite whose directory could not be synced stays due, and the next
  write, Close or open makes it again. A file system that cannot sync a
  directory at all is taken as it is.
- A path with `..` in it is refused for the data directory and the key file.
- A rotation that reports an error removes the new key only when the old key
  opens the vault. When neither does, both stay and the command says what to
  try.
- `Check` refuses anything beside the one meta record. A bucket with the name
  of a kind Rootwell does not know still passes when it is empty: it holds
  nothing, and no record can be put in it without the instance key. C114 now
  says so.

## Consequences

- An open that waited through a rewrite is refused, also when the vault
  closes right after. Run the command again.
- Each open and each rewrite reads the file once more: 27 milliseconds for a
  16 MiB file with 2,000 certificates on the lab VM, where the rewrite itself
  took about 230.
- Rootwell now knows bbolt's file format, version 2, for this check. bbolt
  writes no other and refuses any other. A bbolt with a new version needs the
  check changed with it; the tests that let bbolt write files fail until then,
  so such an update cannot land unseen.
- The check finds damage that would stop bbolt. A changed record still shows
  when it is opened, as before.
- A path written with `..` must be written out.

## Rejected alternatives

- Checking the file's name again after bbolt opened it: bbolt may write to a
  file as it opens it, and would already have read a damaged one.
- A separate lock file that stays in place: a data directory copied or
  restored without it, or an older release beside this one, would not be kept
  out. The vault's own lock still keeps them out.
- Catching bbolt's panic: reading outside the file is a fault, not a panic,
  unless the runtime is told otherwise, and a page that points back at itself
  ends in neither.
- bbolt's own check, `Tx.Check`: it needs the file open first, and runs where
  its faults cannot be caught.
- A list of the kinds Rootwell knows: a backup from a newer Rootwell would be
  called damaged, for a bucket that holds nothing.

## Verified by

`TestLinuxAnOpenWaitingThroughARewriteIsRefused`,
`TestLinuxAnOpenWaitingForAClosingVaultGoesOn`,
`TestLinuxTheVaultAndBboltHoldOneLock`,
`TestLinuxARewriteTheDirectoryDidNotKeepIsMadeAgain`,
`TestADeleteUnderWayWhenTheVaultClosesLeavesNoRecordBehind`,
`TestWhatBboltWritesPassesTheStructureCheck`,
`TestAVeryLongFreelistPassesTheStructureCheck`,
`TestTheNewestWholeMetaCounts`,
`TestADamagedVaultFileIsRefusedAndLeftAlone`,
`TestWhatPassesTheStructureCheckBboltReads`, `FuzzCheckStructure`,
`TestCheckOpensEveryRecordAndRefusesWhatRootwellNeverWrites`,
`TestLinuxADamagedVaultIsNamedAndABackupOfItIsNotKept`,
`TestLinuxARotationThatFailedNeverLosesTheKeyInUse` and
`TestAPathThatGoesUpIsRefused`.

On the lab VM, with the real commands: while one process held the vault and
made and deleted records for 40 seconds, `key-export` was refused 1,611 times
out of 1,611, and every record written was there afterwards.
