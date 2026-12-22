# Contributing to Rootwell

These are the rules for everybody who changes this repository. Read
[`docs/ENGINEERING.md`](docs/ENGINEERING.md),
[`docs/PRODUCT-PLAN.md`](docs/PRODUCT-PLAN.md),
[`docs/STATUS.md`](docs/STATUS.md) and
[`docs/SECURITY-INVARIANTS.md`](docs/SECURITY-INVARIANTS.md) before you change
code. Report a security problem as [`SECURITY.md`](SECURITY.md) says, never in
a public issue or pull request.

Rootwell is exclusively self-hosted, and licensed under
[AGPL-3.0](LICENSE).

## What every change keeps

- **Security comes before convenience,** and a person who knows little about
  certificates must still understand every page.
- **Everything is in English:** code, pages, documents, commit messages and
  pull requests. Use plain words on pages. State a limit once, where it
  matters.
- **Private signing keys and production credentials never enter this
  repository,** its logs, its tests or CI. The same goes for facts about real
  servers: addresses, accounts, paths.
- **No third-party action in a workflow.** Every step is a shell command.
  Runners and tools are named by version.

## Prove it

- A security change has tests of what succeeds, what is refused, what is
  malformed and how it could be abused, each by what can be seen from outside.
- Sabotage it in both directions and show that the intended tests fail. Then
  restore it and run the gates again. A break that nothing catches gets a
  test, or a comment that says why the code is right.
- Test pages against the real daemon, not only stand-ins:
  [`docs/CONTAINER-RECOVERY.md`](docs/CONTAINER-RECOVERY.md) installs it.
- A sentence that promises something in a document has a test behind it.

## Branches, commits and pull requests

- Use a branch for one purpose, from an up-to-date `main`:
  `topic/rootwell-<purpose>-<YYYY-MM-DD>`. Check that you are on it before you
  commit.
- Inspect the index, and stage explicit paths. Never use `git add -A`.
- Sign every commit. The maintainer's are signed with the configured Denyfirst
  commit identity, and the maintainer signs what comes from anywhere else. CI
  checks each against the signers `main` already trusts.
- A commit message holds the reason for the change and nothing else: no
  attribution trailer, no session or account identifier, no link a reader
  cannot follow. No branch, commit, pull request, comment, file or document
  names a tool that helped to write it.
- A pull request says what was wrong, what changes, how it was tested and what
  risk is left.
- Follow the pull request, self-review and release gates of
  [`docs/ENGINEERING.md`](docs/ENGINEERING.md). Merge with a merge commit, once
  every check on the head is there and green: one that never started shows no
  red, and CodeQL sometimes does not start. An empty signed commit starts it.
  Merge the commit whose checks you read, by its full hash
  (`--match-head-commit`). Never squash, rebase, auto-merge, force-push, or
  bypass a rule as an administrator.
- Releases follow [`docs/releasing.md`](docs/releasing.md). Only the maintainer
  creates a release tag, runs `release.ps1` or uses the release key.

## Other repositories

Porch, Keybash and the other Denyfirst repositories are read-only references
from here. Do not edit their files, worktrees, Git configuration, index,
branches, tags, remotes or releases. Make Rootwell changes only within this
repository.
