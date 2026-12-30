# ACME staged implementation boundary

> **Partly superseded on 23 November 2026 (ADR 0088, Phase 3a part 2).** The
> session-bound automation described below (the Renewals page, timing watch,
> session renewal, DNS operations, account and token custody) is removed.
> Renewal returns in Phase 3c, built on the protocol packages that stay
> (`acmestaging`, `acmeorder`, `acmeplan` and their neighbours); their
> network limits below still hold. This file is kept as history.
>
> **Superseded on 30 December 2026 (ADR 0135).** Those packages are gone too. What took
> their place is held by C129 and C130 in [`SECURITY-INVARIANTS.md`](SECURITY-INVARIANTS.md).

Date: 2026-10-11. Single operator, existing loopback access gate. Porch is
excluded. Offline Workbench acquires no CA network capability.

## Fixed production foundations — ADR 0081

ADR0083 now permits only a separately encrypted local production account key,
with fixed local routes and an optional collapsed UI. It does not reach CA
registration/terms/issuance, the offline production receipt checker or existing
staging signer/requests. All image readers authenticate both key scopes; shared
capacity/reserves, Linux writer/revision/generation, fresh password and separate
consent apply. Full backups carry both identities. Production runtime protocol
and authenticated order/DNS/wait/receipt scopes remain closed.

The immutable environment catalog has no network/custody authority. Existing
runtime validators explicitly select staging; production account/order/resource
URLs cannot enter them. A new offline production receipt checker uses a separate
two-root pinned pool and every existing bounded key/CSR/name/usage/expiry/path
constraint. It never joins staging/system trust or accepts caller roots. Only
the fixed checker may produce a non-test result. Both public checker entries
refuse private synthetic test roots; positive synthetic proofs remain behind
the existing unexported checking boundary. Architecture fences keep production
trust without a runtime consumer until authenticated per-environment custody,
grant, backup/restore, connector and UI review. No account/key/test completion
is migrated/promoted by this increment. Live provider tests and independent
release audit remain separate; public root retrieval is not live issuance.

## Original-session complete test renewal — ADR 0080

An explicit password/exact-source/full-renewal/exclusive-DNS grant composes the
existing fixed staging and Cloudflare transactions. It does not accept account
terms, arbitrary URLs, roots, uploaded CA verdicts or client-supplied DNS scope.
An in-memory job keeps only original owner/revision/expiry and public scope/
counters. It borrows live session key bytes for one bounded step and clears
them. Restart/backup has no job authority. Unrelated saved edits or logout/lock/
expiry/revision stop it; browser closure after the grant alone does not revoke
the original session. A timing watch cannot run concurrently.

Abuse cases include a lost Location being replaced, uncertain challenge Accept
or finalization being repeated, a DNS read becoming another POST/DELETE, retry
exhaustion being reset, a shorter/error wait clearing a longer block, capacity
being consumed from another pending outcome, old keys being reused, and a saved
pair being called complete before DNS cleanup. Exact image generations, normal
one-use intent/leases, 320-transition/4-MiB headroom, runtime counters/spacing,
bounded sticky CA/DNS waits, fixed pinned completion and separately visible
cleanup state constrain these paths. Only ordinary DNS reads are included;
operator recovery/maintenance remains separate. No silent archive, pruning,
deployment, source overwrite, continuous loop or unattended server unlock.

Layered tests execute real Linux custody against synthetic callbacks and refuse
an unpinned receipt through the fixed production checker. Policy tests cover
confirmed save/owned cleanup and untouched borrowed records; existing private
receipt/writer tests cover the positive acceptance layer. This is not a real
end-to-end provider/CA success claim. A dedicated domain, restricted token and
operator terms decision are required for that separate test. Host clock,
same-user compromise, process-memory copies, sent requests after cancellation,
complete-image rollback and independent production audit remain limitations.

## First increment: setup check, not issuance

Automation accepts 1–32 unique ASCII DNS identifiers and a manual DNS-01 or
HTTP-01 choice for one fixed Let's Encrypt staging provider. It performs only
bounded syntactic checks on the operator's own daemon. No DNS lookup, HTTP
request, account/key creation, terms acceptance, secret input, persistence,
challenge provisioning, renewal or deployment. Ready login, exact host/origin,
custom request header, POST-only strict JSON and no-store apply. Preview grants
no authority; a valid-looking name does not prove ownership, eligibility,
reachability, CAA permission or CA acceptance. Unicode and IP identifiers are
outside this initial policy. Wildcards require DNS-01.

Assets: private service names, future account key and account URL, certificate
keys/CSRs, DNS credentials, authorizations, orders, challenge values, instance
identity, backups and future explicit authority. Trust browser/daemon/host;
untrusted inputs include names, JSON, responses, CA-provided URLs, clocks,
storage images and stale sessions. Runtime strings/host compromise remain.

## Second increment: optional staging directory connection

ADR 0050 adds a separate explicit-consent, ready-session connection check.
Only one GET to the fixed staging directory; no names, keys, account or terms
decision. IP/DNS visibility is disclosed. System TLS trust, original SNI,
public-only bounded DNS with numeric dial pinning, no proxies/redirect/retry,
8-second deadline, 8 KiB headers, 32 KiB strict JSON, validated known endpoint
URLs, one in-flight operation and 30-second RAM cooldown. Cancellation and live
session checks surround network boundaries and result publication; already-sent
bytes cannot be recalled. Only a fixed reachability summary is returned; no
CA error/metadata reflection, filesystem write or issuance authority. Unknown
bounded extension metadata is ignored and never followed. Setup remains offline.
Tests use an isolated synthetic TLS CA, not the public staging service.
Live provider access is Linux/Docker-only; native platform verification may
perform additional OS-managed certificate retrievals, so Windows/macOS refuses
this capability before DNS. Local syntax/Workbench functionality is unchanged.

## Third increment: local account-key preparation, not registration

ADR 0051 saves one newly generated P-256 staging account key in a distinct
purpose-separated encrypted field of the complete image. Explicit local status
and preparation, fresh password, shared attempt/crypto budgets, displayed
generation, exact access revision and live permission under the writer lock.
Atomic history, certificate mutation preservation, full backup/restore and
offline password recovery apply. No key in browser/history/logs; only public
identity and prepared time. Native Windows/macOS refuses this custody.
No new outbound capability, CA registration, terms decision, email/domain,
key import/export/replacement or issuance. An uncertain save is reconciled by
refreshing the existing key's status, not generating/replacing it. Old binaries
refuse the new manifest field. Manual backups and complete-image rollback risks
remain. Preparation grants no authority to the directory-only connector.

## Fourth increment: explicit registration, not issuance

ADR 0053 adds a separate five-minute, single-use current-terms preview bound
to the ready session, revision, image generation and account fingerprint.
No automatic connection/terms agreement. Registration needs fresh Rootwell
authentication and explicit agreement; a fresh directory read must match the
displayed terms URL before nonce/POST. Only the account public JWK and signed
terms-agreement request leave the daemon; no domain/email/password/private key.
The maintained pinned ACME client supplies JWS, never custom signing code.

Encrypted pending intent commits before network authority. The private writer
lock spans the bounded operation; reserve a history/generation completion slot.
Failures retain the same key/pending state. Separate fresh-password confirmed
reconciliation uses onlyReturnExisting with no creation/terms fallback. A
strictly validated absence permits a new explicit preview/registration later;
a validated existing account is saved without exposing its account URL.
Whole-image validation, history, complete backup/restore and offline password
recovery retain key and registration identity. No account replacement/export.

At most directory GET, nonce HEAD and newAccount POST, to fixed staging paths,
ten-second total deadline and inherited pinned DNS/TLS/header/body/no-proxy/
no-redirect/no-retry policy. Strict request JWS and CA JSON preflight strips
extension/error/Link metadata before the upstream parser. Account/orders URLs
are validated, never fetched. Terms links are constrained to canonical Let's
Encrypt document URLs; the operator reads the external document, not Rootwell.
URL equality is not document-content verification or a legal interpretation.
One global provider operation, shared fresh-auth budgets and RAM cooldown; an
approved registration may immediately follow its own preview, not another read.

Tests use only a synthetic isolated TLS CA and verify real JWS. CI also restores
synthetic registered account metadata across actual container processes; it
does not register with the public CA. Browser VM tests are not visual QA.
Native preview remains offline. No order/challenge/issuance/renewal/deployment,
production enrollment, EAB, custom CA or anti-rollback claim. A lost response,
post-rename error, old complete backup or already-sent request can still require
manual same-key reconciliation. Repeat manual full backup after transitions.

## Subsequent capability gates

ADR 0062 connects fixed staging Certificate to durable exact-key/CSR lease and
atomic pinned completion through explicit Linux UI issue/read-only refresh.
Intent commits before I/O under one lock. Fresh password/consent/generation,
session/origin/provider/time budgets repeat; no receipt/key/root upload. Only
same-order reads after uncertainty, no finalize replay/new key/order. Earliest
CA expiry also bounds crypto/publication and persists without later extension.
V5 includes that deadline and scoped can_issue. Hidden/late/strict UI refuses;
saved/deleted requests close. Runtime trust overrides are architecture-blocked.
Fake TLS/VM/synthetic transaction and read-only browser evidence is not positive
live pinned-CA interop. Native refuses. Old complete rollback, host/runtime,
clock/material/history limits, new/expired order policy, renewal/DNS and audit
remain. See ADR 0062; earlier increment boundaries below are historical.

ADR 0061 adds internal atomic completion and historical saved-state UI, NOT live
connector wiring or can_issue. Repeat fixed independent staging Check under the
writer boundary; exact saved key/CSR/names/order/account/expiry/generation.
Move the same private bytes into matched material; keep only public CSR/scope
in the prepared request. One leaf/material/provenance/history image, no overwrite
or duplicate. Use the reserved final slots and release reservations on completion.
Full decode revalidates all links before public output. Historical authenticated
origin is NOT current issuer trust; list/restore must remain usable after expiry
or trust changes. Delete current pair/CSR but retain a no-replay public tombstone.
V4 order/key/issuance status is one snapshot; old DNS/key actions stop before
provider work once issuance started. Test-only UI does not establish
live CA interoperability. Production entry rejects the synthetic
custody fixture. Live fetch/lease/receipt/commit/fresh-auth/consent/budgets and
interactive issuance, oversized/duplicate/expired receipt policy, retention,
renewal/DNS and independent audit remain. Existing material-size limit may refuse
otherwise accepted protocol chains. No heap erasure or anti-rollback guarantee.

ADR 0060 implements only durable issuance intent/lease and the Linux custody
writer seam, not a network entry. Exact account/order/prepared key/CSR/names,
installation/purpose/generation/time authenticate before any public result.
Commit intent under the private lock before borrowing secrets; consume the
opaque image-bound lease once, even across copied handles. Lost/uncertain
results, reopen and full recovery permit only same-order reads. No first-attempt
replay, key regeneration or fabricated issued/valid observation. Historical
non-issued observations grant no authority; read-only refresh does not consume
another intent slot. Keep a final generation/history/record and 1 MiB headroom
reserved for future pair completion. Domain-validation mutation is blocked.
Full backup/password recovery preserves the exact keys/CSR and intent. Native
platforms refuse this custody. Trusted callbacks/host compromise, complete old
pre-intent rollback and reliable heap/scalar erasure are outside the guarantee.
Receipt/pair transfer/provenance, reservation release, fresh-auth/consent/budgets
and live/UI integration remain separate required work. No can_issue increase.

ADR 0059 adds a separately constrained internal certificate protocol component,
not a live export/route. Exact prepared key/signed CSR policy before I/O; ready
same-account order and complete all-valid exact-name authorization mapping
before one finalize. Read-only same-order reconciliation cannot finalize.
Processing stops even the library's automatic nonce/poll before outbound I/O;
lost/error responses give fixed refusal and no replay/partial receipt. Existing
pinned transport, 20-second/23-request maximum, expiry/permission checks,
strict JWS/JSON/PEM and stripped metadata apply. Five public certificates max
(upstream ceiling), 48 KiB each/256 KiB DER/352 KiB wire. DER remains untrusted;
ADR 0058 acceptance still required before any future atomic custody write.
This protocol component alone has no durable intent, pair or API/UI authority;
ADR 0060/0061 add those internal custody/status boundaries separately. No live
certificate CA contact yet; architecture still blocks connector wiring/export.
Full issuance/recovery/UI integration, renewal/DNS and production audit remain.

ADR 0058 supplies only the offline staging receipt-acceptance component of
gate 4. Exact prepared key/signed CSR, strict DNS-only SAN set (wildcards
included), explicit digital-signature/server usage, supported policy/current
time/critical extensions and complete ordered-path constraints are checked.
Bounded DER response: 8 certificates, 48 KiB each, 256 KiB total.
RSA response keys are additionally capped at 8192 bits before signature/path
arithmetic; small DER can still contain a huge modulus. Existing floors remain.
Four reviewed embedded self-signed staging root DER hashes supply independent
test-only trust;
no response/system root fallback or dynamic update. Supplied roots can appear
only as the exact independently trusted terminal member; every response member
must be used. No I/O, signer generation, route, write or new UI authority. Fixed
errors/no partial evidence, unchanged caller buffers. Standard parsers inspect
even otherwise ignored SAN types/key-usage bits; no custom crypto/ASN.1 encoder.
Synthetic acceptance tests do not prove live CA interoperability. Public source
HTTPS/root-hash review is not an independent out-of-band trust ceremony. CA
intent/finalize/reconciliation, atomic pair transfer/staging provenance and
full recovery/UI integration still need the next reviewed increment. Staging
roots never enter system/browser trust; no revocation/CT/deployment/audit claim.

ADR 0057 implements only the local signer/CSR custody part of issuance gate 4.
Unexpired ready/all-valid saved observation, explicit consent, fresh password,
exact generation/revision and live permission under the private writer lock.
One new P-256 signer, canonical PKCS#8 and signed exact-SAN/empty-subject DER
CSR; never reuse the account signer. New HKDF-purpose-separated AES-GCM field
binds installation, generation, account fingerprint, saved order and names.
Complete-image validation rechecks key/CSR/signature/policy/binding before any
output. Atomic public history, one remaining slot and nonce-budget checks;
full password/recovery backup and password recovery preserve identical material.
Only public prepared time/fingerprint reaches the v3 same-card UI. No CA I/O,
automatic generation, reset/delete/export/replacement, certificate record or
issuance authority. Shared auth/crypto budgets and hidden/late/strict-response
refusal apply. Existing account/order/certificate data is preserved. Native
platforms refuse before file/callback. No browser visual QA/live CA/audit claim.
Future finalize must use this exact CSR and reconcile the same order without
blind replay or client-managed polling; independently configured staging-only
trust is required before returned certificate/key pair storage. Unused-request
cleanup, expiry/new order policy, renewal and DNS adapters remain separate work.

ADR 0056 separately enables explicit staging DNS validation and read-only
same-order CA refresh. Before network, encrypt intent and invalidate the prior
verdict under the writer lock; reserve intent/result capacity. Complete exact
name/wildcard authorization mapping and recomputed acknowledged TXT/account
digests precede ANY Accept. Only registered KID, approved pending dns-01 URLs,
exact {} payload; no new order/finalize/certificate/DNS write. A later explicit
refresh never repeats Accept, even after partial or unknown completion. No
automatic polling. Same 20-second CA/25-second API/30-second scoped response/UI
limits; up to 35 requests, inherited pinned transport and strict JSON policies.
Ready order AND every valid authorization are required. Failed/pending/unknown
never become verified; expiry can shorten, not extend. Complete image, fixed
history and full restore preserve intent/result/account/certificates. v2 public
contract exposes no internal URI/signer/error. Partial unsent challenges,
expired/new orders, live staging interoperability, issuer trust for issuance,
renewal/DNS credentials and independent audit remain reviewed release work.
VM tests are not browser visual QA, no real CA/DNS testing in this increment.

ADR 0054 implements only manual DNS order/instructions/local acknowledgement
from gate 3, not domain validation or issuance. Exact registered KID/key and
up to eight names; encrypted intent before network and account-bound order URI
checkpoint before any body read. A failed creation without URI is blocked,
never reset or automatically recreated. Saved URI continuation is POST-as-GET,
not a new order. Private writer lock, exact revision/generation, fresh password,
explicit name disclosure and shared crypto/attempt/provider cooldown apply.
Fixed pinned staging transport, twenty-second CA budget/nineteen requests,
strict bounded UTF-8/unique JSON, empty read payloads, exact identifier set,
authorization/wildcard mapping and canonical DNS challenge digest. No broad
signer, Accept/finalize/certificate, retries, Link/error reflection, custom CA,
production or DNS credentials. The 25-second API context and scoped 30-second
write deadline do not relax the server's general timeouts. Unsupported response
writers refuse before any mutation. Returned instructions use the earliest
order/authorization expiry. Two values at one TXT name are never collapsed.

One typed HKDF-separated encrypted order field is part of complete-image
authentication, fixed history and full backup/recovery. Reserve intent/URI/
instruction slots before network. Certificate/account keys remain unchanged;
old binaries refuse the new field. Browser exposes only names/expiry/TXT/state,
never signer/account/order URLs or provider error data. Explicit local
acknowledgement is not DNS/CA verification. Hidden/late/source/timeout clears
authority and requires status refresh; cancellation is not rollback. Fake TLS
CA and VM tests do not establish live interoperability or visual browser QA.
No anti-rollback/heap-erasure claim; manual backups and uncertain post-rename
results remain. Missing-URI reconciliation, expired/new order policy and history
capacity must be solved in separate increments before production readiness.

1. Directory-only dependency/transport increment implemented in ADR 0050;
   broader ACME/Pebble protocol testing remains future work. Explicit ready-session opt-in
   must show destination and data sent. No production/custom URL fallback.
   Validate HTTPS URL/host/path/port, every directory/order/authorization/Link
   endpoint and redirect. Reject private/loopback/link-local/metadata addresses,
   DNS rebinding, env proxies and cross-origin redirects; enforce dial-time
   address checks, TLS verification, response/time/concurrency/retry limits.
   Test all redirects/SSRF/timeout/oversize cases; no real CA in default CI.
2. Account: separate staging/production identity; fresh instance authentication
   and explicit terms decision; purpose-separated encrypted signer, installation
   binding, exact generation and atomic account/history/full backup/restore.
   No account key/export/credential in logs, browser output, URLs or storage.
   Registration uncertainty must retain the same key and reconcile rather than
   blindly register again. Profile/account/domain authority is revalidated at
   each operation; no unlock lifetime extension. No EAB until separately reviewed.
3. Manual DNS-01 first: one bounded order, domain-bound challenge instruction,
   explicit user acknowledgement after provisioning; no fabricated TXT token
   during setup. Wildcard/apex can require separate values at one TXT name.
   Do not fetch arbitrary user endpoints or change DNS through full-account
   credentials. Provider tokens later need minimum zone/record scope and
   encrypted custody with explicit cleanup ownership and failure reporting.
   HTTP-01 later needs separately scoped webroot/listener permission, not a
   remote shell or the loopback access-gate listener made public.
4. Issue: new signer + signed exact-SAN CSR; reconcile returned non-CA
   certificate, exact public key/names, policy/time and issuer path using
   independently selected trust. Staging roots stay test-only, never system
   trusted. Save complete material atomically to Certificates; no overwrite,
   no duplicate new order on uncertain completion, no claimed deployment.
5. Manual renewal before scheduler: new issuance, preserved prior usable
   certificate until explicit replacement, bounded retries/backoff/jitter,
   Retry-After/CA rate limits, clock errors, pause/unlock and visible failures.
   Manual DNS is not unattended renewal. ARI/renewal rules need current review;
   do not hard-code assumed validity or renew every fixed number of days.
6. Deployment is separate: exact target/action authority, staging/validation,
   atomic replacement, reload, independent live verification and rollback.
   No Porch changes or shell/SSH capability in this increment. Production
   enrollment/release requires independent audit and explicit decisions.

## Closed request custody — ADR 0063

Explicit local closure requires fresh password/consent, exact generation and
writer revision/permission. Only completed or authenticated known-expired
scopes qualify; active or unknown creation refuses. Expiry/closure cannot prove
non-issuance, cancel/revoke at the CA or authorize old-order replay. A separately
sealed bounded archive retains exact nested ciphertext and validates all
bindings before output; no lease/network/reopen/export interface. New starts
are separate durable intents with fresh consent; archived URLs cannot be reused.
Saved material, notes, account and derived test-only origin remain. Deleting a
pair updates the historical deletion tombstone atomically. Full restore retains
archives; prior backups/host-clock rollback are not prevented. Maximum 32 scopes,
no silent pruning; pending prepared keys remain encrypted but have no historical
key-export UI. Manual renewal and retention/cleanup need separate decisions.

## Manual staging renewal — ADR 0064

Exact-generation public same-tab selection from Certificates is not authority:
only authenticated Rootwell staging completion supplies names/source. Imported
certificates cannot trigger this path. Separate explicit closure precedes fresh
password/consent new order; the bounded existing protocol is unchanged. An
optional sealed renewal_source links the new scope to a chronologically earlier
completion; whole-image validation checks exact names/account/new-key difference,
no self/forward/orphan/deleted active source. Active source deletion refuses
until local closure; later historical deletion is linked by time/generation.
Prior pair/notes and new pair remain separate; no automatic replacement or
deployment, revocation, key reuse or claimed validity extension. Complete backup
and recovery preserve linkage. V7 bounded public status/selection and UI clear
stale/hidden/late/error authority. No automatic network, retry, polling, ARI or
scheduler; no production renewal-rate exemption or live CA QA/audit claim.

## Evidence required

ADR0079 extends retained closed history with four bounded 16–32-record pages,
preserving encrypted records and all global lineage/URL/chronology checks. A
retained-count consistency field rejects dropped pages; old binaries reject the
new manifest. Active uncertainty/credentials/waits/reservations remain unchanged.
New order/renewal intent refuses a full active closure list before network work.
Renewal lookup and deletion tombstones include retained pages; raw historical
scopes remain in the existing validator, never exported to the new metadata core.
Fresh password/exact generation/separate scope/backup acknowledgement and private
Linux transaction enforce local repack only. Manual DNS v9 reports total retained
count; active capacity remains independently admitted. No prune, reset, disk-byte
reclamation, historical replay or worker authority. Actual Linux full recovery/
API, race/platform/UI/negative/sabotage evidence is required; real provider proof
and independent release audit remain separate. See ADR0079/C99.

ADR0078 introduces separately reviewed operator-only DNS observations after
terminal ordinary/recovery policy. Fresh password/exact record/generation plus
literal scope and review acknowledgement do not delegate that authority to a
worker. Ordinary storage entry rejects the mode, and AST caller checks guard
the separate entry point. No write checkpoint, supplied verdict or scope input;
the existing fixed connector alone proves owned creation or confirmed deletion.
Original counters/block flags/ownership/long waits remain sealed. One-day
observation floor, seven-day blocked-hint hold, bounded manual counter, exact
intent/lease/private writer and full backup preserve uncertainty across crashes.
Resolved receipts allow only the normal next phase; empty creation stays unknown.
Synthetic API/full-restore/fake provider tests do not prove real interoperability.
Indefinitely unknown creation, closed-request capacity, automatic full renewal,
isolated production profile and independent release audit remain open.

ADR0076 adds only explicit session-bound timing watch, not automatic mutation.
Same-image recovery preflight stops on pending timing, unsafe DNS/request/account
state or capacity. No reset/prune/replay/unknown abandonment. Terminal maintenance
remains open; timing-only scheduling cannot bypass the gate on future writes.
One exact-source job/original session hash/revision/expiry, separate fresh auth
and scope consent, no retained key/password/token, max twelve provider checks,
five elapsed minutes/longer waits, monotonic cap and cancellation on access end.
Confirmed/uncertain failure pauses; no auto retirement or error retry chain.
Status/Stop are local; Stop requires no crypto slot/password and preserves pending
intent. Restart/full restore cannot recreate memory authority. Same optional UI,
fixed recovery links and strict bounded/stale/hidden/late refusal; page hiding
does not revoke an explicitly granted browser-independent watch. Actual Linux cancellation/pending tests,
full race and all final-head checks are mandatory. No real CA/DNS, production or
independent audit claim. See ADR0076/C96; earlier no-worker boundaries are historical.

ADR0075 connects fixed source-bound staging timing through fresh password and
one-check disclosure consent. Every enrolled-store CA path now checks the
authenticated provider wait under the same writer lock, before intent or I/O.
No custom source/window/URL/signer, no raw error or new DNS authority. Status and
interrupted-read retirement are local; wait/count/selection survive retirement
and full restore. Bounded strict API/public UI, shared budgets and stale/hidden/
late refusal apply. Read-only visual fixture is fake and cannot accept secrets
or run a mutation. No scheduler, automatic issuance, extra unlock lifetime,
production or real CA/DNS test. Non-ARI legacy error hint persistence is not
expanded. See ADR0075/C95; historical unconnected boundaries below are superseded
only for this reviewed integration, not general production authority.

ADR0074 adds source-bound encrypted timing/one-time selection, persisted retry
and account-wide provider waits, exact-image one-use twenty-second read lease,
intent-before-callback Linux writer and full recovery. Imported/expired/replaced
sources cannot gain read authority; same windows never reroll, later windows
cannot postpone an existing ARI choice and stale data cannot hide earlier
fallback. Pending intent retirement preserves count/wait/selection. Source
deletion cannot erase the separate provider wait; blocked hints remain blocked.
Reservations add to DNS/issuance; no silent history pruning/reset. Activity only
recognizes fixed metadata events, not a new renewal operation. No live adapter/
route or worker is enabled. All CA operations MUST consult the global persisted
barrier before a future live route, together with fresh auth/consent/budgets and
ready-session/revision/expiry checks. Existing legacy paths cannot create this
state. Native custody refuses; Linux execution/race/full recovery is a CI gate.
Complete rollback, host/runtime compromise, reliable erasure and live interop
are not proven. See ADR0074; independent production audit remains separate.

ADR0073 adds only an unexported staging ARI protocol component: at most directory
and exact advertised fixed-resource GET, no signer/token/key, current non-replaced
bounded certificate before DNS, inherited pinned public DNS/TLS, no proxy/redirect/
retry and 8s/header/body/JSON budgets. Fixed errors with bounded provider waits,
repeated permit/expiry and no partial output. Production consumers/export remain
architecture-blocked before exact saved-source intent/wait/selection custody and
explicit UI. Fake TLS is not live CA interoperability. Existing overview labels
now bound unusual imported DNS hints without altering DER/manual status; client
counter consistency checks do not grant admission or renewal authority.

ADR 0072 supplies offline ARI policy only: bounded unique JSON/window/timestamps,
one special read-check Retry-After interval, fixed error delays, public certificate
ID through standard X.509/ASN.1 and cryptorandom time selection subordinate to
lifetime and existing backoff. Parsed windows are untrusted, not CA observations.
No runtime consumer, network, storage, signer, job, UI or unlock capability.
Future pinned source/custody must bind the exact certificate and persist one
selection before scheduling; no reroll on reads/restarts/restores. Architecture
tests keep that boundary closed. No arbitrary explanation URL is returned.

ADR 0071 adds a local read-only one-image renewal overview, not scheduler or
ARI authority. Whole authenticated image/access revision, shared crypto budget,
live ready session and bounded age precede output. Reservation headroom is
informational; exact writers still decide admission. Terminal DNS uncertainty
and maintenance remain saved, never reset/pruned/abandoned. Local lifetime
reminders distinguish manual imported certificates and retained superseded
staging originals. No secret, notes, TXT, provider IDs, key or internal URI in
output. Hidden/stale/late/source changes clear UI. The operator explicitly chose
the existing twelve-hour ready session, not independent 24/7 unlock. Full
automation and ARI remain further reviewed increments, not completed here.

ADR 0070 extends exhausted ordinary checks with a separately consented six-check
read-only policy per phase. Existing counters never reset. Intent/result and
provider waits persist through complete recovery; remaining slots/bytes are
reserved before I/O. Same fixed Cloudflare component, no new network destination
or create/delete authority. Blocked ordinary hints, blocked/exhausted recovery
and inadequate admission capacity still refuse. Unknown creation cannot be
declared absent or abandoned by the operator. History pruning/unbounded repair,
fully general operator recovery, scheduler and production remain separate.

ADR 0069 now connects the saved Cloudflare credential and exact CA-derived DNS
plan through a single Linux writer-lock transaction and explicit one-domain UI
add/read/cleanup. Fresh password/consent/exact generation plus shared provider/
KDF/auth budgets; cleanup additionally requires exclusive editing acknowledgement.
Attempts/intent commit before I/O, lease consumes once, permission/expiry repeat
at network/publication boundaries, result/wait commits atomically. Borrowed is
never deleted; saved owned ID/marker/value must match. Creating/deleting never
replay after uncertainty, recovery or CA expiry. Separate six-attempt cleanup
budget and full remaining transition/byte/issuance reserves; unresolved scope
blocks closure/configuration change. Blocked/exhausted work fails closed and can
require separately reviewed maintenance recovery, not an invented reset. This
does not prevent external GET-to-DELETE edits, complete rollback/host compromise,
late provider processing or guarantee automatic repair. Optional same-card UI,
strict bounded API/model tests and fake read-only browser preview are not live
Cloudflare or pinned staging-CA interoperability. No scheduler/unattended unlock,
production enrollment/deployment/release or Porch changes. Earlier no-network
DNS increment boundaries below describe their historical state.

ADR 0068 adds internal order/configuration-bound encrypted DNS planning and
persisted attempt/wait only. Genuine saved CA TXT source, random per-row owner,
complete-image validation and Linux exact revision/generation/writer/permit;
same-image one-use wait handle, read-only direction after uncertainty and full
restore preserve intent. No token borrower or network/UI provisioning entry.
Unknown ownership blocks expiry closure; harmless unattempted archive has no
active authority. Minimum cleanup and pending issuance reserves are additive,
not completed cleanup recovery. Full locked connector/verified result/cleanup
retry and explicit fresh-auth/consent UI must be reviewed before outbound DNS.

ADR 0067 adds local encrypted Cloudflare configuration only, with explicit user
approval for own-instance encrypted token storage. Ready/fresh-auth/generation/
writer/permission, purpose-separated full-image validation and full recovery
apply. Public status has no token/digest/zone ID and all network/verification/DNS
capabilities remain false. No secret borrower or protocol route; settings save
does not contact Cloudflare. Rotation/removal requires explicit request closure.
UI is optional in the existing request card, clears secrets/stale authority,
and keeps manual DNS. Provider token permission proof and job/lease/retry/cleanup
transactions remain separate required work. Old backup/host/runtime risks remain.

ADR 0066 adds only retry policy and unexported Cloudflare TXT protocol components.
Current CA API/cooldown/backup/UI are unchanged. Retry state is NOT yet persisted
or scheduled. The DNS core is architecture-blocked before credential/order-
ownership custody and explicit fresh-auth UI integration. Exact fixed provider
TLS/pinned public DNS, three requests/20 seconds, strict bounded responses and
checkpoint-before-single-write apply. Existing TXT is borrowed, never owned;
uncertain create is only read; delete rechecks exact owned ID/marker/value.
GET-to-DELETE is not atomic against external edits, and bare 404 is not success.
Zone tokens have broader DNS rights than the local TXT-only policy. No actual
token, live DNS, propagation/CA validation or automation completion claim.

ADR 0065 adds only a read-only result for a live completed active renewal.
Whole-image/revision/exact-generation checks precede public DER comparison;
the V8 status carries five bounded public identity/expiry fields, never private
material or new authority. Pending/ordinary/deleted/closed scopes return null.
Different names/same key/certificate or stale/tampered state refuse without
partial output. UI checks exact source/dates and expiry flag and clears old
results on reread/hidden/late/error. Equal/shorter lifetime is not extra time;
saved staging issuance is not current trust, revocation or server deployment.
No new network/mutation endpoint, backup format or scheduler. See ADR 0065.

Success, malformed/refusal, secret-free errors, no unapproved outbound/storage capability,
origin/setup/session/host, late/hidden/source-changed UI and two-way sabotage.
Every future increment must add its own protocol/crypto/permission/recovery
tests before enabling its capability. Green development CI is not audit.

Sources checked 2026-10-08: [RFC 8555](https://www.rfc-editor.org/rfc/rfc8555.html),
[Let's Encrypt staging](https://letsencrypt.org/docs/staging-environment/) and
[challenge types](https://letsencrypt.org/docs/challenge-types/).
