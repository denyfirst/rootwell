# Security invariants

An invariant is a behavior Rootwell must preserve, not an aspiration. Every
entry names tests that exist. A change that renames or removes a cited test must
update this file in the same commit, and CI verifies that the citations resolve.

This list guards the CLI, certificate-inspection, offline TLS verification,
and certificate/private-key match boundaries. File-writing invariants are
added with the code that first creates those risks.

## C135 — A key somebody else may have is replaced at once, and its certificate revoked on a person's word (ADR 0135)

**Everything such a person could have is replaced.** At a person's word, for one certificate or for all,
each one Rootwell renews comes anew with a new key, without waiting for a day or a pause. An order that ran
at that moment is not trusted either: what comes of it is replaced again. The certificates before are
on the list too, until they end. So are those that Rootwell got and nothing renews any more. Before a person
says so for all, they read the names of the certificates whose keys are here and that Rootwell does not replace.

**Nothing is revoked without a person's word.** A server that Rootwell does not know of may use the old one,
so what Rootwell sees is never enough. The word is one of two, each with a code of the last ten minutes: that
the new one is installed everywhere, or that the old one is to be revoked now, whatever uses it. Before
either, the page says what it does to a website. After the first, Rootwell still waits while a watched website
or its own pages show the old one, and while it lies at a place on this server. What cannot be read counts as in
use.

**It is done, and it is said.** What is to be revoked is in the vault before anything goes out, as a whole
certificate, so deleting it from the list takes back nothing. Stopped at any point, Rootwell goes on. What it
waits for is shown, and whether it waits for a person. What fails is shown and tried again, ever more seldom,
and holds up no renewal. Nothing is revoked after a restore until a person lets renewals go on.

**An account somebody else took** is followed by one with a key that was made for it, and never by one with the
old key.

**Only Rootwell's own.** It asks to revoke nothing but what it got itself and a person named, always for the reason
that the key is known, and only at Let's Encrypt's own address. Where a person brought the certificate, the page
says who has to revoke it.

Guarded by `TestAStolenKeyIsReplacedAndItsCertificateRevoked`, `TestWhatIsInUseIsNotRevoked`,
`TestNothingIsRevokedWithoutAPersonsWord`, `TestAPersonReadsWhyItIsNotRevokedYet`,
`TestAKnownKeyIsFollowedToItsCertificate`, `TestAnAccountThatWasTakenIsFollowedByOneWithAnotherKey`,
`TestAnAccountThatWasClosedBeforeItWasKnown`,
`TestAPersonHasItRevokedAtOnce`, `TestAKeyThatIsMadeAlreadyIsReplacedToo`, `TestEveryKeyIsReplaced`,
`TestAStolenKeyWaitsForNoPause`, `TestADeletedCertificateIsStillRevoked`,
`TestARevocationThatFailsIsTriedAgain`, `TestARevocationNeedsTheAccount`,
`TestNothingIsRevokedWhileItIsHeld`, `TestAStolenKeyIsReplacedWhateverHappens`,
`TestTheListOfStolenKeysIsReadStrictly`, `TestACertificateIsRevoked`,
`TestLinuxStolenKeysAreShownAndSaid`, `TestLinuxEveryChangeOfRenewalsNeedsAFreshCode` and
`scripts/test-renewals.mjs`; and against Let's Encrypt's own test authority by
`TestLabCertificateFromEndToEnd` and `TestLabRenewalFromEndToEnd`.

## C134 — What a person asks of renewals needs them, and what they are shown holds no key (ADR 0135, ADR 0136)

**Who may ask.** What changes anything needs a code of the last ten minutes: agreeing to the terms, a DNS
key given or removed, a renewal turned on, off or tried now, a certificate from names alone, "I have
installed it", a place on this server, and going on after a restore. So does what makes Rootwell silent.
Looking where the DNS of a name is, and reading the terms, needs somebody signed in, and changes nothing.
Every request comes from Rootwell's own pages, holds no field it does not know, and is bounded. Somebody who
signed out while an answer was on its way gets none, and a question that waited for its turn is not asked.

**What leaves Rootwell for it.** One question at a time, with an end, however many pages are open. The page
looks again by itself while something runs, and that keeps nobody signed in.

**What is shown.** No key and no secret, and no word of an authority's or a DNS service's answer: each
reason is one of Rootwell's own sentences. Where no message can go out, neither by e-mail nor by Telegram, the
page says that nobody hears of a renewal that needs a person. The agreement is a link only when it is at letsencrypt.org, over
HTTPS. A key a person types is out of the page once it is saved, or once they close the form.

**The lines a person pastes** at Amazon, Azure, BIND or Knot hold names and IDs that were checked letter by
letter, and nothing else of theirs. They make a key that writes `TXT` records at the names of the proofs and
nothing more, and take nothing from a user or a key that is there. Where something is not as they expect,
they stop and change nothing more. For a server that gives the key some names already, the lines are those that
are missing. Lines that Amazon would cut are not shown.

**A key made anew** has to be able to write all that the one before it was needed for, or the one before stays.

**On the server.** `install.sh` takes `rootwell-deliver` out of the image it checked, with no network and
no program of the image run, and puts it in place before Rootwell starts, in the same run and of the same
release. Its folder is root's, and only Rootwell's group may enter it. `rootwell-deliver add` refuses a
folder others may enter, as Docker makes one where `install.sh` did not. Compose has to give the service that
folder and the maintenance commands none, and the release's own file gives it read-only.

**After a restore** nothing goes out and nothing is put anywhere until a person says so, and `restore` says it.

Guarded by `TestLinuxEveryChangeOfRenewalsNeedsAFreshCode`, `TestLinuxRenewalsAreShownWithoutASecret`,
`TestLinuxOneQuestionIsOutAtATime`, `TestLinuxALookAgainKeepsNobodySignedIn`,
`TestLinuxTheWaysOfTheProofsAreShown`, `TestLinuxThePlacesOnThisServerAreShown`,
`TestARenewalSaysWhoHasToAct`, `TestNobodyIsAskedToInstallWhatIsOnItsWay`,
`TestNothingWaitsThatIsSeenInPlace`, `TestBothEnginesEndBeforeTheVaultCloses`,
`TestAKeyIsReadAsAPersonGivesIt`, `TestAGivenKeyIsKeptAndABadOneIsNot`,
`TestWhatIsNeededIsGatheredByZone`, `TestTheWayOfEachProofIsShown`, `TestNoWayForNamesThatHaveNone`,
`TestTheServersOfAServiceTellIt`, `TestARestoreWaitsWhenThereIsSomethingToRenew`,
`TestANewKeyIsGoodForAllTheOldOneWas`, `TestANewTokenIsGoodForAllTheOldOneWas`,
`TestAKeyForAZoneOfProofsIsMadeAnew`, `TestALookSaysWhatIsMissing`,
`TestLinesForAmazon`, `TestLinesForAzure`, `TestSettingsForAServerOfOnesOwn`, `TestOnlyNamesGetIntoLines`,
`TestAddNeedsRootwellBeside`, `TestLinuxRestoreWritesABackupOnlyIntoAnEmptyDirectoryAndOnlyIfItOpens`,
`TestTheImageIsTheServiceItsPagesAndTheRootsAndNothingElse`, `scripts/test-renewals.mjs`,
`scripts/test-certificates.mjs`, `scripts/test-container-config.mjs`, `scripts/test-install-script.sh`,
`scripts/test-install-settings.sh` and `scripts/test-install-on-docker.sh`.

## C133 — Rootwell puts a certificate only where root allowed it, and never without its key (ADR 0136)

What Rootwell's container can say to the server is one sentence: this certificate, with this key, for
that place. Which files a place has, for which names it is, and which program reads them stands in a
file that only root can write. A request that holds anything else is refused whole.

`rootwell-deliver` runs as root and takes nothing Rootwell says on trust. It refuses a certificate that
is not for every name of the place, is not valid today, is one of an authority, or whose key is another
one. It also refuses one that was issued before the one that is there, unless that one is over or a server
made it for itself. It writes both anew from what it read, with the owner, the group, the rights and the
access list of the files before. It leaves alone files that are links, that somebody else than root can
change, or that hold something it would lose.

Whenever the server is switched off, and whatever the disk refuses, the files are a certificate and its
own key once the server has started again, before any web server reads them. One that no program was seen
to take has then given way to the one before, as long as that one is valid. When the web server does
not take a new certificate, stops answering with it, or shows it without those that lead to its root,
the one before comes back. A program that reads its files only when it starts is not restarted for one
it has, unless it was never seen with it.

Every program that root named for the files is told, and one that did not take them is told of. A program
in a container is told by a signal to its first process, and only while that is the process Docker named.

Rootwell counts a certificate as in place only when the website shows it, or, where nobody can look,
when the program took it. One it could not put there is told of, with the reason, in Rootwell's own
words. After a restore nothing is handed over until a person says so. Rootwell says what it put there
before. Where something else lies, also a newer one, nothing is changed until a person asks for it.

Only root can hold the lock that requests wait for.

No other program of Rootwell holds what this one does as root, and this one holds nothing that opens the
vault. It is started for one request, by systemd, with nothing writable but the folders of its places.
It reaches the websites of its places and the networks their containers are in, and no other address. It looks
at a website with nobody trusted: it sees which certificate is shown, and says nothing there.

It does not protect a server whose Rootwell somebody took: that one can put any certificate it has a key
for, for the names of a place, into that place.

Guarded by `TestRootwellHandsACertificateOver`, `TestWhatIsNoRequestChangesNothing`,
`TestWhatIsSaidIsUnderstood`, `TestWhatComesBackIsHeldToItsForm`, `TestPlacesAreReadStrictly`,
`TestPlacesThatRootDidNotMakeAreNone`, `TestWhatIsNotPutAnywhere`,
`TestACertificateCoversTheNamesOfItsPlace`, `TestFilesThatAreNotSafeAreLeftAlone`,
`TestACertificateIsPutInItsPlace`, `TestOwnerRightsAndAccessListStay`,
`TestAServerThatIsSwitchedOffAnywhere`, `TestOneThatWasNeverTriedCanStillGoBack`,
`TestADiskThatTakesNothing`, `TestANewFileThatIsLostOnTheWay`, `TestWhatIsHalfThereIsMadeWhole`,
`TestEveryPlaceIsFinished`, `TestWhatRunsAsRootHoldsLittle`, `TestTheFilesBeforeComeBack`,
`TestAnotherFileForWhatLeadsToTheRoot`, `TestAProgramThatEndedIsNotWaitedFor`,
`TestAProgramIsNotRestartedForNothing`, `TestInPlaceAndNotInUse`, `TestOneRequestAtATime`,
`TestProgramsAreStartedWithNothingOfOurs`, `TestAProgramThatHangs`, `TestWhatSystemdIsTold`,
`TestWhatAWebsiteShows`, `TestACertificateThisServerTrusts`,
`TestOnlySystemdStartsIt`, `TestWhatAPersonTypes`, `TestHowLongACommandMayTake`,
`TestTheNewestCertificateGoesToTheServer`, `TestWhatCanBeTiedToAPlace`,
`TestWhatNobodyTookGoesBackAtTheStart`, `TestWhatRootwellDidNotPutThereStays`,
`TestWhatRootwellMayHavePutThere`, `TestEveryProgramThatReadsTheFilesIsTold`,
`TestOneMoreProgramForThePlace`, `TestAContainerIsLookedAtThroughItsNetwork`,
`TestOnlyAContainerIsSentASignal`, `TestWhatDockerSaysOfAContainer`, `TestASignalReachesOneProcess`,
`TestAProgramThatStartsSlowly`, `TestSystemdIsPutRight`,
`TestWhatFailsIsTriedAgainInItsTime`, `TestSomebodyWhoChangedItIsLeftAlone`,
`TestNothingGoesOutAfterARestore`, `TestACertificateRootwellPutsInPlaceNeedsNobody`,
`TestAPersonHearsWhyItIsNotInPlace`, `TestACertificateAPersonSavedIsToldOfToo`,
`TestDamagedDeliveriesHideNothing`, `TestTheCertificateOfAPlaceStays`,
`TestWorkbenchHasNoNetworkOrProcessImports`, `FuzzRequest`, `FuzzSettings` and `FuzzPlace`.

## C132 — A certificate that was renewed is reminded of until the new one is in use (ADR 0135)

The certificate before a new one goes on a list in the same write in which the new one comes. It is
reminded of at the renewal, 14 and 7 days before its end, and on the last day, until one of these: a
person says that the new one is installed, deletes one of the two, or puts one of their own there; or
Rootwell sees the new one in use.

It takes what it sees for an answer only when a watched website, its own pages or a place on its own
server (C133) have the new one, none of them has an older one, and the certificate names no more
places than those. A website that
cannot be reached, and a list of websites that cannot be read, end no reminder. Neither does turning
the renewal off.

A renewal that fails is told of: at once when only a person can mend it, and after a day when it may
pass, each reason once for as long as it lasts. A certificate that renews itself is still told of
7 days before its end and on the last day, whatever the renewal says of itself. While renewals wait
after a restore, or cannot be read, the reminders at 30, 14 and 7 days count for all.

Rootwell's own pages show a renewed certificate of theirs with nobody asked.

Messages hold Rootwell's own sentences and names from the certificate, cleaned and bounded, and never
what an authority or a DNS service wrote. An alert about a certificate that has nothing to do with
renewals is the same as before, and so is what is remembered of it.

Guarded by `TestWhatCountsAsInstalled`, `TestWhenNobodyHasToHearOfItAnyMore`,
`TestRemindersOfTheOldOneGoOnUntilTheNewOneIsInUse`, `TestAPersonWhoInstallsItHearsNothingElse`,
`TestTheWordOfAPerson`, `TestWhatCameSinceStaysOnTheList`, `TestTheListOfWhatWaitsIsReadStrictly`,
`TestAKeyThatIsRefusedIsToldOf`, `TestAlertsWhileRenewalsWait`, `TestRemindersWithoutTheRenewals`,
`TestAlertsGoByWhatAPersonDid`, `TestAlertsHearOfEveryCertificateThatIsTheNewest`,
`TestTheCertificateRootwellShowsNeedsNobody`,
`TestLinuxRootwellsOwnCertificateRenewsWithNobody`, `TestEveryReasonHasItsWords`,
`TestARenewalGoesOnAfterItWasSwitchedOffAnywhere`, `TestACertificateThatRenewsItselfIsQuiet`,
`TestARenewalThatFailsIsTold`, `TestOneThatNeverCameIsToldOf`, `TestAClockThatGoesBackRepeatsNothing`,
`TestANewCertificateIsToldOfUntilItIsInstalled`, `TestOneThingToInstallIsSaidOnce`,
`TestWhatAPersonReadsOfARenewal`, `TestTheLongestOfARenewalIsBounded` and
`TestWhatIsRememberedStaysAsItWas`.

## C131 — A DNS key that can write more than proofs is not used (ADR 0135)

Amazon Route 53, Azure DNS and a DNS server of one's own do not say what a key may do. Rootwell asks
each for something that changes nothing, to take away what is not there, and refuses a key that may
change `TXT` records or addresses at a name that is not for proofs, or addresses at the name of a
proof. Only a plain refusal counts as one: whatever else comes back, the key is not used. It is asked
when a key is given and each time it is used. In a zone whose own name is one for proofs, any key will
do, for nothing else can stand there.

Whatever the key, a value is written only at a name that begins with `_acme-challenge`, or in such a
zone, and only when it has the form of a proof. Other values at that name stay. At Amazon and Azure also those
that somebody writes at the same moment: a set is put in another's place only while it is the one that was
read. A `CNAME` that a wildcard gives for the name of a proof leads Rootwell nowhere: the proof is written
at the name itself, where it counts.

An answer to a DNS update says that something was done only with the key's own signature over it and
over the question. Without one it can refuse, and nothing else.

A new key for a place is taken only when it is for the same zone, so what was written with the old one
can still be taken out.

What it does not see is a right to one more name or type that a person gave on purpose. Amazon and
Azure themselves have not been tried.

Guarded by `TestAKeyIsHeldToProofs`, `TestWhatAKeyIsAskedFor`, `TestAZoneForProofsTakesAnyKey`,
`TestOnlyProofsAreWritten`, `TestAZoneThatIsNotOneIsRefused`, `TestSignatureIsAmazons`,
`TestRoute53KeyIsHeldToProofs`, `TestRoute53ChangesOnlyItsOwnValues`,
`TestRoute53LosesNoValueOfAnother`, `TestRoute53LeavesSetsItCannotKeep`,
`TestRoute53RefusalsAndFailures`, `TestAzureApplicationIsHeldToProofs`,
`TestAzureChangesOnlyItsOwnValues`, `TestAzureLosesNoValueOfAnother`,
`TestAzureRefusalsAndFailures`, `TestUpdateKeyIsHeldToProofs`,
`TestUpdatesChangeOnlyTheirOwnValues`, `TestAnAnswerNobodySignedSaysNothing`,
`TestUpdateRefusalsAndFailures`, `TestAPlaceIsOneOfThoseThereAre`,
`TestANewKeyIsForTheSamePlace`, `TestOnlyNamesForProofsTakeThem`, `TestAGrantHoldsWhatItNames`,
`TestAWildcardLeadsNoProofAway`, `TestAProofIsWrittenUnderAWildcard`, `FuzzRoute53Answer`, `FuzzAzureAnswer` and `FuzzUpdateAnswer`;
and, where the servers are installed, by `TestRealServersHoldAKeyToProofs` and
`TestBINDProvesANameFromEndToEnd`.

## C130 — A renewal goes on where it stopped, takes back what it wrote, and hides no failure (ADR 0135)

**It goes on.** Each step is in the vault before it is taken. Stopped at any point, by a crash, a
full disk or an answer that never came, Rootwell goes on with the same order: one new certificate
comes, and a second is not asked for. Its key is sealed before Let's Encrypt is asked for anything,
and the certificate, its key and the end of the order are one write.

**It takes back.** A proof is on the list of what has to go before it is in the DNS, and leaves the
list only once it is out. The key of a try that failed is deleted with it.

**It asks for little.** One order runs at a time, and none that would find no room in the list of
certificates. Renewals that fail wait for those that are well. A certificate that is not valid yet by the
server's clock is asked for again in the same order, and no other is made for it. When that clock is far
ahead, nothing is deleted. Rootwell asks for at most three certificates a week
with the same names, or five to replace a key somebody else may have (C135). After a failure it waits an
hour, then longer, up to a day.

**It hides nothing.** A try that failed says why, for which names, and since when it has been
failing. What only a person can mend is told apart from what passes. A vault that cannot be read
stops every renewal and is said in the server's log.

**A person decides.** Nothing goes out before a person agreed to the agreement they were shown, nor
after a restore until they say so. A certificate a person put in the old one's place is not replaced
by a try that ran meanwhile. A renewed certificate is deleted 30 days after its end, once a newer one
has its place and Rootwell does not use it; one a person added never is.

**What is shown holds no key.** The account's key, the DNS keys and the key of a certificate that is
not here yet stand in records of their own, which nothing that lists or shows opens. A DNS key that
was widened after it was given is refused at its next use.

The engine runs in `rootwelld` alone, which `TestWorkbenchHasNoNetworkOrProcessImports` holds, and
what a person may ask of it is C134.

Guarded by `TestACertificateRenewsWithNobodySignedIn`,
`TestARenewalGoesOnAfterItWasSwitchedOffAnywhere`, `TestARenewalGoesOnAfterAWriteThatFailed`,
`TestARenewalGoesOnAfterAnythingThatWentOutFailed`, `TestAPersonComesInTheMiddle`,
`TestEveryTroubleIsSaidAndMended`, `TestEveryReasonIsTold`, `TestTheTriesThinOut`,
`TestACertificateWhoseAnswerIsLostIsAskedForAgain`, `TestNoMoreThanThreeCertificatesAWeek`,
`TestAClockThatJumpsHoldsNothingUp`, `TestServersThatDoNotAnswerAreWaitedOut`,
`TestAProofThatCannotBeTakenOutIsTriedAgain`, `TestNothingGoesOutWhileItIsHeld`,
`TestOneAccountIsOpenedWhateverHappens`, `TestOnlyTheAgreementAPersonReadIsAgreedTo`,
`TestTheAccountsKeyChangesWhateverHappens`, `TestWhatCannotRenewIsNotTurnedOn`,
`TestARenewalFollowsWhatAPersonDid`, `TestDNSKeysAreCheckedKeptAndForgotten`,
`TestDeSECAsAPlace`, `TestOneOrderAtATime`, `TestTheSameNamesWaitForTheirOrder`,
`TestOldCertificatesGo`, `TestRecordsAreStrictAndHoldNoKey`, `TestRun`,
`TestNoCertificateIsMadeWithoutRoom`, `TestAClockBehindMakesNoCertificateInVain`,
`TestAClockFarAheadDeletesNothing`, `TestThoseThatFailWaitForTheOthers`,
`TestACertificateWithOddDatesIsRenewedBeforeItEnds`, `TestNothingIsAgreedToThatHasNoAddress`,
`TestAPersonHearsThatTheServerWaitsSinceTheRestore`, `TestANameAWildcardSpeaksForIsLeftOut`,
`TestACertificateRootwellGotTakesTheOldOnesPlace` and
`TestOnlyWhatRootwellGotAndReplacedIsForgotten`; and against Let's Encrypt's own test authority by
`TestLabRenewalFromEndToEnd` and `TestLabRenewalGoesOnAfterItWasSwitchedOff`.

## C129 — The renewal connectors reach their own hosts, write only proofs, and take only the certificate asked for (ADR 0135)

**Where they reach.** The addresses of Let's Encrypt, deSEC, Amazon Route 53 and Azure are part
of the code. Each client sends its requests, over HTTPS and to a server the public roots vouch
for, to its own hosts alone: through no proxy, after no redirect, and to no address on another
host that an answer names. A name server is asked only at an address of the internet. A DNS
server that takes updates is the one a person named, at port 53, on the internet or in the
network Rootwell is in, and never on this machine or where a cloud keeps its secrets. Only a
test can point a connector elsewhere. Of the programs only `rootwelld` holds them: no tool, no
page and not `rootwell-deliver`.

**What may be written.** A deSEC token is refused, before anything is written with it, when it
can manage tokens, may write by default, may write another type than `TXT` or in every zone,
or may write in a zone that holds something else than proofs at names that are not for them.
Only a value that has the form of a proof is written or removed, and only that value: what
else stands at the same name stays. deSEC changes a set as a whole and cannot be asked to do so only while
it is as it was. So Rootwell reads it right before, and a value that another program writes in that moment
can be lost. Its requests stay within the limits deSEC documents for an account, and a wait deSEC asks
for is kept. What holds the other keys to this is C131.

**What is taken.** A certificate is returned only when its key is the one the request was made
with, its names are exactly those asked for, counting the kinds Go passes over, it is for
servers, it is valid now, every certificate that came is signed by the next, and they lead to
a public root.

**What is said.** A failure is one of a few reasons of Rootwell's own, with how long to wait
and which of the person's names it is about. No word of an answer, and no token, is in it.
Answers are bounded, and a wait that is asked for is passed on when it is long.

An agreement is agreed to only when it is still the one a person was shown.

Guarded by `TestConnectorsReachTheirOwnHostsAlone`, `TestWhatIsForTestsStaysInTests`,
`TestWorkbenchHasNoNetworkOrProcessImports`, `TestEveryAddressIsOnTheAuthoritysOwnHost`,
`TestRequestsGoToOneHostAloneAndAnswersEnd`, `TestTheClientOfTheRealAuthority`,
`TestPlacesAreReachedDirectly`, `TestCallsReadWhatEndsAndFollowNothing`,
`TestCallsWaitAsAskedAndNoLonger`, `TestUpdatesGoToServersOneMayReach`,
`TestRoute53TakesOnlyWhatItCanSend`, `TestAzureTakesOnlyWhatItCanSend`,
`TestAzureLetsTheApplicationIn`, `TestUpdatesTakeOnlyWhatTheyCanSend`,
`TestDeSECClientTakesOnlyWhatItCanSend`, `TestRecordsOfAnotherNameAreNotTheAnswer`,
`TestTheServersOfAZoneAreOnTheInternet`, `TestDeSECTokenMayWriteProofsAndNothingElse`,
`TestDeSECZoneForProofsHoldsNothingElse`, `TestDeSECTokenThatIsNotOneIsRefused`,
`TestDeSECChangesOnlyItsOwnValues`, `TestDeSECRefusesWhatIsNoProof`, `TestDeSECIsAskedLittle`,
`TestAServerOnThisMachineIsNamedAsSuch`,
`TestDeSECAnswersThatCannotBeReadRefuse`, `TestOnlyTheCertificateAskedForIsTaken`,
`TestACertificateForSomebodyElseIsNotReturned`, `TestOnlyARequestForTheOrdersNamesIsSent`,
`TestAnOrderIsForTheNamesAskedFor`, `TestAFailureIsAReasonAndNeverTheAuthoritysWords`,
`TestAProofThatIsNotFoundNamesItsName`, `TestAnswersAreBoundedAndReadable`,
`TestTheAgreementIsTheOneAPersonAgreedTo`, `TestThePublicRootsOfTheContainerAreFound`,
`FuzzCertificateChain`, `FuzzDeSECAnswer` and `FuzzDNSAnswer`; and against Let's Encrypt's
own test authority by `TestLabCertificateFromEndToEnd`, `TestLabFailuresSayWhatFailed` and
`TestLabAccountKeyIsChanged`.

## C128 — What a computer comes to trust is the vault's own authority, taken over SSH (ADR 0131)

`rootwelld authority` writes the certificate of the authority in the vault, the one that
`/rootwell-ca.pem` gives, and nothing else. It holds no secret, makes nothing, changes
nothing, and runs only with the service stopped. `install.sh` never asks whoever answers on
Rootwell's port for it. It puts it into `/etc/rootwell/rootwell-ca.pem`, root's and readable
by every account, only as one whole certificate, at every install, upgrade and way back.
Otherwise it leaves no file, not the one from before either, and prints no line that takes it.
`serving-names` and `restore` change the authority, and the guide writes the file anew in its
next line (ADR 0132).

The lines that end the browser's warning, those `install.sh` prints and those of
`docs/RECOVERY.md` for people with SSH, trust what SSH brought at that moment and for that
person alone. When SSH fails, at once or half way, they trust nothing, and not what lay there
from before: each time they use a file of their own. No page of Rootwell tells anybody to go past the warning.

Colours never reach a file, a pipe or a log, and mark nothing that the words do not say.

Guarded by `TestAuthorityIsWrittenAsTheServiceShowsIt`,
`TestColoursOnlyMarkWhatStandsThereAnyway`, `scripts/test-trust-lines.mjs`,
`scripts/test-install-script.sh`, `scripts/test-install-on-docker.sh` and
`scripts/test-rootwelld-auth.mjs`.

## C127 — Nobody is asked for a second account, and only the file with the server's fingerprint is trusted (ADR 0130)

Once there is an account, `/setup` says so and leads to signing in, also where the vault
cannot say whether there is one. It shows its form again only for a setup link that names the
account, or to somebody who typed the name and asks to type the code. What a code may do is
decided by the server alone. The line for the server holds nothing typed that is not an
account's name: letters, digits, dots, dashes and underscores, beginning with a letter or a
digit. A setup link opened in an open page loads it again, so the server decides anew; it
never takes the phone's key or the recovery codes off the screen (ADR 0131).

The lines in `docs/RECOVERY.md` that trust Rootwell's certificate authority without SSH ask
for its SHA-256 fingerprint, which the person has from the server. They trust a file only if its
fingerprint is that one, whole, for that person and not for every account of the computer.
With another, a part, a pattern or nothing typed they trust nothing and say so. No page shows
the lines or a fingerprint to compare with before sign-in: it would come over the connection
that is in question.

Guarded by `TestTheSetupPageSaysThatThereIsAnAccount`,
`scripts/test-rootwelld-auth.mjs` and `scripts/test-trust-lines.mjs`.

## C126 — A page fetches the engine once it is needed, and takes nothing private before (ADR 0129)

Opening a page fetches no engine. The page asks for it when a person opens a file field, drags
a file in, opens Add or "Add the key", or chooses their own key on Request, and everybody on
the page gets that one engine. One that did not come is fetched anew at the next try. Every
engine is held to C16's rule for a page's copy: one that offers a function only a worker may
hold is refused, at every try.

Until the engine is there no key file is read and no password leaves its field. What counts is
what the page shows then: files chosen meanwhile take the first ones' place, which are not
read, and Request takes the names, the key file and the kind of key of that moment (ADR 0132).
A panel or page that was left while it waited reads nothing, saves nothing and says nothing
afterwards, except that Inspect says its files were not opened.

Guarded by `scripts/test-engine-loader.mjs`, `scripts/test-certificates.mjs`,
`scripts/test-convert.mjs`, `scripts/test-inspect.mjs` and
`scripts/test-request.mjs`.

## C125 — A certificate of the operator's is shown at its one name, and never shuts anybody out (ADR 0128)

Rootwell's own pages may be shown with a certificate kept in it, at one DNS name that it
covers. Only a client that asks for exactly that name gets it. Every other, `localhost`, the
addresses and a client that names nobody included, gets the certificate of Rootwell's
authority (C112), whatever became of the chosen one: ended, deleted or unreadable. A name that
`serving-names` gave Rootwell is refused here, and `serving-names` refuses this one: each name
has one certificate alone (ADR 0132).

Choosing one and going back need a signed-in session, the page's own request and a fresh code
(C111), since Rootwell answers to one more name from then on: that name with `:4180`, in
lower case, and nothing else. A name is a DNS name of at least two labels; `localhost`, a name
below it, an address and a wildcard are refused. So is either change when it comes from the
name it would take away.

The server checks the certificate, never the page alone: it has its matching key, covers the
name, is valid now, is not an authority's, may identify a server, and has an RSA, P-256 or
P-384 key. A newer one that takes its place in Certificates is held to the same before it is
shown. While the one in use is valid, one saved without its issuers' certificates does not
follow one that has them, and where the newest cannot be opened, the one before it stays. The
page says why, and the one in use is reminded of like any other. What is kept is a name and a fingerprint, in a sealed record of its own; what cannot be
opened is not kept. No answer holds the key. The key of the certificate in use stays open in
the server's memory while it is used, and after that until the memory is used again, unlike
every other, which is lent for one task.

The certificate in use cannot be deleted. The server sends it with its issuers, without the
root.

Guarded by `TestLinuxACertificateOfTheOperatorsIsShownAtItsNameAlone`,
`TestLinuxACertificateThatDoesNotFitIsNotChosen`,
`TestLinuxANewerCertificateTakesTheShownOnesPlaceByItself`,
`TestLinuxAnEndedMissingOrUnreadableChoiceShutsNobodyOut`,
`TestLinuxARenewalWithoutItsIssuersWaits`,
`TestLinuxADamagedNewerCertificateLeavesTheOneBefore`,
`TestLinuxTheStartAndTheRegularLookFindTheOwnCertificate`,
`TestLinuxANameOfRootwellsKeepsItsOwnCertificate`,
`TestLinuxTheNewestThatFitsIsShown`,
`TestANameOfTheOperatorsIsADNSNameBrowsersCanOpen`,
`TestOnlyACertificateBrowsersTakeFromAWebsiteIsShown` and
`TestTheChoiceOfACertificateIsKeptApartFromTheAuthority`.

## C124 — A browser keeps public code, and no page or answer (ADR 0127)

The files the pages are made of, scripts, styles, icon, typeface and engine, are public
code and the same for everybody. A browser may keep them, and asks at every use whether
they are the same still (`no-cache`), by the SHA-256 of what they hold. A file that needs a
session needs it for that answer too. Every page and every answer of the API is `no-store`:
after a sign-out, nothing of the person's comes back from the browser's store.

Only these files and the pages themselves are sent compressed. None holds a secret, anything
of a person's or anything that came with a request, so the size of an answer tells nothing. The engine and a backup, which go only to
somebody signed in, have five minutes to arrive; every other answer has seconds.

Guarded by `TestABrowserKeepsThePagesFilesThoughAnImageRecordsNoTimes`,
`TestAFileIsSentAsItIsCompressedOrNot`, `TestTheEngineAndABackupHaveTimeToArrive` and
`TestTheTypefaceIsPublicAndTheEngineRevalidates`.

## C123 — The session cookie alone opens nothing (ADR 0119, ADR 0124, ADR 0125)

Browsers do not keep cookies apart by port, so another program that a person
opens at Rootwell's name on another port receives Rootwell's cookies (audit
RW-02). A session therefore needs a second secret, which browsers do keep
apart by scheme, name and port: the page key. `page-key.js` makes it once,
32 random bytes, keeps it in the storage of Rootwell's own address, and
Rootwell's pages send it with every request in the header
`X-Rootwell-Page-Key`. Every tab of the address uses the same one. The server
keeps only its SHA-256, in memory, with the session whose sign-in or setup it
came with, and compares it in constant time.

An API request with the right cookie and no page key, a wrong one, two, or one
of another shape counts as not signed in. It reads and changes nothing, ends
no session, spends no code, and is not use: whoever holds the cookie alone
cannot sign the person out or keep an old session alive. Signing out, signing
in or beginning a setup with it leaves the session it belongs to as it was. A
change to the account or the certificates sent without a well-formed page key
is refused before anything in it is read. Each step after the first keeps the
page key the first came with.

The cookie alone still opens the pages, their scripts and the engine, since a
browser cannot send a header when it follows a link. They are the same public
code for everyone and hold nothing of the person's. Loading them is not use;
each page with Sign out says so itself, with both secrets
(`POST /api/session/use`): when it opens, and when the person clicks, types or
drops a file in it, at most once a minute, so a session can end up to a minute
sooner than fifteen after the last of these. What a script does is not use, and
an open page that nobody touches says nothing. Where nobody is signed in with
both, a page that opens goes to the sign-in page; one that was open already
stays, since it may hold a key that is nowhere else, and says that the session
ended, also when the dialog for a phone code learns it first. `/login` and `/setup` are served whatever the cookie says, and their
script asks who is signed in, so a browser that lost its page key meets the
sign-in form.

A browser is a known one (C110) by its page key alone. No cookie makes it one
or takes it away: another program at the address receives the cookies and can
put others in their place.

The page key opens nothing by itself, and the server never sends it back. It
outlasts a sign-out; the cookie beside it is new at every step and out of any
script's reach. A browser that keeps no data for the address is told so
before a password or a setup code leaves the page.

The other program's cookies come with every request too. The server reads 64 KiB
of headers, room for fifteen of the largest cookies a browser keeps, and
refuses more, with 431 or, over HTTP/2, by closing the connection; then only
taking those cookies away helps. A connection has at most thirty requests open at
once, each of which may hold that much.

Two servers that a person opens at the same address, one after the other
through a tunnel, are one address to the browser. The second receives both
secrets of the first, and can leave a script at the address that reads what is typed
into the first later, after a sign-out too. Nothing here holds that back: such
servers need a browser profile each, as `docs/install.md` says.

A program that can read the browser's own files or memory has both secrets;
nothing here holds it back.

Guarded by `TestTheCookieAloneIsNoSessionToTheAPI`,
`TestAPageKeyIsOneValueOf32Bytes`,
`TestSignInAndSetupNeedAPageKey`,
`TestAHalfFinishedSignInBelongsToTheBrowserThatBeganIt`,
`TestASignInWithSomeoneElsesCookieLeavesTheirSession`,
`TestLoadingAPageIsNotUseAndThePageSaysThatItOpened`,
`TestTheSignInPageIsServedWhateverTheCookieSays`,
`TestNoCookieMakesOrUnmakesAKnownBrowser`,
`TestTheServerSpeaksTLS13OnlyAndTheAuthorityVerifiesIt`,
`TestPagesAndScriptsNeedASignInAndWorkersReachNoNetwork`,
`scripts/test-session.mjs` and `scripts/test-rootwelld-auth.mjs`.

## C122 — What is removed leaves the vault file at once, a stop closes the vault, and one process holds it (ADR 0103, ADR 0111, ADR 0115)

After a write that deletes a record or replaces one, the vault rewrites
`rootwell.db` with its live records only before the write returns: it
compacts into `rootwell.db.compact`, opens that copy, so bbolt holds its
lock, and renames it over the vault. A copy of the file taken once a deleted
key, a replaced mail password or bot token, a changed password or phone, or
a removed passkey is reported done holds none of them. Only the scheduled
writes say they are routine: a watched site's check and its "told" mark, and
the alerts' record of what was sent; what they replace stays until the next
rewrite. Close rewrites when a routine write freed pages since the last
rewrite, and when a write under way as the stop came removed a record.
Every open rewrites too, holding the file's lock, and removes the
`rootwell.db.compact` and `rootwell.db.backup-<16 hex>` a killed rewrite or
backup left beside the vault, and nothing else; a link of such a name goes,
not what it points at. Key rotation rewrites right after its transaction. A
rewrite that cannot be made leaves the change made and the vault as it was,
and the next write, Close or open tries again; so does one whose directory
could not be synced, which a power cut could undo. After a rewrite a second
opener is still refused, the file is still `0600`, and reads and writes
during one go on.

The lock belongs to the file, and a rewrite replaces the file. So an open
takes the lock first, and only then checks that `rootwell.db` still names the
file it locked: one that waited through a rewrite is refused, and never puts
the old vault back over the one in use. With the lock held, and before bbolt
reads the file, it also checks that the file is whole. A file that was cut
short, overwritten in part or never a vault is refused as damaged, never a
crash, and left as it was with nothing beside it; so is one whose records or
keys share their bytes, which would fill the disk as they are copied out. Every
command that opens the vault then says that `rootwell.db` is damaged, not that
the key is wrong. A file that can be read but is not as bbolt writes one is
never written into: the open writes it anew, or, where that fails, does not
open it, changes nothing and says to make room on the disk. Where only the
rewrite as the vault closes fails, the offline commands finish what they do
and say so.

`rootwelld serve` ends normally on SIGTERM and on an interrupt: it takes no
new connection, lets requests under way finish for up to five seconds,
returns, and closes the vault. Both compose files give a stop 30 seconds.

A copy, backup or snapshot made before a removal keeps what it held. The
certificate delete and request cancel dialogs say that backups made before
still hold the key.

Guarded by `TestWhatAWriteRemovesLeavesTheVaultFileAtOnce`,
`TestARoutineWriteWaitsForCloseOrTheNextOpen`,
`TestARewriteThatCouldNotBeMadeIsTriedAgain`,
`TestACopyThatIsNotSoundIsNotPutInPlace`,
`TestWhatAKilledRewriteOrBackupLeftGoesAtTheNextOpen`,
`TestReadersAndWritersGoOnWhileTheFileIsRewritten`,
`TestLinuxARewriteKeepsTheVaultLockedAndPrivate`,
`TestLinuxAnOpenWaitingThroughARewriteIsRefused`,
`TestLinuxAnOpenWaitingForAClosingVaultGoesOn`,
`TestLinuxTheVaultAndBboltHoldOneLock`,
`TestEachRuleOfTheStructureCheckStandsAlone`,
`TestIntoWhatIsSoundBboltWrites`, `TestWhateverBboltWroteIsSound`,
`TestAnOddFileIsRewrittenOrTheVaultStaysShut`,
`TestLinuxAFullDiskTakesNothingFromWhatACommandDid`,
`TestLinuxAFileThatMustBeWrittenAnewIsNamed`,
`TestLinuxARewriteTheDirectoryDidNotKeepIsMadeAgain`,
`TestADeleteUnderWayWhenTheVaultClosesLeavesNoRecordBehind`,
`TestWhatBboltWritesPassesTheStructureCheck`,
`TestAVeryLongFreelistPassesTheStructureCheck`,
`TestTheNewestWholeMetaCounts`,
`TestADamagedVaultFileIsRefusedAndLeftAlone`,
`TestWhatPassesTheStructureCheckBboltReads`, `FuzzCheckStructure`,
`TestLinuxADamagedVaultIsNamedAndABackupOfItIsNotKept`,
`TestNothingSealedBeforeARotationStaysInTheFileOrItsBackups`,
`TestLinuxWhatTheOwnerRemovesIsRewrittenAtOnceAndChecksWait`,
`TestAStopSignalLetsRequestsFinishAndEndsServe`,
`scripts/test-container-config.mjs` and `scripts/test-certificates.mjs`.

## C121 — What a mail server or a stranger sends is read and written in bounded amounts (ADR 0099)

One sending of mail reads at most 256 KiB from the mail server, TLS included:
its greeting, its certificates and every reply, before TLS, under TLS from
the first byte, and after STARTTLS. Past it the sending stops with its own
error and the page says why.

The HTTPS server `rootwelld serve` runs is made only by `newServer`, whose
`ErrorLog` writes at most ten of the server's own messages a minute and then
the count of the rest. Each message is one line of at most 2 KiB, every
character that is not printable written as an escape, so no message starts a
line of its own. No other `http.Server` is made in `cmd/` or `internal/`,
and net/http's `ListenAndServe` and `Serve` are not called. Docker keeps
the server's output with its `local` driver in three files of at most 10 MB,
in both compose files and in the running container.

Guarded by `TestEmailStopsReadingAServerThatNeverStops`,
`TestAFewMessagesAMinuteAreWrittenAndTheRestCounted`,
`TestAMessageLeftOutIsStillTakenWhole`,
`TestAMessageIsWrittenAsOneBoundedLine`,
`TestStrangersWriteOnlyAFewBoundedLinesToTheServersMessages`,
`TestEveryHTTPServerBoundsItsMessages`, `scripts/test-container-config.mjs`
and `scripts/test-container-volume.sh`.

## C120 — What a certificate or key file costs is measured before it is paid (ADR 0098, ADR 0113)

Every RSA key Rootwell reads is at most `limits.MaxRSAKeyBits`, 8,192 bits: a
private key, and the public key of a certificate or a request. Every
certificate and request is read by `certinspect.ParseDER` or
`certinspect.ParseRequestDER`, which refuse a larger RSA key before anything
else sees it, so no signature is ever checked against one, on a page or on
the server; nothing in `cmd/` or `internal/` calls another function that reads
a certificate or a key, for itself or for its caller, outside the places that
bound its size. A TLS handshake reads a server's certificates itself, and Go's TLS
refuses an RSA key over the same 8,192 bits. The pages, Inspect and
`rootwell inspect` name the refusal.
Saving a file of certificates checks each pair once, however many choices it
offers, so a file of at most 16 asks for at most 256 checks. A P7B is counted
while it is read: one element more than a level may hold stops the reading,
before the rest are decoded.

An RSA private key is measured before anything calculates with it, and every
number of it counts, not the modulus alone: a plain key, an encrypted PKCS#8
key and an old-style key after they are opened. What cannot be measured is
refused, and so is a key that leaves out a number, which would have to be
calculated, or has more than five primes. The key in a PFX is refused before a
password is tried when its bag
is longer than 8 KiB. What a certificate or request is made of is counted
before it is read, at most 16,384 DER elements, and it lists at most 4,096
names, uses and extensions. The signatures checked among one set of
certificates may cost at most `signaturecost.Limit`, about two seconds in the
pages' engine; past it the set is refused and no part of an answer is given.
The pages and the server name each refusal, and never call a key that is too
large a wrong password. One cost stays without a limit and is accepted: what a
PFX's decoder reads by itself, which is a second key or a certificate with too
many names hidden inside the encrypted safe, or a key without its CRT values.
A PFX is opened only in a page worker stopped at its deadline or in the
one-shot command line, never on the server.

Guarded by `TestACertificateWhoseRSAKeyIsTooLargeIsRefusedWhereEveryCertificateIsRead`,
`TestARequestWhoseRSAKeyIsTooLargeIsRefusedBeforeItsSignature`,
`TestOnlyRSAKeysHaveASizeToLimit`,
`TestEveryCertificateAndKeyIsReadWhereItsSizeIsBounded`,
`TestSplitNamesACertificateWhoseRSAKeyIsTooLarge`,
`TestProcessNamesAnRSAKeyTooLargeToRead`,
`TestInspectNamesAnRSAKeyTooLargeToRead`,
`TestEachPairOfCertificatesIsCheckedOnce`,
`TestTheBundleReaderChecksSignaturesInOnePlace`,
`TestABundleOfManyElementsIsRefusedBeforeTheyAreRead`,
`TestEveryNumberOfAnRSAKeyIsMeasured`, `TestNothingUnmeasuredPasses`,
`TestAKeyWithoutAllItsNumbersOrWithManyPrimesIsRefused`,
`FuzzWhatCryptoX509ReadsIsMeasured`,
`TestAKeyTooLargeIsNamedAndNeverCalledAWrongPassword`,
`TestAKeyTooLargeIsNamed`, `TestAPrivateKeyTooLargeIsNamed`,
`TestAKeyBagTooLongIsRefusedBeforeThePassword`, `TestAKeyBagHoldsEightKiB`,
`TestAKeyJustTooLargeIsNamedAfterThePassword`,
`TestACertificateTooCostlyInAPFXIsNamed`,
`TestACheckIsNeverCountedBelowWhatItTook`,
`TestABudgetStopsAtItsLimitAndStaysStopped`, `TestALargeHonestFileFits`,
`TestProcessBoundsSignatureWork`, `TestInspectNamesTooMuchChecking`,
`TestPrepareNamesTooMuchChecking`, `TestTooMuchCheckingIsRefusedByName`,
`TestNothingIsCheckedPastTheLimit`,
`TestWhatACertificateIsMadeOfIsCountedBeforeItIsRead`,
`TestACertificateListsAsManyValuesAsTheLimit`,
`FuzzEveryListedValueWasCounted`,
`TestSplitNamesACertificateWithTooManyValues`,
`TestLinuxWhatIsTooLargeIsRefusedByName`, `scripts/test-browser-wasm.mjs`,
`scripts/test-browser-csr.mjs`, `scripts/test-request.mjs`,
`scripts/test-inspect.mjs`, `scripts/test-convert.mjs` and
`scripts/test-certificates.mjs`.

## C119 — A release is built in public, signed apart, and rebuilt by anyone to the same bytes (ADR 0094, ADR 0108, ADR 0109, ADR 0115, ADR 0122, ADR 0123, ADR 0124)

One build command, `scripts/build.sh`, makes every release artifact: the
offline tools for five platforms, `rootwelld` for two, the container image and
the compose file that names the image by its digest. It runs on a GitHub
runner from the signed tag, which cannot sign; the maintainer rebuilds on
their own machine, signs `SHA256SUMS` only if every byte matches, and
`reproduce.yml` rebuilds once more after publication and checks the signature
against `.allowed_signers`. The signing key is never in GitHub.

Nothing is built, signed or called reproduced for a tag that
`scripts/check-release-tag.sh` refuses: its name is `vX.Y.Z` or
`vX.Y.Z-rcN`, it is annotated and carries that same name, it is signed by a
key in the default branch's `.github/commit-signers`, its commit is on the
default branch, and a release, not a candidate, is the one its own install and
verify lines name (ADR 0115). `build-release.yml` and `reproduce.yml` run the
default branch's copy of it, never the tag's own, in a job of its own that
holds no token; their other jobs wait for it, run nothing of the default branch, and
build or reproduce only the commit it checked. Every line in which they reach
outside is written down in `scripts/check-release-workflows.mjs`; one of them
reads the default branch's `.allowed_signers`, as data, to say whether the tag
trusts the same release keys.
`release.ps1` runs the tag's own copy, with the default branch's signers and
history read as data: nothing the default branch holds runs on the machine
that holds the key. Every workflow refuses a tag holding any character a tag
name does not before it matches the name, so a line break cannot pass on its
first line. `scripts/check-release-list.sh` requires `SHA256SUMS` to say
exactly what the release holds: every line in sha256sum's own form, nothing
listed twice, the release's own files named, every other name carrying its
version, nothing in the folder off the list, every file there with its hash.
It also requires `BUILD`, which nothing rebuilds, to be the eight lines the
workflow writes, in printable characters.
`release.ps1` runs it on the draft before it prints or reads any of it, and
`reproduce.yml` on the published release. `release.ps1` needs the tag checked
out with nothing changed or added, ignored files the build could read
included, and asks git again before the rebuild. It asks with an index made
from the commit for that question, so a changed file the checkout's own index
says not to look at is seen too. From its first question on it reads no object that
`git replace` on that machine put in another's place, and no parents that a list of
grafts or the commit-graph gives a commit (ADR 0124, ADR 0125). It takes no program named
`git` or `ssh-keygen` from the checkout and the build script only from the
tag, always rebuilds and compares, and stops if `.allowed_signers` is missing.
Nobody can move or delete a `v*` tag, only an
administrator can create a tag, of any name, and a published release cannot change
(repository settings). The statement in `docs/releasing.md` that makes a release's
tag does so only when everything that runs on `main` by itself is green on that
commit: CI, CodeQL, and in the last day known vulnerabilities, the public roots and every
fuzz target (ADR 0123). A run that was cancelled before any job began, and CodeQL switched
off, are not green (ADR 0133). The tag goes on the commit that was asked about, and the
statement that pushes it stops where it is on another, where CI has not passed that commit
on `main` itself, or where a pull request is open against `main` (ADR 0124). The workflow
that watches `main` fetches the branch by its full name, which no tag can take.
While one of those checks is red, an issue says which, and nothing of what it
found. Every page that names the release key names the one of `.allowed_signers`,
by its letters and by its fingerprint.
CI refuses a second copy of the build command. That command takes no Go
setting of the machine it runs on, but those that say where things are kept or
fetched from: a toolchain it fetches is always checked against the public
checksum database. The browser engine and its
runtime are always built, never taken from the checkout, so files a
development build left there change nothing.

The image is written byte by byte by `internal/ociimage`: entries sorted,
owned by root, at a fixed time, with no time in the configuration. It holds
`rootwelld`, the public roots, and exactly the files `rootwelld` serves, taken
by name, so nothing else lying beside the pages reaches it (RW-05). The public
roots are Mozilla's list for websites, unchanged: `deploy/ca-certificates.crt`,
which the development image copies too. Neither a build nor a running Rootwell
fetches roots (ADR 0118). A name that could reach outside the image is
refused. The release compose file starts only that digest, with the same
boundary as the development one. Only the release command imports the image
tool, the one place outside the service allowed to reach a registry. Its
token goes only to the registry's own host, over the scheme the registry was
made with (TLS for any registry off this machine): a token endpoint or an
upload location naming another host or another scheme is refused before
anything is sent, and an upload is addressed to that host and scheme, never
to the ones in the registry's answer.

A server installs from the release with the lines in `docs/install.md`. They
check the signature over `SHA256SUMS` against the key they write out, made
for Rootwell releases alone (`rootwell-release@denyfirst.dev`): the same key
signs other Denyfirst products, and their signatures never pass. They check
that the list names `install.sh`, `docker-compose.yml` and the named
release's image, each exactly once, in sha256sum's form, and compared as
plain text, so a list that does not name a file never vouches for it, and
then the hashes of the files downloaded; otherwise they remove the download
by its exact names, never a pattern, so root is handed nothing to run in any
shell: in one where a pattern that matches nothing stops the command, as in
zsh or bash with failglob, a pattern stopped the removal and left the
unchecked `install.sh` for the last line. `release.ps1` signs for that
namespace and no other, and `docs/verify.md` writes out the same key.

`install.sh` changes nothing before its checks pass. It takes
Docker only from the system's own packages, adds nobody to the `docker`
group, makes the data, key and backup directories private to the container's
user, starts only the image the checked compose file names by digest (an
image file only if it holds that digest, and only where Docker can load it and
find it by that digest, ADR 0110), and only if that image says itself, in the
part its digest covers, that it is the release named. It copies the vault
before an upgrade, and refuses an older release on a vault a newer one has
opened. `install.sh --back` is the way back: it finds the release the last
upgrade left and the copy that upgrade made, checks them and the image before
it stops anything, restores the copy with that release into a new directory,
and names that directory in `.env` before it puts the older compose file in
place. It reaches one release: run again, it starts the one it went back to.
Of the vaults that stay, it prints a line that removes each; such a line names
the vault file alone, and never the one in use, by the file itself. New files
are written beside the old ones and put in place by a rename, each on the disk
before the next and all before a release opens the vault. What was begun is
written down first, in `/etc/rootwell/last-step`, and never worked out from the
names of files, so a first install, an upgrade or a way back stopped at any
step is finished by the same line. Until an upgrade has started its release,
only its own line and the way back go on; until the older release is in place
again, only the way back does, and from then on each line says which vault it
goes on with. One run works at a time, and an upgrade copies the vault only
while nothing else holds it. A first
install needs a terminal for its input and its output, so the recovery code
and the setup link never land in a file; a key directory that is, holds or
lies in the data or the backup directory, where its links lead, is refused
(ADR 0104). A start counts only by lines written after it began; a vault
copy that cannot be made, a copy that cannot be restored or a full
`/etc/rootwell` changes nothing else and starts the release that ran
again; after an upgrade only its own copy and the compose file it kept stay
of those named for a release, and only images with Rootwell's label that no
container uses go; run again with the release a server runs, it gives the
setup link, on a terminal while no account is made. What a person has to do next
stands under a heading, in numbered steps that say where each is done, with the port
their SSH session reached the server at where it is not 22 (ADR 0126). The three directories in
`/etc/rootwell/.env` count only in the one form that `install.sh` and
Docker Compose read the same, each once, in its shortest form, with nothing
after it; any other form is refused, and so is a compose file that Compose
would take before the release's. Where Docker and an installation are there,
Compose's own
account of each service's mounts has to be exactly the directories `.env`
names, and its image the release's, so an override cannot put the vault
elsewhere, anything over it, or another image in its place, unseen; where
Docker was missing, this is asked once it is installed. The command an
override sets is not checked. Nothing of Rootwell's or
Compose's is taken from the environment. A key without its vault, a server Rootwell has run on without
either, and an upgrade from a release nobody wrote down are refused with
nothing changed. `install.sh` checks copies of the release's files that only
root can open, and uses those copies; `sh` reads the whole script before it
runs any of it. So a file changed in the download folder while it runs
changes nothing (ADR 0109). When the server's SSH, asked with
its `Match` blocks as for the person's connection, would not let their
account forward to Rootwell's port, it prints lines for that one account
and address: they keep what the account may forward already, open nothing
else, and change nothing for any other account (ADR 0105). They hold for every
connection of the account only where every `Match` block of SSH goes by the account
alone, in words `install.sh` knows. Where one may go by where a connection comes from,
they hold for connections from this address to this address and port, which is what
SSH was asked about, and change nothing for any other. Where a block goes by a
routing domain, by a name that SSH looks up, or in words `install.sh` does not know,
there are none (ADR 0125). It changes SSH only
after the person types `yes` or `y` on a terminal, with those lines in a new file of its
own, which it shows first. It never writes over a file. `sshd -t` checks it before SSH is
told to read it, and where SSH does not take it or the run is interrupted, the file goes
again. After `no`, without an answer and without a terminal, the lines are printed and
nothing changes; anything else is asked about again (ADR 0126, ADR 0132).
Where SSH takes no files of their own for them, it says where
in `sshd_config` they go, and where SSH does not answer, it says so and gives
no line to run (ADR 0120). It takes
only a release, `vX.Y.Z`, or a candidate for one, `vX.Y.Z-rcN`, and places
a candidate before its release and `rc10` after `rc9`.

Guarded by `TestTheSameFilesMakeTheSameImage`, `TestTheImageRecordsNoTime`,
`TestTheImageIsTheServiceItsPagesAndTheRootsAndNothingElse`,
`TestTheImageRefusesNamesOutsideItself`,
`TestTheImageStartsWhatTheDockerfileStarts`,
`TestBuildReleaseTakesTheReleaseFilesAndRefusesAnIncompleteSet`,
`TestTheImageCarriesThePagesRootwelldServes`,
`TestALayoutIsReadBackAndATamperedOneIsRefused`,
`TestTheComposeFilePinsEveryServiceToTheDigest`,
`TestTheImageIsPushedByDigestAndReadBackExactly`,
`TestARegistryServingOtherBytesFailsTheCheck`,
`TestTheCredentialsGoNowhereButTheRegistry`,
`TestAPushWithoutCredentialsIsRefused`, `TestRootwelldSaysWhichReleaseItIs`,
`TestWorkbenchHasNoNetworkOrProcessImports`,
`scripts/test-reproducible-build.sh` and `scripts/install-lines-test.sh`,
which it runs, `scripts/test-build-settings.sh`,
`scripts/test-install-versions.sh`, `scripts/test-install-script.sh`,
`scripts/test-install-on-docker.sh`, `scripts/test-install-settings.sh`,
`scripts/test-container-config.mjs`, `scripts/test-ssh-rule.sh`,
`scripts/test-release-tag.sh`, `scripts/test-release-list.sh`,
`scripts/test-release-script.sh`, `scripts/test-main-checks.sh`,
`scripts/test-fuzz.sh`, `scripts/test-pins.mjs`, `scripts/test-tag-push.sh` and
`scripts/check-release-workflows.mjs`.

## C118 — A watched website is checked every six hours exactly as a person's check, and each change is told once, in Rootwell's own words (ADR 0093, ADR 0100, ADR 0114, ADR 0115)

`POST /api/watch/add` needs a signed-in session, the exact Origin and the
page header, and takes only a target, read as Website check reads one; an
address no check may dial is refused at once. At most 50 sites are watched,
each a sealed vault record under an HMAC of its target, read strictly.
`GET /api/watch` lists them; `POST /api/watch/remove` needs a fresh code
(C111), and without it answers 428 and keeps the site.

The hourly loop checks each site not checked for six hours through the same
checker, address rule, saved roots and limits as Website check (C103), and
takes the same single slot and 5-second gap. One watched check and one of a
person's may wait for it; while both do, the one that did not have the last
turn goes first, so neither can keep the other from its own (ADR 0101,
ADR 0120). It
keeps the verdict, the first problem in a sentence of Rootwell's own chosen
by the finding's code, the code of every problem, and the served
certificate's fingerprint and end; no name or other text a server sent is
kept, and a name an older version kept is dropped (ADR 0100). What failed
comes first, then a server whose key was not seen, then the rest. A change is
told through the alert channels (C117): another certificate than the one last
told, or a problem not told yet, also on a site that has another one; a
problem that is gone is told again if it comes back (ADR 0114). A certificate
that ends soon, is outside its dates or is weak is told for itself, also when
another one of the chain was told for the same; a check that got no answer
forgets no problem, since it saw none (ADR 0115). A check that the end of the
run cut short is not recorded at all: that is no fault of the website, which
stays due (ADR 0124). A change counts as
told only once a channel delivered it, or when none is set up, and then also
when the vault cannot record it; otherwise the next check that still finds it
says it again. Trouble with one site's alert keeps no other site from its
check, and is named on the daemon's log. The message holds the target, dates
and Rootwell's sentences. The
first check after watching tells nothing.

Guarded by `TestSitesAreAddedOnceAndUpToTheLimit`, `TestASiteIsDueEverySixHours`,
`TestEachChangeIsToldOnce`, `TestAChangeNotDeliveredIsToldAgain`,
`TestASiteRecordIsReadStrictly`, `TestAnOlderRecordWithTheServedNameStillOpens`,
`TestNotifySaysWhenNothingArrived`,
`TestANewProblemIsToldOnASiteThatHasOneAlready`,
`TestAnOlderToldProblemIsSaidOnceMore`,
`TestWhatIsToldOfASiteCheckByCheck`,
`TestAPersonIsToldExactlyWhatTheyDoNotKnow`,
`TestTheSameProblemOfAnotherCertificateIsTold`,
`TestAProblemOfOneCertificateNamesIt`,
`TestLinuxEachCertificateThatEndsSoonIsTold`,
`TestTheMostImportantProblemOfAWatchedSiteComesFirst`,
`TestAlertTroubleIsNamed`,
`TestLinuxTheTroubleOfARunIsNamedWhenItsTimeEnds`,
`TestLinuxTheTroubleOfARunIsNamedWhenTheVaultFails`,
`TestLinuxTheEndOfARunIsNoFaultOfTheWebsite`,
`TestLinuxACopiedChainIsToldOnASiteThatEndsSoon`,
`TestLinuxASiteIsWatchedInCheckFormAndStoppingNeedsAFreshCode`,
`TestLinuxWatchedSitesAreCheckedEverySixHoursAsWebsiteCheckDoes`,
`TestLinuxAWatchedChangeNotDeliveredIsSaidAgain`,
`TestLinuxWatchedChangesGoThroughTheAlertService`,
`TestPeopleAndWatchedChecksTakeTurns`,
`TestLinuxPeopleAndARunOfWatchedChecksShareTheSlot`,
`TestAWatchedSiteAlertHoldsOnlyRootwellsOwnWords`,
`TestEveryProblemAWatchedSiteCanHaveHasRootwellsOwnSentence`,
`TestAWatchMessageSaysWhatChanged` and `scripts/test-website-check.mjs`.

## C117 — Alerts reach only the mail server named, over verified TLS, and Telegram; their secrets are sealed apart and changed only after a fresh code (ADR 0092, ADR 0101, ADR 0102, ADR 0114, ADR 0115)

`rootwelld serve` checks a minute after it starts and every hour, and sends
an alert 30, 14 and 7 days before a saved certificate ends and on the day it
ends, once per step and certificate, the nearest step only; a replaced
certificate gets none. A step counts as sent only when a channel delivered
it, and then also when the vault cannot record it: it is remembered and
recorded by a later run, not sent again every hour (ADR 0114), and until then
every run says so on the daemon's log. The page lists the last 60 sends; a
try that fails as one before it did takes its line, and so does a test of the
same channel, so no channel that is down and nobody who tests one pushes other
lines out (ADR 0115). All due
certificates go in one message, which names at most ten of them and three
places for each and counts the rest; text from a certificate loses its
control, format, line and paragraph separator characters and the `=?` that
starts an encoded word, and is cut at 200 characters.

Telegram is reached only at `api.telegram.org:443`, over TLS against the
public roots, with no environment proxy, no redirects and a time limit. Its
errors are four fixed sentences: never the URL, which holds the token, nor
Telegram's words. A message longer than 4000 UTF-16 units goes as at most ten
marked parts, split at line ends, so none passes Telegram's limit. E-mail
goes only over TLS, implicit or STARTTLS; a server without STARTTLS is left
before anything is sent, and its certificate must verify for its name
against the public roots alone or, when the owner chose one, only that one
self-signed authority saved in Certificates, named by its fingerprint. No
other saved authority vouches for it; one removed from Certificates vouches
for nothing, and the send stops before any lookup. Signing in is PLAIN over
that TLS only. The server's address,
and every address its name resolves to, must pass `netpolicy.Reachable`, the
rule Website check uses: loopback, link-local, metadata, multicast,
documentation and reserved ranges are never dialled. Sender and recipients
are bare addresses, at most ten; a line break in any setting or the subject
is refused. The subject is cut at 250 characters; unless it is printable
ASCII without `=?`, it is written as encoded words, one on each line of at
most 76 octets, so a reader shows it as it is. Each recipient has its own
line, and the body is quoted-printable: no header can be added and no line
passes 998 octets. Mail server text is never shown.

The settings and the secrets (mail password, bot token) are two sealed vault
records, read strictly; reading the settings opens no secret, and no answer
carries one. `GET /api/alerts` needs a signed-in session and the page header.
`POST /api/alerts/email`, `/telegram` and `/remove` need the exact Origin, the
header and a fresh code (C111): without it, 428 and nothing changes. A secret
is kept only when the page asks to keep it and sends none, and the mail
password only for the host, port, security, user and authority it was given
for; another one needs it typed again, and nothing changes. An authority not
saved in Certificates is refused. Turning a channel off
forgets its secret. `POST /api/alerts/test` needs a signed-in session, runs
one at a time, at most one every ten seconds and 20 in a UTC day (429 with
`Retry-After`).

Guarded by `TestEachStepIsSentOnceAndOnlyTheNearest`,
`TestANewEndDateStartsAgainAndTheRecordStaysSmall`, `TestDueIsSoonestFirst`,
`TestTelegramSendsOneMessageToTheChat`,
`TestTelegramRefusalsAreNamedWithoutTheToken`,
`TestTelegramSettingsAreCheckedBeforeSending`,
`TestTelegramConnectsOnlyToTelegram`, `TestEmailGoesOnlyOverVerifiedTLS`,
`TestEmailRefusesWhatItCannotVerify`, `TestEmailReachesOnlyAllowedAddresses`,
`TestEmailSettingsAreCheckedBeforeConnecting`,
`TestTheSecretsAreKeptApartAndNeverShown`, `TestAlertRecordsAreReadStrictly`,
`TestAlertsGoOutOnceAndRetryWhenNothingArrived`, `TestNoChannelSendsNothing`,
`TestOneChannelThatDeliversIsEnough`,
`TestPlainTextStaysOnOneLine`, `TestAKeptPasswordStaysWithItsServer`,
`TestTheMailAuthorityIsAFingerprintOrNone`,
`TestMailIsCheckedOnlyAgainstTheAuthorityChosenForIt`,
`TestLinuxTheMailServerTrustsOnlyTheAuthorityChosenForIt`,
`TestTelegramSplitsWhatIsTooLongForOneMessage`,
`TestAMailSubjectIsFoldedAndBounded`,
`TestANameIsNeverReadAsAnEncodedWord`, `TestEveryRecipientHasItsOwnLine`,
`TestAnAlertThatArrivedIsNotRepeatedWhenItCannotBeRecorded`,
`TestTwoAlertsThatCannotBeRecordedAreBothRemembered`,
`TestTheAlertLogKeepsOneLineForTheSameFailure`,
`TestWhichLineOfTheLogRepeatsAnother`,
`TestOneMessageListsABoundedNumberOfCertificates`,
`TestLinuxTestMessagesAreBoundedADay`,
`TestLinuxAlertSettingsNeedAFreshCodeAndNeverShowSecrets`,
`TestLinuxAlertInputIsRefused`,
`TestLinuxATestNeedsAChannelAndWaitsBetweenTries`,
`TestWorkbenchHasNoNetworkOrProcessImports`,
`TestPagesSeparateFileAndNetworkCapabilities` and `scripts/test-alerts.mjs`.

## C116 — A request's new key is made and kept in the vault, joins only its own certificate, and a renewal is bookkeeping (ADR 0091)

`POST /api/requests/create` needs a signed-in session, the exact Origin and
the page header. It takes a key kind (`ec-p256`, `rsa-2048`, `ec-p384`,
`rsa-3072` or `rsa-4096`) with either DNS names and IP addresses and optional
organization details, or `renews` and the fingerprint of a saved certificate,
and nothing else: an unknown field, a key or a password is refused. The names
are checked as the browser's request maker checks them (C63). `rootwelld`
makes the key with `crypto/rand`, one at a time, and keeps it in a sealed
record of its own, apart from the request, under an index that is an HMAC of
the key's public fingerprint (C107). No answer, list or log carries the key:
the page gets the request, which is public. At most 50 requests wait; a
stale page gets 409 and nothing is kept.

A renewal takes the certificate's DNS names, IP addresses, common name when
it is one of them, and its organization, locality, province and country, and
always a new key. One renewal waits per certificate; a certificate replaced
already, an authority or one with no names gets none.

Saving a certificate whose public key is a waiting request's saves the
request's key with it, after the same match check as a chosen key, and
deletes the request and its key in the same write; a key sent with it is set
aside. A finished renewal marks the certificate it renews replaced and gives
the new one its places and, when it has none, its owner, unless that one was
deleted or replaced meanwhile; end dates are not compared, since an early
renewal may end first. Any other replacement
needs the person's choice (`replaces`) and an older certificate that is
saved, not replaced, not an authority, names something, has every name the
newer one has, and ends first; otherwise 409 and nothing is saved. A replaced
certificate keeps its key and record; deleting its successor makes it current
again. Replaced is the person's record, never a claim about what a server
serves.

`POST /api/requests/delete` gives up a request and deletes its key only after
a fresh code (C111); without one it answers 428 and keeps both.

On the Request page, `request.js` reads key files and makes no request;
`request-keep.js` sends the typed names to `/api/requests/create`, after
`/api/inventory` for the list's count, and touches no file, worker or page
element.

Guarded by `TestGenerateKeptChecksLikeTheBrowser`,
`TestARequestKeepsItsKeyUntilItsCertificateFinishesIt`,
`TestARenewalTakesTheOlderCertificatesPlace`,
`TestAnEarlyRenewalThatEndsSoonerStillTakesThePlace`,
`TestACertificateWithAKeyGoCannotReadIsStillSaved`,
`TestAChosenReplacementMustCoverTheNamesAndLastLonger`,
`TestARequestNeedsItsOwnKeyAndGivingItUpDeletesTheKey`,
`TestARequestRecordIsReadStrictly`,
`TestLinuxARequestKeepsItsKeyAndItsCertificateFinishesIt`,
`TestLinuxARenewalIsMadeFromTheCertificateAndTakesItsPlace`,
`TestLinuxGivingUpARequestNeedsAFreshCode`, `TestLinuxRequestInputIsRefused`,
`TestPagesSeparateFileAndNetworkCapabilities`,
`scripts/test-certificates.mjs` and `scripts/test-request.mjs`.

## C115 — A chosen file is read by what it holds, and nothing in it is skipped (ADR 0089)

Add, Inspect and Convert read each chosen file with the engine's
`readFile`, never by its name: a PFX named `.bin` is a PFX. A file is a PFX,
certificates, one private key, or certificates with their key; each part
goes on in the strict form the existing readers and the server already
accepted, and the server's accepted input is unchanged. Beyond those forms a
file may carry a UTF-8 byte order mark, CRLF lines and printable text between
PEM blocks (OpenSSL's "Bag Attributes", "subject=" and "issuer=" lines), a
DER or PEM PKCS#7 certs-only bundle, an `EC PARAMETERS` block for its EC
key's own named curve, and an old OpenSSL `Proc-Type: 4,ENCRYPTED` RSA or EC
key with DES-EDE3-CBC or AES-CBC. Base64 inside a block stays strict. An
unknown block, a second key, a broken or unterminated block, a stray boundary
line, control characters, explicit or other-curve EC parameters, a P7B with
signers, content, revocation lists, attribute certificates, BER, more than 64
or duplicate certificates, and more than 16 MiB refuse the whole file, and
the page names the file that was wrong. An old-style key is opened only with
its password, by the standard library's reader of the format, after its
headers, cipher, size (64 KiB) and password (256 bytes) are checked; a wrong
password is named as wrong. Rootwell never writes that format. Inspect gives the key of a combined
file only to its one-shot key check and never shows it; Add sends it to the
server's existing key check as it would a chosen key file.

Guarded by `TestSplitReadsWhatToolsWrite`, `TestDecryptBoundsThePassword`,
`TestSplitRefusesAndNamesTheProblem`, `TestUnlockOpensOldStyleKeys`,
`TestKeyPreparesKeyFilesForTheStrictReaders`, `FuzzSplit`,
`TestParseReadsCertsOnlyBundles`, `TestParseRefusesWhatItDoesNotUnderstand`,
`FuzzParseCertsOnly`, `TestParseReadsOpenSSLBundles`,
`TestDecryptOpensEveryCipherWithItsPassword`,
`TestDecryptRefusesWhatItDoesNotRead`,
`TestDecryptAgreesWithTheStandardLibrary`, `FuzzDecryptLegacyKey`,
`TestDecryptOpensOpenSSLTraditionalKeys`, `TestIsPFXRecognisesContentNotName`,
plus `scripts/test-browser-wasm.mjs`, `scripts/test-certificates.mjs`,
`scripts/test-inspect.mjs` and `scripts/test-convert.mjs`.

## C114 — A backup holds no key and opens only with the key it was made under; restore keeps only what opens; rotation leaves the old key nothing in the current vault (ADR 0088, RW-04)

The Installation page downloads a backup with `POST /api/backup`, which
needs a signed-in session, a fresh code (C111), the exact Origin and the
custom header; GET, another site and a session without a fresh code get
405, 403 and 428, and nothing is copied. The server copies the whole vault in
one bbolt read transaction while Rootwell keeps running, so the copy is
consistent, and writes it as a compacted file of the live records only:
pages bbolt freed, such as a deleted key or a record sealed under an earlier
key, never go out. One backup is made at a time, and it goes only to the
session that asked, still signed in. It is sent as
`rootwell-backup-<UTC time>.db` and holds every live record as the vault
holds it, all sealed (C107): certificates, keys, accounts,
passkeys and Rootwell's certificate authority. It holds no instance key and
no plaintext, so it opens only with the key the vault had when it was made.
Without the key a backup still shows how many records of each kind it
holds, which certificates have a saved key, and roughly how large each
record is; never their content. A vault larger than 64 MiB gets 507 and is
copied on the server with the service stopped. That copy, like the one
`install.sh` makes before an upgrade, is the file itself: once the service
has closed the vault it holds the live records only (C122), and like a
backup it keeps what is deleted after it. `GET /api/installation` gives a signed-in page the covered
names, the authority's fingerprint, when the server certificate ends and how
many certificates are saved, and changes nothing.

`rootwelld restore <backup-file> <data-dir> <key-file>` writes only into an
empty data directory, made `0700` if it is missing, so it never replaces an
installation. It copies the backup to a temporary file there, syncs it, and
renames it into place; it keeps the vault only if it opens with the key and
every record in it opens too, and refuses anything Rootwell never writes:
something beside the one meta record, a bucket that is not a kind's, an ID
it does not make (ADR 0105). A record opens only under the kind and ID it was
sealed with, so nobody adds one without the key; an empty bucket named like a
kind Rootwell does not know holds nothing and is let through (ADR 0111).
Otherwise it removes it, a damaged backup too, so a refused restore leaves
nothing. It says that
recovery codes used since the backup, and the phone of that time, work
again. Without a key
file, it reads the instance key's recovery code at the terminal, and writes
the key file from it only after the restored vault opens with it.

`rootwelld key-rotate <data-dir> <key-file>` checks the key's directory, then
shows the new key's recovery code and changes nothing until the person types
`SAVED`, asked for as `init` does (C107). It writes the new key beside the old one as `<key-file>.new`. Then,
in one transaction, it seals every record again under a new data key wrapped
by the new key, and seals the index and one-time-code keys in the meta record
under it, so record IDs and the digests of setup and recovery codes stay as
they were. bbolt keeps the pages it replaced until they are reused, and those
held every record under the old key, so the vault rewrites the file with its
live records only right after the transaction (C122), and the command, with
the vault closed, rewrites it once more and says whether it could. Last, it
renames the new key
file over the old one. Afterwards the vault refuses the old key, a damaged
sealed key too, and nothing left in the file opens with the old key; a vault
never rotated opens as before. If the transaction reports an error, the new
key is removed only when the old one opens the vault; when neither does, as
when something else holds it, both are kept and the command says what to try.
A `.new`
file left by an interrupted rotation is named and never overwritten: the next
rotation refuses and says how to finish.
`rootwelld key-export <data-dir> <key-file>` prints the recovery code of the
key file only after the key opens the vault. `key-rotate` and `key-export`
refuse while `rootwelld serve` holds the vault, and all three commands refuse
a key file inside the data directory, or either path written with `..`, and
need an interactive terminal (C44, C107).

Rotation cannot reach copies made before it: such a backup still opens with
the old key and its old recovery code only. Nor can it take back what a
copy already in other hands holds with its key: the authority's key, the
saved keys and the alert secrets. `docs/RECOVERY.md` lists what to replace. The index and code keys are kept
rather than made again, so the old key still derives them, and with the
current file it can tell whether a certificate it already knows is kept
there; it opens no record.


The vault keeps records confidential, not fresh: someone who can write
`rootwell.db` without the key can put an older sealed record back, such as an
earlier password hash or a spent recovery code. The operating system keeps
the file writable by the service user only (C107).

Guarded by `TestRotationMovesEverySecretToTheNewKey`,
`TestADamagedSealedIndexKeyIsRefused`,
`TestABackupIsAWholeVaultThatOpensWithItsKey`,
`TestNothingSealedBeforeARotationStaysInTheFileOrItsBackups`,
`TestOneBackupAtATimeAndOnlyToTheSessionThatAsked`,
`TestLinuxInitShowsNoCodeForAKeyDirectoryOthersCanRead`,
`TestABackupNeedsAFreshCodeAndOpensWithTheInstanceKey`,
`TestTheInstallationPageSaysHowBrowsersReachRootwell`,
`TestLinuxKeyExportPrintsTheCodeOfTheKeyThatOpensTheVault`,
`TestLinuxKeyRotationNeedsSAVEDAndLeavesOnlyTheNewKey`,
`TestLinuxRestoreWritesABackupOnlyIntoAnEmptyDirectoryAndOnlyIfItOpens`,
`TestLinuxRestoreChecksEveryRecordAndSaysWhatComesBack`,
`TestLinuxARotationThatFailedNeverLosesTheKeyInUse`,
`TestCheckOpensEveryRecordAndRefusesWhatRootwellNeverWrites`,
`TestOfflineCommandClassificationAndNoSecretArgv`,
`TestPagesAndScriptsNeedASignInAndWorkersReachNoNetwork` and
`scripts/test-rootwelld-auth.mjs`.

## C113 — A passkey stands in for the phone code only for this site's name, a verified person and a one-time challenge (ADR 0088)

A passkey (WebAuthn) is an optional second factor beside the phone code. It
resists phishing: the browser lets it sign only for the name it was made on,
so a look-alike site gets nothing it can use. After the password, a passkey
stands in for the phone code; when signed in, it counts as a fresh code
(C111). The phone stays mandatory, and the phone and the recovery codes stay
the way back. That is also the limit: a person who has a passkey can still be
tricked into typing a phone code on another site.

An account keeps at most ten passkeys. Adding one, with an optional name of
up to 64 printable characters, or removing one needs a fresh code, counts a
revision of the account and ends its other sessions (C109). A setup code that
replaces an account's sign-in removes its passkeys too, since the device that
holds them may be lost (C108).

The relying party is the name in the request's Host: `localhost` or a DNS
name added with `serving-names` (C112). Browsers allow no passkeys on an IP
address, so there the server refuses with 409 and the pages offer none. A
passkey made on one name does not work on another: one added on `localhost`
does not sign in on `rootwell.lan`.

Each ceremony gets a challenge of 32 random bytes, kept with the session in
memory, for one purpose (sign-in, fresh code or adding a passkey). It is good
for two minutes, and the first answer uses it up, right or wrong.
`internal/passkey`, in the tree with no new dependency, then checks:

- the browser's record: the right ceremony, this challenge, an origin of
  exactly `https://` and the Host, and not from inside another site's page;
- the authenticator's data: made for this name, with the person present and
  verified by a fingerprint, a face or a PIN;
- the key: ES256, Ed25519 or RS256 of 2,048 to 8,192 bits, nothing else;
- the signature, by the passkey the account added, over that data and the
  browser's record;
- the signature count: where the authenticator keeps one, a count that does
  not grow is refused, since the passkey may have been copied.

Attestation is neither asked for nor trusted: any format is accepted and its
statement is never read. A passkey proves only that the authenticator added
earlier signs again, for this name, after the person unlocked it. The
authenticator's CBOR is read strictly: definite lengths only, no tags or
floats, at most 8 levels and 64 items, and no duplicate keys. The account
record keeps each passkey's ID, public key, algorithm, count, name and dates;
its private key never leaves the authenticator. The WebAuthn user ID is an
HMAC of the account name under the vault's index key, so it says nothing
about the name. Only a session past the password learns whether the account
has a passkey and which IDs it may use. A refused answer counts as a wrong
code (C109, C110).

Guarded by `TestEachAlgorithmRegistersAndSignsIn`,
`TestTheBrowsersRecordMustBeThisCeremonyOnThisOrigin`,
`TestTheAuthenticatorMustBeForThisNameAndVerifyThePerson`,
`TestOnlyTheThreeAlgorithmsAreAccepted`,
`TestOnlyASignatureOfThisChallengeByThisPasskeyCounts`,
`TestACountThatDoesNotGrowIsRefused`, `TestCBORIsReadStrictly`,
`FuzzDecodeCBOR`, `FuzzVerifyRegistration`,
`TestPasskeysSignInAndStandInForAFreshCode`,
`TestPasskeyAnswersAreBoundedAndNamed`,
`TestPasskeysAreAddedUsedAndRemovedWithTheirRevisions` and
`scripts/test-rootwelld-auth.mjs`.

## C112 — Rootwell answers only over TLS 1.3, only to its covered names, and its authority signs only for them (ADR 0088)

`rootwelld serve` speaks HTTPS only, with TLS 1.3 only. Go's defaults choose
the key exchange, the hybrid post-quantum X25519MLKEM768 first. A TLS 1.2
client is refused, and plain HTTP to the port gets nothing usable. The server
listens on port 4180 of `127.0.0.1` and `[::1]` (C33), and on each
`--listen <address>` as well. A `--listen` address must be an IP address: a
loopback, unspecified (`0.0.0.0`, `::`) or multicast address, or a name,
refuses the start. Rootwell listens there only if its certificate covers the
address, or if it shows a certificate of the operator's (C125), whose name may
lead to it; otherwise it says that it does not, and starts without it. That is
decided at each start. It never listens on every address.

The covered names are `localhost`, `127.0.0.1` and `::1`, always, and the
names added with `rootwelld serving-names`: IP addresses, or DNS names of at
least two labels, such as `rootwell.lan`; no wildcards, and no one-word name
but `localhost`, since a limit for `lan` or `com` would cover every name below
it. At most 16 names in all. Every request must come over TLS and carry
one of them, or the name of the operator's certificate (C125), with `:4180` as its Host; any other name, port or spelling gets
400, so a rebound DNS name or another port reaches nothing (audit RW-02).
Every change must carry an Origin of exactly `https://` and that same Host, so
a page on one name cannot act on another. A name that is not loopback gets
HSTS for a year, without subdomains; loopback names get none, because on
`localhost` it would force HTTPS on every other local port of the machine.

The first start makes Rootwell's own certificate authority in the vault, one
sealed record with its key (C107): P-256, ten years, name-constrained to the
covered names, path length zero, and for server certificates only, so its key
cannot sign for any other name. A DNS limit also covers the names below it,
so the authority excludes those too: its key cannot sign for
`mail.rootwell.lan` either. Only a covered name with another covered name
below it keeps its subdomains, or that other name would be refused. It signs a 90-day P-256 server certificate for
exactly those names. The running server checks every six hours and replaces
that certificate 30 days before it ends, or when it no longer matches the
names, without a restart; it writes to the vault only then.
`/rootwell-ca.pem` gives the authority's certificate to anyone, and every
start prints its SHA-256 fingerprint, so a person trusts it once, after
comparing the two. `serving-names <data-dir> <key-file> [name]...` runs only
with the service stopped and replaces the added names; with none it goes back
to the loopback names. It always makes a new authority, since an authority's
names are fixed, and prints the new fingerprint: browsers must trust the new
one. A refused name changes nothing. It prints no secret, so it needs no
terminal (C44).

The authority is trusted only where a person trusted it, and publishes no
revocation list. Browsers share the cookies of a name among all its ports, so
another web server opened at `localhost` may receive the session cookie. The
cookie alone opens nothing (C123, RW-02).

Guarded by `TestOnlyHTTPSToTheConfiguredNamesIsServed`,
`TestTheServerSpeaksTLS13OnlyAndTheAuthorityVerifiesIt`,
`TestListenTakesOnlyCoveredHostAddresses`,
`TestListenLoopbackHoldsBothAddresses`,
`TestLinuxServingNamesMakeANewAuthorityForThoseNames`,
`TestOfflineCommandClassificationAndNoSecretArgv`,
`TestTheFirstStartMakesAnAuthorityForThisHostOnly`,
`TestTheServerCertificateIsReplacedAMonthBeforeItEnds`,
`TestNewNamesMakeANewAuthority`,
`TestTheAuthorityKeyIsSealedAndTheRecordReadStrictly`,
`TestNamesAlwaysIncludeLoopbackAndRefuseBadInput`,
`TestTheServerCertificateVerifiesForEveryNameAndNothingElse`,
`TestTheAuthorityCannotSignForOtherNames`,
`TestANameBelowAnotherStillVerifies`,
`TestRenewalIsDueBeforeTheEndOrWhenNamesChange`,
`TestTheFingerprintReadsLikeABrowserShowsIt`,
`TestThePackageOpensNoSocket` and `scripts/test-container-volume.sh`.

## C111 — A key leaves, a key is deleted, or sign-in changes only after a fresh code (ADR 0088)

A signed-in session is fresh for ten minutes after a phone code, a recovery
code or a passkey (C113). Signing in counts, and so does a code entered in
the dialog that sends it to `/api/fresh`, or a passkey used from its
**Use a passkey** button. Without a fresh code the server answers 428 and
does nothing when asked to:

- download a key, with its certificate or alone: in the ZIP for nginx and
  Apache, in a PFX for Windows and IIS, or by itself, always locked with the
  download password (20 to 128 printable characters); a PFX leaves out the
  self-signed root and holds RSA and ECDSA keys only;
- delete a certificate that has a saved key (audit RW-10), or give up a
  request whose new key Rootwell keeps (C116);
- change the password, move to a new phone, make new recovery codes, or add
  or remove a passkey;
- download a backup of the whole vault from the Installation page (C114);
- save an alert channel or turn one off (C117), or stop watching a website
  (C118).

The Certificates, Account and Installation pages then ask for a code in a
dialog (`fresh.js`) and send the same request once more; Cancel changes
nothing.
Nothing else asks: a public download, notes, adding a key to a saved
certificate and deleting a certificate without a key need only a signed-in
session. No request asks for the account password again, except a password
change, which also needs the current one; the certificate API refuses a
password field. A wrong code in the dialog counts against its session only
(C110): five end the session, and a recovery code used there is spent; the
dialog then says how many are left before the page goes on. A fresh code moves
the session to a new token, so a copy of the old token, taken earlier, gains
nothing from it.

Guarded by `TestAFreshCodeGuardsChangesToHowTheAccountSignsIn`,
`TestAFreshCodeMovesTheSessionToANewToken`,
`TestPasskeysSignInAndStandInForAFreshCode`,
`TestABackupNeedsAFreshCodeAndOpensWithTheInstanceKey`,
`TestLinuxCertificatesLiveInTheVaultAndSurviveARestart`,
`TestLinuxACertificateWithoutAKeyIsDeletedWithoutAFreshCode`,
`TestCertificateRequestsRefuseAPasswordField`,
`TestLinuxAPFXForWindowsHoldsTheChainAndTheKey`,
`TestLinuxGivingUpARequestNeedsAFreshCode`,
`TestLinuxAlertSettingsNeedAFreshCodeAndNeverShowSecrets`,
`TestLinuxASiteIsWatchedInCheckFormAndStoppingNeedsAFreshCode`,
`scripts/test-certificates.mjs` and `scripts/test-rootwelld-auth.mjs`.

## C110 — Every try without a full sign-in counts, per known device or per name and source (ADR 0088, ADR 0112, ADR 0115, ADR 0124)

A wrong password, phone code, recovery code or passkey answer counts against
the account name, which allows 5, and against the source address, which
allows 20; an IPv6 address counts by its /64, and every loopback address
(`127.0.0.0/8`, `::1`) counts as one, since any process on the server can
send from any of them. Each failure past the allowed ones makes the next try
wait: one minute, then twice as long each time, up to fifteen. A waiting name,
address or device gets 429 with `Retry-After`, and nothing is checked.

Each try counts as a failure before it is checked, under one lock, and is
given back when it fails for a reason that is not the guess, such as a busy
server, a full session table, an account that changed meanwhile or a vault
that cannot be read; the hour it began goes with it. A right code that could not be saved is not a wrong one, in a
setup or for a new phone either, and the page says what happened. A right
password stays counted until a code follows it: the password
step's try then pays for the first code, which goes on without a wait and
without a second count, and a complete sign-in gives it back. So someone who
has only the password gets no more tries than someone who guesses it (review
of 18 December 2026). Tries sent together therefore cannot all pass before
one is counted: a session takes at most five wrong codes however they
arrive, and a right code cannot bring back a session that wrong codes ended
meanwhile.

**Known devices.** A browser that signs in completely, with a code or a
passkey after the password, is known for 30 days from then. The account keeps
only a SHA-256 made from its page key (C123), another one than its sessions
are compared with, for at most ten devices, in its sealed record. A password
change or a setup forgets every device but the browser that made it, which has
just shown as much as a sign-in does. While a request carries a page key the
account knows, its failures count against that device alone, which allows 5,
and not against the name or the address. So guesses at the name from anywhere,
or failures from the owner's own address (everyone on the server itself shares
`127.0.0.1`), cannot lock the owner out of a browser that signed in before.
Two page keys count as none. Being known opens nothing; it only chooses which
limit counts.

**What no limit holds back.** A setup code counts nowhere: it is 120 random
bits and is checked before any costly work, so nothing is won by guessing,
and no process on the server or elsewhere can keep the owner from setting up
or recovering. The new phone's code in a setup, and a fresh code or passkey
in a signed-in session, are held back only by their session, which five wrong
ones end.

A complete sign-in costs nothing (audit RW-07): it forgets the name's
failures, and so does a fresh code. Failures are forgotten an hour after the
last. One password check (Argon2id, 64 MiB) runs at a time; a request waits
up to five seconds for it, and a busy answer is not a failure. Browsers that
have shown nothing yet queue among themselves first, and only the one in front
joins the rest. So however many of them come at once, a known device, a
signed-in session and a right setup code wait for one of them at most.

**Floods.** Addresses, names and known devices are counted in three tables
of their own, each of at most 4,096 entries, so a flood in one never pushes
out the others (review of 16 December 2026). A full table first drops the
counts that are forgotten anyway. The address table then drops the address
whose last failure is oldest among those not waiting. The name and device
tables never drop a count before its hour is up: no flood of other names or
addresses can start a name's or a device's count again. Every valid name is
counted alike, whether an account has it or not. One thing tells them apart: a
complete sign-in forgets its name's failures, so someone who keeps trying a
name can see that its owner signed in meanwhile. Only complete sign-ins make known devices, so nobody else
can fill their table.

No name and no device ever goes uncounted. Those a full table has no room for
are counted together, as one: 5 failures among all of them, then the same
growing wait. A name that gets a count of its own later starts from that
shared count until it is forgotten, so its own is never lower than what was
tried at it. Only an address goes uncounted, when every address in a full
table waits: whoever filled it has more addresses than it holds, and the
names still count. So a flood keeps the owner out only of a browser that
never signed in, while it lasts and up to an hour after; a known device, a
fresh code, a setup code and a restart all still work.

Guarded by `TestOnlyFailuresCountPerNameAndPerSource`,
`TestAFullNameTableCountsTheRestTogether`,
`TestAFullNameTableStillCountsTheOwnersName`,
`TestAFloodNeverGivesANameMoreTries`,
`TestATryGivenBackLeavesWhatLaterOnesCounted`,
`TestARightPasswordCountsUntilACodeFollows`,
`TestACodeThatWasNotCheckedCostsNothingMore`,
`TestCodeGuessesSentTogetherAreCountedOneByOne`,
`TestARightCodeDoesNotReviveAnEndedSession`,
`TestTheOwnerSignsInAsSoonAsAWaitEnds`,
`TestAKnownDeviceIsNotLockedOutByOthers`,
`TestAPasswordChangeKeepsThisBrowserKnown`,
`TestSomeoneKnownWaitsForOneStrangerAtMost`,
`TestAFloodOfPasswordChecksHoldsBackNoOneKnown`,
`TestLinuxAFloodOfPasswordChecksHoldsBackNoCertificateWork`,
`TestATryTheServerCouldNotCheckIsGivenBack`,
`TestASignInTheAccountChangedUnderLeavesNoCounts`,
`TestATryGivenBackDoesNotBeginTheHourAgain`,
`TestACodeThatCouldNotBeSavedIsNotAWrongOne`,
`TestAPasswordChangeLeavesNoCounts`,
`TestWrongSetupCodesHoldNobodyBack`,
`TestFiveWrongNewPhoneCodesEndTheSession`,
`TestDevicesAreKnownForAWhileAndForgottenWithThePassword`,
`TestACompleteSignInForgetsTheNamesFailures`,
`TestEveryLoopbackAddressIsOneSource`,
`TestAFloodNeverStartsANameOrDeviceCountAgain`,
`TestAFullTableKeepsTheOwnerInAndTellsNoName`,
`TestNothingHoldsBackASetupOrAFreshCode` and
`scripts/test-rootwelld-auth.mjs`.

## C109 — Sign-in takes a password and a one-time code, and sessions stay short and in memory (ADR 0088, ADR 0115)

Sign-in has two steps: the name and password, then, within five minutes, a
six-digit phone code (RFC 6238: SHA-1, 30 seconds, one step of drift either
way) or one recovery code; a passkey the account added may stand in for the
phone code (C113). A phone code is refused once its step, or a later one,
has been used; a recovery code is taken off the list when it is used.
A right phone code is answered with nothing; a right recovery code, at
sign-in or in the fresh-code dialog (C111), with how many are left, and the
page says so before it goes on, so the codes do not run out unnoticed. The
count is what the signed-in Account page shows already.
Until both steps pass, a session reaches only the sign-in endpoints, never a
page, a script or the certificate API. A setup session has fifteen minutes to
confirm its phone, and reaches nothing else either.

A session token is 256 random bits. The server keeps only its SHA-256, in
memory, so a restart signs everyone out. The cookie is
`__Host-rootwell_session`: Secure, HttpOnly, SameSite=Strict, path `/` and no
domain. Every step, and every fresh code (C111), issues a new token and ends
the old one, and a request carrying two session cookies counts as having none,
and so does one without the page key the session began with (C123). A new
token keeps the session's start, so the eight hours still count from the
sign-in, also after a new phone, new recovery codes or a passkey added or
removed. A signed-in session ends after 15 minutes without use and 8 hours at
most; asking for its status (`GET /api/session`) and loading a page are not
use, and a page says itself that it is in use (C123). Five wrong codes end a
session. At most 64 sessions are kept. When the table is full, one of the same
account's sessions that has shown no more than the new one makes room: the one
that has shown least first (the password alone, then a complete sign-in, then
a setup code), then the oldest. So sign-ins that stop at the password never
end a signed-in session or a setup, a setup code always finds room, since it
is the way back when someone else holds the account, and no other account's
session is ever ended for it. The limits (C110) keep sign-ins that stop at the
password too few to push out one that waits for its code.

Sign-out ends only its own session. A password change ends every session of
the account, this one too. Moving to a new phone, making new recovery codes,
adding or removing a passkey, or using a setup code for an existing account
ends every other session and gives this one a new token. A setup under way is
the one exception: it rests on its setup code alone and is the way back when
someone else holds the account, so nothing they change there ends it. A
session that a setup ended is not brought back by a change that was being
answered meanwhile. The cookie travels only over HTTPS (C112).

Guarded by `TestSignInTakesThePasswordThenACode`,
`TestCodesMatchRFC6238AndAreNeverAcceptedTwice`,
`TestSignInTakesThePasswordThenOneCodeOnce`,
`TestSessionsEndWhenIdleOrOldAndAStatusCheckIsNotUse`,
`TestTheSessionCookieIsHostOnlySecureAndStrict`,
`TestTheSessionTableIsBoundedWithoutEndingOtherAccounts`,
`TestSignInsThatStopAtThePasswordEndNoSignedInSession`,
`TestASetupFindsRoomAmongSignedInSessions`,
`TestNothingChangedInTheAccountEndsASetup`,
`TestAChangeDoesNotBringBackASessionASetupEnded`,
`TestAChangeKeepsTheEightHoursFromTheSignIn`,
`TestAPasswordChangeEndsEverySession`,
`TestANewPhoneKeepsThisSessionAndEndsTheOthers`,
`TestNewRecoveryCodesReplaceTheOldOnes`,
`TestARecoveryCodeSaysHowManyAreLeft`,
`TestPasswordPhoneAndRecoveryChangesCountARevision`,
`TestPasskeysSignInAndStandInForAFreshCode`,
`TestCertificatesPageAndItsScriptsRemainBehindReadyAccess` and
`scripts/test-rootwelld-auth.mjs`.

## C108 — Accounts live in the vault, and only a setup code from the server makes or resets one (ADR 0088)

Each account is one sealed vault record (C107): its name, an Argon2id hash of
its password (64 MiB, three passes, four lanes), its phone key, the last
phone-code step it used, keyed digests of its recovery codes, the public keys
of its passkeys (C113), and a revision.
No name, password, phone key or recovery code reaches the disk in the clear,
and a record with an unknown field is refused. One-time codes are digested
under a key the vault derives for them alone, which differs between
installations. This release has one account (`MaxAccounts`).

A name is 1 to 64 letters and digits, with `.`, `-` and `_` allowed after the
first, and is compared without case. A password is at least 15 characters,
not a common one or a short pattern repeated, and at most 1,024 bytes: one
limit everywhere (audit RW-09). A wrong name gets the same answer, after the
same work, as a wrong password, from the first one after a start. A device
cookie (C110) is looked up with the same work whatever name comes with it, so
how long an answer takes, also a refused one, does not tell which names exist.

There is no default password and no open sign-up. `rootwelld init` prints a
setup code once the key's recovery code is saved, and `rootwelld setup-code`
makes a new one with the service stopped. A setup code is 120 random bits,
kept only as a keyed digest; it works once, for 24 hours, and a new one
replaces the last. Without a name it makes the first account and is refused
once one exists. With an account's name it works only for that name,
replaces the account's password and phone, and removes its passkeys, since
the device that holds them may be lost. The code is printed as a link,
`https://localhost:4180/setup#code=...` (with `&name=` for an account's
reset), and nowhere else. The link is the last line; at another address the same
link works with that address in it. The instance key's recovery code stands under
a heading of its own and says it is not the setup code and never goes in a browser
(ADR 0126). The setup code rides in the fragment,
which browsers never send, so it reaches no request line or log; the setup
page moves it into the
form and removes the fragment from the address bar and the history. Before
the first account, `/login` leads to `/setup`: on a self-hosted server,
that no account exists yet is no secret. The setup page checks the code,
the name and the password, then shows a new phone key as a QR code and as
text. The account is written only when the phone shows a right code, in the
same write that spends the setup code, so no account ever signs in with a
password alone. Ten recovery codes of 80 random bits are then shown once;
earlier ones stop working.

Guarded by `TestASetupCodeMakesTheFirstAccountOnce`,
`TestASetupCodeStopsWorkingAfterADay`,
`TestASetupCodeForAnAccountReplacesItsSignIn`,
`TestPasskeysAreAddedUsedAndRemovedWithTheirRevisions`,
`TestTheAccountIsSealedAndReadStrictly`,
`TestAnAccountRecordWithAnUnknownFieldIsRefused`,
`TestNamesAreComparedWithoutCase`, `TestAnUnknownNameTakesTheSameWork`,
`TestPasswordsHashAndVerifyWithOneLimit`,
`TestTheCommonPasswordListIsThePinnedOne`,
`TestBootstrapCodesAreLongAndKeyed`, `TestRecoveryCodesWorkOnceInAnyCase`,
`TestNewSeedsDrawAsAuthenticatorQRCodes`,
`TestSetupSavesTheAccountOnlyOnceThePhoneIsConfirmed`,
`TestLinuxInitNeedsSAVEDAndLeavesAWorkingSetupCode`,
`TestSavedIsAskedForUntilItIsTyped`,
`TestLinuxSetupCodeMakesTheFirstAccountOrReplacesItsSignIn` and
`scripts/test-rootwelld-auth.mjs`.

## C107 — Certificates live in the vault, opened by an instance key kept apart (ADR 0088)

The Certificates page's list lives in `rootwell.db`, a bbolt file in the
private data directory. Every record is sealed with AES-256-GCM under its own
random key, which is wrapped under a key derived from the instance key with
HKDF-SHA256. Both seals are bound to the vault, the record's kind, its ID and
its revision, so a record moved, replayed at another revision or changed by
one byte is refused. Record IDs are HMACs of the fingerprint under another
derived key, so the file does not list domain names, and the same certificate
gets a different ID in another vault (audit RW-12). No plaintext, fingerprint
or name reaches the disk. A failed write keeps nothing. The certificate list
counts its own changes, in a record of its own, and every change names the
count the page read, so a stale page gets 409; a write outside the list, such
as a sign-in, leaves an open page current. A private key is a record of its
own: listing never opens one, and only a download borrows it (RW-11). The list
holds at most 500 certificates; nothing else limits how many writes the vault
takes (RW-01).

The instance key is 32 random bytes in a `0600` file of the service user, in
a private `0700` directory outside the data directory; `init`, `serve`,
`setup-code`, `key-restore`, `serving-names`, `key-export`, `key-rotate` and
`restore` refuse a key file inside it, so a copy of the data never carries
its key: by the paths as given, and then by what the data directory holds,
so the key file or its directory reached another way, by a link, a hard
link or a container's bind mount, is refused too, as is a data directory of
more than 1,000 entries (ADR 0104). Another key cannot open the vault. `rootwelld
init` never replaces a key file or a vault. It shows the key's recovery code
(`RW1-` and grouped base32 with a check) once, and makes the key file and the
vault only after the person types `SAVED`, in capitals or not. Any other answer is
asked about again, and no answer, as after a lost connection, makes nothing
(ADR 0126); then it prints a setup code for the
first account (C108). `rootwelld key-restore <data-dir> <key-file>` reads the
key's recovery code from the terminal and rebuilds a lost key file only after
the code opens the vault in that data directory. It writes nothing for a code from another
installation, while `rootwelld serve` holds the vault, or over an existing key
file. The vault opens only in a `0700` directory owned by the service user,
and one process holds it at a time. `rootwelld` runs only on Linux: elsewhere
`init`, `serve` and the offline commands refuse and make nothing.

Account passwords unlock no data; they only sign in (C108). The running
service holds the instance key, so a compromised live host reveals the keys.
Swapping in a whole older `rootwell.db` is not detected (RW-13). Losing both
the key file and the recovery code loses every saved certificate and key.
A backup is a sealed copy of the whole vault, without the instance key;
`rootwelld restore` puts one back, `key-rotate` moves the vault to a new
instance key, and `key-export` prints the key's recovery code again (C114).

Guarded by `TestRecordsRoundTripWithRevisionsAndGenerations`,
`TestAFailedUpdateKeepsNothing`, `TestAnotherKeyCannotOpenTheVault`,
`TestCreateNeverReplacesAndOpenNeverCreates`,
`TestASealedRecordMovedOrChangedIsRefused`,
`TestAChangedRevisionOrByteIsRefused`, `TestNoPlaintextOrNameReachesTheDisk`,
`TestIndexesDifferBetweenVaultsAndKinds`, `TestMalformedInputsAreRefused`,
`TestRecoveryCodeRoundTripsAndRefusesDamage`,
`TestTheCheckedVaultNeedsAPrivateDirectory`,
`TestTheKeyFileIsPrivateAndNeverReplaced`, `FuzzOpenSealedRecord`,
`TestSaveListsTheCertificateAndRefusesAStalePageOrADuplicate`,
`TestWritesOutsideTheListLeaveAnOpenPageCurrent`,
`TestAKeyIsSavedApartAndOnlyALoanOpensIt`,
`TestARecordMovedToAnotherCertificateIsRefused`,
`TestTheListStopsAtItsLimit`, `TestStoredRecordsHoldNoUnknownFields`,
`TestContainerVolumeDrill`,
`TestLinuxCertificatesNeedAReadySessionAndThePageHeader`,
`TestLinuxCertificatesLiveInTheVaultAndSurviveARestart`,
`TestLinuxInitNeedsSAVEDAndLeavesAWorkingSetupCode`,
`TestSavedIsAskedForUntilItIsTyped`,
`TestNonLinuxInitCreatesNothing`, `TestNonLinuxOfflineCeremonyFailsClosed`,
`TestKeyRestoreRebuildsTheKeyFileAndNeverReplacesOne`,
`TestTheKeyStaysOutOfTheDataHoweverItIsReached`,
`TestAPathThatGoesUpIsRefused` and
`TestInitRefusesAKeyDirectoryThatLeadsIntoTheData`.

## C106 — PFX import cannot bypass public/key custody boundaries (ADR 0087)

The bounded PFX decoder (the profile of C57, widened by ADR 0089) runs in a
dedicated one-shot browser worker; the server accepts only the existing
certificate/encrypted-key contract. A PFX without a password opens with an
empty one. A refusal the engine names (wrong password, unsupported
protection, no integrity check) leaves the worker as a short code only, so
the page never blames the password for a format it does not read. The worker
refuses a message with an origin or a source before its engine starts, and
closing the Add dialog stops it (ADR 0106).
Raw PFX byte copies, passwords, plaintext keys and private metadata never enter
pending preview or public output; file references/digests bind the source.
All related certificates are retained, included roots
are not trusted, and both worker and server recompute matching identity.
Temporary encryption uses the existing reviewed exporter and crypto/rand;
source/file digest, not randomized ciphertext, binds Check/Save. Ready-first
transfer, no network/storage, scoped deadlines, strict output, cancellation and
owned-buffer clearing protect the browser boundary; invalid/stale/late work
cannot publish or start a Save. What is saved goes into the vault like any
other Save (C68, C107).

Guarded by `TestPreparePreservesPublicCollectionAndOnlyEncryptsMatchingKey`,
`TestPrepareRefusesWrongPasswordTamperAndUnrelatedWithoutPartialMaterial`,
`TestPrepareOpensLegacyWindowsAndPasswordlessPFX`,
`FuzzPFXImportNoPartialSecret`, `TestPFXImportPreparationHasNoNetworkOrCustodyAuthority`,
`TestCertificatesPageAndItsScriptsRemainBehindReadyAccess`,
`TestLinuxCertificatesLiveInTheVaultAndSurviveARestart`,
`TestCertificateSavePublicationNeedsCurrentSessionAndCancellation`,
`scripts/test-certificates.mjs` and `scripts/test-certificate-pfx-worker.mjs`.

## C105 — Saved navigation cannot grant a website connection (ADR 0086)

Retired on 22 November 2026 with the page rebuild: the handoff of a saved
certificate from Certificates into Website check is gone. Certificates now only
links to Website check with the name after `#`, which fills in the name
(`scripts/test-website-check.mjs`); the check itself stays under C103.

## C104 — Expected files cannot repair or replace a live chain verdict (ADR 0085)

Retired on 22 November 2026 with the page rebuild: Website check no longer
compares expected files. The API still accepts only a target and confirmation,
never certificates, fingerprints, keys or trust
(`TestWebsiteComparisonCannotUploadCertificatesOrTrustToAPI`), and issuer
checks still locate a broken signature at its exact depth
(`TestIssuerChecksLocateExactBrokenSignatureAtEachDepth`).

## C103 — Website diagnosis has explicit bounded network authority (ADR 0084)

Website observation is a separate explicit ready-session capability, not a
network path from the file pages (Inspect, Convert, Request) or the offline
`rootwell` Workbench. A target is a DNS name or IP address with an optional
port; paths, credentials and queries are refused. All bounded DNS answers must
be allowed: public or private, never loopback, link-local, metadata, reserved
or IPv4-embedding transition addresses (ADR 0090). At most three connections
go to validated numeric addresses, and the name remains SNI. One of them may
ask a server that refused a current greeting whether it takes RSA key
exchange; it ends at the answer, before any key is exchanged, and shows no
certificate (ADR 0121). One global
in-flight observation, a 5-second interval, deadlines and socket byte bounds
apply. The next one may begin once the check is over, whether or not anybody
takes its answer (ADR 0124). One person's check may wait for its turn, up to 35
seconds; a second beside it is refused, and one whose session ends or whose
request is given up while it waits connects to nothing (ADR 0120). A stop
signal ends the wait too, and no check begins after it. No application
data, credentials, proxy, redirects or certificate-URL retrieval is sent.
Native non-Linux production calls refuse before network work. Peer roots do
not become trusted; only self-signed authorities the owner saved in
Certificates may end a path, and a check saves nothing. Issuer names alone
cannot create a signature link. Every finding names the certificates it is
about; failures name only the canonical target and the dialed address. A
handshake that stops after the certificates, before it is complete, is never
verified: nothing then shows that the server holds the key (ADR 0100). Path,
hostname and current dates remain separate facts. No result is published
after the original session is lost; nothing is persisted. The page has no
sample websites; each press of Check sends one request with the fixed
confirmation the API requires, and an empty entry sends nothing. After a
check the page reads the kept certificates with the signed-in list request
Certificates makes, and calls one the certificate the site sends only by its
whole SHA-256 fingerprint; a name only finds the kept certificate the site
should send, and an unreadable or late list leaves the result as it is
(ADR 0097). It recommends putting a kept certificate on the server only while
browsers accept it: for one that has not started it says from when, and for
one that has ended it says to renew it (ADR 0113).

Guarded by `TestTrustedPathDoesNotNeedServerSentRoot`,
`TestSameIssuerNameCannotForgeSignatureLinkOrTrust`,
`TestMissingIssuerAndPeerRootCannotCreateTrust`,
`TestNameAndDatesAreSeparateFromPathLinks`,
`TestPresentationOrderDoesNotDeterminePath`,
`TestCrossSignedIssuerAmbiguityIsNotMissingOrWrongSignature`,
`TestMalformedAndBoundedInput`, `TestTargetIsAnOriginNotAFetchURL`,
`TestOwnMachineLinkLocalAndReservedAddressesAreRefused`,
`TestFailuresSayWhatHappened`, `TestClassicRetryWhenTheGreetingIsDropped`,
`TestAServerThatTakesOnlyRSAKeyExchangeIsNamed`,
`TestRSAKeyExchangeIsAskedAboutAndNeverUsed`,
`TestTheQuestionStaysWithinThreeConnections`,
`TestAQuestionAskedForAnEndedSessionSaysNothing`,
`TestMoreCertificatesThanRootwellReadsAreNamed`,
`TestIncompleteHandshakeStillShowsCertificatesAndRepeatsAreNamed`,
`TestAServerThatCannotProveItsKeyIsNeverVerified`,
`TestSavedRootTrustsAPrivateChainAndNothingElse`,
`TestOlderChainAndSentRootAreNotProblems`,
`TestMissingIntermediateNamesTheIssuer`,
`TestWebsiteCheckTrustsOnlyRootsSavedInCertificates`,
`TestWebsiteFailuresAreExplainedWithoutPeerText`,
`TestRealSyntheticTLSIsPinnedSNIOnlyAndSeparatelyVerified`,
`TestRefusalsHaveNoDialOrPartialReport`, `TestWebsiteConsentExactAndNoSecrets`,
`TestTheLineHasOnePlaceOfEachKindAndNobodyStaysInItForNothing`,
`TestOneKindOfCheckTakesTurnAfterTurnAlone`,
`TestAPersonsCheckMayWaitForTheLongestLineThereIs`,
`TestAPersonsCheckWaitsInLineAndEndsWithItsSession`,
`TestTheAnswerToACheckMayComeLaterThanOthers`,
`TestThePageWaitsLongerThanACheckCanTake`,
`TestAnAnswerNobodyTakesKeepsNoSlot`, `TestAStopBeginsNoCheck`,
`TestWhatIsKnownOutlastsTheTimeOfTheCheck`,
`TestNoServerIsGreetedForAnEndedSession`,
`TestCancellationAndRevocationAfterDialCloseWithoutHandshake`,
`TestHandshakeCancellationAndPostHandshakeRevocationPublishNothing`,
`TestBoundedConnectionStopsUnboundedPeerInputAndWrites`,
`TestWebsiteGateNeedsReadyOriginConsentAndThrottleAndWritesNothing`,
`TestWebsiteCodeStageAndLateSessionCannotPublish`, `FuzzAnalyzePublicChain`,
`FuzzTarget`, `FuzzWebsiteConsent` and `scripts/test-website-check.mjs`.

## C1 — Diagnostics do not reflect command input

Unknown commands and invalid argument combinations are attacker-controlled and
may contain paths, credentials, terminal escapes, or private data. Diagnostics
state what was wrong without repeating the supplied token.

Guarded by `TestUnknownCommandDoesNotEchoInput` and `FuzzRun`.

## C2 — Exit codes and output channels are stable

Success is `0`, operational failure is `1`, and command-line usage failure is
`2`. Requested information goes to stdout; diagnostics and usage failures go to
stderr. Automation must not infer success from text.

Guarded by `TestRunContract`.

## C3 — Output failure cannot be reported as success

A closed pipe, full filesystem, or failed writer is an operation failure. Help
or version output that was not delivered must not return success.

Guarded by `TestRunReportsWriteFailure`.

## C4 — Build version output is a single safe line

Build metadata is part of the release boundary. It cannot inject additional
terminal lines or control characters into output; invalid injected metadata is
reported as `development` rather than reproduced.

Guarded by `TestVersionValue` and `FuzzVersionValue`.

## C5 — A single input read is bounded

Rootwell reads at most 16 MiB plus one detection byte. Empty and oversized
inputs fail before certificate parsing, and a file exactly at the limit remains
valid input to the boundary. Certificate-derived text and repeated metadata
also have explicit limits before terminal escaping can amplify them.

Guarded by `TestReadLimited`, `FuzzReadLimited`, and
`TestCertificateMetadataLimits`.

## C6 — Inspection accepts exactly one complete certificate

DER must be one complete ASN.1 sequence. PEM must be one header-free
`CERTIFICATE` block. Truncated, unrelated, multiple, or trailing objects fail
closed rather than being partially accepted.

Guarded by `TestInspectRejectsTrailingData`,
`TestInspectRejectsMalformedOrUnsupportedInput`, and
`FuzzInspectCertificate`.

## C7 — Requested certificate text cannot control the terminal

Subjects, issuers, SANs, and URIs are attacker-controlled even in a valid
certificate. Human output quotes them as ASCII and escapes control, Unicode,
and line-separator characters.

Guarded by `TestHumanCertificateOutputEscapesText` and
`FuzzHumanCertificateOutput`.

## C8 — Inspection errors do not disclose paths or input bytes

Open, read, parse, and format failures return fixed diagnostics. A sensitive
path or malformed file content is not reflected to either output channel.

Guarded by `TestReadDoesNotExposePath` and `TestInspectDoesNotEchoPath`.

## C9 — The local Workbench has no network or child-process capability

The `rootwell` Workbench executable and its production packages cannot
directly import networking, process execution, plugins, or unsafe code.
Inspection never follows URLs embedded in a certificate. The separately
invoked `rootwell-probe` is the sole, explicitly reviewed network exception;
it does not change the Workbench's offline guarantee.

Guarded by `TestWorkbenchHasNoNetworkOrProcessImports`.

## C10 — Structured inspection output is versioned and terminal-safe

JSON output is derived from the same typed certificate result as human output.
Its schema version is explicit, repeated fields are arrays rather than `null`,
and decoded strings preserve their meaning while the emitted document contains
only printable ASCII and newlines. The schema has no raw certificate or
private-key field.

Guarded by `TestInspectJSONCommand`,
`TestJSONCertificateOutputIsASCIIAndSemantic`,
`TestJSONCertificateOutputRejectsInvalidUTF8`,
`TestJSONSchemaExcludesSecretBearingFields`, and
`FuzzJSONCertificateOutput`.

## C11 — Time-window status is bounded, explicit, and not trust

Validity endpoints are inclusive and evaluated as UTC instants. A reversed
interval is reported as `invalid-range`; relative seconds never become
negative or wrap on extreme input. Exactly one relative value is present for a
valid interval. Output calls this a time-window status so parsing or a current
date cannot be mistaken for certificate trust.

Guarded by `TestEvaluateTimeWindow`,
`TestEvaluateTimeWindowUsesInstantNotLocation`,
`TestEvaluateTimeWindowSaturatesExtremeDistance`, and
`FuzzEvaluateTimeWindow`.

## C12 — Verification trust is explicit and role-separated

TLS verification uses only caller-provided, self-signed trust anchors. System
roots are never consulted. Non-self-signed intermediates are accepted only in
the intermediate role and cannot be promoted into trust anchors.

Guarded by `TestVerifyTLSServerCertificate`,
`TestVerifyClassifiesFailures`, `TestParseBundleRejectsUnsafeContents`, and
`TestBundlesOverlap`.

## C13 — Verification enforces hostname, time, usage, and algorithm policy

A passed TLS server verdict requires a matching explicit hostname, a valid
chain at the evaluation instant, TLS server extended usage, and allowed public
key and signature algorithms. RSA keys below 2048 bits and legacy or unknown
algorithms fail closed.

Guarded by `TestVerifyClassifiesFailures`, `TestValidHostnameInput`,
`TestAllowedSignatureAlgorithms`, `TestAllowedPublicKeys`,
`TestVerifyIgnoresUnusedPolicyIncompatibleAnchor`, and
`TestSelectPolicyCompliantChain`.

## C14 — Certificate bundles are bounded and structurally strict

Trust and intermediate bundles are PEM-only, reject junk, headers, mixed block
types and duplicates, contain at most 64 certificates, and remain within the
16 MiB command input boundary.

Guarded by `TestParseBundleRejectsUnsafeContents`,
`TestParseBundleEnforcesCertificateCountLimit`, and
`FuzzParseCertificateBundle`.

## C15 — Verification output is honest and terminal-safe

Successful output identifies the TLS server profile and explicitly reports
that revocation was not checked and network access was disabled. Names and
hostnames are escaped. Failures use fixed classes and do not expose paths or
input bytes.

Guarded by `TestVerifyCommand`, `TestVerifyDoesNotEchoSensitiveInput`,
`TestHumanVerificationOutputEscapesText`, and
`FuzzHumanVerificationOutput`.

## C16 — Browser file access and asset loading are capability-separated

Page assets are self-hosted and contain no third-party subresources, inline
script or inline event handler. Every page, signed in or not, is served under
one strict policy: scripts, styles, images, fonts and connections only from
this server, WebAssembly compilation allowed, nothing inline and no framing.
The WebAssembly loader fetches only the engine and has no DOM or selected-file
access. The scripts that read chosen files (Inspect, Convert, Request and the
shared `ui.js`) have no network, storage, worker, dynamic-code or HTML-writing
capability. Certificates talks only to its own API and writes no HTML or
browser storage. The private-key, PFX, CSR/key-match and file worker paths
are bounded, cancellable and clear their bytes. The page's copy of the engine
offers only the public functions, and the loader does not start a page whose
engine offers a worker's function. Chosen files are read, and old-style locked
keys opened, only in the one-shot file worker. Each worker names its role
before its engine starts and gets only that role's functions (ADR 0106).

Guarded by `TestPagesHoldNoKeyFunctionAndEachWorkerNamesItsRole`,
`scripts/test-browser-wasm.mjs`, `scripts/test-workbench-file-worker.mjs`,
`TestPagesAreSelfContained`,
`TestEveryPageIsServedUnderTheStrictContentSecurityPolicy`,
`TestPagesSeparateFileAndNetworkCapabilities`,
`TestInspectFileHintMatchesItsLimit`, and `TestPageElementReferencesResolve`.
Every page wears the one shared sheet and no inline style
(`TestEveryPageWearsTheSharedSheetAndNoInlineStyle`). Text contrast in both
themes, for every colour text is set in, is guarded by
`TestEveryColourTextIsSetInIsLegible`; legible controls by
`TestRootwellIsGraphiteAndItsControlsAreLegible`; a control colour never
doubling as a verdict colour by `TestTheToolColourIsNeverAVerdictColour`; the
one pinned typeface by `TestTheTypefaceIsTheOneChosenAndCarriesItsLicence`; and
the shared rail on every page by `TestEveryWorkspacePageCarriesTheSharedShell`.
Sign out reads no file and talks only to `/api/session`
(`scripts/test-session.mjs`).

## C17 — Browser inspection is bounded, versioned, and secret-free

The browser bridge accepts one byte array no larger than 16 MiB and invokes the
same exact-certificate parser and report schema as the CLI. Oversized input is
rejected before the bridge allocates a Go copy. Failures use fixed classes and
never echo input; the result cannot include raw bytes, paths, private keys, or
stack traces. The JS and Go entry buffers are cleared after use on a best-effort
basis, but this public-certificate boundary makes no browser-wide erasure claim.

Guarded by `TestProcessCertificate`,
`TestProcessClassifiesFailuresWithoutEchoingInput`,
`TestProcessRejectsOversizedInput`,
`TestFailureResponseFailsClosedForUnknownCode`, `FuzzProcessReturnsJSON`, and
`scripts/test-browser-wasm.mjs`.

## C18 — Private-key matching is strict, bounded, and secret-free

Matching accepts exactly one certificate and one unencrypted PKCS#8, PKCS#1,
or SEC1 private key. Private-key files are bounded to 64 KiB, every number of
an RSA key is measured before it is used (C120), encrypted/unsupported/malformed/mixed/trailing objects and extra DER
fields fail closed, and input paths or bytes never appear in output. Only
canonical public-key
material is compared; result models contain no private values. An RSA key of
more than two primes must also sign once before it counts as a match, because
Go does not compare its primes with its modulus (ADR 0115). Clearing a
parsed key zeroes every word of its exported values, the ECDSA scalar
included; it is best effort, so the browser parses keys only in one-shot
workers (ADR 0106). A mismatch is
an explicit `false` verdict with exit code 1, not a parser error or success.
The command states that trust and algorithm policy were not evaluated and that
the network is disabled.

Guarded by `TestMatchSupportedPrivateKeyEncodings`,
`TestAMadeUpKeyOfThreePrimesDoesNotMatch`, `TestAPFXWithAMadeUpKeyIsRefused`,
`TestWhatComesOutOfALockedKeyIsCleared`,
`TestMatchReportsMismatchAsVerdict`,
`TestMatchRejectsUnsafePrivateKeyInputs`,
`TestMatchRejectsInvalidCertificateWithoutParsingKey`,
`TestMatchRejectsOversizedRSABeforePrivateArithmetic`, `TestMatchCommand`,
`TestMatchRejectsPKCS8ExtraField`, `TestMatchRejectsPKCS8AlgorithmExtraField`,
`TestMatchRejectsPKCS1AndSEC1ExtraFields`,
`TestMatchRejectsPKCS8NestedExtraField`,
`TestMatchRejectsSEC1EmbeddedPublicMismatch`,
`TestMatchRejectsPKCS8ContradictoryECCurve`,
`TestMatchJSONCommand`, `TestMatchMismatchIsObservableFailure`,
`TestMatchJSONMismatchExitsOne`,
`TestMatchRejectsEncryptedKeyWithoutEcho`, `TestMatchReadAndOutputFailures`,
`TestMatchArgumentErrorsDoNotEchoInput`, `TestReadLimitedMapsReaderFailure`,
`TestReadLimitedClearsOversizedInput`,
`TestDestroyPrivateKeyClearsSupportedValues`, and `FuzzMatch`.

## C19 — Public bundle exploration is strict and never implies trust

`rootwell explore` accepts one complete DER certificate or a bounded PEM-only
collection. It rejects duplicates, mixed/secret blocks, junk, malformed input,
and excess size/count without printing partial certificate metadata. Results
state that verification was not performed and no trust anchor was selected;
certificate-derived text is escaped and error output does not echo input.

Guarded by `TestParsePublicCertificateAndBundle`,
`TestParsePublicBundleRejectsUnsafeContent`,
`TestParsePublicBundleEnforcesLimits`,
`TestParsePublicBundleEnforcesAggregateMetadataLimit`, `FuzzParsePublicBundle`,
`TestExploreCommand`, `TestExploreSingleDERIgnoresExtension`,
`TestExploreDoesNotPrintPartialResultOnDuplicate`,
`TestExploreRejectsMalformedAndSecretInputWithoutEcho`,
`TestExploreArgumentContract`, `TestExploreOutputEscapesCertificateText`, and
`FuzzExploreOutputIsTerminalSafe`.

## C20 — Browser bundle exploration stays public, bounded, and untrusted

Inspect accepts up to eight chosen files, at most 16 MiB together, each a
public DER certificate or a strict PEM collection read through the same Go
parser as CLI `explore`. The engine's chain analysis then bounds the whole
selection to eight files, 16 MiB and 64 certificates and refuses a certificate
repeated across files. Secret-bearing, mixed, malformed, duplicate, excessive,
and trailing input shows no partial result and no reflected certificate text
or raw bytes; a private key, PFX or CSR is refused with a fixed message naming
the page that takes it. The response is versioned, bounded, and contains public
metadata only. Its explicit status is `not-performed` with trust anchor
`not-selected`; the page uses text nodes and never turns a CA flag into trust.
The file-reading scripts have no network or storage capability, and the page
forgets the certificate and any typed key password when it is hidden or left.

Guarded by `TestProcessPublicCertificateAndBundle`,
`TestProcessRejectsUnsafeInputWithoutEchoOrPartialOutput`,
`TestProcessEnforcesCertificateCountWithoutPartialResult`,
`TestFailureResponseFailsClosed`, `FuzzProcessPublicBundleReturnsJSON`,
`TestProcessRejectsUnsafeCollectionsWithoutEcho`,
`TestPagesSeparateFileAndNetworkCapabilities`,
`TestInspectFileHintMatchesItsLimit`, `scripts/test-browser-wasm.mjs`, and
`scripts/test-inspect.mjs` for a chain spread over files, the refusal of more
than eight files and of PFX, key and CSR files, and forgetting on leaving.

## C21 — Browser export contains only the explicitly chosen public certificate

The engine's export re-parses one bounded public source and selects a
certificate by its full fingerprint, not bundle position, subject text, or
filename. It rejects changed, secret-bearing, malformed, duplicate, excessive,
and unmatched input without partial output. PEM and DER output are re-parsed
and must match the selected DER bytes and fingerprint. A private key or PFX is
never accepted by this export. Convert builds its certificate files from these
exports, one certificate at a time in chain order: PEM (`.pem`, the full chain
without the root), Certificate only (`.crt`, PEM) and DER (`.cer`). Downloads
are browser-managed; the page does not write directly to the filesystem or
send certificate bytes to an API. Browser/OS overwrite policy is outside this
guarantee.

Guarded by `TestPrepareExportsOnlySelectedCertificate`,
`TestPrepareRejectsChangedOrUnsafeSource`,
`FuzzPrepareNeverReturnsUnselectedCertificate`,
`TestPagesSeparateFileAndNetworkCapabilities`,
`scripts/test-browser-wasm.mjs`, and `scripts/test-convert.mjs`.

## C22 — Issuer candidates are signed relationships, never trust verdicts

The engine's chain analysis accepts only a bounded, strict public collection.
It checks raw issuer/subject name equality, CA constraints, and the certificate
signature before listing a possible issuer. Ambiguous parents remain separate
candidates; a self-signed CA is not a trust anchor. There is no hostname, time,
complete path, algorithm-policy, revocation, or private-key verdict. Signature
work is capped by what it costs, and past the cap nothing is listed (C120). Malformed, changed, duplicate, excessive, or
secret-bearing input hides the entire Inspect result. Inspect and Convert use
these links only to order and label the chain, drawn as text; Inspect calls a
chain complete when it ends at a self-signed certificate, which describes the
files, not trust. No network path is introduced.

Guarded by `TestProcessFindsSignedCandidatesWithoutTrust`,
`TestProcessRejectsUnsafeCollectionsWithoutEcho`,
`TestProcessBoundsSignatureWork`,
`FuzzProcessNeverReturnsTrust`,
`TestPagesSeparateFileAndNetworkCapabilities`,
`scripts/test-browser-wasm.mjs`, and `scripts/test-inspect.mjs`.

## C23 — Selected public bundle export cannot add or reorder certificates

Retired on 22 November 2026 with the page rebuild: no page offers the old
Explore selection export. The engine's bundle export still refuses changed,
unsafe and unselected input (`TestPrepareExportsExplicitOrderedSubset`,
`TestPrepareRejectsChangedUnsafeAndUnselectedInput`,
`FuzzPrepareBundleNeverExportsUnselectedCertificate`,
`scripts/test-browser-wasm.mjs`).

## C24 — Browser Verify uses only explicit trust and the CLI policy

Retired on 22 November 2026 with the page rebuild: the browser Verify panel is
gone. The engine's verifier still uses only an explicit trust file and the CLI
policy (`TestSimpleAndExplicitUseSameTrustVerdict`,
`TestSimpleNeverTrustsSourceRoot`, `TestSimpleRejectsAmbiguousAndSecretSources`,
`TestExplicitClassifiesRefusalsWithoutPartialChain`,
`FuzzSimpleNeverUsesSourceAsTrust`, `scripts/test-browser-wasm.mjs`).

## C25 — Verified fullchain export re-verifies and excludes the root

Retired on 22 November 2026 with the page rebuild: no page offers the verified
fullchain download. The engine's export still re-verifies the same path and
leaves the root out
(`TestPrepareVerifiedFullchainExcludesRootAndPreservesVerifiedOrder`,
`TestPrepareRefusesUnverifiedChangedAndUnsafeInputs`,
`TestPrepareExplicitNeedsSameVerifiedPath`,
`FuzzPrepareNeverExportsUnverifiedSource`, `scripts/test-browser-wasm.mjs`).

## C26 — Optional root pin binds the offline verdict to a full fingerprint

Retired on 22 November 2026 with the page rebuild, together with the browser
Verify panel. The engine still compares a pin only with the final anchor of
the verified path (`TestRootPinMatchesOnlyCompleteVerifiedPathAnchor`,
`scripts/test-browser-wasm.mjs`).

## C27 — A live TLS observation has a separate, explicit network boundary

Only `cmd/rootwell-probe/main.go` may import Go networking in production.
Invoking the offline `rootwell` or browser cannot trigger the probe. The probe
requires literal IP, port, DNS hostname/SNI, a strict explicit trust bundle,
an independently obtained full root SHA-256 pin present in that bundle, and
an expected public leaf before connecting. It makes one bounded TCP/TLS
connection, does no DNS, HTTP, AIA, CRL, OCSP, child process, application
request, or file write, and never uses system roots. Go TLS must complete
ordinary verification against only the pinned root; a connection callback
checks exact served leaf identity and Rootwell policy using only intermediates
the peer actually sent. A failed check emits no success result. A pass is one
vantage's observation at one time, not universal MITM absence or revocation
evidence. See ADR 0011 and the separate probe threat model.

Guarded by `TestWorkbenchHasNoNetworkOrProcessImports`,
`TestLiveProbeMatchesPinnedRootAndServedLeaf`,
`TestLiveProbeRequiresPeerToServeIntermediate`,
`TestLiveProbeRefusesMismatchAndPreNetworkFailures`, and
`TestLiveProbeRejectsMalformedArgumentsBeforeNetwork`.

## C28 — Local expiry overview cannot become a trust or renewal verdict

Retired on 22 November 2026 with the page rebuild: the Explore expiry overview
is gone. Inspect shows days left, or when a certificate starts, for each
certificate from the engine's UTC validity dates (`TestProcessPublicCertificateAndBundle`,
`scripts/test-inspect.mjs`); that is not a trust, renewal or deployment verdict.

## C29 — Guided handoff cannot choose trust or conceal changed sources

Retired on 22 November 2026 with the page rebuild: the guided handoff from
Explore to Verify is gone with both panels. Nothing replaces it.

## C30 — Possible signing links never become a trust path

Retired on 22 November 2026 with the page rebuild: the Explore link guide is
gone. The issuer links Inspect draws remain under C22.

## C31 — Public report is explicit, bounded, and snapshot-bound

Retired on 22 November 2026 with the page rebuild: the public JSON report
download is gone. Nothing replaces it.

## C32 — Initial installation password cannot open stored data

Retired on 24 November 2026 with the access file (ADR 0088): there is no
generated setup password any more. `rootwelld init` prints a one-time setup
code, and an account exists only once its phone is confirmed (C108).

## C33 — The gate serves pages only to a signed-in session

Only the sign-in and setup pages, their scripts, the stylesheet, the
colour-scheme script, the icon, the typeface and the authority's certificate
(`/rootwell-ca.pem`) are served before sign-in. Every other page, script,
worker and API needs a signed-in session; a session still at the setup or
phone-code step is sent to sign in (C109). The server listens on both loopback
addresses, and on a LAN or VPN address only when `--listen` names one (C112).
It refuses a request without TLS, an unexpected Host, a cross-origin or
headerless change, a query string, a malformed or oversized body, and unknown
JSON fields. Forms never fall back to sending a password in a URL. It refuses
to start when a page file or the engine is missing.

Guarded by `TestGateRejectsCrossOriginHostAndMalformedRequests`,
`TestOnlyHTTPSToTheConfiguredNamesIsServed`,
`TestAuthFormsCannotFallBackToPasswordInGetURL`,
`TestGatewayRefusesIncompleteBrowserAssets`,
`TestCertificatesPageAndItsScriptsRemainBehindReadyAccess`,
`TestSetupSavesTheAccountOnlyOnceThePhoneIsConfirmed`,
`TestSignInTakesThePasswordThenACode`,
`TestListenLoopbackHoldsBothAddresses`, and
`scripts/test-rootwelld-auth.mjs`.

## C34 — Sessions cannot silently survive an observed access-file change

Retired on 24 November 2026 with the access file (ADR 0088): accounts live in
the vault, which one process holds at a time, so nothing changes them behind
the running service. A change of password, phone or recovery codes ends the
account's other sessions itself (C109).

## C35 — Draft inventory cannot accept secret-bearing or partial imports

The in-memory catalog imports only bounded, strictly parsed public X.509
objects. Mixed, malformed, secret-bearing, oversized, and duplicate inputs
leave the catalog unchanged. Concurrent duplicate attempts add at most one
record. Returned byte slices cannot mutate stored records. No trust verdict,
disk persistence, or HTTP import is introduced by this draft.

Guarded by `TestImportPublicCertificateAndDetachResults`,
`TestDuplicateAndMalformedImportsAreAtomic`, `TestLabelsAndCapacityFailClosed`,
`TestConcurrentDuplicateImportHasOneWinner`, and
`TestBundledPublicCertificatesRemainUnverified` and
`TestOversizedSingleCertificateIsRejectedWithoutMutation`.

## C36 — In-memory inventory encryption binds its expected context

Retired on 23 November 2026 with the old encrypted inventory image
(ADR 0088): the standalone `inventoryseal` codec is gone. The vault seals
every record under its own key, bound to its kind, ID and revision (C107);
`FuzzOpenSealedRecord` now fuzzes the vault's sealed records.

## C37 — New installation identity is authenticated and stable

Retired on 24 November 2026 with the access file (ADR 0088): the access
envelope and its installation ID are gone with `internal/instanceaccess`.
The vault binds every record to itself (C107).

## C38 — Offline recovery codec does not silently enroll credentials

Retired on 24 November 2026 with the access file (ADR 0088): the password
recovery wrap is gone. An account's recovery codes are kept as keyed digests
in its vault record (C108).

## C39 — Legacy identity preparation does not mutate access

Retired on 24 November 2026 with the access file (ADR 0088): there are no
access files to upgrade.

## C40 — Linux access changes serialize cooperating writers

Retired on 24 November 2026 with the access file (ADR 0088): account changes
are vault transactions, and one process holds the vault at a time (C107).

## C41 — Linux identity installation validates before replacing

Retired on 24 November 2026 with the access file (ADR 0088): there are no
access files to install.

## C42 — Linux offline recovery keeps the same data key and rotates authority

Retired on 24 November 2026 with the access file (ADR 0088):
`recovery-enroll`, `recovery-rotate` and `recovery-reset` are gone. A lost
phone is replaced with a recovery code on the Account page; a lost password,
or a lost phone together with the recovery codes, with
`rootwelld setup-code` and the account's name (C108).

## C43 — Access snapshots prove both recovery paths and never overwrite

Retired on 24 November 2026 with the access file (ADR 0088):
`access-snapshot`, `access-verify` and `access-restore` are gone. A backup
now comes from the Installation page, and `rootwelld restore` puts it back
(C114, `docs/RECOVERY.md`).

## C44 — Offline Linux ceremonies never take secrets from argv or a live daemon

`rootwelld init`, `setup-code`, `key-restore`, `key-export` and `key-rotate`,
and `restore` when the key file is missing, need an interactive local terminal
for both input and output; without one they read, print and make nothing.
`key-restore`, and `restore` without the key file, read the instance key's
recovery code without echo, never from argv, the environment, a pipe or a
file; with the key file there, `restore` asks for nothing and runs without a
terminal too, as `install.sh --back` runs it (ADR 0122). `key-export` and
`key-rotate` print a recovery code there (C114). Their argv holds only paths
and, for `setup-code`, an account name, which is not secret. While
`rootwelld serve` holds the vault, `setup-code`, `key-restore`, `key-export`
and `key-rotate` cannot open it and change nothing. A setup code is printed
to the terminal only after it is saved, and a failed display does not put
the code in the error. Off Linux they refuse and make nothing. This is not
protection against a compromised terminal, its scrollback, or a malicious
process of the same user.

`serving-names` reads and prints no secret, only the new authority's public
fingerprint, so it runs without a terminal too, as from a script. While
`rootwelld serve` holds the vault it cannot open it either, and changes
nothing (C112).

Guarded by `TestOfflineCommandClassificationAndNoSecretArgv`,
`TestSetupCodeDisplayFailureDoesNotReturnTheCode`,
`TestLinuxInitNeedsSAVEDAndLeavesAWorkingSetupCode`,
`TestSavedIsAskedForUntilItIsTyped`,
`TestLinuxSetupCodeMakesTheFirstAccountOrReplacesItsSignIn`,
`TestKeyRestoreRebuildsTheKeyFileAndNeverReplacesOne`,
`TestLinuxServingNamesMakeANewAuthorityForThoseNames`,
`TestLinuxKeyExportPrintsTheCodeOfTheKeyThatOpensTheVault`,
`TestLinuxKeyRotationNeedsSAVEDAndLeavesOnlyTheNewKey`,
`TestLinuxRestoreWritesABackupOnlyIntoAnEmptyDirectoryAndOnlyIfItOpens`,
`TestNonLinuxInitCreatesNothing`, and
`TestNonLinuxOfflineCeremonyFailsClosed`.

## C45 — Complete inventory images authenticate context before releasing records

Retired on 23 November 2026 with the old encrypted inventory image (ADR 0088):
there is no complete image any more. Each certificate is a vault record,
checked when it is read (C107).

## C46 — Linux inventory activation and full snapshots preserve recoverability

Retired on 23 November 2026 with the old encrypted inventory image
(ADR 0088): durable activation, full snapshots and their offline commands
are gone. `rootwelld init` now creates the vault (C107). A backup is a
sealed copy of the whole vault, made while the service runs (C114).

## C47 — Public inventory upload is explicit, authenticated, and non-verifying

Inspect, Convert and Request upload nothing. Certificates reach the
daemon only through the certificate API, which the Certificates page calls when
the person adds one; the inventory list only reads. Every route needs a
signed-in session; a session still at the setup or phone-code step is
refused. POST also requires exact same-origin
and the custom header, rejects duplicate or unknown JSON fields and oversized
bodies, and runs the strict public parser again before the vault write. GET
requires the custom header and refuses cross-site fetch metadata.
Responses omit DER and private bytes, claim no verification, and carry the
list's change count and the server-clock save time. No automatic backup, trust,
deployment, revocation or notification follows. The running service holds the
instance key; a compromised process is outside this boundary.

Guarded by `TestLinuxCertificatesNeedAReadySessionAndThePageHeader`,
`TestLinuxCertificatesLiveInTheVaultAndSurviveARestart`,
`TestCertificateEndpointsNeedASignedInSession`,
`TestCertificateRequestModesRejectMalformedAndAmbiguousJSON`,
`TestCertificateRequestBoundsAndDownloadMode`,
`TestInventoryOutputNeverSerializesCertificateBytes`,
`TestPagesAreSelfContained`, `TestPagesSeparateFileAndNetworkCapabilities`,
and `scripts/test-certificates.mjs`.

## C48 — Linux container volumes keep recovery separate and reject unsafe reuse

The development Compose service runs the daemon on the Linux host's network:
on loopback, and on a LAN address only when a `compose.override.yaml` adds
`--listen` (C112). It mounts two private directories: the data directory at
`/data`, and a separate key directory at `/key`, read-only, that holds the
instance key file (C107). A third, `/delivery`, is read-only too, and holds
nothing but the socket of `rootwell-deliver` (C133). Offline maintenance runs `init`, `setup-code`,
`key-restore`, `serving-names`, `key-export`, `key-rotate` and `restore`. It
has no network, and mounts `/key` read-write, for those that write the key
file (`init`, `key-restore`, `key-rotate`, and `restore` without one), and the
backup directory at `/backup`, which `restore` reads from (C114).
No password, setup code, recovery code or key is
configured through argv or environment. The maintenance service explicitly
disables Docker logging with driver `none` and no options; TTY alone does not
prevent retention of interactive secrets. The real-container drill verifies
the effective driver and that harmless attached usage output is not available
through `docker logs` (ADR 0052). Serving retains secret-free diagnostics.
Custom configs, terminal recording, host administrators and previously
retained logs remain outside this boundary.

Both compose files, as Docker Compose itself resolves them, are held to a
list of every setting the two services may have, each with its value: the
image, a user that is never root, a read-only root, no capability, no new
privileges, a process limit, the network, the mounts, the log, and for the
server its restart and its stop. Any other setting, service, volume or
network is refused, also one the check does not know: `privileged`, an added
capability, a device, the host's processes or a third service (ADR 0109). A
build is allowed only for the development image.

A disposable CI drill seeds a volume (with the base commit's drill when the
base already has the vault, otherwise with the candidate), then reopens it in
a new container with the candidate and refuses another key. It serves the
volume, fetches `/rootwell-ca.pem` and checks that the sign-in page verifies
against it over TLS 1.3, checks that the server mounts only `/data` and
`/key`, proves that a second opener is refused while the server holds the
vault and that a data directory others can read is refused, and restarts. A seed made by this
release's drill also writes a setup code beside the volume, and the drill
checks that the server's log never holds it. The drill does not restore a
backup; `rootwelld restore` has its own tests (C114). It does not establish
offsite durability, automatic backup, external anti-rollback, Windows support,
or production readiness.

Guarded by `TestContainerVolumeDrill`,
`scripts/test-container-config.mjs` (settings added to either
service, values changed or left out, other mounts, a third service, and a
writable key mount on the server), and
`scripts/test-container-volume.sh` in the required Linux container CI job.

## C49 — One public certificate can have bounded manual locations, never a deployment verdict

The fingerprint remains unique; a second copy is refused. An explicit
same-origin, session-bound POST can add one of at most 32 plain-text, nonempty,
exact place labels to a saved certificate. It names the generation the page
last read; any other gets 409 and writes nothing. Only that certificate's
vault record is resealed, as its next revision; its certificates, its key and
the time it was added do not change. Stale generation, missing certificate,
duplicate, malformed or excessive labels, a damaged record, and cross-origin
or anonymous requests do not write. Places are notes a person types, not
verified deployments.

Guarded by `TestAssociateLocationIsBoundedExplicitAndDetached`,
`TestPlacesAndOwnerChangeOneAtATime`,
`TestLinuxCertificatesLiveInTheVaultAndSurviveARestart`,
`TestLocationInputRejectsMalformedAndDuplicateFields`,
`TestInventoryOutputNeverSerializesCertificateBytes`, and
`scripts/test-certificates.mjs`.

## C50 — Owner correction is explicit, generation-bound, and non-verifying

An authenticated same-origin POST can replace one saved certificate's owner
note or explicitly clear it to unknown. It names the generation the page last
read; any other gets 409. Malformed or non-string owner, no-op, missing
fingerprint, stale page, unauthorized session and cross-origin requests do not
write. A correction reseals only that certificate's vault record; its
certificates, places, key and the time it was added do not change. API output
omits DER and makes no verified ownership claim. There is no edit history.

Guarded by `TestUpdateOwnerChangesOnlyDetachedManualNote`,
`TestPlacesAndOwnerChangeOneAtATime`,
`TestLinuxCertificatesLiveInTheVaultAndSurviveARestart`,
`TestOwnerInputRequiresExplicitBoundedStringAndGeneration`,
`TestContainerVolumeDrill` (a reopened volume takes an owner change), and
`scripts/test-certificates.mjs`.

## C51 — Manual location correction cannot become deployment or certificate deletion

An authenticated same-origin POST can rename one exact place to a valid,
unused label or remove one exact label. It names the generation the page last
read; stale, malformed, unknown, duplicate, no-op, cross-origin and
unauthorized requests do not write. Only that certificate's vault record is
resealed; its certificates, fingerprint, owner, key, the time it was added and
other certificates do not change. Removing the first label promotes the next;
removing the last leaves an unknown place and does not delete the certificate
or touch a server. On the Certificates page a place is removed from its chip,
which changes only that note.

Guarded by `TestRenameAndRemoveLocationPreserveCertificateAndUnknownState`,
`TestPlacesAndOwnerChangeOneAtATime`,
`TestLinuxCertificatesLiveInTheVaultAndSurviveARestart`,
`TestLocationChangeInputRequiresExactActionAndFields`, and
`scripts/test-certificates.mjs`.

## C52 — Expiry triage is a local view, not a trust verdict

The Certificates page counts saved certificates as good, expiring soon (30
days or less), expired, or not valid yet against the browser clock, sorts them
by end date, and filters or searches them in the page only. A certificate that
has not started is never good, however long it lasts: browsers refuse it until
then. It says when it starts, has its own count while one waits, and Needs
your attention names it; an issuer that has not started breaks the chain on
its sheet. Inspect and Website check word it the same way. Counts cover every
record even when a filter is pressed. Filters and search terms are not sent or stored and
change nothing saved. Server-clock expiry stays with the API (ADR 0041, C64).
The counts are not a deployment, trust or renewal verdict; an incorrect browser
clock remains a residual risk, and nothing is sent as a reminder.

Guarded by `scripts/test-certificates.mjs`, `scripts/test-inspect.mjs`,
`scripts/test-website-check.mjs` and `TestTheListShowsIPNamesKeyTypeAndIssuers`.

## C53 — Inventory UI does not export sensitive metadata

The Certificates page has no bulk selection and no bulk export. Its only
downloads are one saved certificate, its full chain, the certificate with its
key, or the key alone, through the certificate API under C68's password rules.
A backup comes from the Installation page, not this one, after a fresh code:
the whole vault, sealed, which opens only with the instance key and never
holds it (C114). The development visual demo was
retired on 22 November 2026 with the page rebuild.

Guarded by `scripts/test-certificates.mjs`.

## C54 — Record deletion is exact, explicit, and never a revocation claim

One saved certificate, its notes and its key can be removed only by an
authenticated ready same-origin POST with the displayed generation, a
duplicated exact fingerprint, and a fixed confirmation phrase. The
Certificates page asks first in a dialog that says servers are not changed,
then sends the exact fingerprint twice with the fixed phrase. A certificate
with a saved key is deleted only within ten minutes of a phone code; without
one the server answers 428 and writes nothing, and the page asks for a code
(C111). The certificate
record and its key record go in one vault transaction; other certificates keep
their records. Stale, absent, malformed, anonymous, cross-origin and headerless
attempts do not write. This does not securely erase old bytes from the
database file, delete copies of the data directory, revoke a certificate, or
change a server; an earlier copy still holds the certificate. No automatic
deletion occurs.

Guarded by `TestDeleteTakesTheKeyWithIt`,
`TestLinuxCertificatesLiveInTheVaultAndSurviveARestart`,
`TestLinuxACertificateWithoutAKeyIsDeletedWithoutAFreshCode`,
`TestInventoryDeleteInputRequiresTypedFingerprintConfirmationAndGeneration`,
and `scripts/test-certificates.mjs`.

## C55 — Public CLI conversion cannot become key export or overwrite

The CLI accepts one strict public X.509 certificate and emits equivalent PEM
or DER bytes only to a new file. PFX, private keys, mixed/trailing input,
unsupported encodings, duplicate flags, and existing or symlink destinations
fail without publishing an output or disclosing input in diagnostics. The
input is unchanged. Staged public bytes are read back before publication.
The operation is offline and is not a reviewed secret-output primitive or a
trust verdict. Crash durability and staging cleanup after abrupt termination
are not guaranteed.

Guarded by `TestConvertPublicCertificateBothDirections`,
`TestConvertRefusesExistingOutputAndSymlink`, and
`TestConvertRejectsMalformedSecretAndUsage`.

## C56 — Offline PFX creation never becomes implicit key custody

Only a local interactive Linux CLI invocation may create a password-protected
PFX from one strict non-CA certificate, matching unencrypted RSA/ECDSA key,
and optional ordered signing issuers. PFX output uses a pinned modern profile,
is decoded and compared, and is published only to a new file inside an
owner-private directory with no overwrite. Wrong key, malformed/duplicate/
unrelated chain, weak algorithm policy, non-TTY, password mismatch, unsafe
directory, symlink destination, and unsupported OS fail closed. No password,
private key, or PFX bytes are written to stdout, stderr, logs, argv, or JSON.
The command does not store a key in the inventory, establish trust, or support
PFX import. Post-publication filesystem failure is uncertain, not success;
runtime memory erasure and weak human password detection are not guaranteed.

Guarded by `TestCreatePFXMatchesKeyAndOrderedIssuer`,
`TestCreateRejectsMismatchAndUnsafeMaterial`,
`TestCreateRefusesWeakRSACertificate`,
`TestCreatedPFXOpensInIndependentOpenSSL`,
`TestPFXCreateRequiresSecretReaderBeforeKeyRead`,
`TestPFXCreateInteractiveAndNoOverwrite`,
`TestPFXCreateRefusesPasswordMismatchAndBadUsage`,
`TestPFXCreateUnsupportedOSRefusesBeforeKeyRead`,
`TestWriteNewPrivateAndNoOverwrite`,
`TestWriteNewRejectsUnsafeDirectoryAndSymlink`, and
`TestNonLinuxSecretOutputFailsClosed`.

## C57 — PFX inspection is bounded, authenticated, public-only, and non-trusting

The offline CLI and every browser PFX path accept at most 1 MiB of the PFX
profile of ADR 0089: a MAC with SHA-1, SHA-256 or SHA-512; legacy PKCS#12
3DES or RC2, or PBES2/PBKDF2 with AES-128/192/256-CBC and an HMAC-SHA-1,
SHA-256 or SHA-512 PRF; exactly two safes in either order, the one shrouded
key in an unencrypted safe, and only certificate and shrouded-key bags
there. Every visible KDF work factor (at most 250,000 iterations), salt, IV,
key length, ciphertext length and bag and attribute count is checked before
password-based decoding. A PFX without a MAC, a SHA-384 or SHA-224 MAC or
PRF, PBMAC1, one or three safes, two encrypted safes, plain key, CRL, secret
or nested bags, and anything malformed are refused before a password is
tried. The CLI uses a 10-second one-shot deadline and a local interactive
password, which may be empty for a PFX saved without one. After the MAC
verifies, the pinned decoder's strict lister enumerates every bag, so an
unknown bag inside an encrypted safe is refused; only when that lister stops
at a bag attribute it cannot name (Windows machine-key and extended-property
labels) does the attribute-free decoder read the same authenticated contents,
still refusing a second key. It never assumes the first certificate is the
leaf, requires exactly one RSA or EC key and one matching non-CA
certificate, rejects duplicate or ambiguous material, and returns only public
metadata. An ML-DSA key is refused as contents, in the seed-only form and in
the form OpenSSL writes (ADR 0107). Additional certificates remain
untrusted and unordered. A wrong password is named as wrong and never
confused with an unsupported format; tampering, malformed/trailing input,
unsupported profile, excessive KDF cost, and non-TTY input produce no partial
public result or secret echo. It never exports or persists a key, and does
not prove hostname, trust, revocation, or a live deployment. Runtime memory
erasure is best effort, not guaranteed. An unbounded KDF hidden in an
encrypted safe is not detected before decode; the CLI deadline limits the
operator-facing wait, but this decoder must not be reused in a long-lived
process. A visible key bag longer than 8 KiB is refused before the password,
and a key over the size limit that fits is named after it (C120). With Windows attributes, a CRL, secret or nested bag inside an
encrypted safe would be skipped, not stored.

Guarded by `TestInspectModernPFXPublicOnly`,
`TestInspectRejectsWrongPasswordTamperAndUnsupported`,
`TestPreflightRejectsExcessiveKDFBeforeDecode`,
`TestInspectRejectsMismatchedKeyAndDuplicateCertificate`,
`TestInspectShowsAdditionalCertificateWithoutTrustClaim`,
`TestInspectOpensProducerProfiles`, `TestInspectOpensEmptyPasswordBothWays`,
`TestInspectWindowsAttributesStillOpen`,
`TestInspectRefusesUnknownBagInEncryptedSafe`,
`TestInspectRefusesMLDSAKeyInEitherForm`,
`TestPreflightRefusesUnsupportedLayoutsBeforePassword`,
`TestOpenLendsOnlyTheMatchingKeyAndRefusesNoCallback`,
`TestCodeNamesEachRefusal`, `TestBuilderAgreesWithPinnedDecoder`,
`TestWhatIsForTestsStaysInTests`,
`TestInspectModernOpenSSLGeneratedPFX`,
`FuzzPFXPreflight`, `TestPFXInspectShowsOnlyPublicSummary`, and
`TestPFXInspectRefusesNonTTYAndWrongPasswordWithoutPartialOutput`, and
`TestPFXInspectRejectsUnsupportedBeforePasswordPrompt`, and
`TestPFXInspectDeadlineReturnsWithoutPartialResult`, and
`TestPFXInspectDecoderPanicIsNotPrinted`.

## C58 — PFX public extraction is exact-selection and never key export

The offline CLI accepts only a complete canonical SHA-256 fingerprint printed
by inspection, authenticates and validates the same bounded PFX profile (C57),
and writes exactly the selected public certificate as PEM or DER to a new file.
It does not choose by order, infer a chain or trust, overwrite an existing
path, publish a key/PFX/password, or follow a substituted input path after the
original bounded read. Wrong selection or password, malformed/oversized PFX,
non-TTY input, unsupported output format, and output collision produce no
partial file. The public file writer is not a secret-output primitive, and
the one-shot decoder boundary from C57 still applies.

Guarded by `TestCertificateDERSelectsExactPublicObject`,
`TestInspectShowsAdditionalCertificateWithoutTrustClaim`,
`TestInspectModernOpenSSLGeneratedPFX`,
`TestPFXExtractCertWritesOnlySelectedPublicCertificate`,
`TestPFXExtractCertBindsSelectionToAlreadyReadBytes`,
`TestPFXExtractCertRefusesWrongSelectionPasswordAndOutputCollision`, and
`TestPFXExtractCertRequiresTTYAndValidProfileBeforePrompt`.

## C59 — PFX private-key export is encrypted, isolated, and no-overwrite

The offline Linux CLI may export only the one key bound to an exact inspected
non-CA certificate fingerprint from an authenticated PFX of the bounded
profile of C57. The key comes from the same decode that matched it to that
certificate, whatever the bag order in the file.
The output is one password-encrypted PKCS#8 PEM block, never plaintext,
stdout, JSON, inventory, or browser content. A new terminal-entered output
password is confirmed, meets policy, and differs from the PFX password.
Unsupported OS, non-TTY, malformed/oversized/unsupported/tampered input, wrong
password or fingerprint, unsafe directory, existing/symlink destination, and
failed output verification do not publish a key. The PFX input is read once
before prompting; the decoder and encryption run within the one-shot CLI
deadline. Output is written through the private no-overwrite file primitive.
This does not establish CA trust and does not guarantee runtime zeroization or
cancel an already timed-out decoder inside a reusable process.

Guarded by `TestExportProducesOnlyEncryptedMatchingPKCS8`,
`TestExportRSAKeepsMatchingKeyEncrypted`,
`TestExportRefusesWrongSelectionPasswordAndTamper`,
`TestPFXExtractKeyEncryptedPrivateNewFileAndOpenSSL`,
`TestPFXExtractKeyRefusesWrongPasswordSelectionAndCollision`,
`TestPFXExtractKeyBindsReadBeforePromptAndRejectsPasswordReuse`,
`TestPFXExtractKeyUnsupportedPlatformRefusesBeforeInput`, and
`TestPFXExtractKeyRejectsNonTTYAndUnsafeArguments`.

## C60 — Browser private conversion is separate and bounded

Convert takes one private key alone, at most 64 KiB: a strict unencrypted
PKCS#8, RSA PKCS#1, or EC SEC1 PEM/DER key, or a bounded modern encrypted
PKCS#8 PEM/DER key. Since ADR 0089 the engine's key entry points first read
the key as C115 does: a byte order mark, text around the block or an
`EC PARAMETERS` block for the key's own curve may come with it, and an old
OpenSSL `Proc-Type` encrypted key is opened with its password (never
written in that form). An encrypted PKCS#8 key is opened with the standard
library and measured before it is parsed (C120). One whose start value or data
has a length the cipher does not take is refused before that (ADR 0134). Inspection returns public metadata only. An encrypted key
needs its current password before any format is offered, and again on export;
a wrong password publishes nothing and is named as wrong. Export binds the full displayed public
fingerprint. The PEM choice is encrypted PKCS#8 when the person types or
generates a new 20–128 character password, which must differ from the key's
current password; left empty, it is unprotected PKCS#8. The DER and older PEM
choices are unprotected. A generated password reaches the clipboard only when
the person presses Copy. Malformed, changed, oversized, wrong-fingerprint, wrong-password,
unsupported target/profile, and PFX input to the key reader publish no key.
The page script cannot upload or persist selected bytes; buffers and password
fields are cleared best-effort, and everything is forgotten after ten idle
minutes or on leaving the page. Inspect's certificate reader stays public-only.
The browser and OS may retain memory/download copies and control file
permissions; no vault or per-user key authorization is claimed.

Guarded by `TestInspectAndExportEncryptedPrivateKeyFormats`,
`TestPrivateConversionRefusesMalformedChangedAndWeakPassword`,
`FuzzInspectPrivateKeyNoSecretEcho`,
`TestKeyPreparesKeyFilesForTheStrictReaders`,
`TestEncryptedInputAndPlaintextTargets`,
`TestEncryptedInputRefusesUnsafeProfilesAndNoPartialExport`,
`TestPagesSeparateFileAndNetworkCapabilities`,
`TestEveryPageIsServedUnderTheStrictContentSecurityPolicy`, and
`TestPagesAndScriptsNeedASignInAndWorkersReachNoNetwork`, plus
`scripts/test-browser-wasm.mjs`, `scripts/test-convert.mjs` and
`scripts/test-workbench-private-worker.mjs`.

## C61 — Browser PFX stays isolated, bounded, and honest

Convert opens one PFX on its own, recognised by its content, at most 1 MiB,
with the authenticated profile and pre-decryption KDF caps of C57, and its
password, which may be empty for a PFX saved without one. A refusal says
whether the password was wrong or the protection is not one Rootwell reads.
Inspection returns
public certificate metadata only; additional certificates are included, not
trusted. Each certificate says which others in the same PFX signed it, found
by its signature and never by a name alone, and Convert builds the chain it
writes from these links: a certificate that copies an issuer's name with
another key stays out of every chain (`TestInspectLinksIssuersBySignatureNotName`,
`scripts/test-convert.mjs`). Every output reauthenticates the held PFX bytes with its password in
the worker. Certificate outputs bind their full fingerprints. The private key
comes out as unprotected PKCS#8 PEM, or as newly encrypted PKCS#8 PEM under a
new password that must differ from the PFX password. A new PFX always needs a
new 20–128 character password, different from the current one. It is
AES-256 with 100,000 iterations by default; the labelled choice for older
Windows writes 3DES under a SHA-1 MAC with 2048 iterations, and every new PFX
must open in the same reader before it is offered. Creation
accepts one strict matching RSA/ECDSA key (unencrypted or bounded encrypted
PKCS#8), a non-CA certificate, and optional ordered issuers; a key that belongs
to another certificate is refused. Wrong passwords, tampering, changed
selection, mismatch, unsupported profiles, malformed inputs, stale operations,
and worker timeout request no download. Neither path writes the Certificates
store or any vault.

The one-shot PFX worker receives bounded transferred buffers only after
readiness. The authenticated gateway denies worker network connections and
child workers, and the file-reading script has no network/storage/markup-
injection capability. Best-effort buffer clearing and browser download
restrictions do not promise memory erasure, private filesystem permissions, no
overwrite, or protection from a malicious extension or compromised host. No
person has audited it.

Guarded by `TestCreateInspectExtractAndRefuse`,
`TestCreatePFXFromEncryptedKey`, `TestEncryptedPFXCreationRefusesUnsafeInputs`,
`TestPFXRevealReauthenticatesAndMatches`,
`TestPFXOutputsOpenWindowsAndPasswordlessPFX`,
`TestCreateOlderWindowsProfileReadsBack`,
`TestCreateOlderWindowsProfileIs3DESAndReadable`,
`TestPagesSeparateFileAndNetworkCapabilities`,
`TestEveryPageIsServedUnderTheStrictContentSecurityPolicy`, and
`TestPagesAndScriptsNeedASignInAndWorkersReachNoNetwork`, plus
`scripts/test-browser-pfx.mjs`, `scripts/test-workbench-pfx-worker.mjs` and
`scripts/test-convert.mjs`.

## C62 — Private-key display is explicit, transient and separate

Retired on 22 November 2026 with the page rebuild: no page shows a private key
on screen, so the 30-second view is gone. The PFX worker's reveal step, which
now produces Convert's unprotected key download (C61), still reauthenticates
and binds the inspected identity (`TestPFXRevealReauthenticatesAndMatches`,
`TestPFXRevealRefusesUnsafeInputs`).

## C63 — Offline key + CSR work is bounded and never issuance or trust

Request makes a new RSA/ECDSA key with crypto/rand in a one-shot worker; the
key leaves the worker only encrypted as PKCS#8 under the person's new 20–128
character password, in a ZIP with the public signed CSR; the ZIP is not
encrypted. An existing supported key, opened with its password when it has
one, produces only a CSR. Every request is reparsed, signature-checked and
subject/SAN/public-key checked under the modern policy. The engine's CSR import
consumes one complete PEM/DER request at most 64 KiB; unknown attributes/
extensions, ignored email/URI names, duplicate/malformed names and weak
signatures fail closed. Its public export binds the full request fingerprint,
and returned-certificate comparison separately reports canonical public-key
identity, literal SAN differences, subject encoding/value changes and CA
status, with trust false; no page offers import, export or comparison since
22 November 2026. A fake certificate can copy a public key; issuer/chain/time/
purpose/revocation and deployment must not be inferred. One-shot worker
deadlines and page cancellation prevent stale downloads; the request and its
key are forgotten after ten idle minutes or on leaving the page. Secrets never
enter UI persistence, network, logs or public summaries; a generated password
reaches the clipboard only when the person presses Copy. Both directions
reject foreign/missing dedicated-worker event metadata before initialization
or secret transfer; this is not a Window message allowlist. Browser/OS copies
and actual download permissions remain outside the best-effort memory-clearing
claim.

Guarded by `TestGenerateEncryptedKeyAndSignedCSR`,
`TestExistingKeyCSRFormatsAndEncryptedInput`,
`TestCSRFromAllSupportedExistingKeyFamilies`,
`TestLargeDERCSRPublicExportPreservesSignedRequest`,
`TestReturnedCertificateComparisonDoesNotImplyTrust`,
`TestCSRRefusesMalformedUnsafeAndIgnoredFields`,
`TestCSRNameSubjectPasswordAndFormatRefusal`, `FuzzInspectCSR`,
`TestPagesSeparateFileAndNetworkCapabilities`,
`TestWorkbenchHasNoNetworkOrProcessImports`, plus
`scripts/test-browser-csr.mjs`, `scripts/test-request.mjs` and
`scripts/test-workbench-csr-worker.mjs`.

## C64 — Saved-certificate reminders bind one server instant and fail visibly

After the ready-session checks, a list read derives date-only expiry from one
UTC whole-second server instant. Reads do not change the vault generation or
any record. Exact NotAfter is expired; malformed or zero/reversed ranges are
invalid; long dates cannot saturate a duration. A server clock outside the
years 0 to 9999 releases no list. The API still omits certificate bytes and
claims no verification.

The old Certificates page's minute-spaced refresh, 120-second stale snapshot,
clock-disagreement warning and 7/14/30/90-day reminder windows were retired on
22 November 2026 with the page rebuild; the new page counts days left against
the browser clock (C52). There is no outbound notification, guaranteed
closed-page alert, discovery, trust, renewal or Porch change.

Guarded by `TestObserveExpiryExactBoundariesAndNoTrust`,
`TestObserveExpiryRejectsMalformedAndHandlesLongDates`,
`TestInventoryOutputUsesOneServerClockAndNeverMutates`, and
`TestLinuxCertificatesNeedAReadySessionAndThePageHeader`.

## C65 — Saved public handoff is exact, transient, and never implicit trust

Retired on 22 November 2026 with the page rebuild: the handoff of one saved
certificate from Certificates into the old Tools page is gone. Nothing
replaces it; saved certificates are downloaded through the certificate API
under C68.

## C102 — A local production account key cannot reuse staging identity or grant CA authority

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
the production account key record and its route are gone. Account keys
return with renewal in Phase 3c, as sealed vault records (C107).

## C101 — A production profile cannot promote staging identity or test trust

Retired on 30 December 2026 (ADR 0135): there is one authority and one address, and both
are part of the code (C129). The two fixed profiles are gone.

## C100 — A complete renewal borrows only its original ready session

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
the session renewal job is gone. Renewal returns in Phase 3c and needs
no session.

## C99 — Closed-request capacity cannot erase lineage or revive historical authority

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
closed staging requests and their archive pages are gone.

## C98 — Operator observations cannot revive terminal DNS mutation policy

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
DNS maintenance is gone.

## C97 — History capacity cannot erase evidence or reset operational authority

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
the history archives are gone. The vault keeps no activity history yet.

## C96 — Session timing watch cannot become signing, replay or unlock authority

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
the session timing watch is gone.

## C95 — Explicit timing cannot bypass an all-CA provider wait

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
the provider wait across every CA route is gone with those routes.

## C94 — Durable renewal timing cannot reroll or erase provider policy

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
the saved renewal timing is gone. The offline ARI policy and protocol stay
under C92.

## C93 — Staging ARI protocol cannot gain credentials or arbitrary endpoints

Retired on 30 December 2026 (ADR 0135): the staging protocol is gone. Its question is asked
again by `internal/letsencrypt`, unsigned and without an account (C129).

## C92 — Offline ARI policy cannot become renewal authority

ADR 0072: bounded UTF-8/unique-key/depth/budget JSON, strict RFC3339 instants and
positive window; one ARI Retry-After clamps read checks only, never DNS mutation
waits. Invalid/missing hints expose no trusted window; bounded error policy
never retries by itself. Standard X.509/ASN.1 preserves serial padding without
custom crypto. Random half-open-window selection is subject to current lifetime
and existing error backoff; stale/future/expired/invalid/entropy refusal returns
no partial selection. Local fallback uses actual lifetime and short-life policy,
not a fixed 90 days. No storage, signer, credential, HTTP, runtime consumer,
scheduler or permission to renew; future exact-source custody must save a choice
before use, never reroll on reads/restarts/restores. Unknown URLs never escape.

Guards: `TestARIInformationStrictBoundsCanonicalMeaningAndNoURLAuthority`,
`TestARIRetryAfterBoundsAndErrorPolicy`,
`TestARISelectionRandomWindowBackoffAndFallback`,
`TestARICertificateIDPreservesPositiveSerialPaddingAndHasNoTrustClaim`,
`TestRenewalPolicyCannotAcquireRuntimeOrNetworkAuthority`,
`FuzzARIInformation`, `FuzzARICertificateID`, `FuzzRenewalSelection`.

## C70 — ACME setup checking grants no network, storage or issuance authority

Retired on 23 November 2026 with the session-bound ACME automation
(ADR 0088): the staging setup route and its page are gone. The syntax check that
stayed behind them went on 30 December 2026 (ADR 0135).

## C71 — Staging directory reachability cannot become enrollment or arbitrary egress

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
the directory route, its consent and its page are gone. The directory client that
stayed went on 30 December 2026 (ADR 0135); C129 holds the one that took its place.

## C72 — Local staging account-key custody is not CA registration

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
the saved staging account key is gone with the old encrypted inventory
image. Account keys return in Phase 3c, as sealed vault records (C107).

## C73 — Same-key registration cannot become issuance or a blind retry

Retired on 23 November 2026 with the session-bound ACME automation
(ADR 0088): the registration route, its pending intent and the saved account are
gone. The registration client that stayed went on 30 December 2026 (ADR 0135); C129
holds the one that took its place.

## C69 — Saved-key attachment never overwrites or silently transfers a secret

ADR 0048 permits only adding a strict key to a saved certificate that has
none, under the exact generation and fingerprint. A saved key is never
replaced. The store repeats the check and keeps a mismatch only with an
explicit acknowledgement sealed with the key. Adding a key needs a signed-in
session and no fresh code, since it hands nothing out (C111); Check and Save
take the one slot for expensive checks. A key
check writes nothing. The certificate, its bundle, the time it was added and
its notes stay as they were; the key becomes a record of its own (C68).

The Certificates page checks a key first
and stops on a mismatch, and its Save never asks to keep one, so a key that
belongs to another certificate is not saved; Save revalidates on the server.
Errors are fixed messages, never server or file text. A key password that
does not open the key gets 422 with `X-Rootwell-Refusal: key-password-wrong`,
apart from a key that still needs one, so the page says the password is
wrong; the password field goes once the key opened or needs none. A key
offered with a certificate authority, on adding or later, gets 400 with
`X-Rootwell-Refusal: authority-key`, so the page says a CA's key is never
kept and the CA certificate can be added alone (ADR 0096); what is refused
is unchanged.
Key/bundle/notes/trust
are never auto-transferred to another page; key/PFX conversion needs explicit
file selection in Convert. No CA/network/production claim follows.

Guarded by `TestAKeyAddedLaterIsCheckedFirstAndNeverReplaced`,
`TestAMismatchedKeyNeedsTheAcknowledgementAndOnlyThen`,
`TestKeyAttachmentRequestModesAreStrict`,
`TestLinuxAKeyAddedLaterIsCheckedAndNeverReplaced`,
`TestLinuxAWrongKeyPasswordIsNamed`,
`TestBundleAuthorityKeyIsNamed`,
`TestLinuxAuthorityKeysAreRefusedByName`,
`TestEncryptedKeyPairRequiresCorrectPassword`, and
`scripts/test-certificates.mjs`.

## C66 — Bulk preview is local and Save is exact and atomic

Retired on 22 November 2026 with the page rebuild: the bulk-import section of
the old Certificates page is gone. The inventory API's multi-certificate append
went on 23 November 2026 with the old encrypted inventory image; certificates
are added only through Save
(`TestLinuxCertificatesNeedAReadySessionAndThePageHeader`).

## C67 — Public lifecycle comparison/history and background checks stay scoped

The comparison core in `publicinventory` treats SAN, key, issuer and date
changes as information, never trust, and refuses private, mixed and malformed
input; output sizes and errors are bounded. The comparison and activity panels
of the old Certificates page were retired on 22 November 2026 with the page
rebuild.

On 23 November 2026, with the old encrypted inventory image (ADR 0088), the
comparison-source API, the encrypted activity history and the daemon's
background expiry check were retired too. The vault keeps no activity history
yet, and nothing checks expiry while nobody looks; the list works out the days
left when it is read (C64).

Guarded by `TestComparisonTracksAllNamesKeyAndDatesWithoutTrust`,
`TestComparisonRefusesPrivateMixedBundlesAndMalformed` and
`FuzzPublicComparison`.

## C74 — Access UI cannot claim a timed-out write or navigate on late results

Since 24 November 2026 the sign-in, setup and Account pages share one client
(`auth.js`). Each request is JSON to the same origin, with one fifteen-second
deadline for the whole exchange and at most 16 KiB of answer read. The pages
act on the status, and on whether a refusal says that the session ended, and
accept only the shapes the server sends on
success: a phone key of 32 base32 letters with its QR rows, and exactly ten
recovery codes in their printed form. They show fixed messages, never server
text. Where a change was saved although its session ended, the sign-in page
says which: a word in its address picks one of five fixed sentences, and
anything else there shows nothing (ADR 0115). Each form runs one operation at a
time. Sign-in takes the password and
the code out of their fields once read; setup empties its fields when the
phone step starts, and Account empties its fields when the page is left. A
timeout or a broken answer never counts as success, and cancelling cannot
undo a write the server already made.

Guarded by `scripts/test-rootwelld-auth.mjs`; the server side is C33 and
C108–C111. See ADR 0055. VM assertions are not browser visual QA.

## C75 — Manual DNS instructions cannot recreate an uncertain order or claim verification

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
the manual DNS order route, its saved order and its page are gone. The order client
that stayed went on 30 December 2026 (ADR 0135); C129 holds the one that took its
place.

## C76 — CA DNS validation is explicit, complete and never blindly replayed

Retired on 23 November 2026 with the session-bound ACME automation
(ADR 0088): the DNS validation route and its saved intent are gone. The validation
code that stayed went on 30 December 2026 (ADR 0135); C129 holds what took its place.

## C77 — Certificate request custody is bound, recoverable and not issuance

Retired on 23 November 2026 with the session-bound ACME automation
(ADR 0088): the saved certificate request and its route are gone. The request builder
that stayed went on 30 December 2026 (ADR 0135).

## C79 — Certificate protocol cannot poll, replay finalize or grant receipt trust

Retired on 30 December 2026 (ADR 0135): the staging connector is gone. An order is
finished step by step by `internal/letsencrypt`, which can take each step again
(C129).

## C78 — Staging receipt acceptance cannot manufacture trust or widen a CSR

Retired on 30 December 2026 (ADR 0135): the staging receipt and its embedded test roots
are gone. What a certificate has to be before it is taken is in C129.

## C81 — Atomic completion preserves the exact key and test-only origin

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
atomic staging completion is gone with the old encrypted inventory image.

## C80 — Durable issuance intent cannot mint a second first attempt

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
the saved issuance intent is gone. Phase 3c saves each step in the vault
before it is taken (ADR 0088).

## C82 — Interactive issuance cannot bypass durable exact-key custody

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
the interactive issuance route is gone, and the certificate protocol behind it since
30 December 2026 (C129).

## C83 — A new request never revives or discards prior custody

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
closing a request and starting a new one are gone.

## C84 — Manual renewal never borrows or replaces the original key

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
manual staging renewal is gone.

## C85 — A renewal result cannot fabricate extension or replacement

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
the renewal result view is gone.

## C86 — Retry and DNS components cannot silently gain replay or cleanup authority

Retired on 30 December 2026 (ADR 0135): Rootwell writes at deSEC and not at Cloudflare,
and C129 holds what it may write there. The retry policy goes with them; when a
renewal is tried again is decided by the engine that comes next.

## C87 — DNS credential custody does not grant DNS or disclosure authority

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
the stored Cloudflare token is gone. DNS tokens return in Phase 3c, as
sealed vault records (C107).

## C88 — DNS attempts remain bound, durable and uncertain across recovery

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
the saved DNS plan is gone.

## C89 — Explicit Cloudflare operations retain exact owned scope and uncertainty

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
the Cloudflare DNS operations route is gone, and the client behind it since
30 December 2026 (ADR 0135).

## C91 — Renewal readiness cannot manufacture renewal or recovery authority

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
the renewal readiness overview is gone with the hidden Renewals page.

## C90 — Exhausted DNS recovery is separate bounded read-only authority

Retired on 23 November 2026 with the session-bound ACME automation (ADR 0088):
the exhausted DNS recovery checks are gone.

## C68 — One certificate library does not collapse the secret boundary

ADR 0046 supersedes earlier no-custody statements only for the separate
certificate-library API. Inspect still rejects secret-bearing public input.
Ready Linux sessions may explicitly Check/Save one certificate and an optional
mathematically matching non-CA private key. Files, JSON and KDF concurrency
are bounded; Save revalidates identity and generation. Check is an own-daemon
upload and performs no write or trust verdict.

Since 23 November 2026 a saved certificate lives in the vault (C107) as two
sealed records: the certificate record holds the public certificates, the
notes and the key status; the key record holds only the key. Listing opens
certificate records only, never a key (audit RW-11); a download borrows the key
for one use and clears it. A record moved to another certificate's slot, or
holding unknown fields, is refused. Public output contains key presence and
status only. Note changes leave the key record alone; deletion removes both in
one transaction.

Private download requires a phone code from the last ten minutes (C111), the
exact displayed generation and fingerprint, and a final check that the same
signed-in session is still there. Only an encrypted PKCS#8 key, alone or with
the certificate in an unencrypted ZIP, is exposed here; there is no plaintext
custody export or reveal. The output password must meet the export policy.
A password typed by hand, here and on Convert, stays hidden and is typed
twice; only a generated one is shown, to be copied.
The Certificates page checks each selection before Save and
forgets it on leaving the page. Untrusted parser, network and file error text
is never rendered. Copies of the data directory, compromised hosts and runtime
copies remain risks. This is single-operator development custody, not audited
production or RBAC.

ADR 0047 widened the matched-only scope: a saved certificate holds one selected
certificate, its bounded related public bundle and an optional strictly parsed
key. The page checks first; Save always revalidates. A computed mismatch is
kept only with an explicit acknowledgement sealed with the key, and is never
labelled matched. Ambiguous selection requires an exact supplied fingerprint;
issuer signatures are not trust. Matched-pair downloads refuse a mismatch; the
encrypted key-only download has the same fresh-code and output-password
gates. Included public bundle export does not establish
trust. Inspect's Check a private key uses a one-shot offline worker with no
save, export or network capability; a locked or unreadable key is never
reported as a mismatch. Inspect's certificate readers still refuse
secret-bearing input; since ADR 0089 the page first splits a file holding
certificates and a key (C115) and gives the key only to that one-shot check,
never showing it, and forgets it with the certificate.

Guarded by `TestPrepareCertificatePairsAndRefusals`,
`TestEncryptedKeyPairRequiresCorrectPassword`,
`FuzzPrepareRefusesSecretInCertificate`,
`TestBundleSelectionMatchMismatchAndIssuerRefusals`,
`FuzzBundleMatchRefusesMalformedKey`,
`TestAKeyIsSavedApartAndOnlyALoanOpensIt`,
`TestAMismatchedKeyNeedsTheAcknowledgementAndOnlyThen`,
`TestDeleteTakesTheKeyWithIt`,
`TestARecordMovedToAnotherCertificateIsRefused`,
`TestStoredRecordsHoldNoUnknownFields`,
`TestCertificateRequestModesRejectMalformedAndAmbiguousJSON`,
`TestCertificateRequestBoundsAndDownloadMode`,
`TestLinuxCertificatesLiveInTheVaultAndSurviveARestart`,
`scripts/test-certificates.mjs`, `scripts/test-inspect.mjs`,
`scripts/test-convert.mjs` and actual key-match Go WASM assertions in
`scripts/test-browser-csr.mjs`.
