package delivery

import (
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/rootwell/internal/handover"
)

// Reason is why a certificate is not in use at its place. It is one of the results
// rootwell-deliver has, or one of these.
type Reason string

const (
	// NoKey is a certificate without its key in Rootwell.
	NoKey Reason = "no-key"
	// Early is one that is not valid yet, and Ended one that is not any more.
	Early Reason = "early"
	Ended Reason = "ended"
	// Nobody is a server on which nothing takes certificates.
	Nobody Reason = "nobody"
	// NoAnswer is a rootwell-deliver that began, and ended without a word.
	NoAnswer Reason = "no-answer"
	// Changed is a place where somebody put another certificate.
	Changed = Reason(handover.Changed)
)

// own reports whether r is known from what Rootwell has itself.
func (r Reason) own() bool { return r == NoKey || r == Early || r == Ended }

// Halts reports whether nothing is tried again until a person says so or a newer
// certificate comes: another try would take the website away once more, or undo what
// somebody did.
func (r Reason) Halts() bool {
	return slices.Contains([]Reason{Reason(handover.Silent), Reason(handover.Down), Reason(handover.Alone), Reason(handover.Partly), Changed}, r)
}

// Tell reports whether a person has to hear of r. The others pass when their time
// comes, or are told of by the ordinary reminders.
func (r Reason) Tell() bool { return r != Early && r != Ended }

// again is how long to wait after a number of tries failed.
func (r Reason) again(tries int) time.Duration {
	switch {
	case r == Reason(handover.Refused):
		return day // each try has the program read all of its settings
	case tries <= 1:
		return 5 * time.Minute
	}
	return min(time.Hour<<min(tries-2, 5), day)
}

// Say tells a person why what they asked for was not done.
func Say(err error) string {
	switch {
	case errors.Is(err, ErrNotFound):
		return "It is not there any more."
	case errors.Is(err, ErrReplaced):
		return "A newer certificate has taken this one's place. Choose that one."
	case errors.Is(err, ErrNoKey):
		return "Rootwell does not have the key of this certificate. Add it first: a website needs both."
	case errors.Is(err, ErrNames):
		return "The certificate is not for every name this place needs."
	case errors.Is(err, ErrTaken):
		return "Another certificate goes there already. Stop that one first."
	case errors.Is(err, ErrNobody):
		return "The server is not set up for this yet. Run there: sudo /usr/local/sbin/rootwell-deliver add"
	case errors.Is(err, handover.ErrMalformed):
		return "Rootwell and rootwell-deliver on the server are not of the same version. Finish the upgrade there."
	case errors.Is(err, handover.ErrNoAnswer):
		return withoutAnswer
	}
	return "rootwell-deliver on the server did not answer. Look there with: sudo /usr/local/sbin/rootwell-deliver list"
}

const (
	// journal shows what rootwell-deliver had to say, on the server.
	journal = "sudo journalctl -u 'rootwell-deliver@*'"

	withoutAnswer = "rootwell-deliver began on the server, and ended without an answer. This says more there: " + journal
)

// Text says in plain words what is wrong with d and what to do, or "" when nothing is.
func (d Delivery) Text() string {
	if d.Trouble == nil {
		return ""
	}
	program := d.Program
	if program == "" {
		program = "the program there"
	}
	switch r := d.Trouble.Reason; r {
	case NoKey:
		return "Rootwell has the new certificate, but not its key. Add the key to it in Rootwell."
	case Early:
		return "The new certificate is not valid yet. Rootwell puts it there once it is."
	case Ended:
		return "The certificate has ended. A newer one goes there once Rootwell has it."
	case Nobody:
		return "rootwell-deliver does not answer on the server. Look there with: sudo /usr/local/sbin/rootwell-deliver list"
	case NoAnswer:
		return withoutAnswer
	case Changed:
		return "Somebody has put another certificate there since. Rootwell leaves it alone until you have it put there again."
	case Reason(handover.NoPlace):
		return "The server has no such place any more. Add it there again with: sudo /usr/local/sbin/rootwell-deliver add"
	case Reason(handover.OtherNames):
		return "The certificate is not for every name this place needs."
	case Reason(handover.NotNow):
		return "By the clock of the server, the certificate is not valid now. Look whether that clock is right."
	case Reason(handover.Older):
		return "The certificate that is there was issued after this one, so it stays."
	case Reason(handover.Unfit):
		return "The server cannot use this certificate for a website."
	case Reason(handover.NoFiles):
		return "Its files on the server are missing, or not safe to replace. This says more there: sudo /usr/local/sbin/rootwell-deliver list"
	case Reason(handover.NotWritten):
		return "The files could not be written on the server. Look whether its disk is full. This says more there: " + journal
	case Reason(handover.Busy):
		return "Another certificate was being put in its place at the same time. Rootwell tries again soon."
	case Reason(handover.Unseen):
		text := "It is in place, but the website does not show it. Look whether the settings of " + program + " name these files, and whether it reads them only when it starts."
		if strings.HasPrefix(program, "container ") {
			text += " If the website does show it, the container is in another network by now: sudo /usr/local/sbin/rootwell-deliver repair"
		}
		return text
	case Reason(handover.Partly):
		return "The website shows it, but not every program there that reads these files took it. Which ones those are says: sudo /usr/local/sbin/rootwell-deliver list. Their own logs say why. Rootwell does not try again until you say so."
	case Reason(handover.Stopped):
		return "It is in place, but " + program + " does not run."
	case Reason(handover.Refused):
		return "It was not taken by " + program + ", which goes on with the one before. Its own log on the server says why. Rootwell tries again every day."
	case Reason(handover.Silent):
		return "With it, " + program + " did not start or no longer answered, so the one before is back. Rootwell does not try again until you say so."
	case Reason(handover.Alone):
		return "With it, " + program + " did not show the new certificates that lead to its root, and many programs would not trust the website. Its settings may name a file of their own for those, in Apache SSLCertificateChainFile. Take that line out, and then have the certificate put there again."
	case Reason(handover.Down):
		return "It was not taken by " + program + ", which does not answer with the one before either. The website may be down: look at the server now."
	default: // handover.Misunderstood
		return "Rootwell and rootwell-deliver on the server are not of the same version. Finish the upgrade there."
	}
}
