package main

import (
	"testing"
	"time"
)

// Website check has one slot and a 5-second gap. While nobody waits, a person
// takes turn after turn; while a watched check waits, a person does not take
// two turns in a row, so the two take turns (ADR 0101).
func TestPeopleAndWatchedChecksTakeTurns(t *testing.T) {
	at := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	g := &gate{now: func() time.Time { return at }}
	take := func(person bool) bool { g.mu.Lock(); defer g.mu.Unlock(); return g.takeWebsiteTurn(person) }
	done := func() { g.mu.Lock(); g.websiteBusy = false; g.mu.Unlock() }
	if !take(true) {
		t.Fatal("a free slot was refused")
	}
	if take(true) || take(false) {
		t.Fatal("a busy slot was taken")
	}
	done()
	if take(true) || take(false) {
		t.Fatal("the slot was taken within the gap")
	}
	at = at.Add(websiteGap)
	if !take(true) {
		t.Fatal("with nobody waiting, a person's second turn was refused")
	}
	done()
	// A watched check waits: the person who took the last turn lets it go first.
	g.websiteWaiting = true
	at = at.Add(websiteGap)
	if take(true) {
		t.Fatal("a person took two turns while a watched check waited")
	}
	if !take(false) {
		t.Fatal("the waiting watched check was refused")
	}
	done()
	at = at.Add(websiteGap)
	if !take(true) {
		t.Fatal("after a watched turn, a person was refused")
	}
	done()
	at = at.Add(websiteGap)
	if take(true) || !take(false) {
		t.Fatal("the turns did not alternate")
	}
	done()
	// A watched check may take turn after turn.
	at = at.Add(websiteGap)
	if !take(false) {
		t.Fatal("a second watched turn was refused")
	}
}
