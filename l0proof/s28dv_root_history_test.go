// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package l0proof_test

import (
	"strings"
	"testing"

	"github.com/opendlt/infrix-verify/l0proof"
	"github.com/opendlt/infrix-verify/l0proof/consensus"
)

// refreshAt is a refreshed pin at a certified light block of the same Directory chain: a later trust point (its height, time and validator set) that
// names the pin it refreshes.
func refreshAt(old *consensus.Pin, b consensus.LightBlock) consensus.Pin {
	return consensus.Pin{Network: old.Network, ChainID: old.ChainID, InitialHeight: b.Header.Height, GenesisTime: b.Header.Time,
		Validators: b.Validators, Refreshes: []string{old.ID()}}
}

// infrix-core L3077, 2c-28dv: AN OLDER CHAIN VERIFIES UNDER A REFRESHED PIN THROUGH THE ROOT HISTORY. The simulator chain was captured under its genesis
// pin, with a trace that rotates the validator set at heights 2 and 3. A pin refreshed at the certified header (the rotated set, at that height) cannot
// judge the chain's own trace (it starts before the pin), and with no root-history link the chain is refused by name. With a link captured under the
// refreshed pin (the element's hop to a Directory root, certified by a trace from the refreshed pin) it verifies, names the incarnation it was refreshed
// from, and no signature before the refreshed pin was judged. A pin that does not name the chain's incarnation, a link captured under another pin, and a
// link whose hop is tampered are all refused; the genesis pin still verifies the chain as before; a genesis pin's ID is unchanged by the lineage field.
func TestS28dvAnOlderChainVerifiesUnderARefreshedPinThroughTheRootHistory(t *testing.T) {
	f := loadFixture(t, "simulator")
	old := f.opts.OverridePin
	if old.ID() != f.chain.Incarnation {
		t.Fatalf("a genesis pin's ID changed: %s, the fixture names %s", old.ID(), f.chain.Incarnation)
	}
	mustVerify(t, f, f.chain, f.exp, f.opts)
	last := f.chain.Consensus[len(f.chain.Consensus)-1]
	fresh := refreshAt(old, last)
	link := l0proof.RootHistoryLink{Incarnation: fresh.ID(), Directory: clone(t, f.chain).Directory, Consensus: []consensus.LightBlock{last}}

	r := mustVerify(t, f, f.chain, f.exp, l0proof.Options{OverridePin: &fresh, RootHistory: []l0proof.RootHistoryLink{link}})
	if r.RefreshedFrom != old.ID() || r.Pin != fresh.ID() || r.DirectoryHeight != last.Header.Height {
		t.Fatalf("refreshed from %q under %q at %d; want from %q under %q at %d", r.RefreshedFrom, r.Pin, r.DirectoryHeight, old.ID(), fresh.ID(), last.Header.Height)
	}
	if r := l0proof.Verify(f.chain, f.exp, f.opts); r.RefreshedFrom != "" {
		t.Fatalf("a chain under its own pin reports a refresh from %q", r.RefreshedFrom)
	}

	mustFail(t, "no root-history link", f.chain, f.exp, l0proof.Options{OverridePin: &fresh}, "no root-history link")

	// the chain's own trace is not judgeable from the refreshed pin: it starts before it
	own := clone(t, f.chain)
	own.Incarnation = fresh.ID()
	mustFail(t, "the chain's own trace under the refreshed pin", own, f.exp, l0proof.Options{OverridePin: &fresh}, "does not advance")

	unlinked := fresh
	unlinked.Refreshes = nil
	ul := link
	ul.Incarnation = unlinked.ID()
	mustFail(t, "a pin that does not refresh the incarnation", f.chain, f.exp, l0proof.Options{OverridePin: &unlinked, RootHistory: []l0proof.RootHistoryLink{ul}}, "not the verifier's pin")

	other := link
	other.Incarnation = old.ID()
	mustFail(t, "a link captured under another pin", f.chain, f.exp, l0proof.Options{OverridePin: &fresh, RootHistory: []l0proof.RootHistoryLink{other}}, "not the verifier's pin")

	bad := link
	bad.Directory = clone(t, f.chain).Directory
	bad.Directory.AnchorPath[0].Hash[0] ^= 1
	r = mustFail(t, "a tampered link hop", f.chain, f.exp, l0proof.Options{OverridePin: &fresh, RootHistory: []l0proof.RootHistoryLink{bad}}, "no root-history link carries")
	if !strings.Contains(r.Reason, "link 0") {
		t.Fatalf("the refusal does not name the link: %s", r.Reason)
	}
	// a bad link before a good one: the good one carries it
	mustVerify(t, f, f.chain, f.exp, l0proof.Options{OverridePin: &fresh, RootHistory: []l0proof.RootHistoryLink{bad, link}})

	too := make([]l0proof.RootHistoryLink, l0proof.MaxRootHistoryLinks+1)
	for i := range too {
		too[i] = link
	}
	mustFail(t, "too many links", f.chain, f.exp, l0proof.Options{OverridePin: &fresh, RootHistory: too}, "over the limit")

	// the lineage is part of a refreshed pin's identity
	forged := fresh
	forged.Refreshes = []string{"pin:" + strings.Repeat("0", 64)}
	if forged.ID() == fresh.ID() {
		t.Fatal("two pins with different lineages share an ID")
	}
}
