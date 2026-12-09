// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package govproof_test

import (
	"testing"

	"github.com/opendlt/infrix-verify/govproof"
	"github.com/opendlt/infrix-verify/l0proof"
	"github.com/opendlt/infrix-verify/l0proof/consensus"
)

// infrix-core L3077, 2c-28dv: AN OLDER GOVERNANCE EXECUTION VERIFIES UNDER A REFRESHED PIN THROUGH THE ROOT HISTORY. The governance fixture's receipt and
// page were captured under the genesis pin. A pin refreshed at the earlier of their certified headers names that pin; with one root-history link per proof
// (each proof's own Directory element carried to a root a trace from the refreshed pin certifies) the key-page proof and the whole execution verify under
// it and report the incarnation they were refreshed from. Without links both are refused by name; with only the receipt's link the page is refused.
func TestS28dvAnOlderGovernanceExecutionVerifiesUnderARefreshedPin(t *testing.T) {
	f := load(t)
	g := cloneExec(t, &f.Execution)
	lastOf := func(tr []consensus.LightBlock) consensus.LightBlock { return tr[len(tr)-1] }
	rb, pb := lastOf(g.Receipt.Consensus), lastOf(g.Page.Consensus)
	first := rb
	if pb.Header.Height < first.Header.Height || (pb.Header.Height == first.Header.Height && pb.Header.Time.Seconds < first.Header.Time.Seconds) {
		first = pb
	}
	fresh := consensus.Pin{Network: f.Pin.Network, ChainID: f.Pin.ChainID, InitialHeight: first.Header.Height, GenesisTime: first.Header.Time,
		Validators: first.Validators, Refreshes: []string{f.Pin.ID()}}
	receiptLink := l0proof.RootHistoryLink{Incarnation: fresh.ID(), Directory: g.Receipt.Directory, Consensus: []consensus.LightBlock{rb}}
	pageLink := l0proof.RootHistoryLink{Incarnation: fresh.ID(), Directory: g.Page.Directory, Consensus: []consensus.LightBlock{pb}}
	opts := l0proof.Options{OverridePin: &fresh, RootHistory: []l0proof.RootHistoryLink{receiptLink, pageLink}}

	kp := govproof.VerifyKeyPage(&g.Page, opts)
	if !kp.Verified || kp.RefreshedFrom != f.Pin.ID() || kp.Pin != fresh.ID() {
		t.Fatalf("the key-page proof under the refreshed pin: verified %v from %q: %s", kp.Verified, kp.RefreshedFrom, kp.Reason)
	}
	if r := govproof.VerifyGovernance(g, f.Expect, opts); !r.Verified || r.Signers != 2 {
		t.Fatalf("the governance execution under the refreshed pin: %s", r.Reason)
	}
	if kp := govproof.VerifyKeyPage(&g.Page, f.opts()); !kp.Verified || kp.RefreshedFrom != "" {
		t.Fatalf("under its own pin: verified %v, refreshed from %q", kp.Verified, kp.RefreshedFrom)
	}
	none := l0proof.Options{OverridePin: &fresh}
	if kp := govproof.VerifyKeyPage(&g.Page, none); kp.Verified {
		t.Fatal("the key-page proof verified under the refreshed pin with no root-history link")
	}
	mustFail(t, govproof.VerifyGovernance(g, f.Expect, none), "no root-history link")
	only := l0proof.Options{OverridePin: &fresh, RootHistory: []l0proof.RootHistoryLink{receiptLink}}
	if rb.Header.Height != pb.Header.Height || string(rb.Header.AppHash) != string(pb.Header.AppHash) {
		mustFail(t, govproof.VerifyGovernance(g, f.Expect, only), "governance page")
	}
	unlinked := fresh
	unlinked.Refreshes = nil
	mustFail(t, govproof.VerifyGovernance(g, f.Expect, l0proof.Options{OverridePin: &unlinked, RootHistory: opts.RootHistory}), "not the verifier's pin")
}
