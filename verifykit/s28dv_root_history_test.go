// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package verifykit

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/opendlt/infrix-verify/govproof"
	"github.com/opendlt/infrix-verify/l0proof"
	"github.com/opendlt/infrix-verify/l0proof/consensus"
)

// s28dvRefresh is a pin refreshed at the earliest certified header among the bundle's embedded proofs, and one root-history link per proof: the proof's
// own Directory element carried to a root that header (or a later one, by a non-adjacent step) certifies from the refreshed pin.
func s28dvRefresh(t *testing.T) (consensus.Pin, []l0proof.RootHistoryLink) {
	t.Helper()
	p := loadAccProofs(t)
	type hop struct {
		dir  l0proof.DirectoryHop
		last consensus.LightBlock
	}
	var hops []hop
	add := func(d l0proof.DirectoryHop, tr []consensus.LightBlock) { hops = append(hops, hop{d, tr[len(tr)-1]}) }
	chain, err := l0proof.Decode(p.L0Proof, nil)
	if err != nil {
		t.Fatal(err)
	}
	add(chain.Directory, chain.Consensus)
	for _, raw := range p.KeyPageProofs {
		var kp govproof.KeyPageProof
		if err := json.Unmarshal(raw, &kp); err != nil {
			t.Fatal(err)
		}
		add(kp.Directory, kp.Consensus)
	}
	var g govproof.GovernanceExecution
	if err := json.Unmarshal(p.GovernanceExecution, &g); err != nil {
		t.Fatal(err)
	}
	add(g.Receipt.Directory, g.Receipt.Consensus)
	add(g.Page.Directory, g.Page.Consensus)
	first := hops[0].last
	for _, h := range hops[1:] {
		if h.last.Header.Height < first.Header.Height {
			first = h.last
		}
	}
	fresh := consensus.Pin{Network: p.Pin.Network, ChainID: p.Pin.ChainID, InitialHeight: first.Header.Height, GenesisTime: first.Header.Time,
		Validators: first.Validators, Refreshes: []string{p.Pin.ID()}}
	links := make([]l0proof.RootHistoryLink, len(hops))
	for i, h := range hops {
		links[i] = l0proof.RootHistoryLink{Incarnation: fresh.ID(), Directory: h.dir, Consensus: []consensus.LightBlock{h.last}}
	}
	return fresh, links
}

// infrix-core L3077, 2c-28dv: AN OLDER BUNDLE VERIFIES UNDER A REFRESHED PIN THROUGH THE DIRECTORY'S ROOT HISTORY. The committed Accumulate bundle's
// proofs were captured under the simulator's genesis pin. Under a pin refreshed past them, with the root-history links passed (through the one parser,
// ParseRootHistory), the bundle verifies L4/G2 exactly as under its own pin and the anchor check names the incarnation it was refreshed from. Without
// the links nothing embedded is credited and the report names the links to pass (never a refusal of the honest bundle); a refreshed pin that does not
// name the bundle's incarnation refuses it; the links file refuses an unknown field and an empty list.
func TestS28dvAnOlderBundleVerifiesUnderARefreshedPinThroughTheRootHistory(t *testing.T) {
	fresh, links := s28dvRefresh(t)
	data, err := json.Marshal(RootHistoryFile{Links: links})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseRootHistory(data)
	if err != nil {
		t.Fatal(err)
	}
	pkg := accPackage(t, nil)
	o := Options{L0Pin: &fresh, L0RootHistory: parsed, GovernanceAccount: accAccount, GovernancePage: accPage}
	r := Verify(context.Background(), pkg, o)
	if !r.Verified || r.ProofLevel != "L4" || r.GovernanceLevel != "G2" {
		t.Fatalf("under the refreshed pin with its links: verified %v %s/%s: %+v", r.Verified, r.ProofLevel, r.GovernanceLevel, r.Checks)
	}
	old := loadAccProofs(t).Pin
	if d := detail(r, "embedded_l0_proof"); !strings.Contains(d, "root history from pin "+shortPinID(old.ID())) {
		t.Fatalf("the anchor check does not name the refresh: %s", d)
	}
	if tr := r.EmbeddedTrustRoot; tr == nil || tr.Pin != fresh.ID() {
		t.Fatalf("the trust root is %+v, want the refreshed pin", tr)
	}

	o.L0RootHistory = nil
	r = Verify(context.Background(), pkg, o)
	if r.ProofLevel == "L4" || r.GovernanceLevel == "G1" || r.GovernanceLevel == "G2" {
		t.Fatalf("without the links the bundle verified %s/%s", r.ProofLevel, r.GovernanceLevel)
	}
	if d := detail(r, "embedded_l0_proof"); !strings.HasPrefix(d, string(CheckSkip)) || !strings.Contains(d, "--l0-root-history") {
		t.Fatalf("without the links the anchor check is %q; want a skip naming the links to pass", d)
	}

	unlinked := fresh
	unlinked.Refreshes = nil
	r = Verify(context.Background(), pkg, Options{L0Pin: &unlinked, L0RootHistory: parsed, GovernanceAccount: accAccount, GovernancePage: accPage})
	if r.ProofLevel == "L4" || checkStatus(r, "embedded_l0_proof") != CheckFail {
		t.Fatalf("a pin that does not refresh the bundle's incarnation: %s, %s", r.ProofLevel, detail(r, "embedded_l0_proof"))
	}

	if _, err := ParseRootHistory([]byte(`{"links":[],"extra":1}`)); err == nil {
		t.Fatal("the links file accepted an unknown field")
	}
	if _, err := ParseRootHistory([]byte(`{"links":[]}`)); err == nil {
		t.Fatal("the links file accepted no links")
	}
}
