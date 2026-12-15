// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package l0proof

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/opendlt/infrix-verify/l0proof/consensus"
)

// THE DIRECTORY'S HASH-LINKED ROOT HISTORY (infrix-core L3077, 2c-28dv). Every proof this module and govproof verify ends the same way: an element of the
// Directory's anchor ledger (a partition's root-chain anchor, a partition's BPT anchor, a partition anchor transaction) is carried by DirectoryHop to a
// Directory BPT root, and that root is the AppHash of a header certified from the pin. The Directory root chain is APPEND-ONLY, so a LATER Directory
// root commits to every element an earlier one did: a receipt from the same element to a later root-chain anchor (Accumulate's ReceiptForChainIndex
// with a later target height) is as good a route as the one the proof was captured with.
//
// That is what lets a shipped pin be REFRESHED without stranding old bundles. A refreshed pin (consensus.Pin.Refreshes) is a later trust point on the
// same Directory chain. A proof captured under an incarnation the pin refreshes is verified under it through a RootHistoryLink captured under the
// refreshed pin: the proof's own links below the Directory hop are verified exactly as before, and the element they reach is carried by the LINK's
// hop to a Directory root the LINK's trace certifies from the refreshed pin. The proof's own hop and trace, and with them every signature before the
// refreshed pin, are never judged. A link is never read from a proof: the relying party passes it (Options.RootHistory) beside the bundle.

// RootHistoryLink carries a Directory element to a Directory root certified under a refreshed pin.
type RootHistoryLink struct {
	// Incarnation is the ID of the pin the link was captured under: a LABEL, held to the verifier's pin.
	Incarnation string `json:"incarnation"`
	// Directory carries the element to the Directory BPT root at the link's height.
	Directory DirectoryHop `json:"directory"`
	// Consensus is the trace of Directory light blocks from the refreshed pin; the last certifies that root as its AppHash.
	Consensus []consensus.LightBlock `json:"consensus"`
}

// MaxRootHistoryLinks bounds Options.RootHistory: more links are refused by name, never truncated.
const MaxRootHistoryLinks = 64

// Certified is a Directory root certified under the verifier's pin for a proof's element.
type Certified struct {
	DirectoryRoot []byte
	Header        *consensus.LightBlock  // the certified header
	Trace         []consensus.LightBlock // the trace that certified it (the proof's own, or the link's)
	// RefreshedFrom is the incarnation the proof was captured under when it was certified through a root-history link (Link its index in
	// Options.RootHistory); empty when the proof was certified through its own hop and trace under the pin it was captured under.
	RefreshedFrom string
	Link          int
}

// Root carries start (the element the hop begins from) through the hop to the Directory BPT root: the anchor path to the Directory root-chain anchor,
// which must be the anchor of the Directory ledger's named chain, whose state is committed to that root.
func (h *DirectoryHop) Root(start []byte, lim *Limits) ([]byte, error) {
	if lim == nil {
		lim = &DefaultLimits
	}
	rootAnchor, err := h.AnchorPath.Apply(start, lim.MaxPathSteps)
	if err != nil {
		return nil, fmt.Errorf("directory anchor path: %v", err)
	}
	st, err := h.Ledger.State(lim)
	if err != nil {
		return nil, fmt.Errorf("directory ledger: %v", err)
	}
	if st.ChainAnchor == nil || !bytes.Equal(st.ChainAnchor, rootAnchor) {
		return nil, fmt.Errorf("the Directory root anchor %X is not the Directory ledger's chain %d anchor", rootAnchor, h.Ledger.Chain)
	}
	if !sameURL(st.URL, DirectoryLedgerURL) {
		return nil, fmt.Errorf("the directory hop ends in %s, not the Directory ledger %s", st.URL, DirectoryLedgerURL)
	}
	if st.Type != accountTypeSystemLedger {
		return nil, fmt.Errorf("the Directory ledger is type %d, not a system ledger", st.Type)
	}
	return st.Root, nil
}

// CertifyDirectory certifies, under pin, the Directory root a proof's element start reaches. A proof captured under pin (incarnation == pin.ID()) is
// carried through its own hop and trace. A proof captured under an incarnation pin refreshes is carried through the first root-history link of
// opts.RootHistory captured under pin whose hop reaches, from the same start, a Directory root its trace certifies. Any other incarnation is refused,
// naming the verifier's pin. kind names the proof in errors ("the chain", "the key-page proof").
func CertifyDirectory(pin *consensus.Pin, kind, incarnation string, hop *DirectoryHop, trace []consensus.LightBlock, start []byte, opts Options) (Certified, error) {
	lim := DefaultLimits
	if opts.Limits != nil {
		lim = *opts.Limits
	}
	if pin == nil {
		return Certified{}, errors.New("no pin: the verifier must supply its own trust root")
	}
	id := pin.ID()
	if incarnation == id {
		root, err := hop.Root(start, &lim)
		if err != nil {
			return Certified{}, err
		}
		last, err := certify(pin, trace, root, &lim)
		if err != nil {
			return Certified{}, err
		}
		return Certified{DirectoryRoot: root, Header: last, Trace: trace, Link: -1}, nil
	}
	if !pin.RefreshesIncarnation(incarnation) {
		return Certified{}, fmt.Errorf("%s was captured under incarnation %q, not the verifier's pin %q (%s)", kind, incarnation, id, pin.Network)
	}
	if len(opts.RootHistory) == 0 {
		return Certified{}, fmt.Errorf("%s was captured under incarnation %q, which the verifier's pin %q (%s) refreshes, and no root-history link carries it to a Directory root that pin certifies", kind, incarnation, id, pin.Network)
	}
	if len(opts.RootHistory) > MaxRootHistoryLinks {
		return Certified{}, fmt.Errorf("%d root-history links, over the limit of %d", len(opts.RootHistory), MaxRootHistoryLinks)
	}
	var why []string
	for i := range opts.RootHistory {
		l := &opts.RootHistory[i]
		if l.Incarnation != id {
			why = append(why, fmt.Sprintf("link %d was captured under %q, not the verifier's pin", i, l.Incarnation))
			continue
		}
		root, err := l.Directory.Root(start, &lim)
		if err != nil {
			why = append(why, fmt.Sprintf("link %d: %v", i, err))
			continue
		}
		last, err := certify(pin, l.Consensus, root, &lim)
		if err != nil {
			why = append(why, fmt.Sprintf("link %d: %v", i, err))
			continue
		}
		return Certified{DirectoryRoot: root, Header: last, Trace: l.Consensus, RefreshedFrom: incarnation, Link: i}, nil
	}
	return Certified{}, fmt.Errorf("%s was captured under incarnation %q, which the verifier's pin %q (%s) refreshes, and no root-history link carries its Directory element to a root that pin certifies (%s)",
		kind, incarnation, id, pin.Network, strings.Join(why, "; "))
}

// certify verifies trace from pin and requires its last header to carry root as its AppHash.
func certify(pin *consensus.Pin, trace []consensus.LightBlock, root []byte, lim *Limits) (*consensus.LightBlock, error) {
	last, err := consensus.VerifyTrace(pin, trace, lim.Consensus)
	if err != nil {
		return nil, fmt.Errorf("consensus: %v", err)
	}
	if !bytes.Equal(last.Header.AppHash, root) {
		return nil, fmt.Errorf("the Directory root %X is not the AppHash %X of the certified header at height %d", root, []byte(last.Header.AppHash), last.Header.Height)
	}
	return last, nil
}
