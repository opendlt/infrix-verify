// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package l0proofref_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/opendlt/infrix-verify/l0proof"
	"github.com/opendlt/infrix-verify/l0proof/consensus"
	"github.com/opendlt/infrix-verify/l0proofref/capture"
	"gitlab.com/accumulatenetwork/accumulate/pkg/build"
	"gitlab.com/accumulatenetwork/accumulate/protocol"
	. "gitlab.com/accumulatenetwork/accumulate/test/harness"
	. "gitlab.com/accumulatenetwork/accumulate/test/helpers"
	"gitlab.com/accumulatenetwork/accumulate/test/simulator"
	acctesting "gitlab.com/accumulatenetwork/accumulate/test/testing"
)

// infrix-core L3077, 2c-28dv: THE DIRECTORY'S ROOT HISTORY CARRIES AN OLD ANCHOR TO A LATER ROOT, ON ACCUMULATE ITSELF. The simulator runs Accumulate's real
// executors: a WriteData is anchored and its chain captured under a genesis pin; the Directory then moves on (more blocks, another transaction); the SAME
// partition root-chain anchor is carried by Accumulate's own receipt to the Directory's LATER root-chain anchor (ReceiptForChainIndex with the later target
// height), the root-history link. Under a pin refreshed at that later height, with a validator set rotated entirely away from the genesis set (so nothing
// the old trace signed is trusted), the old chain verifies through the link at the later Directory height; the old chain's own hop and trace are never
// judged, and without the link it is refused.
func TestS28dvTheRootHistoryCarriesAnOldAnchorToALaterDirectoryRoot(t *testing.T) {
	key := acctesting.GenerateKey("l0proof", "s28dv-anchor-key")
	alice := protocol.AccountUrl("s28dv-anchor")
	data := alice.JoinPath("anchors")
	sim := NewSim(t, simulator.SimpleNetwork("s28dv", 1, 1), simulator.Genesis(GenesisTime))
	MakeIdentity(t, sim.DatabaseFor(alice), alice, key[32:])
	CreditCredits(t, sim.DatabaseFor(alice), alice.JoinPath("book", "1"), 1e9)
	da := &protocol.DataAccount{Url: data}
	da.AddAuthority(alice.JoinPath("book"))
	MakeAccount(t, sim.DatabaseFor(alice), da)
	sim.StepN(5)
	partition, err := sim.Router().RouteAccount(data)
	if err != nil {
		t.Fatal(err)
	}
	write := func(item []byte, ts uint64) *protocol.TransactionStatus {
		st := sim.BuildAndSubmitTxnSuccessfully(build.Transaction().For(data).
			Body(&protocol.WriteData{Entry: &protocol.DoubleHashDataEntry{Data: [][]byte{item}}}).
			SignWith(alice.JoinPath("book", "1")).Version(1).Timestamp(ts).PrivateKey(key))
		sim.StepUntil(Txn(st.TxID).Succeeds())
		return st
	}
	leaf := sha256.Sum256([]byte("s28dv an older batch root"))
	st := write(leaf[:], 1)
	ctx := context.Background()
	a, partRoot, err := capture.TxEntry(ctx, sim.Query(), st.TxID)
	if err != nil {
		t.Fatal(err)
	}
	hop, dnBlock, dnRoot, err := capture.DirectoryHop(ctx, sim.Query(), partition, partRoot, capture.Options{Attempts: 40, Step: sim.Step})
	if err != nil {
		t.Fatal(err)
	}
	a.Chain.Directory = *hop

	at := func(h int64) time.Time { return GenesisTime.Add(time.Duration(h) * time.Second) }
	v0 := capture.Keys("s28dv-genesis", 4)
	set0 := capture.Set(v0, func(int) int64 { return 10 })
	genesis := capture.Pin("simulator", SimChainID, 1, GenesisTime, set0)
	bt := capture.SignedBlock(SimChainID, int64(dnBlock)+1, at(int64(dnBlock)+1), dnRoot[:], set0, set0, v0, "s28dv-old")
	a.Chain.Consensus = []consensus.LightBlock{capture.LightBlock(bt, set0, set0)}
	a.Chain.Incarnation = genesis.ID()
	exp := l0proof.Expectation{AnchorAccount: a.Principal.String(), Leaf: leaf[:]}
	if r := l0proof.Verify(&a.Chain, exp, l0proof.Options{OverridePin: &genesis}); !r.Verified {
		t.Fatalf("the chain does not verify under its own pin: %s", r.Reason)
	}

	// the Directory moves on
	write([]byte("s28dv a later item"), 2)
	sim.StepN(10)
	later, dnLater, rootLater, err := capture.DirectoryHop(ctx, sim.Query(), partition, partRoot, capture.Options{Attempts: 40, Step: sim.Step})
	if err != nil {
		t.Fatal(err)
	}
	if dnLater <= dnBlock || rootLater == dnRoot || pathEqual(later.AnchorPath, hop.AnchorPath) {
		t.Fatalf("the later hop is not later: block %d (was %d), same root %v", dnLater, dnBlock, rootLater == dnRoot)
	}

	// a pin refreshed at the later height, with a set that shares no key with the genesis set
	v1 := capture.Keys("s28dv-refreshed", 3)
	set1 := capture.Set(v1, func(int) int64 { return 7 })
	h := int64(dnLater) + 1
	fresh := capture.Pin("simulator", SimChainID, h, at(h), set1)
	fresh.Refreshes = []string{genesis.ID()}
	bl := capture.SignedBlock(SimChainID, h, at(h), rootLater[:], set1, set1, v1, "s28dv-new")
	link := l0proof.RootHistoryLink{Incarnation: fresh.ID(), Directory: *later, Consensus: []consensus.LightBlock{capture.LightBlock(bl, set1, set1)}}

	r := l0proof.Verify(&a.Chain, exp, l0proof.Options{OverridePin: &fresh, RootHistory: []l0proof.RootHistoryLink{link}})
	if !r.Verified || r.DirectoryHeight != h || r.RefreshedFrom != genesis.ID() || !bytes.Equal(r.DirectoryRoot, rootLater[:]) {
		t.Fatalf("the old chain under the refreshed pin: verified %v at %d from %q: %s", r.Verified, r.DirectoryHeight, r.RefreshedFrom, r.Reason)
	}
	if r := l0proof.Verify(&a.Chain, exp, l0proof.Options{OverridePin: &fresh}); r.Verified {
		t.Fatal("the old chain verified under the refreshed pin with no root-history link")
	}
	// the old hop, certified by a trace from the refreshed pin over the old root, is not a route: the old root is not the later certified one
	stale := link
	stale.Directory = *hop
	if r := l0proof.Verify(&a.Chain, exp, l0proof.Options{OverridePin: &fresh, RootHistory: []l0proof.RootHistoryLink{stale}}); r.Verified {
		t.Fatal("the old hop verified against the later certified root")
	}
}

func pathEqual(a, b l0proof.Path) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Right != b[i].Right || !bytes.Equal(a[i].Hash, b[i].Hash) {
			return false
		}
	}
	return true
}
