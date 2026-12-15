// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package verifykit

import (
	"context"
	"strings"
	"testing"

	"github.com/opendlt/infrix-schema/evidence"
)

// l0AnchorCheck answers the report's l0_anchor check.
func l0AnchorCheck(t *testing.T, r *Report) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.Name == "l0_anchor" {
			return c
		}
	}
	t.Fatalf("the report carries no l0_anchor check: %+v", r.Checks)
	return Check{}
}

// TestASkippedL0AnchorNamesTheBundlesAnchoringBinding (2c-28db, L3286): an unanchored bundle's l0_anchor check is skipped, and its detail names
// the anchoring binding the bundle records (the "anchoring" trust assumption's profile name and detail), so a bookkeeping anchor's receipt says
// what its anchors stood on (bookkeeping:<operator>) rather than only that L0 confirmed nothing. A bundle that records no binding says so.
func TestASkippedL0AnchorNamesTheBundlesAnchoringBinding(t *testing.T) {
	const operator = "bookkeeping:acc://operator.acme"
	bound := buildPortableWith(t, false, [32]byte{7}, "outcome-vk", func(b *evidence.EvidenceBundle) {
		b.TrustAssumptions = append(b.TrustAssumptions, evidence.TrustAssumption{
			ProfileID: AnchoringProfileID, ProfileName: "node anchoring", Evaluation: "passed",
			Detail: "anchors are witnessed by " + operator + "; relied on by step anchor-1 (ANCHOR)",
		})
	}, nil)
	c := l0AnchorCheck(t, Verify(context.Background(), bound, Options{}))
	if c.Status != CheckSkip {
		t.Fatalf("an unanchored bundle's l0_anchor check is %s, want skip: %s", c.Status, c.Detail)
	}
	if !strings.Contains(c.Detail, "bundle is not anchored") || !strings.Contains(c.Detail, "node anchoring") || !strings.Contains(c.Detail, operator) {
		t.Fatalf("the skipped l0_anchor check does not name the bundle's anchoring binding (node anchoring, %s): %q", operator, c.Detail)
	}

	unbound := buildPortableWith(t, false, [32]byte{7}, "outcome-vk", nil, nil)
	c = l0AnchorCheck(t, Verify(context.Background(), unbound, Options{}))
	if c.Status != CheckSkip || !strings.Contains(c.Detail, "records no anchoring binding") {
		t.Fatalf("a bundle with no anchoring binding must say so in its skipped l0_anchor check: %s %q", c.Status, c.Detail)
	}
}
