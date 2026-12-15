// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package verifykit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opendlt/infrix-schema/evidence"
	"github.com/opendlt/infrix-schema/policyeval"
)

// s28dvVector is infrix-core's shared emergency role registry vector (pkg/role/testdata/role-registry-emergency-vector.json).
type s28dvVector struct {
	StateRoot [32]byte                   `json:"stateRoot"`
	Proof     evidence.RoleRegistryProof `json:"proof"`
}

func s28dvLoad(t *testing.T) s28dvVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "role-registry-emergency-vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v s28dvVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (v s28dvVector) clone(t *testing.T) *evidence.RoleRegistryProof {
	t.Helper()
	raw, err := json.Marshal(v.Proof)
	if err != nil {
		t.Fatal(err)
	}
	var p evidence.RoleRegistryProof
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	return &p
}

// infrix-core L3042, 2c-28dv: AN EMERGENCY OVERRIDE ADMITTED PAST A GOVERNANCE DENIAL IS RE-RUN FROM THE PROVEN EMERGENCY BINDINGS. The
// seeded override rule is the expression `actor::identity() != "" AND actor::emergency_admin() == 1`; a role record's leaf commits to the
// holder's emergency bindings, so the verifier answers actor::emergency_admin() from what the bundle proves: a reviewed emergency admin
// inside its scope PASSES; a pending one, one outside its scope and an actor holding none FAIL (the bundle claims an allow the proven state
// does not reproduce); with no role proof the override cannot be evaluated and the denial stands (FAIL); a binding tampered to reviewed does not recompute (FAIL).
func TestS28dvAnOverrideIsReRunFromTheProvenEmergencyBindings(t *testing.T) {
	v := s28dvLoad(t)
	recs, err := VerifyRoleRegistryRecords(v.StateRoot, &v.Proof)
	if err != nil {
		t.Fatalf("the vector does not verify: %v", err)
	}
	if em := recs["acc://em.acme"]; len(em.Roles) != 0 || len(em.Emergency) != 1 || em.Emergency[0].ReviewStatus != "reviewed" {
		t.Fatalf("the emergency-only holder proves %+v", em)
	}
	if bob := recs["acc://bob.acme"]; len(bob.Emergency) != 0 || strings.Join(bob.Roles, ",") != "admin" {
		t.Fatalf("a v1 leaf proves %+v", bob)
	}
	governance := s28drMember(t, "system:governance", "governance", `actor::identity() == "acc://council.acme"`)
	override := s28drMember(t, "system:emergency_override", "governance:emergency_override", `actor::identity() != "" AND actor::emergency_admin() == 1`)
	precedence := s28drComposition(t, &policyeval.CompositionDocument{ID: "override:governance:governance:emergency_override", Type: "governance",
		Mode: policyeval.CompositionOverride, Members: []json.RawMessage{governance, override}})
	const rule = "system:emergency_override:require-identity"
	run := func(actor, contract string, proof *evidence.RoleRegistryProof) *Check {
		t.Helper()
		b := &evidence.EvidenceBundle{StateRoot: v.StateRoot, RoleRegistryProof: proof,
			PolicyDecisions: []evidence.DecisionProofRef{{PolicyType: "governance", Decision: "allow", RuleID: rule, Actor: actor}},
			PolicyEvaluations: []evidence.PolicyEvaluation{{PolicyType: "governance", ScopeKey: "global", Policy: precedence,
				Subject: evidence.PolicySubject{Actor: actor, Contract: contract}}}}
		r := &Report{}
		r.checkPolicyReevaluation(b, true, nil, [32]byte{}, Options{})
		for i := range r.Checks {
			if r.Checks[i].Name == "policy_reevaluation" {
				return &r.Checks[i]
			}
		}
		t.Fatal("no policy_reevaluation check")
		return nil
	}
	if c := run("acc://em.acme", "acc://vault.acme/escrow", v.clone(t)); c.Status != CheckPass {
		t.Fatalf("a reviewed emergency admin inside its scope: %+v; want PASS", c)
	}
	for name, c := range map[string]*Check{
		"a pending emergency admin":    run("acc://pend.acme", "acc://vault.acme/escrow", v.clone(t)),
		"outside the binding's scope":  run("acc://em.acme", "acc://other.acme/escrow", v.clone(t)),
		"an actor proven to hold none": run("acc://alice.acme", "acc://vault.acme/escrow", v.clone(t)),
	} {
		if c.Status != CheckFail || !strings.Contains(c.Detail, "re-evaluates to deny") {
			t.Fatalf("%s: %+v; want FAIL", name, c)
		}
	}
	// with no role proof the override cannot be evaluated and the denial stands (policyeval.Precedence fails closed, as the node does): the
	// recorded allow is not reproduced
	if c := run("acc://em.acme", "acc://vault.acme/escrow", nil); c.Status != CheckFail || !strings.Contains(c.Detail, "re-evaluates to deny") {
		t.Fatalf("no role proof: %+v; want FAIL", c)
	}
	bad := v.clone(t)
	for i := range bad.Records {
		if bad.Records[i].Holder == "acc://pend.acme" {
			bad.Records[i].Held.Emergency[0].ReviewStatus = "reviewed"
		}
	}
	if c := run("acc://pend.acme", "acc://vault.acme/escrow", bad); c.Status != CheckFail || !strings.Contains(c.Detail, "role registry proof") {
		t.Fatalf("a pending binding claimed reviewed: %+v; want FAIL on the proof", c)
	}
}
