// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package verifykit

import (
	"encoding/json"
	"strings"
	"testing"

	evidence "github.com/opendlt/infrix-schema/evidence"
	"github.com/opendlt/infrix-schema/policyeval"
)

func s28drMember(t *testing.T, id, typ, condition string) json.RawMessage {
	t.Helper()
	c, err := policyeval.EncodeDocument(&policyeval.PolicyDocument{ID: id, Name: id, Type: typ, DefaultEffect: policyeval.EffectDeny,
		Rules: []policyeval.DocumentRule{{ID: id + ":require-identity", Priority: 100, Condition: condition, Effect: policyeval.EffectAllow, AuditMsg: id, Enabled: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func s28drComposition(t *testing.T, c *policyeval.CompositionDocument) evidence.PolicyRef {
	t.Helper()
	content, err := policyeval.EncodeComposition(c)
	if err != nil {
		t.Fatal(err)
	}
	return evidence.PolicyRef{Hash: policyeval.ContentHash(content), Content: content}
}

// s28drWith replaces the fixture's governance with one evaluation of pType over ref and its recorded allow by rule.
func s28drWith(pType string, ref evidence.PolicyRef, actor, rule string) func(*evidence.EvidenceBundle) {
	return func(b *evidence.EvidenceBundle) {
		b.ApprovalEvidence = nil // no approval signed this fixture's plan: the subject is sealed by the bundle hash, not bound by a plan hash
		b.PolicyEvaluations = []evidence.PolicyEvaluation{{PolicyType: pType, ScopeKey: "global", Policy: ref,
			Subject: evidence.PolicySubject{Actor: actor, Contract: "acc://c.acme/x", Function: "create", BlockHeight: 1}}}
		b.PolicyDecisions = []evidence.DecisionProofRef{{PolicyType: pType, ScopeKey: "global", Decision: "allow", RuleID: rule, Actor: actor, BlockHeight: 1}}
	}
}

// infrix-core L3042 (b), 2c-28dr: THE VERIFIER RE-RUNS A COMBINED DECISION. A composed set's decision (object:lifecycle = object:create AND
// object:transition), an emergency override admitted past a governance denial, and the no-policy default had no content form, so no bundle
// exported them and none was credited. A bundle now carries a composition (the members' contents and the mode); the verifier re-runs every
// member and the combination, or the precedence, with the node's own bodies: what they allow PASSES, what they deny FAILS as a recorded
// allow that re-evaluates to deny.
func TestS28drTheVerifierReRunsTheCombinationAndTheOverridePrecedence(t *testing.T) {
	create := s28drMember(t, "system:object:create", "object:create", `actor::identity() != ""`)
	transition := s28drMember(t, "system:object:transition", "object:transition", `actor::identity() == "acc://alice.acme"`)
	lifecycle := s28drComposition(t, &policyeval.CompositionDocument{ID: "composed:object:lifecycle", Type: "object:lifecycle",
		Mode: policyeval.CompositionAND, Members: []json.RawMessage{create, transition}})
	r := verifyWith(t, s28drWith("object:lifecycle", lifecycle, "acc://alice.acme", ""), Options{})
	if st, d := checkResult(r, "policy_reevaluation"); st != CheckPass {
		t.Fatalf("object:lifecycle both members allow: policy_reevaluation %s: %s; want PASS", st, d)
	}
	if len(r.PolicyReevaluations) != 1 || r.PolicyReevaluations[0].Effect != "allow" || r.PolicyReevaluations[0].MatchedRule != "" {
		t.Fatalf("the AND of two allowing members re-runs to %+v; want an allow the combination decided", r.PolicyReevaluations)
	}
	r = verifyWith(t, s28drWith("object:lifecycle", lifecycle, "acc://bob.acme", ""), Options{})
	if st, d := checkResult(r, "policy_reevaluation"); st != CheckFail || !strings.Contains(d, "re-evaluates to deny") {
		t.Fatalf("object:lifecycle whose transition member denies: %s: %s; want FAIL", st, d)
	}

	governance := s28drMember(t, "system:governance", "governance", `actor::identity() == "acc://council.acme"`)
	override := s28drMember(t, "system:emergency_override", "governance:emergency_override", `actor::identity() == "acc://admin.acme"`)
	precedence := s28drComposition(t, &policyeval.CompositionDocument{ID: "override:governance", Type: "governance",
		Mode: policyeval.CompositionOverride, Members: []json.RawMessage{governance, override}})
	r = verifyWith(t, s28drWith("governance", precedence, "acc://admin.acme", "system:emergency_override:require-identity"), Options{})
	if st, d := checkResult(r, "policy_reevaluation"); st != CheckPass {
		t.Fatalf("a denial the override admits: %s: %s; want PASS", st, d)
	}
	if len(r.PolicyReevaluations) != 1 || r.PolicyReevaluations[0].MatchedRule != "system:emergency_override:require-identity" {
		t.Fatalf("the override's rule did not decide: %+v", r.PolicyReevaluations)
	}
	r = verifyWith(t, s28drWith("governance", precedence, "acc://eve.acme", ""), Options{})
	if st, d := checkResult(r, "policy_reevaluation"); st != CheckFail || !strings.Contains(d, "re-evaluates to deny") {
		t.Fatalf("a denial the override does not admit: %s: %s; want FAIL", st, d)
	}

	// the no-policy default is an exact document: an allow-by-default registry's default re-runs to allow, with no matched rule
	content, err := policyeval.EncodeDocument(policyeval.NoPolicyDocument("intent:submit", policyeval.EffectAllow))
	if err != nil {
		t.Fatal(err)
	}
	r = verifyWith(t, s28drWith("intent:submit", evidence.PolicyRef{Hash: policyeval.ContentHash(content), Content: content}, "acc://alice.acme", ""), Options{})
	if st, d := checkResult(r, "policy_reevaluation"); st != CheckPass {
		t.Fatalf("the no-policy default: %s: %s; want PASS", st, d)
	}

	// bites: a composition evaluation naming another type, and a tampered member
	r = verifyWith(t, s28drWith("object:create", lifecycle, "acc://alice.acme", ""), Options{})
	if st, d := checkResult(r, "policy_reevaluation"); st != CheckFail || !strings.Contains(d, "is type") {
		t.Fatalf("a composition under another type: %s: %s; want FAIL", st, d)
	}
	tampered := lifecycle
	tampered.Content = []byte(strings.Replace(string(lifecycle.Content), "acc://alice.acme", "acc://bob.acme", 1))
	r = verifyWith(t, s28drWith("object:lifecycle", tampered, "acc://bob.acme", ""), Options{})
	if st, d := checkResult(r, "policy_reevaluation"); st != CheckFail || !strings.Contains(d, "not its PolicyRef.Hash") {
		t.Fatalf("a tampered member: %s: %s; want FAIL on the address", st, d)
	}
}
