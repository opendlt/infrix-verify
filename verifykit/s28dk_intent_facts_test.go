// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package verifykit

import (
	"encoding/hex"
	"reflect"
	"strings"
	"testing"

	evidence "github.com/opendlt/infrix-schema/evidence"
	"github.com/opendlt/infrix-schema/policyeval"
)

// s28dkIntentFactsPolicy denies an intent whose goal names more than two assets or sets no constraint, and allows an identified actor whose
// goal is a CONTRACT_CALL: every rule but the last reads an intent:: operand.
func s28dkIntentFactsPolicy() *policyeval.PolicyDocument {
	return &policyeval.PolicyDocument{
		ID: "s28dk-intent-facts", Name: "intent facts", Type: "intent:preconditions", Version: 1, DefaultEffect: policyeval.EffectDeny,
		Rules: []policyeval.DocumentRule{
			{ID: "assets", Priority: 10, Condition: `intent::asset_count() > 2`, Effect: policyeval.EffectDeny, AuditMsg: "too many assets", Enabled: true},
			{ID: "constraints", Priority: 20, Condition: `intent::constraint_count() == 0`, Effect: policyeval.EffectDeny, AuditMsg: "unconstrained", Enabled: true},
			{ID: "call", Priority: 100, Condition: `intent::goal_type() == "CONTRACT_CALL" AND actor::identity() != ""`, Effect: policyeval.EffectAllow, AuditMsg: "a call", Enabled: true},
		},
	}
}

// L3328 (infrix-core, agent 28dk): THE INTENT'S FACTS ARE RE-RUN OFFLINE. Intent admission refused intent::goal_type, asset_count and
// constraint_count because the policy subject did not carry them, so no admission rule over them could be decided or re-run. The subject now
// carries them (infrix-schema PolicySubject.GoalType, AssetCount, ConstraintCount), and the verifier re-runs a rule over them from the bundle
// alone: the facts that allow it PASS, facts that deny it FAIL as a recorded allow that re-evaluates to deny, and a subject that carries none of
// them is not re-evaluable (no G0), never read as 0.
func TestS28dkTheIntentFactsAreReRunOfflineFromTheSubject(t *testing.T) {
	u := func(v uint64) *uint64 { return &v }
	with := func(goalType string, assets, constraints *uint64) func(*evidence.EvidenceBundle) {
		return func(b *evidence.EvidenceBundle) {
			b.ApprovalEvidence = nil // no approval signed this fixture's plan: the subject is sealed by the bundle hash, not bound by a plan hash
			b.PolicyEvaluations = []evidence.PolicyEvaluation{{PolicyType: "intent:preconditions", ScopeKey: "global", Policy: policyRef(t, s28dkIntentFactsPolicy()),
				Subject: evidence.PolicySubject{Actor: "acc://alice.acme", Function: "increment", BlockHeight: 1, GoalType: goalType, AssetCount: assets, ConstraintCount: constraints}}}
			b.PolicyDecisions = []evidence.DecisionProofRef{{PolicyType: "intent:preconditions", ScopeKey: "global", Decision: "allow", RuleID: "call",
				Actor: "acc://alice.acme", BlockHeight: 1}}
		}
	}
	r := verifyWith(t, with("CONTRACT_CALL", u(2), u(1)), Options{})
	if st, d := checkResult(r, "policy_reevaluation"); st != CheckPass {
		t.Fatalf("an intent whose facts the rule allows: policy_reevaluation %s: %s; want PASS", st, d)
	}
	if len(r.PolicyReevaluations) != 1 || r.PolicyReevaluations[0].MatchedRule != "call" {
		t.Fatalf("the allow was not decided by the goal-type rule: %+v", r.PolicyReevaluations)
	}
	for name, pre := range map[string]func(*evidence.EvidenceBundle){
		"three assets":  with("CONTRACT_CALL", u(3), u(1)),
		"no constraint": with("CONTRACT_CALL", u(2), u(0)),
		"another goal":  with("CONTRACT_DEPLOY", u(2), u(1)),
	} {
		r := verifyWith(t, pre, Options{})
		if st, d := checkResult(r, "policy_reevaluation"); st != CheckFail || !strings.Contains(d, "re-evaluates to deny") {
			t.Errorf("%s: policy_reevaluation %s: %s; want FAIL, a recorded allow that re-evaluates to deny", name, st, d)
		}
	}
	for name, pre := range map[string]func(*evidence.EvidenceBundle){
		"no facts":            with("", nil, nil),
		"no asset count":      with("CONTRACT_CALL", nil, u(1)),
		"no constraint count": with("CONTRACT_CALL", u(2), nil),
	} {
		r := verifyWith(t, pre, Options{})
		if st, d := checkResult(r, "policy_reevaluation"); st != CheckSkip || !strings.Contains(d, "intent::") {
			t.Errorf("%s: policy_reevaluation %s: %s; want SKIP naming the intent:: operand the subject does not carry", name, st, d)
		}
	}
}

// s28dkNoFactsPlanHash and s28dkFactsPlanHash are the shared vectors of the plan binding over subjects that do not and that do carry the
// intent's facts (L3352), byte-identical with infrix-schema evidence/plan_binding_test.go and infrix-core pkg/evidence.
const (
	s28dkNoFactsPlanHash = "e4d77c8af16f2e6bc8b81f903649ccc87eb1638072b3e1604a573ac3eea938ad"
	s28dkFactsPlanHash   = "ceedcaf35eaac52d885dc485ff1430e7dab8cdf90b6130cae6454da2253c174c"
)

// TestS28dkThePlanBindingTheVerifierChecksIsTheSharedVector (L3352): the plan binding the verifier recomputes a bundle's signed plan hash with
// answers the shared vectors over the shared fixture, with and without the intent's facts.
func TestS28dkThePlanBindingTheVerifierChecksIsTheSharedVector(t *testing.T) {
	content := [32]byte{1, 2, 3}
	amt := 10.0
	u := func(v uint64) *uint64 { return &v }
	evals := []evidence.PolicyEvaluation{
		{PolicyType: "escrow:release", ScopeKey: "global", Policy: evidence.PolicyRef{Hash: [32]byte{9}}, Subject: evidence.PolicySubject{Actor: "acc://a", Contract: "acc://c", Function: "release", BlockHeight: 7, Amount: &amt}},
		{PolicyType: "system:authorization", ScopeKey: "global", Policy: evidence.PolicyRef{Hash: [32]byte{8}}, Subject: evidence.PolicySubject{Actor: "acc://a", BlockHeight: 7}},
	}
	if h := evidence.BindPlanHash(content, evals); hex.EncodeToString(h[:]) != s28dkNoFactsPlanHash {
		t.Fatalf("no facts: %x; want the shared vector %s", h, s28dkNoFactsPlanHash)
	}
	evals[0].Subject.GoalType, evals[0].Subject.AssetCount, evals[0].Subject.ConstraintCount = "CONTRACT_CALL", u(2), u(3)
	if h := evidence.BindPlanHash(content, evals); hex.EncodeToString(h[:]) != s28dkFactsPlanHash {
		t.Fatalf("with facts: %x; want the shared vector %s", h, s28dkFactsPlanHash)
	}
}

// TestS28dkSubjectOfMapsEveryFieldTheBundleCarries (L3352): every field of the bundle's PolicySubject reaches the policyeval.Subject the
// verifier re-runs over, by name and value, so a field added to the subject and not mapped is red (a rule over it would be undecidable offline
// while the node decided it).
func TestS28dkSubjectOfMapsEveryFieldTheBundleCarries(t *testing.T) {
	var in evidence.PolicySubject
	iv := reflect.ValueOf(&in).Elem()
	for i := 0; i < iv.NumField(); i++ {
		f := iv.Field(i)
		switch f.Kind() {
		case reflect.String:
			f.SetString("v" + iv.Type().Field(i).Name)
		case reflect.Uint64:
			f.SetUint(uint64(100 + i))
		case reflect.Ptr:
			p := reflect.New(f.Type().Elem())
			switch p.Elem().Kind() {
			case reflect.Float64:
				p.Elem().SetFloat(float64(200 + i))
			case reflect.Uint64:
				p.Elem().SetUint(uint64(300 + i))
			default:
				t.Fatalf("PolicySubject.%s points to a %s this test does not set", iv.Type().Field(i).Name, p.Elem().Kind())
			}
			f.Set(p)
		default:
			t.Fatalf("PolicySubject.%s is a %s this test does not set", iv.Type().Field(i).Name, f.Kind())
		}
	}
	out := subjectOf(in)
	ov := reflect.ValueOf(out)
	for i := 0; i < iv.NumField(); i++ {
		name := iv.Type().Field(i).Name
		of := ov.FieldByName(name)
		if !of.IsValid() {
			t.Errorf("policyeval.Subject has no field %s the bundle's subject carries", name)
			continue
		}
		if !reflect.DeepEqual(of.Interface(), iv.Field(i).Interface()) {
			t.Errorf("subjectOf drops or alters %s: %v; want %v", name, of.Interface(), iv.Field(i).Interface())
		}
	}
}
