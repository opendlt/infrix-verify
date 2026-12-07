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

// redactForTier is what a node serves an unprivileged tier (infrix-core disclosure.RedactEvidenceBundle): identities hashed, signature
// material, amounts, policy content and free text dropped, and the manifest of what changed (evidence.EvidenceBundle.Redact).
func redactForTier(t *testing.T, tier string, tamper func(*evidence.EvidenceBundle)) func(*evidence.EvidenceBundle, *evidence.BuildPortablePackageInputs) {
	return func(b *evidence.EvidenceBundle, in *evidence.BuildPortablePackageInputs) {
		orig := *b
		orig.PolicyDecisions = append([]evidence.DecisionProofRef(nil), b.PolicyDecisions...)
		orig.ApprovalEvidence = append([]evidence.ApprovalEvidenceRef(nil), b.ApprovalEvidence...)
		orig.PolicyEvaluations = append([]evidence.PolicyEvaluation(nil), b.PolicyEvaluations...)
		orig.ExternalProofs = append([]evidence.ExternalProofRef(nil), b.ExternalProofs...)

		b.PolicyDecisions = append([]evidence.DecisionProofRef(nil), b.PolicyDecisions...)
		for i := range b.PolicyDecisions {
			b.PolicyDecisions[i].RuleID = "rule:0x0011223344556677"
		}
		b.ApprovalEvidence = append([]evidence.ApprovalEvidenceRef(nil), b.ApprovalEvidence...)
		for i := range b.ApprovalEvidence {
			a := &b.ApprovalEvidence[i]
			a.Identity, a.Signature, a.PublicKey, a.SignedPreimage, a.SignatureMetadataHash = "id:0x8899aabbccddeeff", nil, nil, nil, nil
		}
		b.PolicyEvaluations = append([]evidence.PolicyEvaluation(nil), b.PolicyEvaluations...)
		for i := range b.PolicyEvaluations {
			e := &b.PolicyEvaluations[i]
			e.Policy.Content, e.Subject.Amount, e.Subject.Actor = nil, nil, "id:0x0102030405060708"
		}
		b.ExternalProofs = append([]evidence.ExternalProofRef(nil), b.ExternalProofs...)
		for i := range b.ExternalProofs {
			b.ExternalProofs[i].TxHash = ""
			b.ExternalProofs[i].ProofType = b.ExternalProofs[i].ProofType + " "
		}
		if err := orig.Redact(b, tier); err != nil {
			t.Fatal(err)
		}
		if tamper != nil {
			tamper(b)
		}
		in.PolicyDecisions = b.PolicyDecisions
	}
}

// A RULE-3 BUNDLE REDACTED FOR A TIER VERIFIES WITH EACH WITHHELD MEMBER NAMED NOT CHECKED (brief 2c-28dc): the seal recomputes from the
// kept members and the carried digests, nothing calls the bundle changed, each check that reads a withheld member says so with the tier, and
// only what was re-checked is credited (the anchored proof level; no governance level, whose approvals and policies were withheld).
func TestARedactedBundleVerifiesNamingWhatItDidNotCheck(t *testing.T) {
	full := Verify(context.Background(), buildPortableWith(t, true, [32]byte{7}, "outcome-vk", nil, nil), Options{})
	if !full.Verified || full.GovernanceLevel == "ungoverned" {
		t.Fatalf("premise: the unredacted bundle verifies governed: verified=%v %s/%s", full.Verified, full.ProofLevel, full.GovernanceLevel)
	}
	r := Verify(context.Background(), buildPortableWith(t, true, [32]byte{7}, "outcome-vk", nil, redactForTier(t, "counterparty", nil)), Options{})
	for _, c := range r.Checks {
		if strings.Contains(c.Detail, "changed after it was sealed") || c.Status == CheckFail {
			t.Errorf("a redacted bundle is never reported changed or failed: %s %s: %s", c.Name, c.Status, c.Detail)
		}
	}
	if !r.Verified || checkStatus(r, "bundle_hash") != CheckPass || !strings.Contains(detail(r, "bundle_hash"), "redacted for counterparty") {
		t.Fatalf("the seal must recompute from the carried digests and name the tier: verified=%v bundle_hash=%s", r.Verified, detail(r, "bundle_hash"))
	}
	for check, member := range map[string]string{
		"plan_hash_binding": evidence.MemberApprovalEvidence, "approval_signatures": evidence.MemberApprovalEvidence,
		"policy_reevaluation": evidence.MemberPolicyEvaluations, "external_proof": evidence.MemberExternalProofs,
	} {
		if checkStatus(r, check) != CheckSkip || !strings.Contains(detail(r, check), "not checked: "+member+" redacted for counterparty") {
			t.Errorf("%s must name %s not checked for the tier: %s %s", check, member, checkStatus(r, check), detail(r, check))
		}
	}
	if r.ProofLevel != full.ProofLevel || r.GovernanceLevel != "ungoverned" {
		t.Fatalf("credited %s/%s; want the unredacted proof level %s (re-checked) and no governance level (its inputs withheld)", r.ProofLevel, r.GovernanceLevel, full.ProofLevel)
	}
}

// What a redaction manifest cannot hide: a withheld digest altered reads as a changed bundle; a bundle sealed under rule 2 seals no member
// digests, so redacted it is reported not checked and not verified, never changed and never credited.
func TestARedactionCannotHideATamper(t *testing.T) {
	altered := Verify(context.Background(), buildPortableWith(t, true, [32]byte{7}, "outcome-vk", nil, redactForTier(t, "anonymous", func(b *evidence.EvidenceBundle) {
		b.Redaction.Withheld[0].Digest[3] ^= 1
	})), Options{})
	if altered.Verified || checkStatus(altered, "bundle_hash") != CheckFail || !strings.Contains(detail(altered, "bundle_hash"), "changed after it was sealed") ||
		altered.ProofLevel != "L0" {
		t.Fatalf("an altered withheld digest: verified=%v %s bundle_hash=%s", altered.Verified, altered.ProofLevel, detail(altered, "bundle_hash"))
	}
	kept := Verify(context.Background(), buildPortableWith(t, true, [32]byte{7}, "outcome-vk", nil, redactForTier(t, "anonymous", func(b *evidence.EvidenceBundle) {
		b.SealedBlockHeight++
	})), Options{})
	if kept.Verified || checkStatus(kept, "bundle_hash") != CheckFail {
		t.Fatalf("a kept value altered under a redaction: verified=%v bundle_hash=%s", kept.Verified, detail(kept, "bundle_hash"))
	}
	rule2 := func(b *evidence.EvidenceBundle) { b.BundleHashRule = evidence.BundleHashRuleSealedDigests }
	r2 := Verify(context.Background(), buildPortableWith(t, true, [32]byte{7}, "outcome-vk", rule2, redactForTier(t, "operational", nil)), Options{})
	if r2.Verified || r2.ProofLevel != "L0" || r2.GovernanceLevel != "ungoverned" || checkStatus(r2, "bundle_hash") != CheckSkip ||
		!strings.Contains(detail(r2, "bundle_hash"), "not checked: the bundle was redacted for operational") {
		t.Fatalf("a redacted rule-2 bundle: verified=%v %s/%s bundle_hash=%s %s", r2.Verified, r2.ProofLevel, r2.GovernanceLevel, checkStatus(r2, "bundle_hash"), detail(r2, "bundle_hash"))
	}
	for _, c := range r2.Checks {
		if strings.Contains(c.Detail, "changed after it was sealed") {
			t.Errorf("a redacted rule-2 bundle is never called changed: %s: %s", c.Name, c.Detail)
		}
	}
}
