// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package verifykit

import (
	"strings"

	"github.com/opendlt/infrix-schema/evidence"
)

// A BUNDLE REDACTED FOR A DISCLOSURE TIER (brief 2c-28dc; the manifest is evidence.RedactionManifest). A rule-3 bundle recomputes to its hash
// from the members it keeps and the digests it carries for the members it withholds; each check that reads a withheld member reports it as
// not checked, naming the member and the tier, and credits nothing from it. The redacted form a withheld member still carries is never read
// as evidence: it is not the content that was sealed.

// redactionTier is the tier a manifest names, or "an unnamed tier".
func redactionTier(tier string) string {
	if strings.TrimSpace(tier) == "" {
		return "an unnamed tier"
	}
	return tier
}

// withheldNames lists the members the bundle's manifest withholds.
func withheldNames(bundle *evidence.EvidenceBundle) string {
	if bundle == nil || bundle.Redaction == nil || len(bundle.Redaction.Withheld) == 0 {
		return "no member"
	}
	names := make([]string, 0, len(bundle.Redaction.Withheld))
	for _, w := range bundle.Redaction.Withheld {
		names = append(names, w.Member)
	}
	return strings.Join(names, ", ")
}

// notCheckedWithheld is the detail a check reports for a member the bundle's tier withheld, and whether it withheld it.
func notCheckedWithheld(bundle *evidence.EvidenceBundle, member string) (string, bool) {
	if bundle == nil {
		return "", false
	}
	tier, ok := bundle.Withholds(member)
	if !ok {
		return "", false
	}
	return "not checked: " + member + " redacted for " + redactionTier(tier), true
}
