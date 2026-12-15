// Copyright 2026 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package verifykit

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/opendlt/infrix-verify/l0proof"
)

// RootHistoryFile is the file form of the root-history links a relying party passes beside a bundle (infrix-core L3077): the links that carry the
// bundle's embedded proofs, captured under an earlier incarnation, to Directory roots a refreshed pin certifies.
type RootHistoryFile struct {
	Links []l0proof.RootHistoryLink `json:"links"`
}

// ParseRootHistory is the one parser of a root-history links file every client runs: it refuses an encoding over l0proof's proof size limit, an unknown
// field, trailing data, an empty list, more links than l0proof.MaxRootHistoryLinks, and a link that names no incarnation, no hop or no trace.
func ParseRootHistory(data []byte) ([]l0proof.RootHistoryLink, error) {
	if len(data) > l0proof.DefaultLimits.MaxProofBytes {
		return nil, fmt.Errorf("parse the root-history links: %w: %d bytes", l0proof.ErrProofTooLarge, len(data))
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f RootHistoryFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("parse the root-history links: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("parse the root-history links: trailing data after the links")
	}
	switch {
	case len(f.Links) == 0:
		return nil, fmt.Errorf("the root-history file carries no links")
	case len(f.Links) > l0proof.MaxRootHistoryLinks:
		return nil, fmt.Errorf("the root-history file carries %d links, over the limit of %d", len(f.Links), l0proof.MaxRootHistoryLinks)
	}
	for i, l := range f.Links {
		if l.Incarnation == "" || len(l.Directory.AnchorPath) == 0 || len(l.Directory.Ledger.MainState) == 0 || len(l.Consensus) == 0 {
			return nil, fmt.Errorf("root-history link %d names no incarnation, Directory hop or trace", i)
		}
	}
	return f.Links, nil
}
