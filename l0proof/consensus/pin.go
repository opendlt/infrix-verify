// Copyright 2024 The Infrix Authors
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file or at
// https://opensource.org/licenses/MIT.

package consensus

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

// Pin is a trust root the VERIFIER holds: one incarnation of a Directory chain, named by its genesis. A proof never supplies it. The pin trusts its genesis
// validator set to sign the chain's first height; every later set is reached from it by verified steps.
type Pin struct {
	Network       string       `json:"network"`       // what the pin is for, e.g. "kermit" or "simulator"; never mainnet
	ChainID       string       `json:"chainId"`       // the Directory's CometBFT chain id
	InitialHeight int64        `json:"initialHeight"` // the genesis initial height
	GenesisTime   Timestamp    `json:"genesisTime"`   // the genesis time
	Validators    ValidatorSet `json:"validators"`    // the genesis validator set, in canonical order
	// Refreshes names, by ID, the EARLIER pins of this same Directory chain that this pin refreshes (infrix-core L3077, 2c-28dv): a refreshed pin is a
	// later trust point on the same chain (InitialHeight, GenesisTime and Validators are then the height, time and set of the header the relying party
	// trusts), never a reset network. A proof captured under a refreshed incarnation is verified under this pin only through a root-history link
	// (l0proof.RootHistoryLink) that carries the proof's own Directory element to a Directory root THIS pin certifies: the Directory root chain is
	// append-only, so a later root commits to every earlier element, and no signature before this pin is judged. Empty for a genesis pin.
	Refreshes []string `json:"refreshes,omitempty"`
}

// RefreshesIncarnation reports whether this pin names id as an earlier pin of the same Directory chain (Refreshes).
func (p *Pin) RefreshesIncarnation(id string) bool {
	if id == "" {
		return false
	}
	for _, r := range p.Refreshes {
		if r == id {
			return true
		}
	}
	return false
}

// pinDomain separates a pin's identity hash from every other hash.
const pinDomain = "infrix-l0proof-pin/v1"

// ID is the incarnation identity: "pin:" and the hex SHA-256 of the pin's every field, length-prefixed under a domain tag. A new incarnation (a reset
// network) has a new genesis and so a new ID, and a proof names the ID it was captured under.
func (p *Pin) ID() string {
	var b []byte
	str := func(s string) {
		b = binary.AppendUvarint(b, uint64(len(s)))
		b = append(b, s...)
	}
	str(pinDomain)
	str(p.Network)
	str(p.ChainID)
	b = binary.AppendVarint(b, p.InitialHeight)
	b = binary.AppendVarint(b, p.GenesisTime.Seconds)
	b = binary.AppendVarint(b, int64(p.GenesisTime.Nanos))
	b = binary.AppendUvarint(b, uint64(len(p.Validators.Validators)))
	for _, v := range p.Validators.Validators {
		str(string(v.PubKey))
		b = binary.AppendVarint(b, v.VotingPower)
	}
	// the lineage is part of the identity when a pin names one; a genesis pin (no Refreshes) keeps the ID it always had
	if len(p.Refreshes) > 0 {
		b = binary.AppendUvarint(b, uint64(len(p.Refreshes)))
		for _, r := range p.Refreshes {
			str(r)
		}
	}
	h := sha256.Sum256(b)
	return "pin:" + hex.EncodeToString(h[:])
}
