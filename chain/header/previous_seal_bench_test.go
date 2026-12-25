// SPDX-FileCopyrightText: 2026 The wbft authors
// SPDX-License-Identifier: LGPL-3.0-or-later

package header

import (
	"fmt"
	"testing"

	"github.com/0xmhha/wbft/types"
)

// BenchmarkPreviousSealCheck measures the assembly of a proposal header with
// and without VerifyMergedPrevSeals. The parent has a quorum of seals. The
// other validators add none, their seals of the round of the parent, or
// their seals of another round; the check then falls back to the seals of
// the parent, which it verifies as well.
func BenchmarkPreviousSealCheck(b *testing.B) {
	for _, validators := range []int{4, 20} {
		f := newBuilderOf(b, validators, validators)
		proposal := f.propose(0, nil, nil)
		quorum := f.set(proposal, nil).Quorum()
		var in, late []int
		for i := range validators {
			if i < quorum {
				in = append(in, i)
			} else {
				late = append(late, i)
			}
		}
		parent := f.seal(proposal, 0, in)
		f.store(parent)
		for _, extra := range []struct {
			name  string
			round uint32
			from  []int
		}{{"none", 0, nil}, {"same round", 0, late}, {"other round", 1, late}} {
			prepared, committed := f.seals(parent, extra.round, types.PrepareSeal, extra.from), f.seals(parent, extra.round, types.CommitSeal, extra.from)
			for _, verify := range []bool{false, true} {
				b.Run(fmt.Sprintf("validators=%d/extra=%s/verify=%v", validators, extra.name, verify), func(b *testing.B) {
					env := f.env(parent.Time)
					skeleton, inputs := previousSealInputs(previousSealRoundFixture{b: f, parent: parent}, 1, prepared, committed, verify)
					for b.Loop() {
						if _, err := PrepareProposal(env, skeleton, inputs); err != nil {
							b.Fatal(err)
						}
					}
				})
			}
		}
	}
}
