package node

import (
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/consensus/privval"
	"github.com/0xmhha/wbft/internal/fsys"
	"github.com/0xmhha/wbft/types"
)

// A node with TakeoverGuard gives its signer the guard, on both ways to open
// the sign state. Two validators are needed and one runs, so it stays at height
// 1, where it may vote without a complete sign state.
func TestTakeoverGuardOfSigner(t *testing.T) {
	for name, rules := range map[string]string{"plain": "", "round-change domain": `{"consensusRules":{"roundChangeDomain":3}}`} {
		t.Run(name, func(t *testing.T) {
			key := testKey(0)
			raw, genesis := testGenesis(t, key, testKey(1))
			if rules != "" {
				var config map[string]json.RawMessage
				if err := json.Unmarshal(raw, &config); err != nil {
					t.Fatal(err)
				}
				config["wbftRules"] = json.RawMessage(rules)
				var err error
				if raw, err = json.Marshal(config); err != nil {
					t.Fatal(err)
				}
			}
			a, fs := newTestApp(raw, genesis), fsys.NewMem()
			var ev, logs *syncBuffer
			start := func(guard bool) *Node {
				ev, logs = &syncBuffer{}, &syncBuffer{text: true}
				n, err := New(Config{DataDir: "/data", TakeoverGuard: guard}, Deps{App: a, Authority: a, fs: fs, key: key, Events: ev,
					Logger: slog.New(slog.NewJSONHandler(logs, nil))})
				if err != nil {
					t.Fatal(err)
				}
				a.cons = n.Consensus()
				if err := n.Start(t.Context()); err != nil {
					t.Fatal(err)
				}
				return n
			}
			vote := func(n *Node, h uint64) error {
				_, err := n.signer.SignVote(privval.VoteRequest{Msg: &codec.Message{Code: codec.CodePrepare,
					View: types.View{Sequence: types.HeightFromUint64(h), Round: types.RoundFromUint64(9)}, Digest: types.Hash{byte(h)}}, SealData: []byte("seal")})
				return err
			}
			format := func() byte {
				b, err := fs.ReadFile("/data/privval/state")
				if err != nil || len(b) == 0 {
					t.Fatal(err)
				}
				return b[0]
			}
			const off = "the takeover guard is off"

			n := start(true)
			waitEvent(t, ev, `"kind":"SEND"`, 20*time.Second)
			if err := vote(n, 5); !errors.Is(err, privval.ErrUnproven) {
				t.Fatalf("a vote without the parent block: %v", err)
			}
			stop(t, n)
			if format() != 3 || strings.Contains(logs.String(), off) {
				t.Fatalf("format %d, log %s", format(), logs)
			}

			// The floor of a free height blocks nothing: it is not reported.
			n = start(true)
			waitEvent(t, ev, `"sign_floor":null`, 20*time.Second)
			if f, ok := n.SignFloor(); ok {
				t.Fatalf("floor %s", f)
			}
			if err := vote(n, 5); !errors.Is(err, privval.ErrUnproven) {
				t.Fatalf("after a restart: %v", err)
			}
			stop(t, n)

			// Without the guard the node signs, and leaves the kept start in the file.
			n = start(false)
			waitEvent(t, ev, `"sign_floor":null`, 20*time.Second)
			if err := vote(n, 5); err != nil {
				t.Fatal(err)
			}
			stop(t, n)
			if format() != 3 || !strings.Contains(logs.String(), off) || !strings.Contains(logs.String(), `"level":"WARN"`) {
				t.Fatalf("format %d, log %s", format(), logs)
			}
		})
	}
}
