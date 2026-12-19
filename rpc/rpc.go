package rpc

import (
	"encoding/json"
	"math/big"

	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/observe/evidence"
	"github.com/0xmhha/wbft/observe/participation"
	"github.com/0xmhha/wbft/observe/rejection"
	"github.com/0xmhha/wbft/p2p/transport"
	"github.com/0xmhha/wbft/types"
)

// Backend is what the RPC services read. Package node implements it. No
// method waits for the consensus goroutine.
type Backend interface {
	NodeInfo() NodeInfo
	// ConsensusState returns the latest summary of the core, or nil when
	// the node runs no core.
	ConsensusState() *consensus.Snapshot
	// Peers returns the attached peers, or nil without a transport.
	Peers() []transport.PeerInfo
	// ChainConfig returns the chain's consensus configuration, or nil
	// before the node started.
	ChainConfig() *types.Config
	// Evidence returns the double-signing evidence of the heights
	// from..to.
	Evidence(from, to *big.Int) ([]evidence.Record, error)
	// Rejections returns the rejected blocks and proposals of the block
	// numbers from..to.
	Rejections(from, to *big.Int) ([]rejection.Record, error)
	// Participation returns the participation record of every height
	// from..to, a gap record for a height the node does not hold.
	Participation(from, to *big.Int) ([]participation.Record, error)
	// HeaderCopy returns this node's copy of the header with hash, or nil.
	HeaderCopy(hash types.Hash) (*HeaderCopyResult, error)
	// Events returns at most limit recent event records whose seq is at
	// least from.
	Events(from uint64, limit int) []json.RawMessage
	// Chain reads the application's chain (the istanbul namespace).
	Chain() types.ChainReader
	// LogLevels returns the log settings in force.
	LogLevels() LogLevels
}

// NodeInfo describes the node.
type NodeInfo struct {
	Observation *ObservationInfo `json:"observation,omitempty"`
	Impl        string           `json:"impl"`
	Address     types.Address    `json:"address"`
	Validator   bool             `json:"validator"`
	ChainID     *big.Int         `json:"chainId"`
	GenesisHash types.Hash       `json:"genesisHash"`
	Head        HeadInfo         `json:"head"`
	SignFloor   string           `json:"signFloor,omitempty"`
	// Mode is "embedded" or "standalone".
	Mode string `json:"mode"`
	// BLSPublicKey is the validator's BLS public key (0x-hex), empty on a
	// node that does not sign.
	BLSPublicKey string `json:"blsPublicKey,omitempty"`
	// Version is the version of the wbft module the node runs, Build its
	// build ("cgo").
	Version string `json:"version"`
	Build   string `json:"build"`
	// LogProfile is the ID of the inspector's log profile of the node's
	// log lines (logcat.BuildProfile).
	LogProfile string `json:"logProfile"`
	// Improvements are the enabled improvements, each with where it was
	// turned on.
	Improvements    []Improvement             `json:"improvements"`
	RulesDigest     types.Hash                `json:"rulesDigest"`
	RuleActivations map[types.RuleName]string `json:"ruleActivations"`
}

// Improvement is an enabled improvement: its name and where it was turned
// on ("profile": the default of the node's profile; "node": an explicit
// node option; "chain": a chain rule active at the height after the head;
// "app": the execution layer's).
type Improvement struct {
	Name   string `json:"name"`
	Source string `json:"source"`
}

// HeadInfo is the application head.
type HeadInfo struct {
	Number string     `json:"number"`
	Hash   types.Hash `json:"hash"`
}

// ConsensusState is the JSON form of the core's summary.
type ConsensusState struct {
	Running    bool            `json:"running"`
	Sequence   string          `json:"sequence,omitempty"`
	Round      string          `json:"round,omitempty"`
	State      string          `json:"state,omitempty"`
	Proposer   *types.Address  `json:"proposer,omitempty"`
	IsProposer bool            `json:"isProposer"`
	Validators []types.Address `json:"validators,omitempty"`
}

// PeerInfo is the JSON form of an attached peer.
type PeerInfo struct {
	Address        types.Address `json:"address"`
	Caps           []string      `json:"caps"`
	ConnectedSince string        `json:"connectedSince"`
}

// API is one namespace of services.
type API struct {
	Namespace string
	Service   any
}

// APIs returns the wbft namespace and the compatible istanbul namespace for
// the backend.
func APIs(b Backend) []API {
	return []API{{Namespace: "wbft", Service: &Service{b: b}}, {Namespace: "istanbul", Service: &IstanbulService{b: b}}}
}

// Service is the wbft namespace: wbft_nodeInfo, wbft_consensusState,
// wbft_peers, wbft_configAt, wbft_evidence, wbft_rejections,
// wbft_headerCopy, wbft_events, wbft_logLevels and the chain queries
// wbft_commitSigners, wbft_validators, wbft_isValidator and wbft_extraInfo.
// It is read-only.
type Service struct{ b Backend }

// NodeInfo is wbft_nodeInfo.
func (s *Service) NodeInfo() NodeInfo { return s.b.NodeInfo() }

// ConsensusState is wbft_consensusState.
func (s *Service) ConsensusState() ConsensusState {
	snap := s.b.ConsensusState()
	if snap == nil || !snap.Running {
		return ConsensusState{}
	}
	out := ConsensusState{Running: true, Sequence: snap.View.Sequence.String(), Round: snap.View.Round.String(),
		State: snap.State.String(), IsProposer: snap.IsProposer}
	p := snap.Proposer
	out.Proposer = &p
	if snap.Validators != nil {
		out.Validators = snap.Validators.Addresses()
	}
	return out
}

// Peers is wbft_peers.
func (s *Service) Peers() []PeerInfo {
	out := []PeerInfo{}
	for _, p := range s.b.Peers() {
		out = append(out, PeerInfo{Address: p.Addr, Caps: p.Caps, ConnectedSince: p.ConnectedSince.UTC().Format("2006-01-02T15:04:05Z")})
	}
	return out
}

// ObservationInfo labels the separately configured recent-retention policy.
// It is observation metadata and supplies no diligence or reward weight.
type ObservationInfo struct {
	WitnessItems   uint32     `json:"witnessItems"`
	WitnessDropped uint64     `json:"witnessDropped"`
	WitnessError   string     `json:"witnessError,omitempty"`
	PolicyDigest   types.Hash `json:"policyDigest"`
	Activation     string     `json:"activation"`
	Retention      string     `json:"retention"`
	Window         uint64     `json:"window"`
	Status         string     `json:"status"`
	Error          string     `json:"error,omitempty"`
	MaturedFrom    string     `json:"maturedFrom,omitempty"`
	MaturedThrough string     `json:"maturedThrough,omitempty"`
	SettledFrom    string     `json:"settledFrom,omitempty"`
	SettledThrough string     `json:"settledThrough,omitempty"`
}
