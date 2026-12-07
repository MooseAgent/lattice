package wire

import (
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/punch"
)

type signalJSON struct {
	Attempt int  `json:"attempt"`
	Reply   bool `json:"reply,omitempty"`
}

type endpointsJSON struct {
	Candidates []candidateJSON `json:"candidates"`
	Profile    profileJSON     `json:"profile"`
	Epoch      uint64          `json:"epoch,omitempty"`
}

// Endpoints is what a node reports about reaching it directly. Epoch grows each
// time the node replaces its sockets, so peers know paths to the old ones are dead;
// zero means unknown.
type Endpoints struct {
	Candidates []punch.Candidate
	Profile    punch.Profile
	Epoch      uint64
}

type candidateJSON struct {
	Addr netip.AddrPort      `json:"addr"`
	Kind punch.CandidateKind `json:"kind"`
}

const (
	mappingIndependent = "independent"
	mappingSequential  = "sequential"
	mappingRandom      = "random"
)

// times travel as ages so peers' clocks never mix.
type profileJSON struct {
	Mapping   string            `json:"mapping,omitempty"`
	Preserved bool              `json:"preserved,omitempty"`
	Last      uint16            `json:"last,omitempty"`
	Age       time.Duration     `json:"age,omitempty"`
	Rate      float64           `json:"rate,omitempty"`
	Low       uint16            `json:"low,omitempty"`
	Size      int               `json:"size,omitempty"`
	Filtering punch.FilterClass `json:"filtering,omitempty"`
	Outside   netip.Addr        `json:"outside,omitzero"`
	IPVaries  bool              `json:"ip_varies,omitempty"`
	Lifetime  time.Duration     `json:"lifetime,omitempty"`
}

const (
	MaxCandidates    = 64
	MaxEndpointsSize = 8 << 10
)

func EncodeSignal(s punch.Signal) ([]byte, error) {
	return json.Marshal(signalJSON{Attempt: s.Attempt, Reply: s.Reply})
}

func DecodeSignal(b []byte) (punch.Signal, error) {
	var in signalJSON
	if err := json.Unmarshal(b, &in); err != nil {
		return punch.Signal{}, err
	}
	if in.Attempt < 0 {
		return punch.Signal{}, errors.New("lattice: bad signal")
	}
	return punch.Signal{Attempt: in.Attempt, Reply: in.Reply}, nil
}

func EncodeEndpoints(e Endpoints, now time.Time) ([]byte, error) {
	out := endpointsJSON{Epoch: e.Epoch}
	p := e.Profile
	for _, c := range e.Candidates[:min(len(e.Candidates), MaxCandidates)] {
		out.Candidates = append(out.Candidates, candidateJSON{Addr: c.Addr, Kind: c.Kind})
	}
	out.Profile = profileJSON{Filtering: p.Filtering, Outside: p.OutsideIP, IPVaries: p.IPVaries, Lifetime: p.Lifetime}
	switch m := p.Mapping.(type) {
	case punch.Independent:
		out.Profile.Mapping, out.Profile.Preserved = mappingIndependent, m.Preserved
	case punch.Dependent:
		switch a := m.Ports.(type) {
		case punch.Sequential:
			out.Profile.Mapping = mappingSequential
			out.Profile.Last, out.Profile.Age, out.Profile.Rate = a.Last, max(0, now.Sub(a.At)), a.Rate
		case punch.Random:
			out.Profile.Mapping = mappingRandom
			out.Profile.Low, out.Profile.Size = a.Low, a.Size
		}
	}
	return json.Marshal(out)
}

// empty input means the peer's endpoints are unknown.
func DecodeEndpoints(b []byte, now time.Time) (Endpoints, error) {
	if len(b) == 0 {
		return Endpoints{}, nil
	}
	if len(b) > MaxEndpointsSize {
		return Endpoints{}, errors.New("lattice: endpoints too large")
	}
	var in endpointsJSON
	if err := json.Unmarshal(b, &in); err != nil {
		return Endpoints{}, err
	}
	if len(in.Candidates) > MaxCandidates {
		return Endpoints{}, errors.New("lattice: too many candidates")
	}
	var candidates []punch.Candidate
	for _, c := range in.Candidates {
		candidates = append(candidates, punch.Candidate{Addr: c.Addr, Kind: c.Kind})
	}
	p := in.Profile
	profile := punch.Profile{Filtering: p.Filtering, OutsideIP: p.Outside, IPVaries: p.IPVaries, Lifetime: p.Lifetime}
	switch p.Mapping {
	case "":
	case mappingIndependent:
		profile.Mapping = punch.Independent{Preserved: p.Preserved}
	case mappingSequential:
		profile.Mapping = punch.Dependent{Ports: punch.Sequential{Last: p.Last, At: now.Add(-p.Age), Rate: p.Rate}}
	case mappingRandom:
		profile.Mapping = punch.Dependent{Ports: punch.Random{Low: p.Low, Size: p.Size}}
	default:
		return Endpoints{}, errors.New("lattice: unknown mapping")
	}
	if err := profile.Validate(); err != nil {
		return Endpoints{}, err
	}
	return Endpoints{Candidates: candidates, Profile: profile, Epoch: in.Epoch}, nil
}
