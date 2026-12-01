package wire

import (
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/punch"
)

// hub overwrites Vouched with the sender's reflected outside IPs.
type SignalEnvelope struct {
	Vouched []netip.Addr    `json:"vouched,omitempty"`
	Signal  json.RawMessage `json:"signal"`
}

type signalJSON struct {
	Attempt    int             `json:"attempt"`
	Reply      bool            `json:"reply,omitempty"`
	Candidates []candidateJSON `json:"candidates"`
	Profile    profileJSON     `json:"profile"`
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

const MaxCandidates = 64

func EncodeSignal(s punch.Signal, now time.Time) ([]byte, error) {
	out := signalJSON{Attempt: s.Attempt, Reply: s.Reply}
	for _, c := range s.Candidates[:min(len(s.Candidates), MaxCandidates)] {
		out.Candidates = append(out.Candidates, candidateJSON{Addr: c.Addr, Kind: c.Kind})
	}
	p := s.Profile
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

func DecodeSignal(b []byte, now time.Time) (punch.Signal, error) {
	var in signalJSON
	if err := json.Unmarshal(b, &in); err != nil {
		return punch.Signal{}, err
	}
	if len(in.Candidates) > MaxCandidates || in.Attempt < 0 {
		return punch.Signal{}, errors.New("lattice: bad signal")
	}
	s := punch.Signal{Attempt: in.Attempt, Reply: in.Reply}
	for _, c := range in.Candidates {
		s.Candidates = append(s.Candidates, punch.Candidate{Addr: c.Addr, Kind: c.Kind})
	}
	p := in.Profile
	s.Profile = punch.Profile{Filtering: p.Filtering, OutsideIP: p.Outside, IPVaries: p.IPVaries, Lifetime: p.Lifetime}
	switch p.Mapping {
	case "":
	case mappingIndependent:
		s.Profile.Mapping = punch.Independent{Preserved: p.Preserved}
	case mappingSequential:
		s.Profile.Mapping = punch.Dependent{Ports: punch.Sequential{Last: p.Last, At: now.Add(-p.Age), Rate: p.Rate}}
	case mappingRandom:
		s.Profile.Mapping = punch.Dependent{Ports: punch.Random{Low: p.Low, Size: p.Size}}
	default:
		return punch.Signal{}, errors.New("lattice: unknown mapping")
	}
	if err := s.Profile.Validate(); err != nil {
		return punch.Signal{}, err
	}
	return s, nil
}
