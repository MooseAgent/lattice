package punch

import (
	"errors"
	"math"
	"net/netip"
	"slices"
	"time"
)

type FilterClass uint8

const (
	FilterUnknown FilterClass = iota
	FilterIndependent
	FilterAddressDependent
	FilterAddressPortDependent
)

type Observation struct {
	Observer netip.AddrPort
	Mapped   netip.AddrPort
	At       time.Time
}

// Mapping is nil (unknown), Independent or Dependent.
type Mapping interface{ isMapping() }

type Independent struct{ Preserved bool }

type Dependent struct{ Ports Allocation }

func (Independent) isMapping() {}
func (Dependent) isMapping()   {}

// Allocation is Sequential or Random.
type Allocation interface{ isAllocation() }

type Sequential struct {
	Last uint16
	At   time.Time
	Rate float64
}

type Random struct {
	Low  uint16
	Size int
}

func (Sequential) isAllocation() {}
func (Random) isAllocation()     {}

var FullRange = Random{Low: dynamicPortLow, Size: dynamicPortHigh - dynamicPortLow + 1}

func (r Random) High() int { return int(r.Low) + r.Size - 1 }

type Profile struct {
	Mapping   Mapping
	Filtering FilterClass
	OutsideIP netip.Addr
	IPVaries  bool
	Lifetime  time.Duration
}

const maxRate = 10_000

func (p Profile) Validate() error {
	switch m := p.Mapping.(type) {
	case nil:
		if p.OutsideIP.IsValid() {
			return errors.New("outside IP without mapping")
		}
		return nil
	case Independent:
	case Dependent:
		switch a := m.Ports.(type) {
		case Sequential:
			if a.Last < dynamicPortLow || !(a.Rate >= 0 && a.Rate <= maxRate) {
				return errors.New("sequential port allocation out of range")
			}
		case Random:
			if a.Low < dynamicPortLow || a.Size <= 0 || a.High() > dynamicPortHigh ||
				a != FullRange && (a.Size&(a.Size-1) != 0 || int(a.Low)%a.Size != 0) {
				return errors.New("random port allocation out of range")
			}
		default:
			return errors.New("dependent mapping without allocation")
		}
	default:
		return errors.New("unknown mapping type")
	}
	if !p.OutsideIP.IsValid() || !p.OutsideIP.Is4() {
		return errors.New("mapping without IPv4 outside IP")
	}
	if p.Filtering > FilterAddressPortDependent || p.Lifetime < 0 {
		return errors.New("filtering or lifetime out of range")
	}
	return nil
}

func (p Profile) Easy() bool {
	_, ok := p.Mapping.(Independent)
	return ok
}

func (p Profile) RestrictiveFilter() bool { return p.Filtering != FilterIndependent }

func (p Profile) randomPorts() (Random, bool) {
	d, ok := p.Mapping.(Dependent)
	if !ok {
		return Random{}, false
	}
	r, ok := d.Ports.(Random)
	return r, ok
}

func (p Profile) sequentialPorts() (Sequential, bool) {
	d, ok := p.Mapping.(Dependent)
	if !ok {
		return Sequential{}, false
	}
	s, ok := d.Ports.(Sequential)
	return s, ok
}

type ClassifyConfig struct {
	SequentialGap int
	MinBlock      int
	MaxBlock      int
}

func DefaultClassifyConfig() ClassifyConfig {
	return ClassifyConfig{SequentialGap: 4, MinBlock: 512, MaxBlock: 8192}
}

func (c ClassifyConfig) validate() error {
	pow2 := func(n int) bool { return n > 0 && n&(n-1) == 0 }
	if c.SequentialGap < 1 || !pow2(c.MinBlock) || !pow2(c.MaxBlock) || c.MinBlock > c.MaxBlock || c.MaxBlock > 32768 {
		return errors.New("classify settings out of range")
	}
	return nil
}

const (
	dynamicPortLow  = 1024
	dynamicPortHigh = 65535
)

func Classify(localPort uint16, observations []Observation, config ClassifyConfig) Profile {
	var obs []Observation
	for _, o := range observations {
		if o.Mapped.Addr().Unmap().Is4() && o.Mapped.Port() != 0 {
			obs = append(obs, Observation{Observer: o.Observer, Mapped: netip.AddrPortFrom(o.Mapped.Addr().Unmap(), o.Mapped.Port()), At: o.At})
		}
	}
	if len(obs) == 0 {
		return Profile{}
	}
	slices.SortStableFunc(obs, func(a, b Observation) int { return a.At.Compare(b.At) })
	last := obs[len(obs)-1]
	p := Profile{OutsideIP: last.Mapped.Addr()}

	// two ports on one IP suffice: only address-dependent mapping fools it, and that is rare
	observers := make(map[netip.AddrPort]struct{})
	portSet := make(map[uint16]struct{})
	for _, o := range obs {
		observers[netip.AddrPortFrom(o.Observer.Addr().Unmap(), o.Observer.Port())] = struct{}{}
		portSet[o.Mapped.Port()] = struct{}{}
		if o.Mapped.Addr() != p.OutsideIP {
			p.IPVaries = true
		}
	}
	switch {
	case len(portSet) == 1 && len(observers) >= 2:
		p.Mapping = Independent{Preserved: last.Mapped.Port() == localPort}
		return p
	case len(portSet) == 1:
		return Profile{} // one observer cannot tell classes apart
	}
	ports := make([]int, 0, len(portSet))
	for port := range portSet {
		ports = append(ports, int(port))
	}
	slices.Sort(ports)
	switch {
	case ports[0] < dynamicPortLow:
		p.Mapping = Dependent{Ports: FullRange}
	case sequential(ports, config.SequentialGap):
		p.Mapping = Dependent{Ports: Sequential{Last: last.Mapped.Port(), At: last.At, Rate: backgroundRate(obs)}}
	default:
		block, ok := estimateBlock(ports, config)
		if !ok {
			block = FullRange
		}
		p.Mapping = Dependent{Ports: block}
	}
	return p
}

func sequential(sortedPorts []int, gap int) bool {
	if len(sortedPorts) < 2 {
		return false
	}
	for i := 1; i < len(sortedPorts); i++ {
		if sortedPorts[i]-sortedPorts[i-1] > gap {
			return false
		}
	}
	return true
}

// each observation allocates one port itself; the rest is other traffic.
func backgroundRate(timeOrdered []Observation) float64 {
	first, last := timeOrdered[0], timeOrdered[len(timeOrdered)-1]
	elapsed := last.At.Sub(first.At).Seconds()
	if elapsed <= 0 {
		return 0
	}
	advance := float64(int(last.Mapped.Port())-int(first.Mapped.Port())) - float64(len(timeOrdered)-1)
	return math.Max(0, advance/elapsed)
}

// smallest aligned power-of-two block holding all samples (uniform MLE);
// rejected if full-range samples would land in one such block >5% of the time.
func estimateBlock(sortedPorts []int, config ClassifyConfig) (Random, bool) {
	n := len(sortedPorts)
	if n < 3 {
		return Random{}, false
	}
	low, high := sortedPorts[0], sortedPorts[n-1]
	for size := config.MinBlock; size <= config.MaxBlock; size *= 2 {
		base := low &^ (size - 1)
		if high >= base+size {
			continue
		}
		if base < dynamicPortLow || math.Pow(float64(size)/float64(FullRange.Size), float64(n-1)) > 0.05 {
			return Random{}, false
		}
		return Random{Low: uint16(base), Size: size}, true
	}
	return Random{}, false
}

// center = last + own + rate*(elapsed+delay) (Keller et al.); window covers
// Poisson spread, at least realm's +4.
func PredictPorts(s Sequential, now time.Time, delay time.Duration, limit int) []uint16 {
	elapsed := now.Sub(s.At) + delay
	expected := s.Rate * math.Max(0, elapsed.Seconds())
	center := int(s.Last) + 1 + int(math.Round(expected))
	spread := max(4, int(math.Ceil(2*math.Sqrt(expected))))
	var out []uint16
	add := func(port int) {
		if port > int(s.Last) && port <= dynamicPortHigh && len(out) < limit {
			out = append(out, uint16(port))
		}
	}
	add(center)
	for d := 1; d <= spread && len(out) < limit; d++ {
		add(center + d)
		add(center - d)
	}
	return out
}

func BirthdaySuccess(n, k, m int) float64 {
	if n <= 0 || k <= 0 || m <= 0 {
		return 0
	}
	if k >= n {
		return 1
	}
	return -math.Expm1(float64(m) * math.Log1p(-float64(k)/float64(n)))
}

func BirthdayProbes(n, k int, target float64) int {
	if n <= 0 || k <= 0 || target <= 0 {
		return 0
	}
	if k >= n || target >= 1 {
		return n
	}
	return int(math.Ceil(math.Log1p(-target) / math.Log1p(-float64(k)/float64(n))))
}

func KeepaliveInterval(lifetime, fallback time.Duration) time.Duration {
	const slack = 2 * time.Second
	if lifetime <= 0 {
		return fallback
	}
	return max(time.Second, min(fallback, lifetime-slack))
}

var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

// pong from a LAN or CGN-inside peer reports an inside mapping, useless for classifying.
func publicAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsGlobalUnicast() && !addr.IsPrivate() && !sharedAddressSpace.Contains(addr)
}
