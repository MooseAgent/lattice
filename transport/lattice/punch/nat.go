package punch

import (
	"math"
	"net/netip"
	"slices"
	"time"
)

type MappingClass uint8

const (
	MappingUnknown MappingClass = iota
	MappingIndependent
	MappingDependent
)

type AllocationClass uint8

const (
	AllocUnknown AllocationClass = iota
	AllocPreserve
	AllocSequential
	AllocRandom
	AllocRandomInBlock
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

type Profile struct {
	Mapping    MappingClass
	Allocation AllocationClass
	Filtering  FilterClass

	OutsideIP     netip.Addr
	IPVaries      bool
	PortPreserved bool

	LastPort uint16
	LastAt   time.Time
	Rate     float64

	BlockLow  uint16
	BlockSize int

	Lifetime time.Duration
}

func (p Profile) Easy() bool { return p.Mapping == MappingIndependent }

func (p Profile) RestrictiveFilter() bool { return p.Filtering != FilterIndependent }

type ClassifyConfig struct {
	SequentialGap int
	MinBlock      int
	MaxBlock      int
}

func DefaultClassifyConfig() ClassifyConfig {
	return ClassifyConfig{SequentialGap: 4, MinBlock: 512, MaxBlock: 8192}
}

const (
	dynamicPortLow  = 1024
	dynamicPortHigh = 65535
)

func Classify(localPort uint16, observations []Observation, config ClassifyConfig) Profile {
	var obs []Observation
	for _, o := range observations {
		if o.Mapped.Addr().Unmap().Is4() && o.Mapped.Port() != 0 {
			obs = append(obs, o)
		}
	}
	var p Profile
	if len(obs) == 0 {
		return p
	}
	slices.SortStableFunc(obs, func(a, b Observation) int { return a.At.Compare(b.At) })
	last := obs[len(obs)-1]
	p.OutsideIP = last.Mapped.Addr().Unmap()
	p.LastPort = last.Mapped.Port()
	p.LastAt = last.At

	observers := make(map[netip.Addr]struct{})
	portSet := make(map[uint16]struct{})
	for _, o := range obs {
		observers[o.Observer.Addr().Unmap()] = struct{}{}
		portSet[o.Mapped.Port()] = struct{}{}
		if o.Mapped.Addr().Unmap() != p.OutsideIP {
			p.IPVaries = true
		}
	}
	p.PortPreserved = len(portSet) == 1 && p.LastPort == localPort

	if len(portSet) > 1 {
		p.Mapping = MappingDependent
	} else if len(observers) >= 2 {
		p.Mapping = MappingIndependent
		if p.PortPreserved {
			p.Allocation = AllocPreserve
		}
		return p
	} else {
		return p // one observer cannot tell classes apart
	}

	ports := make([]int, 0, len(portSet))
	for port := range portSet {
		ports = append(ports, int(port))
	}
	slices.Sort(ports)
	if sequential(ports, config.SequentialGap) {
		p.Allocation = AllocSequential
		p.Rate = backgroundRate(obs)
		return p
	}
	p.Allocation = AllocRandom
	if low, size, ok := estimateBlock(ports, config); ok {
		p.Allocation = AllocRandomInBlock
		p.BlockLow = low
		p.BlockSize = size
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
func estimateBlock(sortedPorts []int, config ClassifyConfig) (uint16, int, bool) {
	n := len(sortedPorts)
	if n < 3 {
		return 0, 0, false
	}
	low, high := sortedPorts[0], sortedPorts[n-1]
	const fullRange = dynamicPortHigh - dynamicPortLow + 1
	for size := max(config.MinBlock, 1); size <= config.MaxBlock; size *= 2 {
		base := low &^ (size - 1)
		if high >= base+size {
			continue
		}
		chance := math.Pow(float64(size)/fullRange, float64(n-1))
		if chance > 0.05 {
			return 0, 0, false
		}
		return uint16(base), size, true
	}
	return 0, 0, false
}

// center = last + own + rate*(elapsed+delay) (Keller et al.); window covers
// Poisson spread, at least realm's +4.
func PredictPorts(p Profile, now time.Time, delay time.Duration, limit int) []uint16 {
	if p.Allocation != AllocSequential || p.LastPort == 0 || limit <= 0 {
		return nil
	}
	elapsed := now.Sub(p.LastAt) + delay
	expected := p.Rate * math.Max(0, elapsed.Seconds())
	center := int(p.LastPort) + 1 + int(math.Round(expected))
	spread := max(4, int(math.Ceil(2*math.Sqrt(expected))))
	var out []uint16
	add := func(port int) {
		if port > int(p.LastPort) && port <= dynamicPortHigh && len(out) < limit {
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

func (p Profile) SearchSpace() (low uint16, size int) {
	if p.Allocation == AllocRandomInBlock && p.BlockSize > 0 {
		return p.BlockLow, p.BlockSize
	}
	return dynamicPortLow, dynamicPortHigh - dynamicPortLow + 1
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
