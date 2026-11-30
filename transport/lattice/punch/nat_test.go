package punch

import (
	"math"
	"net/netip"
	"testing"
	"time"
)

func obsAt(observer string, mapped string, at time.Duration) Observation {
	base := time.Unix(1_000_000, 0)
	return Observation{
		Observer: netip.MustParseAddrPort(observer),
		Mapped:   netip.MustParseAddrPort(mapped),
		At:       base.Add(at),
	}
}

func TestClassify(t *testing.T) {
	config := DefaultClassifyConfig()
	tests := []struct {
		name       string
		localPort  uint16
		obs        []Observation
		mapping    MappingClass
		allocation AllocationClass
		blockLow   uint16
		blockSize  int
	}{
		{
			name:      "one observer is not enough",
			localPort: 4000,
			obs:       []Observation{obsAt("1.1.1.1:3478", "9.9.9.9:4000", 0)},
			mapping:   MappingUnknown,
		},
		{
			name:      "easy with port preservation",
			localPort: 4000,
			obs: []Observation{
				obsAt("1.1.1.1:3478", "9.9.9.9:4000", 0),
				obsAt("2.2.2.2:3478", "9.9.9.9:4000", time.Millisecond),
			},
			mapping:    MappingIndependent,
			allocation: AllocPreserve,
		},
		{
			name:      "easy without preservation",
			localPort: 4000,
			obs: []Observation{
				obsAt("1.1.1.1:3478", "9.9.9.9:51000", 0),
				obsAt("2.2.2.2:3478", "9.9.9.9:51000", time.Millisecond),
			},
			mapping: MappingIndependent,
		},
		{
			name:      "sequential",
			localPort: 4000,
			obs: []Observation{
				obsAt("1.1.1.1:3478", "9.9.9.9:30001", 0),
				obsAt("2.2.2.2:3478", "9.9.9.9:30003", 100*time.Millisecond),
				obsAt("3.3.3.3:3478", "9.9.9.9:30004", 200*time.Millisecond),
			},
			mapping:    MappingDependent,
			allocation: AllocSequential,
		},
		{
			name:      "random in a 1024 block",
			localPort: 4000,
			obs: []Observation{
				obsAt("1.1.1.1:3478", "9.9.9.9:20500", 0),
				obsAt("2.2.2.2:3478", "9.9.9.9:20100", 1),
				obsAt("3.3.3.3:3478", "9.9.9.9:20900", 2),
				obsAt("4.4.4.4:3478", "9.9.9.9:20300", 3),
			},
			mapping:    MappingDependent,
			allocation: AllocRandomInBlock,
		},
		{
			name:      "random over the full range",
			localPort: 4000,
			obs: []Observation{
				obsAt("1.1.1.1:3478", "9.9.9.9:2000", 0),
				obsAt("2.2.2.2:3478", "9.9.9.9:41000", 1),
				obsAt("3.3.3.3:3478", "9.9.9.9:63000", 2),
			},
			mapping:    MappingDependent,
			allocation: AllocRandom,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := Classify(tt.localPort, tt.obs, config)
			if p.Mapping != tt.mapping || p.Allocation != tt.allocation {
				t.Fatalf("got mapping %v allocation %v, want %v %v", p.Mapping, p.Allocation, tt.mapping, tt.allocation)
			}
			if tt.blockSize != 0 && (p.BlockLow != tt.blockLow || p.BlockSize != tt.blockSize) {
				t.Fatalf("got block %d+%d, want %d+%d", p.BlockLow, p.BlockSize, tt.blockLow, tt.blockSize)
			}
		})
	}
}

func TestClassifyBlockAlignment(t *testing.T) {
	obs := []Observation{
		obsAt("1.1.1.1:3478", "9.9.9.9:20500", 0),
		obsAt("2.2.2.2:3478", "9.9.9.9:21400", 1),
		obsAt("3.3.3.3:3478", "9.9.9.9:20900", 2),
		obsAt("4.4.4.4:3478", "9.9.9.9:21100", 3),
		obsAt("5.5.5.5:3478", "9.9.9.9:20700", 4),
	}
	p := Classify(4000, obs, DefaultClassifyConfig())
	if p.Allocation != AllocRandomInBlock || p.BlockLow != 20480 || p.BlockSize != 1024 {
		t.Fatalf("got %v block %d+%d", p.Allocation, p.BlockLow, p.BlockSize)
	}
	low, size := p.SearchSpace()
	if low != 20480 || size != 1024 {
		t.Fatalf("search space %d+%d", low, size)
	}
}

func TestBackgroundRate(t *testing.T) {
	obs := []Observation{
		obsAt("1.1.1.1:3478", "9.9.9.9:30000", 0),
		obsAt("2.2.2.2:3478", "9.9.9.9:30001", 500*time.Millisecond),
		obsAt("3.3.3.3:3478", "9.9.9.9:30052", time.Second),
	}
	if got := backgroundRate(obs); math.Abs(got-50) > 1e-9 {
		t.Fatalf("rate %v, want 50", got)
	}
}

func TestPredictPorts(t *testing.T) {
	p := Profile{Allocation: AllocSequential, LastPort: 30000, LastAt: time.Unix(0, 0), Rate: 100}
	got := PredictPorts(p, time.Unix(0, 0).Add(150*time.Millisecond), 50*time.Millisecond, 32)
	if len(got) == 0 || got[0] != 30021 {
		t.Fatalf("center %v", got)
	}
	for _, port := range got {
		if port <= 30000 {
			t.Fatalf("predicted an already used port %d", port)
		}
	}
	if len(got) > 32 {
		t.Fatalf("limit exceeded: %d", len(got))
	}
	idle := Profile{Allocation: AllocSequential, LastPort: 30000, LastAt: time.Unix(0, 0)}
	got = PredictPorts(idle, time.Unix(0, 0), 0, 32)
	if got[0] != 30001 || len(got) != 5 {
		t.Fatalf("idle prediction %v", got)
	}
}

func TestBirthdayMath(t *testing.T) {
	full := 65536
	if got := BirthdaySuccess(full, 256, 256); math.Abs(got-0.632) > 0.01 {
		t.Fatalf("256/256: %v", got)
	}
	if got := BirthdaySuccess(full, 256, 2048); got < 0.999 {
		t.Fatalf("256/2048: %v", got)
	}
	if got := BirthdaySuccess(1024, 64, 64); math.Abs(got-0.984) > 0.002 {
		t.Fatalf("block: %v", got)
	}
	if m := BirthdayProbes(1024, 64, 0.98); BirthdaySuccess(1024, 64, m) < 0.98 || BirthdaySuccess(1024, 64, m-1) >= 0.98 {
		t.Fatalf("BirthdayProbes not minimal: %d", m)
	}
}

func TestKeepaliveInterval(t *testing.T) {
	fallback := 25 * time.Second
	cases := map[time.Duration]time.Duration{
		0:                fallback,
		10 * time.Second: 8 * time.Second,
		65 * time.Second: fallback,
		2 * time.Second:  time.Second,
	}
	for lifetime, want := range cases {
		if got := KeepaliveInterval(lifetime, fallback); got != want {
			t.Errorf("lifetime %v: got %v want %v", lifetime, got, want)
		}
	}
}
