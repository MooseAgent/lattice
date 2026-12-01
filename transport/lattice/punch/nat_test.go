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
		name      string
		localPort uint16
		obs       []Observation
		mapping   Mapping
	}{
		{
			name:      "one observer is not enough",
			localPort: 4000,
			obs:       []Observation{obsAt("1.1.1.1:3478", "9.9.9.9:4000", 0)},
		},
		{
			name:      "easy with port preservation",
			localPort: 4000,
			obs: []Observation{
				obsAt("1.1.1.1:3478", "9.9.9.9:4000", 0),
				obsAt("2.2.2.2:3478", "9.9.9.9:4000", time.Millisecond),
			},
			mapping: Independent{Preserved: true},
		},
		{
			name:      "easy without preservation",
			localPort: 4000,
			obs: []Observation{
				obsAt("1.1.1.1:3478", "9.9.9.9:51000", 0),
				obsAt("2.2.2.2:3478", "9.9.9.9:51000", time.Millisecond),
			},
			mapping: Independent{},
		},
		{
			name:      "sequential",
			localPort: 4000,
			obs: []Observation{
				obsAt("1.1.1.1:3478", "9.9.9.9:30001", 0),
				obsAt("2.2.2.2:3478", "9.9.9.9:30003", 100*time.Millisecond),
				obsAt("3.3.3.3:3478", "9.9.9.9:30004", 200*time.Millisecond),
			},
			mapping: Dependent{Ports: Sequential{Last: 30004, At: time.Unix(1_000_000, 0).Add(200 * time.Millisecond), Rate: 5}},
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
			mapping: Dependent{Ports: Random{Low: 16384, Size: 8192}},
		},
		{
			name:      "random over the full range",
			localPort: 4000,
			obs: []Observation{
				obsAt("1.1.1.1:3478", "9.9.9.9:2000", 0),
				obsAt("2.2.2.2:3478", "9.9.9.9:41000", 1),
				obsAt("3.3.3.3:3478", "9.9.9.9:63000", 2),
			},
			mapping: Dependent{Ports: FullRange},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := Classify(tt.localPort, tt.obs, config)
			if p.Mapping != tt.mapping {
				t.Fatalf("got %#v, want %#v", p.Mapping, tt.mapping)
			}
			if err := p.Validate(); err != nil {
				t.Fatalf("classified profile invalid: %v", err)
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
	if r, ok := p.randomPorts(); !ok || r != (Random{Low: 20480, Size: 1024}) {
		t.Fatalf("got %#v", p.Mapping)
	}
}

func TestProfileValidate(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.1")
	bad := []Profile{
		{OutsideIP: ip},
		{Mapping: Independent{}},
		{Mapping: Dependent{}, OutsideIP: ip},
		{Mapping: Dependent{Ports: Random{Low: 20000, Size: 1000}}, OutsideIP: ip},
		{Mapping: Dependent{Ports: Random{Low: 20000, Size: 1024}}, OutsideIP: ip},
		{Mapping: Dependent{Ports: Random{Low: 65024, Size: 1024}}, OutsideIP: ip},
		{Mapping: Dependent{Ports: Sequential{Last: 80, Rate: 1}}, OutsideIP: ip},
		{Mapping: Dependent{Ports: Sequential{Last: 3000, Rate: math.NaN()}}, OutsideIP: ip},
		{Mapping: Independent{}, OutsideIP: netip.MustParseAddr("2001:db8::1")},
	}
	for i, p := range bad {
		if p.Validate() == nil {
			t.Errorf("case %d accepted: %+v", i, p)
		}
	}
	good := []Profile{
		{},
		{Mapping: Independent{Preserved: true}, OutsideIP: ip},
		{Mapping: Dependent{Ports: FullRange}, OutsideIP: ip},
		{Mapping: Dependent{Ports: Random{Low: 20480, Size: 1024}}, OutsideIP: ip},
	}
	for i, p := range good {
		if err := p.Validate(); err != nil {
			t.Errorf("case %d rejected: %v", i, err)
		}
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
	p := Sequential{Last: 30000, At: time.Unix(0, 0), Rate: 100}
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
	idle := Sequential{Last: 30000, At: time.Unix(0, 0)}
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
