package punch

import (
	"io"
	"math/rand/v2"
	"time"
)

type Config struct {
	BurstInterval time.Duration
	BurstDuration time.Duration
	PaceInterval  time.Duration
	GlobalSpacing time.Duration

	PrimeTTL int // first ping per candidate: opens own NAT, dies before peer's

	EscalateAfter  time.Duration
	AttemptTimeout time.Duration
	MaxAttempts    int
	RetryAfter     time.Duration

	TrustDuration time.Duration
	Heartbeat     time.Duration
	Upgrade       time.Duration
	GoodEnough    time.Duration
	Idle          time.Duration
	PingTimeout   time.Duration

	PredictLimit int

	BirthdaySockets   int
	BirthdayMaxProbes int
	BirthdayTarget    float64
	BirthdayInterval  time.Duration
	BirthdayCooldown  time.Duration
	BirthdayEnabled   bool

	MaxProbeSize  int
	MaxCandidates int

	Classify ClassifyConfig

	Random io.Reader
	Rand   *rand.Rand
}

func DefaultConfig() Config {
	return Config{
		BurstInterval:     100 * time.Millisecond,
		BurstDuration:     2 * time.Second,
		PaceInterval:      5 * time.Second,
		GlobalSpacing:     5 * time.Millisecond,
		PrimeTTL:          0,
		EscalateAfter:     2500 * time.Millisecond,
		AttemptTimeout:    20 * time.Second,
		MaxAttempts:       3,
		RetryAfter:        5 * time.Second,
		TrustDuration:     6500 * time.Millisecond,
		Heartbeat:         3 * time.Second,
		Upgrade:           time.Minute,
		GoodEnough:        5 * time.Millisecond,
		Idle:              45 * time.Second,
		PingTimeout:       5 * time.Second,
		PredictLimit:      32,
		BirthdaySockets:   256,
		BirthdayMaxProbes: 4096,
		BirthdayTarget:    0.99,
		BirthdayInterval:  10 * time.Millisecond,
		BirthdayCooldown:  5 * time.Minute,
		BirthdayEnabled:   true,
		MaxProbeSize:      256,
		MaxCandidates:     100,
		Classify:          DefaultClassifyConfig(),
	}
}

// smallest k (16, 32, ...) whose probe count fits the budget.
func planBirthday(n int, config Config) (k, m int) {
	if n <= 0 {
		return 0, 0
	}
	for k = 16; ; k *= 2 {
		k = min(k, config.BirthdaySockets, n)
		m = BirthdayProbes(n, k, config.BirthdayTarget)
		if m <= config.BirthdayMaxProbes || k >= config.BirthdaySockets || k >= n {
			return k, min(m, config.BirthdayMaxProbes, n)
		}
	}
}
