//go:build linux && lattice_testnet

package testnet

import (
	"bufio"
	"container/heap"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"os"
	"os/exec"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The core is a userspace internet: one TUN per attached namespace, each moved into
// that namespace while the core keeps the fd. It routes by destination address and
// applies per-direction link conditions. The kernel here has no netem, and a userspace
// model also lets scenarios change conditions mid-test and count traffic per path.

type shape struct {
	DelayMs  float64 `json:"delay_ms,omitempty"`
	JitterMs float64 `json:"jitter_ms,omitempty"`
	Loss     float64 `json:"loss,omitempty"`
	RateKbps float64 `json:"rate_kbps,omitempty"`
	// tail drop once a packet would wait longer than this behind the rate limit
	QueueMs   float64 `json:"queue_ms,omitempty"`
	Blackhole bool    `json:"blackhole,omitempty"`
}

type linkConfig struct {
	Name  string   `json:"name"`
	NS    string   `json:"ns"`
	Addrs []string `json:"addrs"`
	Up    shape    `json:"up"`
	Down  shape    `json:"down"`
}

type coreConfig struct {
	Links []linkConfig `json:"links"`
	Seed  uint64       `json:"seed"`
}

type coreCommand struct {
	Link string `json:"link"`
	Up   shape  `json:"up"`
	Down shape  `json:"down"`
}

type coreStats struct {
	// "src>dst" link names to delivered bytes
	Bytes map[string]uint64 `json:"bytes"`
	Drops map[string]uint64 `json:"drops"`
}

type direction struct {
	shape    shape
	nextFree time.Time
}

type pending struct {
	at     time.Time
	seq    uint64
	packet []byte
}

type pendingHeap []pending

func (h pendingHeap) Len() int { return len(h) }
func (h pendingHeap) Less(i, j int) bool {
	if h[i].at.Equal(h[j].at) {
		return h[i].seq < h[j].seq
	}
	return h[i].at.Before(h[j].at)
}
func (h pendingHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *pendingHeap) Push(x any)   { *h = append(*h, x.(pending)) }
func (h *pendingHeap) Pop() any {
	old := *h
	item := old[len(old)-1]
	*h = old[:len(old)-1]
	return item
}

type link struct {
	name string
	tun  *os.File
	up   direction
	down direction

	queue       pendingHeap
	lastDeliver time.Time
	wake        chan struct{}
}

type core struct {
	access sync.Mutex
	rng    *rand.Rand
	links  map[string]*link
	routes map[netip.Addr]*link
	seq    uint64
	bytes  map[string]uint64
	drops  map[string]uint64
}

func openTUN(name string) (*os.File, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var ifr [unix.IFNAMSIZ + 64]byte
	copy(ifr[:], name)
	binary.NativeEndian.PutUint16(ifr[unix.IFNAMSIZ:], unix.IFF_TUN|unix.IFF_NO_PI)
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETIFF, uintptr(unsafe.Pointer(&ifr[0]))); errno != 0 {
		unix.Close(fd)
		return nil, errno
	}
	if err = unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func ipCmd(args ...string) error {
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %v: %v: %s", args, err, out)
	}
	return nil
}

// runCore is the helper entry point; it runs inside its own namespace.
func runCore() error {
	var config coreConfig
	if err := json.Unmarshal([]byte(os.Getenv("CORE_CONFIG")), &config); err != nil {
		return err
	}
	c := &core{
		rng:    rand.New(rand.NewPCG(config.Seed, config.Seed^0x9e3779b97f4a7c15)),
		links:  make(map[string]*link),
		routes: make(map[netip.Addr]*link),
		bytes:  make(map[string]uint64),
		drops:  make(map[string]uint64),
	}
	for i, lc := range config.Links {
		dev := fmt.Sprintf("lt%d", i)
		tun, err := openTUN(dev)
		if err != nil {
			return err
		}
		steps := [][]string{
			{"link", "set", "dev", dev, "netns", lc.NS},
			{"-n", lc.NS, "link", "set", "dev", dev, "name", "wan"},
			{"-n", lc.NS, "link", "set", "dev", "wan", "up"},
		}
		for _, addr := range lc.Addrs {
			steps = append(steps, []string{"-n", lc.NS, "addr", "add", addr + "/32", "dev", "wan"})
		}
		steps = append(steps, []string{"-n", lc.NS, "route", "add", "default", "dev", "wan"})
		for _, step := range steps {
			if err = ipCmd(step...); err != nil {
				return err
			}
		}
		l := &link{name: lc.Name, tun: tun, up: direction{shape: lc.Up}, down: direction{shape: lc.Down}, wake: make(chan struct{}, 1)}
		c.links[lc.Name] = l
		for _, addr := range lc.Addrs {
			c.routes[netip.MustParseAddr(addr)] = l
		}
	}
	for _, l := range c.links {
		go c.readLoop(l)
		go c.writeLoop(l)
	}
	go c.statsLoop()
	fmt.Println(`{"ready":true}`)
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		var cmd coreCommand
		if json.Unmarshal(scanner.Bytes(), &cmd) != nil {
			continue
		}
		c.access.Lock()
		if l, ok := c.links[cmd.Link]; ok {
			l.up.shape, l.down.shape = cmd.Up, cmd.Down
		}
		c.access.Unlock()
	}
	return nil
}

func (c *core) readLoop(from *link) {
	buffer := make([]byte, 65535)
	for {
		n, err := from.tun.Read(buffer)
		if err != nil {
			return
		}
		packet := buffer[:n]
		if n < 20 || packet[0]>>4 != 4 {
			continue
		}
		dst := netip.AddrFrom4([4]byte(packet[16:20]))
		c.forward(from, dst, append([]byte(nil), packet...))
	}
}

// pass applies one direction: blackhole, loss, then rate with a bounded queue.
func (c *core) pass(d *direction, size int, now time.Time) (time.Time, bool) {
	s := d.shape
	if s.Blackhole || s.Loss > 0 && c.rng.Float64() < s.Loss {
		return now, false
	}
	at := now
	if s.RateKbps > 0 {
		start := now
		if d.nextFree.After(start) {
			start = d.nextFree
		}
		queueLimit := s.QueueMs
		if queueLimit == 0 {
			queueLimit = 100
		}
		if start.Sub(now) > time.Duration(queueLimit*float64(time.Millisecond)) {
			return now, false
		}
		d.nextFree = start.Add(time.Duration(float64(size*8) / s.RateKbps * float64(time.Millisecond)))
		at = d.nextFree
	}
	delay := s.DelayMs
	if s.JitterMs > 0 {
		delay += (c.rng.Float64()*2 - 1) * s.JitterMs
	}
	return at.Add(time.Duration(max(delay, 0) * float64(time.Millisecond))), true
}

func (c *core) forward(from *link, dst netip.Addr, packet []byte) {
	c.access.Lock()
	defer c.access.Unlock()
	to := c.routes[dst]
	if to == nil {
		c.drops["unroutable"]++
		return
	}
	now := time.Now()
	at, ok := c.pass(&from.up, len(packet), now)
	if ok {
		at, ok = c.pass(&to.down, len(packet), at)
	}
	if !ok {
		c.drops[from.name+">"+to.name]++
		return
	}
	// links do not reorder: jitter stretches gaps but keeps arrival order
	if at.Before(to.lastDeliver) {
		at = to.lastDeliver
	}
	to.lastDeliver = at
	c.seq++
	heap.Push(&to.queue, pending{at: at, seq: c.seq, packet: packet})
	c.bytes[from.name+">"+to.name] += uint64(len(packet))
	select {
	case to.wake <- struct{}{}:
	default:
	}
}

func (c *core) writeLoop(l *link) {
	timer := time.NewTimer(time.Hour)
	for {
		c.access.Lock()
		var next *pending
		if l.queue.Len() > 0 {
			next = &l.queue[0]
		}
		if next != nil && !time.Now().Before(next.at) {
			item := heap.Pop(&l.queue).(pending)
			c.access.Unlock()
			l.tun.Write(item.packet)
			continue
		}
		wait := time.Hour
		if next != nil {
			wait = time.Until(next.at)
		}
		c.access.Unlock()
		timer.Reset(wait)
		select {
		case <-timer.C:
		case <-l.wake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
	}
}

func (c *core) statsLoop() {
	encoder := json.NewEncoder(os.Stdout)
	for range time.Tick(200 * time.Millisecond) {
		c.access.Lock()
		stats := coreStats{Bytes: maps.Clone(c.bytes), Drops: maps.Clone(c.drops)}
		c.access.Unlock()
		encoder.Encode(stats)
	}
}
