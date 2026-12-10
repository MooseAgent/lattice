//go:build linux && lattice_testnet

package testnet

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/wire"
)

type natKind int

const (
	natNone natKind = iota
	natCone
	natSymmetric
)

func (k natKind) String() string { return [...]string{"open", "cone", "symmetric"}[k] }

// network is one upstream a client can sit behind.
type network struct {
	link string
	nat  natKind
	wan  string
	lan  string // 10.0.x; gateway .1, client .2
	up   shape
	down shape
}

const (
	hubAddr   = "198.51.100.10"
	hubPort   = "8080"
	stunAddr1 = "198.51.100.20"
	stunAddr2 = "198.51.100.21"
	echoPort  = "7000"
	sinkPort  = "7001"
	socksAddr = "127.0.0.1:1080"
	meshA     = "100.100.0.1"
	meshB     = "100.100.0.2"
)

var (
	buildOnce sync.Once
	boxBinary string
	buildErr  error
	worldSeq  atomic.Int32
)

func singBox(t *testing.T) string {
	if *guestBox != "" {
		return *guestBox
	}
	if box := os.Getenv("LATTICE_TESTNET_BOX"); box != "" {
		return box
	}
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "lattice-testnet")
		if err != nil {
			buildErr = err
			return
		}
		boxBinary = filepath.Join(dir, "sing-box")
		build := exec.Command("go", "build", "-o", boxBinary, "github.com/sagernet/sing-box/cmd/sing-box")
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		out, err := build.CombinedOutput()
		if err != nil {
			buildErr = fmt.Errorf("build sing-box: %v: %s", err, out)
		}
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return boxBinary
}

type world struct {
	t      *testing.T
	prefix string
	dir    string
	start  time.Time

	coreIn io.WriteCloser
	stats  atomic.Pointer[coreStats]

	seriesAccess sync.Mutex
	series       []sample
	sent         atomic.Uint64
	recv         atomic.Uint64
	sunk         atomic.Uint64

	replyAccess sync.Mutex
	replies     []time.Time

	networks  map[string]network
	aNetworks []string
	procs     []*exec.Cmd
}

// keepOnFailure gives a log directory that survives a failed test for inspection.
func keepOnFailure(t *testing.T) string {
	dir, err := os.MkdirTemp("", "lattice-"+strings.ReplaceAll(t.Name(), "/", "-")+"-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !t.Failed() {
			os.RemoveAll(dir)
		}
	})
	return dir
}

func requireRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, tool := range []string{"ip", "nft"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("needs ", tool)
		}
	}
}

func (w *world) ns(name string) string { return w.prefix + name }

func (w *world) sh(args ...string) {
	w.t.Helper()
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		w.t.Fatalf("%v: %v: %s", args, err, out)
	}
}

// clients that start before the hub listens would spend a second in backoff
func (w *world) awaitStarted(name string) {
	w.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if log, _ := os.ReadFile(filepath.Join(w.dir, name+".log")); bytes.Contains(log, []byte("sing-box started")) {
			return
		}
	}
	w.t.Fatalf("%s did not start", name)
}

func (w *world) nft(ns, script string) {
	w.t.Helper()
	cmd := exec.Command("ip", "netns", "exec", w.ns(ns), "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		w.t.Fatalf("nft in %s: %v: %s", ns, err, out)
	}
}

func (w *world) addNS(name string) {
	w.sh("ip", "netns", "add", w.ns(name))
	w.sh("ip", "-n", w.ns(name), "link", "set", "lo", "up")
}

// spawn runs a command inside a namespace with its output in <dir>/<name>.log.
func (w *world) spawn(ns, name string, env []string, stdin io.Reader, stdout io.Writer, args ...string) *exec.Cmd {
	w.t.Helper()
	logFile, err := os.Create(filepath.Join(w.dir, name+".log"))
	if err != nil {
		w.t.Fatal(err)
	}
	cmd := exec.Command("ip", append([]string{"netns", "exec", w.ns(ns)}, args...)...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdin = stdin
	cmd.Stderr = logFile
	cmd.Stdout = logFile
	if stdout != nil {
		cmd.Stdout = io.MultiWriter(logFile, stdout)
	}
	if err = cmd.Start(); err != nil {
		w.t.Fatal(err)
	}
	w.procs = append(w.procs, cmd)
	return cmd
}

func (w *world) helper(ns, name string, env []string, stdin io.Reader, stdout io.Writer) *exec.Cmd {
	self, err := os.Executable()
	if err != nil {
		w.t.Fatal(err)
	}
	return w.spawn(ns, name, append(env, helperEnv+"="+name), stdin, stdout, self)
}

// lines pipes a process's stdout through handle, one line at a time.
func lines(handle func(string)) io.Writer {
	reader, writer := io.Pipe()
	go func() {
		scanner := bufio.NewScanner(reader)
		for scanner.Scan() {
			handle(scanner.Text())
		}
	}()
	return writer
}

// newWorld builds hub, STUN, client b behind bNet and client a behind aNets[0];
// further aNets stay attached but unused until switchNetwork.
func newWorld(t *testing.T, aNets []network, bNet network) *world {
	requireRoot(t)
	box := singBox(t)
	w := &world{
		t:        t,
		prefix:   fmt.Sprintf("lt%d-%d-", os.Getpid(), worldSeq.Add(1)),
		dir:      keepOnFailure(t),
		networks: make(map[string]network),
	}
	t.Cleanup(w.close)
	for _, ns := range []string{"core", "hub", "stun", "a", "b"} {
		w.addNS(ns)
	}
	// loss-based like the mesh's own TCP stack, so bare and mesh throughput compare
	w.sh("ip", "netns", "exec", w.ns("a"), "sysctl", "-q", "net.ipv4.tcp_congestion_control=reno")
	links := []linkConfig{
		{Name: "hub", NS: w.ns("hub"), Addrs: []string{hubAddr}},
		{Name: "stun", NS: w.ns("stun"), Addrs: []string{stunAddr1, stunAddr2}},
	}
	attach := func(client string, n network, primary bool) {
		w.networks[n.link] = n
		attachNS := client
		if n.nat != natNone {
			attachNS = "nat-" + n.link
			w.addNS(attachNS)
			lanIf := "lan" + strconv.Itoa(len(w.aNetworks))
			if client == "b" {
				lanIf = "lan0"
			}
			w.sh("ip", "link", "add", lanIf, "netns", w.ns(client), "type", "veth", "peer", "name", "lan", "netns", w.ns(attachNS))
			w.sh("ip", "-n", w.ns(attachNS), "addr", "add", n.lan+".1/24", "dev", "lan")
			w.sh("ip", "-n", w.ns(attachNS), "link", "set", "lan", "up")
			w.sh("ip", "-n", w.ns(client), "addr", "add", n.lan+".2/24", "dev", lanIf)
			w.sh("ip", "-n", w.ns(client), "link", "set", lanIf, "up")
			if primary {
				w.sh("ip", "-n", w.ns(client), "route", "add", "default", "via", n.lan+".1")
			}
			// tcp_loose=0: a flow whose state the NAT lost is not picked up again mid-stream
			w.sh("ip", "netns", "exec", w.ns(attachNS), "sysctl", "-q", "net.ipv4.ip_forward=1", "net.netfilter.nf_conntrack_tcp_loose=0")
			mapping := ""
			if n.nat == natSymmetric {
				mapping = "fully-random"
			}
			w.nft(attachNS, fmt.Sprintf(`table inet nat {
	counter unsolicited { }
	chain post { type nat hook postrouting priority srcnat; oifname "wan" masquerade %s; }
	chain in {
		type filter hook input priority filter;
		iifname "wan" ct state established,related accept
		iifname "wan" counter name "unsolicited" drop
	}
	chain through {
		type filter hook forward priority filter;
		ct state invalid drop
	}
}`, mapping))
		}
		links = append(links, linkConfig{Name: n.link, NS: w.ns(attachNS), Addrs: []string{n.wan}, Up: n.up, Down: n.down})
	}
	for i, n := range aNets {
		attach("a", n, i == 0)
		w.aNetworks = append(w.aNetworks, n.link)
	}
	attach("b", bNet, true)

	config, _ := json.Marshal(coreConfig{Links: links, Seed: uint64(time.Now().UnixNano())})
	ready := make(chan struct{})
	coreIn, coreInWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	w.coreIn = coreInWriter
	w.helper("core", "core", []string{"CORE_CONFIG=" + string(config)}, coreIn, lines(func(line string) {
		if line == `{"ready":true}` {
			close(ready)
			return
		}
		var s coreStats
		if json.Unmarshal([]byte(line), &s) == nil && s.Bytes != nil {
			w.stats.Store(&s)
			w.seriesAccess.Lock()
			w.series = append(w.series, w.snapshot())
			w.seriesAccess.Unlock()
		}
	}))
	select {
	case <-ready:
	case <-time.After(10 * time.Second):
		t.Fatal("core did not come up; see ", filepath.Join(w.dir, "core.log"))
	}
	w.helper("stun", "stun", []string{"STUN_ADDRS=" + stunAddr1 + ":3478," + stunAddr2 + ":3478"}, nil, nil)
	w.helper("b", "echo", []string{"ECHO_ADDR=127.0.0.1:" + echoPort}, nil, nil)
	w.helper("b", "sink", []string{"SINK_ADDR=0.0.0.0:" + sinkPort}, nil, lines(func(line string) {
		var total uint64
		if _, err := fmt.Sscanf(line, "sunk %d", &total); err == nil {
			w.sunk.Store(total)
		}
	}))

	var master wire.Key
	master[0] = 1
	idA, idB := wire.NewID(), wire.NewID()
	w.writeJSON("hub.json", map[string]any{
		"log": map[string]any{"level": "debug", "timestamp": true},
		"services": []any{map[string]any{
			"type": "lattice-server", "listen": "0.0.0.0", "listen_port": 8080,
			"transport":    map[string]any{"type": "ws", "path": "/lattice"},
			"master_key":   master.String(),
			"stun_servers": []string{stunAddr1 + ":3478", stunAddr2 + ":3478"},
			"clients": map[string]any{
				idA.String(): map[string]any{"name": "a", "address": meshA + "/32", "tags": "human"},
				idB.String(): map[string]any{"name": "b", "address": meshB + "/32", "tags": "machine"},
			},
			"acl": []any{map[string]any{"from": "human", "to": "machine"}},
		}},
	})
	endpoint := func(id wire.ID, address string) map[string]any {
		return map[string]any{
			"type": "lattice-client", "tag": "lattice",
			"server": hubAddr, "server_port": 8080,
			"transport": map[string]any{"type": "ws", "path": "/lattice"},
			"id":        id.String(), "key": wire.ClientKey(master, id).String(),
			"address": address + "/32",
		}
	}
	w.writeJSON("b.json", map[string]any{
		"log":       map[string]any{"level": "debug", "timestamp": true},
		"endpoints": []any{endpoint(idB, meshB)},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"final": "direct"},
	})
	w.writeJSON("a.json", map[string]any{
		"log":       map[string]any{"level": "debug", "timestamp": true},
		"inbounds":  []any{map[string]any{"type": "mixed", "listen": "127.0.0.1", "listen_port": 1080}},
		"endpoints": []any{endpoint(idA, meshA)},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route": map[string]any{
			"rules": []any{map[string]any{"ip_cidr": "100.100.0.0/24", "outbound": "lattice"}},
			"final": "direct",
		},
	})
	w.spawn("hub", "hub", nil, nil, nil, box, "run", "-c", filepath.Join(w.dir, "hub.json"))
	w.awaitStarted("hub")
	w.spawn("b", "client-b", nil, nil, nil, box, "run", "-c", filepath.Join(w.dir, "b.json"))
	w.spawn("a", "client-a", nil, nil, nil, box, "run", "-c", filepath.Join(w.dir, "a.json"))
	w.start = time.Now()
	w.helper("a", "probe", []string{"PROBE_SOCKS=" + socksAddr, "PROBE_TARGET=" + meshB + ":" + echoPort}, nil, lines(func(line string) {
		var sent, recv uint64
		var at int64
		if _, err := fmt.Sscanf(line, "stats %d %d", &sent, &recv); err == nil {
			w.sent.Store(sent)
			w.recv.Store(recv)
		} else if _, err = fmt.Sscanf(line, "reply %d", &at); err == nil {
			w.replyAccess.Lock()
			w.replies = append(w.replies, time.Unix(0, at))
			w.replyAccess.Unlock()
		}
	}))
	t.Logf("world %s: a behind %v, b behind %s; logs in %s", w.prefix, aNets[0].nat, bNet.nat, w.dir)
	return w
}

func (w *world) writeJSON(name string, v any) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		w.t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(w.dir, name), b, 0o600); err != nil {
		w.t.Fatal(err)
	}
}

// close stops processes newest first, so the core and its links go last.
func (w *world) close() {
	if w.coreIn != nil {
		w.coreIn.Close()
	}
	for _, cmd := range slices.Backward(w.procs) {
		cmd.Process.Kill()
		cmd.Wait()
	}
	if w.t.Failed() {
		for _, name := range []string{"client-a", "client-b", "hub", "core", "probe"} {
			if b, err := os.ReadFile(filepath.Join(w.dir, name+".log")); err == nil {
				w.t.Logf("---- %s.log (tail) ----\n%s", name, tail(string(b), 40))
			}
		}
	}
	out, _ := exec.Command("ip", "netns", "list").Output()
	for line := range strings.SplitSeq(string(out), "\n") {
		if name, _, _ := strings.Cut(line, " "); strings.HasPrefix(name, w.prefix) {
			exec.Command("ip", "netns", "del", name).Run()
		}
	}
}

func tail(s string, n int) string {
	all := strings.Split(strings.TrimRight(s, "\n"), "\n")
	return strings.Join(all[max(0, len(all)-n):], "\n")
}

// setLink changes one access link's conditions while the world runs.
func (w *world) setLink(name string, up, down shape) {
	b, _ := json.Marshal(coreCommand{Link: name, Up: up, Down: down})
	if _, err := fmt.Fprintf(w.coreIn, "%s\n", b); err != nil {
		w.t.Fatal(err)
	}
}

// switchNetwork moves client a to another upstream, as when wifi drops and cellular takes over.
func (w *world) switchNetwork(from, to string) {
	fromIf, toIf := "", ""
	for i, name := range w.aNetworks {
		if name == from {
			fromIf = "lan" + strconv.Itoa(i)
		}
		if name == to {
			toIf = "lan" + strconv.Itoa(i)
		}
	}
	w.sh("ip", "-n", w.ns("a"), "addr", "flush", "dev", fromIf)
	w.sh("ip", "-n", w.ns("a"), "link", "set", fromIf, "down")
	w.sh("ip", "-n", w.ns("a"), "route", "replace", "default", "via", w.networks[to].lan+".1", "dev", toIf)
}

// loseNATState flushes a NAT's connection table, as when a carrier NAT reboots or
// times out a mapping: established flows die without any signal to either end.
func (w *world) loseNATState(link string) {
	w.sh("ip", "netns", "exec", w.ns("nat-"+link), "conntrack", "-F")
}

func (w *world) unsolicitedDrops(link string) uint64 {
	out, err := exec.Command("ip", "netns", "exec", w.ns("nat-"+link), "nft", "-j", "list", "counter", "inet", "nat", "unsolicited").Output()
	if err != nil {
		w.t.Fatalf("read counter: %v", err)
	}
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Packets uint64 `json:"packets"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err = json.Unmarshal(out, &doc); err != nil {
		w.t.Fatal(err)
	}
	for _, item := range doc.Nftables {
		if item.Counter != nil {
			return item.Counter.Packets
		}
	}
	return 0
}
