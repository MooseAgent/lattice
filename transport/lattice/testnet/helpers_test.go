//go:build linux && lattice_testnet

package testnet

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/tailscale/net/stun"
)

// The test binary doubles as the helper processes that run inside namespaces.
const helperEnv = "LATTICE_TESTNET_HELPER"

func TestMain(m *testing.M) {
	helpers := map[string]func() error{"core": runCore, "stun": runSTUN, "echo": runEcho, "probe": runProbe}
	if os.Getpid() == 1 {
		guestInit(m)
		return
	}
	name := os.Getenv(helperEnv)
	if name == "" {
		os.Exit(m.Run())
	}
	if err := helpers[name](); err != nil {
		fmt.Fprintln(os.Stderr, name+":", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func runSTUN() error {
	errs := make(chan error)
	for addr := range strings.SplitSeq(os.Getenv("STUN_ADDRS"), ",") {
		conn, err := net.ListenPacket("udp4", addr)
		if err != nil {
			return err
		}
		go func() {
			buffer := make([]byte, 1500)
			for {
				n, from, err := conn.ReadFrom(buffer)
				if err != nil {
					errs <- err
					return
				}
				if tx, err := stun.ParseBindingRequest(buffer[:n]); err == nil {
					conn.WriteTo(stun.Response(tx, from.(*net.UDPAddr).AddrPort()), from)
				}
			}
		}()
	}
	return <-errs
}

func runEcho() error {
	conn, err := net.ListenPacket("udp4", os.Getenv("ECHO_ADDR"))
	if err != nil {
		return err
	}
	buffer := make([]byte, 65535)
	for {
		n, from, err := conn.ReadFrom(buffer)
		if err != nil {
			return err
		}
		conn.WriteTo(buffer[:n], from)
	}
}

// runProbe sends numbered datagrams through the SOCKS inbound and prints
// "stats <sent> <received>" lines, plus "reply <unix ns>" for each first reply.
func runProbe() error {
	target, err := net.ResolveUDPAddr("udp4", os.Getenv("PROBE_TARGET"))
	if err != nil {
		return err
	}
	client := socks.NewClient(N.SystemDialer, M.ParseSocksaddr(os.Getenv("PROBE_SOCKS")), socks.Version5, "", "")
	var conn net.PacketConn
	for range 100 {
		if conn, err = client.ListenPacket(context.Background(), M.SocksaddrFromNet(target)); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	const size = 1000
	interval := 50 * time.Millisecond
	var sent, received atomic.Uint64
	seen := make(map[uint64]bool)
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, _, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			if n >= 8 {
				if seq := binary.BigEndian.Uint64(buffer); !seen[seq] {
					seen[seq] = true
					received.Add(1)
					fmt.Printf("reply %d\n", time.Now().UnixNano())
				}
			}
		}
	}()
	go func() {
		for range time.Tick(200 * time.Millisecond) {
			fmt.Printf("stats %d %d\n", sent.Load(), received.Load())
		}
	}()
	payload := make([]byte, size)
	for seq := uint64(1); ; seq++ {
		binary.BigEndian.PutUint64(payload, seq)
		if _, err = conn.WriteTo(payload, target); err != nil {
			return err
		}
		sent.Add(1)
		time.Sleep(interval)
	}
}
