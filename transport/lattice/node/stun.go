package node

import (
	"context"
	"crypto/rand"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/punch"
	"github.com/sagernet/sing-tailscale/stun"
)

var defaultSTUNServers = []string{"stun.l.google.com:19302", "stun.cloudflare.com:3478"}

const (
	stunInterval = 20 * time.Second
	stunTimeout  = 10 * time.Second
)

type stunRequest struct {
	server netip.AddrPort
	sent   time.Time
}

func defaultLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// one IPv4 and one IPv6 target per server; Classify uses IPv4, both give candidates.
// Servers resolve in parallel, so one dead name cannot delay the others.
func (pu *puncher) resolveSTUN(servers []string) []netip.AddrPort {
	results := make([][]netip.AddrPort, len(servers))
	var wg sync.WaitGroup
	for i, server := range servers {
		wg.Go(func() { results[i] = pu.resolveOne(server) })
	}
	wg.Wait()
	return slices.Concat(results...)
}

func (pu *puncher) resolveOne(server string) []netip.AddrPort {
	host, portText, err := net.SplitHostPort(server)
	if err != nil {
		return nil
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil
	}
	addrs := []netip.Addr{}
	if addr, err := netip.ParseAddr(host); err == nil {
		addrs = append(addrs, addr)
	} else {
		ctx, cancel := context.WithTimeout(pu.node.ctx, stunTimeout/2)
		addrs, err = pu.lookup(ctx, host)
		cancel()
		if err != nil {
			pu.node.logger.Debug("resolve STUN server ", host, ": ", err)
			return nil
		}
	}
	var targets []netip.AddrPort
	var have4, have6 bool
	for _, addr := range addrs {
		addr = addr.Unmap()
		if addr.Is4() && !have4 || addr.Is6() && !have6 {
			have4, have6 = have4 || addr.Is4(), have6 || addr.Is6()
			targets = append(targets, netip.AddrPortFrom(addr, uint16(port)))
		}
	}
	return targets
}

func (pu *puncher) sendSTUN() {
	pu.access.Lock()
	main, servers, mapped := pu.sockets[punch.MainSocket], pu.stunServers, pu.mapped
	pu.access.Unlock()
	// until the netmap arrives we do not know which servers the hub wants us to use
	if main == nil || !mapped {
		return
	}
	if len(servers) == 0 {
		servers = defaultSTUNServers
	}
	for _, target := range pu.resolveSTUN(servers) {
		var tx [12]byte
		rand.Read(tx[:])
		now := time.Now()
		pu.access.Lock()
		for id, r := range pu.stunPending {
			if now.Sub(r.sent) >= stunTimeout {
				delete(pu.stunPending, id)
			}
		}
		pu.stunPending[tx] = stunRequest{server: target, sent: now}
		pu.access.Unlock()
		main.conn.WriteTo(stun.Request(tx), net.UDPAddrFromAddrPort(target))
	}
}

// only answers to our own requests count; the client never answers STUN requests.
func (pu *puncher) stunReply(id punch.SocketID, src netip.AddrPort, b []byte) {
	tx, mapped, err := stun.ParseResponse(b)
	if err != nil || id != punch.MainSocket {
		return
	}
	now := time.Now()
	pu.access.Lock()
	defer pu.access.Unlock()
	request, ok := pu.stunPending[tx]
	if pu.closed || !ok || request.server != src || now.Sub(request.sent) >= stunTimeout {
		return
	}
	delete(pu.stunPending, tx)
	mapped = netip.AddrPortFrom(mapped.Addr().Unmap(), mapped.Port())
	_, stable := pu.agent.Profile().Mapping.(punch.Independent)
	if last, seen := pu.observed[src]; stable && seen && last != mapped {
		// same socket, same server, new mapping: another NAT is in front of us now
		pu.node.logger.Debug("STUN server ", src, " now sees this node at ", mapped, ", before at ", last, "; reopening direct sockets")
		pu.node.goroutine(pu.rebind)
		return
	}
	pu.observed[src] = mapped
	pu.agent.AddObservation(punch.Observation{Observer: src, Mapped: mapped, At: now})
	pu.scheduleLocked()
}
