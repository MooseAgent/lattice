package node

import (
	"encoding/binary"
	"net/netip"
)

const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58
)

type flowKey struct {
	proto    uint8
	src, dst netip.AddrPort
}

func (k flowKey) reverse() flowKey { return flowKey{proto: k.proto, src: k.dst, dst: k.src} }

// ICMP echo identifier stands in for both ports so replies match requests.
func parseFlow(packet []byte) (flowKey, bool) {
	if len(packet) < 1 {
		return flowKey{}, false
	}
	var (
		k       flowKey
		src     netip.Addr
		dst     netip.Addr
		payload []byte
	)
	switch packet[0] >> 4 {
	case 4:
		ihl := int(packet[0]&0x0f) * 4
		if len(packet) < 20 || ihl < 20 || len(packet) < ihl {
			return k, false
		}
		k.proto = packet[9]
		src, dst = netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20]))
		if binary.BigEndian.Uint16(packet[6:8])&0x1fff == 0 {
			payload = packet[ihl:]
		}
	case 6:
		if len(packet) < 40 {
			return k, false
		}
		k.proto = packet[6]
		src, dst = netip.AddrFrom16([16]byte(packet[8:24])), netip.AddrFrom16([16]byte(packet[24:40]))
		payload = packet[40:]
	default:
		return k, false
	}
	var srcPort, dstPort uint16
	switch k.proto {
	case protoTCP, protoUDP:
		if len(payload) >= 4 {
			srcPort, dstPort = binary.BigEndian.Uint16(payload), binary.BigEndian.Uint16(payload[2:])
		}
	case protoICMP, protoICMPv6:
		if len(payload) >= 6 && isEcho(k.proto, payload[0]) {
			srcPort = binary.BigEndian.Uint16(payload[4:])
			dstPort = srcPort
		}
	}
	k.src, k.dst = netip.AddrPortFrom(src, srcPort), netip.AddrPortFrom(dst, dstPort)
	return k, true
}

func isEcho(proto, icmpType uint8) bool {
	if proto == protoICMP {
		return icmpType == 8 || icmpType == 0
	}
	return icmpType == 128 || icmpType == 129
}
