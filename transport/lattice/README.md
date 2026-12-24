# Lattice

Lattice is a mesh VPN inside sing-box. Each client gets an address on a private network and reaches the others at layer 3: directly over UDP where a path can be opened, through a hub where it cannot.

The hub is one `lattice-server` service. It knows every client, tells each one who its peers are, helps two clients open a direct path, and carries their packets until they have one. It speaks only TCP, so it can sit behind a CDN. A client is one `lattice-client` endpoint. It needs the hub's address, an ID and a key, and no list of peers.

Hub and clients are the same binary.

## Set up

Create the master key. It is the only secret the hub holds, and every client key is derived from it.

```
sing-box generate lattice-master-key
```

Issue a client. The command prints the entry to add to the hub and the endpoint to give to the client.

```
LATTICE_MASTER_KEY=... sing-box generate lattice-client --name laptop --address 100.100.0.1/32 --tags human
```

Hub:

```json
{
  "services": [
    {
      "type": "lattice-server",
      "listen": "::",
      "listen_port": 443,
      "tls": { "enabled": true, "certificate_path": "cert.pem", "key_path": "key.pem" },
      "transport": { "type": "ws", "path": "/lattice" },
      "master_key": "...",
      "clients": {
        "<laptop id>": { "name": "laptop", "address": "100.100.0.1/32", "tags": "human" },
        "<server id>": { "name": "server", "address": "100.100.0.2/32", "tags": "machine" }
      },
      "acl": [{ "from": "human", "to": "machine" }]
    }
  ]
}
```

Client:

```json
{
  "endpoints": [
    {
      "type": "lattice-client",
      "tag": "lattice",
      "server": "hub.example.com",
      "server_port": 443,
      "tls": { "enabled": true },
      "transport": { "type": "ws", "path": "/lattice" },
      "id": "<laptop id>",
      "key": "..."
    }
  ],
  "route": {
    "rules": [{ "ip_cidr": "100.100.0.0/24", "outbound": "lattice" }]
  }
}
```

The endpoint is an outbound for what the route sends to it, and an inbound for what peers send: their connections enter the router like those of any other inbound.

## Who may reach whom

A rule in `acl` lets every client that has one of the `from` tags open flows to every client that has one of the `to` tags. Replies come back on the same flow. The tag `*` stands for every client. With no rule between them, two clients do not learn of each other.

The rule is checked at both ends. The hub relays only between clients a rule connects, and each client drops packets its netmap does not allow, on relayed and direct paths alike.

## Paths

A packet to a peer takes the direct path if there is one, and the hub otherwise. A new pair starts on the hub and moves to a direct path once one opens.

| | Relayed | Direct |
| --- | --- | --- |
| Carried by | the TCP connection to the hub | UDP between the two clients |
| Protected by | the hub link's TLS, if it has one, hop by hop | XAES-256-GCM, end to end |
| Seen in clear by | the hub | the two clients |
| Added to each packet | 23 bytes and the transport's framing | 29 bytes |

Direct keys come from a TLS 1.3 handshake between the two clients, run over QUIC. Each end proves an Ed25519 key that the hub listed in the netmap. The key exchange is X25519 with ML-KEM-768. After the handshake, QUIC carries only keepalives and address reports. Data packets are sealed by Lattice itself and sent as plain UDP datagrams.

To open a direct path, a client learns its public address from STUN servers, reports it to the hub, and both ends send probes until one gets through. This works when at least one of the two NATs keeps one public port for every destination. When neither does, the pair usually stays on the hub.

When a client changes networks, it sends on from its new address under the keys it has, with a copy through the hub until the peer answers. The peer follows the packets to the new address, so the direct path is in use again before a new handshake completes.

A direct tunnel does not depend on the hub. Once open, it stays open while the hub is down.

## Options

`lattice-server` takes the [listen fields](https://sing-box.sagernet.org/configuration/shared/listen/) and:

| Field | Meaning |
| --- | --- |
| `tls` | Inbound TLS. Leave it out when a CDN or a tunnel ends TLS in front of the hub. |
| `transport` | A V2Ray transport over TCP. The tests use `ws`. Without one, the hub speaks its frames on the TCP or TLS connection itself. |
| `master_key` | Required. |
| `clients` | Client ID to `name`, `address`, `tags`, `routes`, `disabled`. `address` is one or more single hosts. `routes` are prefixes this client carries for others; `0.0.0.0/0` or `::/0` makes it an exit node. |
| `acl` | Rules of `from` and `to` tags. |
| `stun_servers` | `host:port` list handed to clients. Without it they use `stun.l.google.com:19302` and `stun.cloudflare.com:3478`. |

`lattice-client` takes the [dial fields](https://sing-box.sagernet.org/configuration/shared/dial/) and:

| Field | Meaning |
| --- | --- |
| `server`, `server_port` | The hub. |
| `tls`, `transport` | As on the hub. |
| `id`, `key` | Required. From `generate lattice-client`. |
| `address` | The client's own address. With it the endpoint is up before the hub answers; without it the endpoint waits for the hub to assign one. |
| `exit_node` | ID or name of the peer that carries traffic for addresses outside the mesh. With an ID the first packets do not wait for the netmap. |
| `listen_port` | UDP port for direct paths. Any free port by default. |
| `disable_direct` | Use the hub only. |
| `mtu` | 1280 by default. |
| `udp_timeout` | As for other endpoints. |

## Fast paths

Lattice sizes its own queues for paths of 4 to 10 Gbit/s. Two limits lie outside it.

The kernel caps the buffer of a UDP socket. Lattice asks for 16 MiB, which is what a 10 Gbit/s path delivers in 10 ms, and Linux grants 208 KiB by default. The client warns once at start when it gets less than it asked for. To allow the full size:

```
sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216
```

In the test network, a direct path of 1 Gbit/s and 8 ms carried one TCP stream at 260 to 280 Mbit/s under the default limit and at 640 to 720 Mbit/s under a limit of 4 MiB, two runs each. At 200 Mbit/s and 40 ms the limit made no difference. A limit of 16 MiB gave the same rates as 4 MiB there; no path fast enough to tell them apart was at hand.

A relayed path is one TCP connection per client, and its rate is bounded by the kernel's TCP buffers (`net.ipv4.tcp_rmem`, `net.ipv4.tcp_wmem`) as for any TCP connection over that path.

## Limits

1. The hub is trusted. It sees relayed packets in clear, and whoever holds the master key can derive every client's key. Run it yourself.
2. A direct path carries IP packets of up to 1291 bytes and needs a path MTU of 1348 bytes over IPv4 or 1368 over IPv6. Lattice does not probe for the path MTU and does not fragment. A larger packet goes by the hub, and the client says so the first time it sends one to a peer.
3. A relayed path is TCP, so one lost segment holds back every packet behind it.
4. There is one hub. While it is down, existing direct tunnels work; relayed pairs and new pairs do not.
5. Packets pass through a network stack in user space, and on a fast path that stack, the encryption and the kernel's UDP calls set the rate. On a 2-core virtual machine that also ran the peer, the hub and the traffic generator, over a virtual Ethernet link, one TCP stream reached 1.8 to 2.6 Gbit/s over a direct path in 11 runs, and 1.3 to 1.7 Gbit/s relayed through a hub link without TLS in 10. The stack took more than half of the receiving client's CPU time. The kernel's own TCP moved 18 to 21 Gbit/s over that link, in segments of up to 64 KiB where the mesh carries packets of 1280 bytes.
6. The test network runs on Linux. Lattice builds for macOS, Windows and Android and is not tested there.
7. A client's clock must be within 5 minutes of the hub's. The hub rejects a client whose clock is further off, and says so.
