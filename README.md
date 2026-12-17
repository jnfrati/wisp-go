# wisp-go

A Go implementation of [Wisp v1](https://github.com/MercuryWorkshop/wisp-protocol/blob/v1/protocol.md),
a protocol that multiplexes TCP and UDP streams over one WebSocket. It has a
server, a client and a packet codec, and works with
[wisp-js](https://github.com/MercuryWorkshop/wisp-js) in both directions.

The only dependency is `github.com/gorilla/websocket`.

## Server

```go
handler := &wisp.Handler{
	Server: &wisp.Server{
		Dialer: &wisp.NetDialer{
			Allow: func(typ wisp.StreamType, host string, port uint16) bool {
				return typ == wisp.StreamTCP && port == 443 && host == "registry.npmjs.org"
			},
		},
		MaxStreams: 64,
	},
}
http.Handle("/wisp/", requireToken(handler))
```

Wisp endpoints end with a slash. `Handler` answers 404 for other paths, which
belong to the older wsproxy protocol.

`Handler` does no authentication. Browsers cannot set headers on a
WebSocket, so put a token in the path prefix or a cookie and check it in a
middleware such as `requireToken` above.

The `Upgrader` zero value rejects cross-origin requests. Set
`Upgrader.CheckOrigin` to allow other origins.

To serve Wisp over a transport other than gorilla/websocket, implement `Conn`
and call `Server.ServeConn`.

### Destination policy

`NetDialer` opens the real sockets. Its zero value is the strictest policy:

| Setting         | Zero value | Covers |
|-----------------|------------|--------|
| `AllowUDP`      | off | UDP streams |
| `AllowLoopback` | off | `127.0.0.0/8`, `::1`, `0.0.0.0/8`, `::` |
| `AllowPrivate`  | off | RFC 1918, link-local (cloud metadata at `169.254.169.254`), `fc00::/7`, CGNAT, multicast, reserved and documentation ranges |
| `Allow`         | nil | Optional callback for an allow list of hosts and ports |

6to4, Teredo and NAT64 addresses are always refused, because they embed an
IPv4 address the policy cannot see.

The address check runs in `net.Dialer.Control`, on each address the dialer
actually connects to after DNS resolution. A hostname that resolves to a
blocked address is refused, and so is DNS rebinding between the check and the
connect. IPv4-mapped IPv6 addresses are checked as IPv4.

A refused destination is closed with reason `0x48` (blocked). Other dial
errors map to the reasons in the spec: `0x42` unreachable, `0x43` timeout,
`0x44` refused, `0x03` network error. A custom `Dialer` can return a
`*wisp.CloseError` to pick the reason.

### Flow control

Each TCP stream has a FIFO of `BufferSize` packets (default 128). The server
grants more credit with a CONTINUE packet only after the client has used all
of the credit it holds, so the queue can never overflow. A client that sends
beyond its credit has the stream closed with `0x49` (throttled).

The spec lets the client reset its counter on every CONTINUE, so a grant sent
while the client still holds credit could let more packets arrive than the
queue holds. wisp-js sends early grants and tolerates up to twice the buffer;
this server avoids early grants instead. The cost is one round trip per
`BufferSize` packets per stream.

UDP streams have no flow control. Datagrams that arrive while the queue is
full are dropped.

## Client

```go
client, err := wisp.Dial(ctx, "wss://example.com/wisp/", nil)
stream, err := client.Open(wisp.StreamTCP, "example.com", 80)
stream.Write([]byte("GET / HTTP/1.0\r\nHost: example.com\r\n\r\n"))
body, err := io.ReadAll(stream)
```

`Open` does not wait for the server to connect, as the protocol allows. A
failure appears on the first `Read` or `Write` as a `*wisp.CloseError`. A
voluntary close by the server reads as `io.EOF`.

The client accepts a Wisp v2 server that falls back to v1: it skips the INFO
packet and waits for the initial CONTINUE.

Wisp v1 has no flow control from server to client, so the client buffers
incoming data for a stream until it is read.

## Not implemented

- Wisp v2 (INFO packet, extensions, password authentication).
- The wsproxy protocol (`/host:port` endpoints).
- A transfer timeout (`0x47`) for idle streams.

## Tests

```sh
go test -race ./...
```

The interop tests run wisp-js with Node. They are skipped unless `WISP_JS_DIR`
points to an installed `@mercuryworkshop/wisp-js` package:

```sh
WISP_JS_DIR=/path/to/node_modules/@mercuryworkshop/wisp-js go test -run Interop ./...
```

## License

MIT. See [LICENSE](LICENSE).

The Wisp protocol specification is written by
[@ading2210](https://github.com/ading2210) and the
[MercuryWorkshop](https://github.com/MercuryWorkshop) contributors and licensed
under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). This
implementation is written from that specification and contains none of its
text or of wisp-js's code. The interop tests load wisp-js (LGPL-3.0) from a path
you provide; it is not part of this repository.
