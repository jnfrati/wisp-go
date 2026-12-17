package wisp

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// Conn is a message transport that carries one Wisp packet per binary
// message, usually a WebSocket.
//
// ReadMessage is called from a single goroutine and must return only binary
// messages; the caller owns the returned slice. It returns io.EOF when the
// peer closes the connection normally. WriteMessage is never called
// concurrently with itself, but may run concurrently with ReadMessage, and
// must not keep the slice after it returns. Close may be called at any time,
// more than once, and must unblock pending reads and writes.
type Conn interface {
	ReadMessage() ([]byte, error)
	WriteMessage(p []byte) error
	Close() error
}

// DefaultBufferSize is the number of DATA packets the server buffers per TCP
// stream when Server.BufferSize is zero. It matches wisp-js.
const DefaultBufferSize = 128

const (
	tcpReadSize = 32 << 10
	udpReadSize = 64 << 10
)

// Server is a Wisp v1 server. The zero value is ready to use: it dials with
// a zero NetDialer, which allows only TCP to public addresses.
type Server struct {
	// Dialer opens destination sockets. Nil means &NetDialer{}.
	Dialer Dialer

	// BufferSize is the number of DATA packets buffered per TCP stream, and
	// the value of the initial CONTINUE packet. Zero means DefaultBufferSize.
	BufferSize uint32

	// MaxStreams limits the open streams per connection. A CONNECT beyond the
	// limit is refused with CloseThrottled. Zero means no limit.
	MaxStreams int

	// Logger receives debug and warning messages. Nil discards them.
	Logger *slog.Logger
}

// ServeConn runs the Wisp protocol on conn until the peer disconnects, a
// write fails or ctx is done. It closes conn and every stream before it
// returns. A normal close by the peer returns nil.
func (s *Server) ServeConn(ctx context.Context, conn Conn) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	c := &serverConn{
		conn:       conn,
		ctx:        ctx,
		dialer:     s.Dialer,
		bufferSize: s.BufferSize,
		maxStreams: s.MaxStreams,
		log:        s.Logger,
		streams:    make(map[uint32]*serverStream),
	}
	if c.dialer == nil {
		c.dialer = &NetDialer{}
	}
	if c.bufferSize == 0 {
		c.bufferSize = DefaultBufferSize
	}
	if c.log == nil {
		c.log = slog.New(slog.DiscardHandler)
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	defer c.shutdown()

	// Stream ID 0 announces the protocol version (0 is v1) and the initial
	// buffer size of every stream. The client waits for it before sending.
	if err := c.write(ContinuePacket(0, c.bufferSize).Marshal()); err != nil {
		return err
	}
	for {
		msg, err := conn.ReadMessage()
		if err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		c.route(msg)
	}
}

type serverConn struct {
	conn       Conn
	ctx        context.Context
	dialer     Dialer
	bufferSize uint32
	maxStreams int
	log        *slog.Logger

	writeMu sync.Mutex

	mu      sync.Mutex
	streams map[uint32]*serverStream
	wg      sync.WaitGroup
}

// write sends one message. A failed write closes the connection, which ends
// the read loop in ServeConn.
func (c *serverConn) write(msg []byte) error {
	c.writeMu.Lock()
	err := c.conn.WriteMessage(msg)
	c.writeMu.Unlock()
	if err != nil {
		c.conn.Close()
	}
	return err
}

func (c *serverConn) route(msg []byte) {
	p, err := ParsePacket(msg)
	if err != nil {
		c.log.Debug("wisp: dropping malformed packet", "error", err)
		return
	}
	if p.StreamID == 0 {
		c.log.Debug("wisp: dropping packet for stream 0", "type", p.Type)
		return
	}
	switch p.Type {
	case PacketConnect:
		c.open(p)
	case PacketData:
		if st := c.stream(p.StreamID); st != nil {
			st.push(p.Payload)
		}
	case PacketClose:
		if st := c.stream(p.StreamID); st != nil {
			c.closeStream(st, 0, false)
		}
	default:
		// Clients never send CONTINUE, and later protocol versions may add
		// packet types; neither affects a v1 server.
		c.log.Debug("wisp: ignoring packet", "type", p.Type, "stream", p.StreamID)
	}
}

func (c *serverConn) stream(id uint32) *serverStream {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.streams[id]
}

func (c *serverConn) open(p Packet) {
	payload, err := ParseConnect(p.Payload)
	if err == nil {
		payload.Hostname = normalizeHostname(payload.Hostname)
		err = validateConnect(payload)
	}

	c.mu.Lock()
	if _, exists := c.streams[p.StreamID]; exists {
		c.mu.Unlock()
		c.log.Debug("wisp: ignoring CONNECT for an open stream", "stream", p.StreamID)
		return
	}
	if err != nil {
		c.mu.Unlock()
		c.log.Debug("wisp: refusing invalid CONNECT", "stream", p.StreamID, "error", err)
		c.write(ClosePacket(p.StreamID, CloseInvalidInfo).Marshal())
		return
	}
	if c.maxStreams > 0 && len(c.streams) >= c.maxStreams {
		c.mu.Unlock()
		c.log.Warn("wisp: stream limit reached", "limit", c.maxStreams)
		c.write(ClosePacket(p.StreamID, CloseThrottled).Marshal())
		return
	}
	ctx, cancel := context.WithCancel(c.ctx)
	st := &serverStream{
		conn:   c,
		id:     p.StreamID,
		typ:    payload.StreamType,
		queue:  make(chan []byte, c.bufferSize),
		done:   make(chan struct{}),
		ctx:    ctx,
		cancel: cancel,
	}
	if st.typ == StreamTCP {
		st.outstanding = c.bufferSize
	}
	c.streams[p.StreamID] = st
	c.wg.Add(1)
	c.mu.Unlock()

	go st.run(payload)
}

// closeStream removes st and closes its socket. It does nothing if st was
// already removed, so a late call from an old stream cannot close a new
// stream that reuses the same ID.
func (c *serverConn) closeStream(st *serverStream, reason CloseReason, send bool) {
	c.mu.Lock()
	if c.streams[st.id] != st {
		c.mu.Unlock()
		return
	}
	delete(c.streams, st.id)
	c.mu.Unlock()

	st.shutdown()
	if send {
		c.write(ClosePacket(st.id, reason).Marshal())
	}
}

func (c *serverConn) shutdown() {
	c.conn.Close()
	c.mu.Lock()
	streams := c.streams
	c.streams = make(map[uint32]*serverStream)
	c.mu.Unlock()
	for _, st := range streams {
		st.shutdown()
	}
	c.wg.Wait()
}

type serverStream struct {
	conn   *serverConn
	id     uint32
	typ    StreamType
	queue  chan []byte
	done   chan struct{}
	ctx    context.Context
	cancel context.CancelFunc

	mu sync.Mutex
	// outstanding is an upper bound on the DATA packets the client may still
	// send under the credit it was given. Credit is granted only when it
	// reaches zero, so len(queue)+outstanding never exceeds cap(queue).
	outstanding uint32
	sock        net.Conn
	closed      bool
}

// push queues a DATA payload from the client. It runs on the read loop and
// never blocks.
func (st *serverStream) push(data []byte) {
	if st.typ == StreamUDP {
		select {
		case st.queue <- data:
		default:
			// UDP has no flow control; drop the datagram like a full socket would.
		}
		return
	}

	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return
	}
	if st.outstanding == 0 {
		st.mu.Unlock()
		st.conn.log.Warn("wisp: client sent DATA beyond its buffer", "stream", st.id)
		st.conn.closeStream(st, CloseThrottled, true)
		return
	}
	st.outstanding--
	st.queue <- data // cannot block: len(queue)+outstanding <= cap(queue)
	st.mu.Unlock()
	st.grant()
}

// grant sends a CONTINUE packet once the client has used all its credit and
// the queue has room. The client resets its counter to the value it
// receives, so granting while credit is outstanding could overflow the queue.
func (st *serverStream) grant() {
	if st.typ != StreamTCP {
		return
	}
	st.mu.Lock()
	if st.closed || st.outstanding != 0 {
		st.mu.Unlock()
		return
	}
	free := uint32(cap(st.queue) - len(st.queue))
	if free == 0 {
		st.mu.Unlock()
		return
	}
	st.outstanding = free
	st.mu.Unlock()
	st.conn.write(ContinuePacket(st.id, free).Marshal())
}

func (st *serverStream) run(payload ConnectPayload) {
	defer st.conn.wg.Done()

	sock, err := st.conn.dialer.DialStream(st.ctx, payload.StreamType, payload.Hostname, payload.Port)
	if err != nil {
		reason := closeReasonFor(err)
		st.conn.log.Debug("wisp: dial failed", "stream", st.id, "type", payload.StreamType,
			"host", payload.Hostname, "port", payload.Port, "reason", reason, "error", err)
		st.conn.closeStream(st, reason, true)
		return
	}
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		sock.Close()
		return
	}
	st.sock = sock
	st.mu.Unlock()
	st.conn.log.Debug("wisp: stream open", "stream", st.id, "type", payload.StreamType,
		"host", payload.Hostname, "port", payload.Port)

	st.conn.wg.Add(1)
	go st.readLoop(sock)
	st.writeLoop(sock)
}

// writeLoop copies queued client data to the destination socket.
func (st *serverStream) writeLoop(sock net.Conn) {
	for {
		select {
		case <-st.done:
			return
		case data := <-st.queue:
			if _, err := sock.Write(data); err != nil {
				st.conn.closeStream(st, CloseNetworkError, true)
				return
			}
			st.grant()
		}
	}
}

// readLoop copies destination data to the client, reusing one buffer that
// already holds the DATA header.
func (st *serverStream) readLoop(sock net.Conn) {
	defer st.conn.wg.Done()

	size := tcpReadSize
	if st.typ == StreamUDP {
		size = udpReadSize
	}
	buf := make([]byte, HeaderSize+size)
	putHeader(buf, PacketData, st.id)
	for {
		n, err := sock.Read(buf[HeaderSize:])
		if n > 0 {
			if st.conn.write(buf[:HeaderSize+n]) != nil {
				return
			}
		}
		if err != nil {
			reason := CloseVoluntary
			if !errors.Is(err, io.EOF) {
				reason = CloseNetworkError
			}
			st.conn.closeStream(st, reason, true)
			return
		}
	}
}

func (st *serverStream) shutdown() {
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return
	}
	st.closed = true
	sock := st.sock
	st.mu.Unlock()

	close(st.done)
	st.cancel()
	if sock != nil {
		sock.Close()
	}
}

// normalizeHostname trims surrounding whitespace, as wisp-js does, and the
// brackets some clients put around IPv6 literals.
func normalizeHostname(host string) string {
	host = strings.TrimSpace(host)
	if len(host) > 2 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
	}
	return host
}

var (
	errBadStreamType = errors.New("wisp: unknown stream type")
	errBadPort       = errors.New("wisp: port 0 is not valid")
	errBadHost       = errors.New("wisp: hostname is not a valid DNS name or IP address")
)

func validateConnect(p ConnectPayload) error {
	if p.StreamType != StreamTCP && p.StreamType != StreamUDP {
		return errBadStreamType
	}
	if p.Port == 0 {
		return errBadPort
	}
	if !validHostname(p.Hostname) {
		return errBadHost
	}
	return nil
}

// validHostname accepts IP literals and DNS names made of letters, digits,
// hyphens and underscores, with an optional trailing dot.
func validHostname(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			switch {
			case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9':
			case ch == '-' || ch == '_':
			default:
				return false
			}
		}
	}
	return true
}
