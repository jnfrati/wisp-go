package wisp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"

	"github.com/gorilla/websocket"
)

// maxDataChunk is the largest payload the client puts in one DATA packet.
// It stays well below the default MaxMessageSize of servers.
const maxDataChunk = 32 << 10

// Errors returned by the client.
var (
	ErrClientClosed = errors.New("wisp: client is closed")
	ErrNotWisp      = errors.New("wisp: server did not open the connection with a CONTINUE packet")
)

// Client is a Wisp v1 client. It multiplexes streams over one Conn.
type Client struct {
	conn    Conn
	writeMu sync.Mutex

	mu         sync.Mutex
	streams    map[uint32]*Stream
	nextID     uint32
	bufferSize uint32
	err        error
	done       chan struct{}
}

// Dial opens a WebSocket to a Wisp endpoint, such as ws://host/wisp/, and
// waits for the server's initial CONTINUE packet. ctx bounds the handshake
// only.
func Dial(ctx context.Context, url string, header http.Header) (*Client, error) {
	ws, _, err := websocket.DefaultDialer.DialContext(ctx, url, header)
	if err != nil {
		return nil, err
	}
	conn := NewWebSocketConn(ws, WebSocketOptions{PingInterval: -1})
	return NewClient(ctx, conn)
}

// NewClient starts a client on conn. It waits for the initial CONTINUE
// packet, ignoring the INFO packet a Wisp v2 server may send first. If ctx
// ends or the handshake fails, conn is closed.
func NewClient(ctx context.Context, conn Conn) (*Client, error) {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	bufferSize, err := readHandshake(conn)
	if !stop() {
		err = errors.Join(ctx.Err(), err)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	c := &Client{
		conn:       conn,
		streams:    make(map[uint32]*Stream),
		nextID:     1,
		bufferSize: bufferSize,
		done:       make(chan struct{}),
	}
	go c.readLoop()
	return c, nil
}

func readHandshake(conn Conn) (uint32, error) {
	for {
		msg, err := conn.ReadMessage()
		if err != nil {
			return 0, err
		}
		p, err := ParsePacket(msg)
		if err != nil || p.StreamID != 0 {
			return 0, ErrNotWisp
		}
		switch p.Type {
		case PacketContinue:
			return ParseContinue(p.Payload)
		case PacketConnect, PacketData, PacketClose:
			return 0, ErrNotWisp
		}
		// Anything else on stream 0 (a v2 INFO packet) is skipped.
	}
}

// BufferSize returns the per-stream buffer size the server announced.
func (c *Client) BufferSize() uint32 { return c.bufferSize }

// Open creates a stream to host:port. Like the protocol, it does not wait
// for the server to connect: a failure shows up as an error on the first
// Read or Write.
func (c *Client) Open(typ StreamType, host string, port uint16) (*Stream, error) {
	if typ != StreamTCP && typ != StreamUDP {
		return nil, errBadStreamType
	}
	if port == 0 {
		return nil, errBadPort
	}
	if host == "" {
		return nil, errBadHost
	}

	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return nil, c.err
	}
	id := c.nextID
	for id == 0 || c.streams[id] != nil {
		id++
	}
	c.nextID = id + 1
	st := &Stream{client: c, id: id, typ: typ, credits: c.bufferSize}
	st.cond = sync.NewCond(&st.mu)
	c.streams[id] = st
	c.mu.Unlock()

	payload := ConnectPayload{StreamType: typ, Port: port, Hostname: host}
	if err := c.write(ConnectPacket(id, payload).Marshal()); err != nil {
		c.remove(st)
		return nil, err
	}
	return st, nil
}

// Close closes the connection and every stream on it.
func (c *Client) Close() error {
	err := c.conn.Close()
	<-c.done
	return err
}

func (c *Client) write(msg []byte) error {
	c.writeMu.Lock()
	err := c.conn.WriteMessage(msg)
	c.writeMu.Unlock()
	if err != nil {
		c.conn.Close()
	}
	return err
}

func (c *Client) remove(st *Stream) {
	c.mu.Lock()
	if c.streams[st.id] == st {
		delete(c.streams, st.id)
	}
	c.mu.Unlock()
}

func (c *Client) readLoop() {
	defer close(c.done)
	var err error
	for {
		var msg []byte
		msg, err = c.conn.ReadMessage()
		if err != nil {
			break
		}
		p, perr := ParsePacket(msg)
		if perr != nil {
			continue
		}
		c.mu.Lock()
		st := c.streams[p.StreamID]
		c.mu.Unlock()
		if st == nil {
			continue
		}
		switch p.Type {
		case PacketData:
			st.deliver(p.Payload)
		case PacketContinue:
			if n, perr := ParseContinue(p.Payload); perr == nil {
				st.setCredits(n)
			}
		case PacketClose:
			reason, perr := ParseClose(p.Payload)
			if perr != nil {
				reason = CloseUnknown
			}
			c.remove(st)
			st.remoteClose(reason)
		}
	}

	c.conn.Close()
	if err == nil || errors.Is(err, io.EOF) {
		err = ErrClientClosed
	}
	c.mu.Lock()
	c.err = err
	streams := c.streams
	c.streams = make(map[uint32]*Stream)
	c.mu.Unlock()
	for _, st := range streams {
		st.remoteClose(CloseNetworkError)
	}
}

// Stream is one TCP or UDP stream of a Client. Read and Write may be used
// from different goroutines, but Write must not be called concurrently with
// itself, and neither may Read.
type Stream struct {
	client *Client
	id     uint32
	typ    StreamType

	mu      sync.Mutex
	cond    *sync.Cond
	credits uint32
	recv    [][]byte
	closed  bool
	local   bool
	reason  CloseReason
}

// ID returns the stream ID.
func (s *Stream) ID() uint32 { return s.id }

// Read reads data from the destination. On a UDP stream each call returns
// one datagram, truncated to len(p). After the server closes the stream
// voluntarily and the buffered data is read, Read returns io.EOF; any other
// reason is returned as a *CloseError.
func (s *Stream) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.recv) == 0 && !s.closed {
		s.cond.Wait()
	}
	if len(s.recv) == 0 {
		return 0, s.closeErrLocked()
	}
	n := copy(p, s.recv[0])
	if s.typ == StreamTCP && n < len(s.recv[0]) {
		s.recv[0] = s.recv[0][n:]
	} else {
		s.recv[0] = nil
		s.recv = s.recv[1:]
	}
	return n, nil
}

// Write sends data to the destination. On a TCP stream it splits p into DATA
// packets and blocks while the server's buffer for the stream is full. On a
// UDP stream p is sent as one datagram.
func (s *Stream) Write(p []byte) (int, error) {
	if s.typ == StreamUDP {
		s.mu.Lock()
		err := s.writeErrLocked()
		s.mu.Unlock()
		if err != nil {
			return 0, err
		}
		if err := s.client.write(DataPacket(s.id, p).Marshal()); err != nil {
			return 0, err
		}
		return len(p), nil
	}

	written := 0
	for len(p) > 0 {
		chunk := min(len(p), maxDataChunk)
		s.mu.Lock()
		for s.credits == 0 && !s.closed {
			s.cond.Wait()
		}
		if err := s.writeErrLocked(); err != nil {
			s.mu.Unlock()
			return written, err
		}
		s.credits--
		s.mu.Unlock()

		if err := s.client.write(DataPacket(s.id, p[:chunk]).Marshal()); err != nil {
			return written, err
		}
		written += chunk
		p = p[chunk:]
	}
	return written, nil
}

// Close closes the stream with CloseVoluntary.
func (s *Stream) Close() error {
	return s.CloseWithReason(CloseVoluntary)
}

// CloseWithReason closes the stream and sends reason to the server.
func (s *Stream) CloseWithReason(reason CloseReason) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.local = true
	s.reason = reason
	s.recv = nil
	s.cond.Broadcast()
	s.mu.Unlock()

	s.client.remove(s)
	return s.client.write(ClosePacket(s.id, reason).Marshal())
}

// CloseReason returns the reason the stream was closed, or 0 while it is
// open.
func (s *Stream) CloseReason() CloseReason {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		return 0
	}
	return s.reason
}

func (s *Stream) closeErrLocked() error {
	switch {
	case s.local:
		return net.ErrClosed
	case s.reason == CloseVoluntary:
		return io.EOF
	default:
		return &CloseError{Reason: s.reason}
	}
}

// writeErrLocked returns the error for writing to a closed stream. Unlike
// Read, a voluntary close by the server is not io.EOF for a writer.
func (s *Stream) writeErrLocked() error {
	if !s.closed {
		return nil
	}
	if s.local {
		return net.ErrClosed
	}
	return &CloseError{Reason: s.reason}
}

func (s *Stream) deliver(data []byte) {
	s.mu.Lock()
	if !s.closed {
		s.recv = append(s.recv, data)
		s.cond.Broadcast()
	}
	s.mu.Unlock()
}

func (s *Stream) setCredits(n uint32) {
	s.mu.Lock()
	s.credits = n
	s.cond.Broadcast()
	s.mu.Unlock()
}

func (s *Stream) remoteClose(reason CloseReason) {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		s.reason = reason
		s.cond.Broadcast()
	}
	s.mu.Unlock()
}
