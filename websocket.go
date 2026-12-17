package wisp

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// Defaults used by Handler and NewWebSocketConn.
const (
	DefaultPingInterval   = 30 * time.Second
	DefaultWriteTimeout   = 30 * time.Second
	DefaultMaxMessageSize = 1 << 20
)

// Handler serves Wisp over WebSocket. Wisp endpoints end with a slash; other
// paths are the older wsproxy protocol, which Handler does not implement, and
// get 404. Handler does no authentication: wrap it in your own middleware.
type Handler struct {
	// Server runs the protocol. Nil means a zero Server.
	Server *Server

	// Upgrader performs the WebSocket handshake. Its zero value rejects
	// cross-origin requests; set CheckOrigin to allow other origins.
	Upgrader websocket.Upgrader

	// PingInterval is the time between WebSocket pings. A peer that sends
	// nothing, not even a pong, for two intervals is disconnected. Zero means
	// DefaultPingInterval; a negative value disables pings and the read
	// timeout.
	PingInterval time.Duration

	// WriteTimeout limits each write to the client. Zero means
	// DefaultWriteTimeout.
	WriteTimeout time.Duration

	// MaxMessageSize limits the size of one incoming packet. Zero means
	// DefaultMaxMessageSize.
	MaxMessageSize int64
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasSuffix(r.URL.Path, "/") {
		http.NotFound(w, r)
		return
	}
	ws, err := h.Upgrader.Upgrade(w, r, nil)
	if err != nil {
		return // Upgrade already wrote the error response.
	}
	conn := NewWebSocketConn(ws, WebSocketOptions{
		PingInterval:   h.PingInterval,
		WriteTimeout:   h.WriteTimeout,
		MaxMessageSize: h.MaxMessageSize,
	})
	server := h.Server
	if server == nil {
		server = &Server{}
	}
	// The request context is not canceled when a hijacked connection closes;
	// ServeConn notices that through ReadMessage instead.
	server.ServeConn(context.WithoutCancel(r.Context()), conn)
}

// WebSocketOptions configures NewWebSocketConn. Zero fields take the
// defaults documented on Handler.
type WebSocketOptions struct {
	PingInterval   time.Duration
	WriteTimeout   time.Duration
	MaxMessageSize int64
}

// NewWebSocketConn adapts a gorilla WebSocket to Conn. It skips text
// messages, which are not part of the protocol, and sends pings in the
// background until the connection is closed.
func NewWebSocketConn(ws *websocket.Conn, opts WebSocketOptions) Conn {
	if opts.PingInterval == 0 {
		opts.PingInterval = DefaultPingInterval
	}
	if opts.WriteTimeout <= 0 {
		opts.WriteTimeout = DefaultWriteTimeout
	}
	if opts.MaxMessageSize <= 0 {
		opts.MaxMessageSize = DefaultMaxMessageSize
	}
	c := &wsConn{ws: ws, opts: opts, closed: make(chan struct{})}
	ws.SetReadLimit(opts.MaxMessageSize)
	if opts.PingInterval > 0 {
		c.extendReadDeadline()
		ws.SetPongHandler(func(string) error {
			c.extendReadDeadline()
			return nil
		})
		go c.ping()
	}
	return c
}

type wsConn struct {
	ws        *websocket.Conn
	opts      WebSocketOptions
	closed    chan struct{}
	closeOnce sync.Once
	closeErr  error
}

func (c *wsConn) extendReadDeadline() {
	c.ws.SetReadDeadline(time.Now().Add(2 * c.opts.PingInterval))
}

func (c *wsConn) ping() {
	ticker := time.NewTicker(c.opts.PingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.closed:
			return
		case <-ticker.C:
			deadline := time.Now().Add(c.opts.WriteTimeout)
			if err := c.ws.WriteControl(websocket.PingMessage, nil, deadline); err != nil {
				c.Close()
				return
			}
		}
	}
}

func (c *wsConn) ReadMessage() ([]byte, error) {
	for {
		typ, msg, err := c.ws.ReadMessage()
		if err != nil {
			if websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway, websocket.CloseNoStatusReceived) {
				return nil, io.EOF
			}
			return nil, err
		}
		if c.opts.PingInterval > 0 {
			c.extendReadDeadline()
		}
		if typ == websocket.BinaryMessage {
			return msg, nil
		}
	}
}

func (c *wsConn) WriteMessage(p []byte) error {
	c.ws.SetWriteDeadline(time.Now().Add(c.opts.WriteTimeout))
	return c.ws.WriteMessage(websocket.BinaryMessage, p)
}

func (c *wsConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.closeErr = c.ws.Close()
	})
	return c.closeErr
}
