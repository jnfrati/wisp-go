package wisp

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// loopbackDialer lets tests reach servers on 127.0.0.1.
var loopbackDialer = &NetDialer{AllowLoopback: true, AllowUDP: true, Timeout: 5 * time.Second}

func startWisp(t *testing.T, srv *Server) string {
	t.Helper()
	ts := httptest.NewServer(&Handler{Server: srv})
	t.Cleanup(ts.Close)
	return "ws" + strings.TrimPrefix(ts.URL, "http") + "/wisp/"
}

func dialClient(t *testing.T, url string) *Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := Dial(ctx, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// startEcho starts a TCP server that echoes everything back.
func startEcho(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

func readCloseError(t *testing.T, st *Stream) CloseReason {
	t.Helper()
	_, err := io.ReadAll(st)
	var closeErr *CloseError
	if !errors.As(err, &closeErr) {
		t.Fatalf("read error = %v, want a *CloseError", err)
	}
	return closeErr.Reason
}

func TestTCPEchoMultiplexed(t *testing.T) {
	// A small buffer makes every stream go through many CONTINUE rounds.
	url := startWisp(t, &Server{Dialer: loopbackDialer, BufferSize: 4})
	client := dialClient(t, url)
	if client.BufferSize() != 4 {
		t.Fatalf("buffer size = %d, want 4", client.BufferSize())
	}
	port := startEcho(t)

	const streams = 8
	const size = 2 << 20
	var wg sync.WaitGroup
	errs := make(chan error, streams)
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := client.Open(StreamTCP, "127.0.0.1", port)
			if err != nil {
				errs <- err
				return
			}
			defer st.Close()
			want := make([]byte, size)
			rand.Read(want)
			go st.Write(want)
			got := make([]byte, size)
			if _, err := io.ReadFull(st, got); err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, want) {
				errs <- errors.New("echoed data differs")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestServerClosesOnDestinationEOF(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		conn.Write([]byte("hello"))
		conn.Close()
	}()

	client := dialClient(t, startWisp(t, &Server{Dialer: loopbackDialer}))
	st, err := client.Open(StreamTCP, "127.0.0.1", uint16(ln.Addr().(*net.TCPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != "hello" {
		t.Fatalf("got %q", got)
	}
	if st.CloseReason() != CloseVoluntary {
		t.Fatalf("close reason = %v", st.CloseReason())
	}
}

func TestClientCloseClosesDestination(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	closed := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			closed <- err
			return
		}
		_, err = io.ReadAll(conn)
		closed <- err
	}()

	client := dialClient(t, startWisp(t, &Server{Dialer: loopbackDialer}))
	st, err := client.Open(StreamTCP, "127.0.0.1", uint16(ln.Addr().(*net.TCPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	st.Write([]byte("bye"))
	time.Sleep(50 * time.Millisecond)
	st.Close()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("destination read: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("destination was not closed")
	}
	if _, err := st.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read after Close = %v", err)
	}
}

func TestCloseReasons(t *testing.T) {
	strict := dialClient(t, startWisp(t, &Server{}))
	st, err := strict.Open(StreamTCP, "127.0.0.1", 80)
	if err != nil {
		t.Fatal(err)
	}
	if got := readCloseError(t, st); got != CloseBlocked {
		t.Errorf("loopback with default policy: %v, want %v", got, CloseBlocked)
	}
	st, _ = strict.Open(StreamUDP, "1.1.1.1", 53)
	if got := readCloseError(t, st); got != CloseBlocked {
		t.Errorf("UDP with default policy: %v, want %v", got, CloseBlocked)
	}

	open := dialClient(t, startWisp(t, &Server{Dialer: loopbackDialer}))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	ln.Close()
	st, _ = open.Open(StreamTCP, "127.0.0.1", closedPort)
	if got := readCloseError(t, st); got != CloseRefused {
		t.Errorf("closed port: %v, want %v", got, CloseRefused)
	}
	st, _ = open.Open(StreamTCP, "no-such-host.invalid", 80)
	if got := readCloseError(t, st); got != CloseUnreachable {
		t.Errorf("unknown host: %v, want %v", got, CloseUnreachable)
	}
	st, _ = open.Open(StreamTCP, "bad host", 80)
	if got := readCloseError(t, st); got != CloseInvalidInfo {
		t.Errorf("invalid hostname: %v, want %v", got, CloseInvalidInfo)
	}
}

func TestUDPEcho(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(buf[:n], addr)
		}
	}()

	client := dialClient(t, startWisp(t, &Server{Dialer: loopbackDialer}))
	st, err := client.Open(StreamUDP, "127.0.0.1", uint16(pc.LocalAddr().(*net.UDPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, msg := range []string{"one", "two", "three"} {
		if _, err := st.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 100)
		n, err := st.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if string(buf[:n]) != msg {
			t.Fatalf("got %q, want %q", buf[:n], msg)
		}
	}
}

func TestMaxStreams(t *testing.T) {
	client := dialClient(t, startWisp(t, &Server{Dialer: loopbackDialer, MaxStreams: 1}))
	port := startEcho(t)
	first, err := client.Open(StreamTCP, "127.0.0.1", port)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, _ := client.Open(StreamTCP, "127.0.0.1", port)
	if got := readCloseError(t, second); got != CloseThrottled {
		t.Fatalf("second stream: %v, want %v", got, CloseThrottled)
	}
}

func TestNonWispPathIsNotFound(t *testing.T) {
	ts := httptest.NewServer(&Handler{})
	defer ts.Close()
	_, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(ts.URL, "http")+"/127.0.0.1:80", nil)
	if err == nil || resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("wsproxy path: err=%v resp=%v", err, resp)
	}
}

// rawConn speaks the protocol directly, to test how the server treats
// clients that misbehave.
type rawConn struct {
	t  *testing.T
	ws *websocket.Conn
}

func dialRaw(t *testing.T, url string) (*rawConn, uint32) {
	t.Helper()
	ws, _, err := websocket.DefaultDialer.Dial(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ws.Close() })
	r := &rawConn{t: t, ws: ws}
	p := r.read()
	if p.Type != PacketContinue || p.StreamID != 0 {
		t.Fatalf("first packet = %v on stream %d", p.Type, p.StreamID)
	}
	n, _ := ParseContinue(p.Payload)
	return r, n
}

func (r *rawConn) send(p Packet) {
	r.t.Helper()
	if err := r.ws.WriteMessage(websocket.BinaryMessage, p.Marshal()); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rawConn) read() Packet {
	r.t.Helper()
	r.ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, msg, err := r.ws.ReadMessage()
	if err != nil {
		r.t.Fatal(err)
	}
	p, err := ParsePacket(msg)
	if err != nil {
		r.t.Fatal(err)
	}
	return p
}

func (r *rawConn) expectClose(streamID uint32, want CloseReason) {
	r.t.Helper()
	for {
		p := r.read()
		if p.Type != PacketClose || p.StreamID != streamID {
			continue
		}
		got, _ := ParseClose(p.Payload)
		if got != want {
			r.t.Fatalf("stream %d closed with %v, want %v", streamID, got, want)
		}
		return
	}
}

// stallDialer never connects, so queued data is never drained.
type stallDialer struct{}

func (stallDialer) DialStream(ctx context.Context, _ StreamType, _ string, _ uint16) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestServerThrottlesClientIgnoringBuffer(t *testing.T) {
	raw, buffer := dialRaw(t, startWisp(t, &Server{Dialer: stallDialer{}, BufferSize: 8}))
	raw.send(ConnectPacket(1, ConnectPayload{StreamType: StreamTCP, Port: 80, Hostname: "example.com"}))
	for i := uint32(0); i <= buffer; i++ {
		raw.send(DataPacket(1, []byte("x")))
	}
	raw.expectClose(1, CloseThrottled)
}

func TestServerRejectsInvalidConnect(t *testing.T) {
	raw, _ := dialRaw(t, startWisp(t, &Server{Dialer: stallDialer{}}))
	raw.send(ConnectPacket(1, ConnectPayload{StreamType: StreamTCP, Port: 0, Hostname: "example.com"}))
	raw.expectClose(1, CloseInvalidInfo)
	raw.send(ConnectPacket(2, ConnectPayload{StreamType: 9, Port: 80, Hostname: "example.com"}))
	raw.expectClose(2, CloseInvalidInfo)
	raw.send(Packet{Type: PacketConnect, StreamID: 3, Payload: []byte{1}})
	raw.expectClose(3, CloseInvalidInfo)
}

func TestServeConnEndsWhenContextIsCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		done <- (&Server{}).ServeConn(ctx, NewWebSocketConn(ws, WebSocketOptions{}))
	}))
	defer ts.Close()
	client := dialClient(t, "ws"+strings.TrimPrefix(ts.URL, "http")+"/")
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeConn = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeConn did not return")
	}
	if _, err := client.Open(StreamTCP, "example.com", 80); err == nil {
		// The open may race the close; a later read must fail either way.
		<-client.done
	}
}

// TestLongTransfersOutliveDialTimeout checks that NetDialer.Timeout bounds
// only the dial. A destination that streams for longer than the timeout, or
// stays quiet for longer than it before sending, must not lose the stream.
func TestLongTransfersOutliveDialTimeout(t *testing.T) {
	const dialTimeout = 150 * time.Millisecond
	dialer := &NetDialer{AllowLoopback: true, Timeout: dialTimeout}
	client := dialClient(t, startWisp(t, &Server{Dialer: dialer}))

	serve := func(t *testing.T, handle func(net.Conn)) uint16 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			handle(conn)
		}()
		return uint16(ln.Addr().(*net.TCPAddr).Port)
	}

	t.Run("slow stream", func(t *testing.T) {
		const chunks = 10
		port := serve(t, func(c net.Conn) {
			for i := 0; i < chunks; i++ {
				time.Sleep(60 * time.Millisecond) // 600ms in total, 4x the timeout
				c.Write([]byte("0123456789"))
			}
		})
		st, err := client.Open(StreamTCP, "127.0.0.1", port)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(st)
		if err != nil || len(got) != chunks*10 {
			t.Fatalf("read %d bytes, err = %v; want %d bytes and no error", len(got), err, chunks*10)
		}
	})

	t.Run("idle then data", func(t *testing.T) {
		port := serve(t, func(c net.Conn) {
			time.Sleep(4 * dialTimeout)
			c.Write([]byte("late"))
		})
		st, err := client.Open(StreamTCP, "127.0.0.1", port)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(st)
		if err != nil || string(got) != "late" {
			t.Fatalf("read %q, err = %v; want \"late\" and no error", got, err)
		}
	})

	t.Run("idle then write", func(t *testing.T) {
		// The client side stays quiet past the timeout, then sends.
		port := serve(t, func(c net.Conn) { io.Copy(c, c) })
		st, err := client.Open(StreamTCP, "127.0.0.1", port)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(4 * dialTimeout)
		if _, err := st.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(st, buf); err != nil || string(buf) != "ping" {
			t.Fatalf("echo = %q, err = %v", buf, err)
		}
	})
}

// TestLongTransferSurvivesPingIntervals checks the WebSocket read deadline
// while a stream keeps the server's writer busy for many ping intervals.
func TestLongTransferSurvivesPingIntervals(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	const total = 8 << 20
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		chunk := make([]byte, 32<<10)
		for sent := 0; sent < total; sent += len(chunk) {
			conn.Write(chunk)
			time.Sleep(time.Millisecond)
		}
	}()
	ts := httptest.NewServer(&Handler{
		Server:       &Server{Dialer: loopbackDialer},
		PingInterval: 50 * time.Millisecond,
	})
	t.Cleanup(ts.Close)
	client := dialClient(t, "ws"+strings.TrimPrefix(ts.URL, "http")+"/wisp/")
	st, err := client.Open(StreamTCP, "127.0.0.1", uint16(ln.Addr().(*net.TCPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, st)
	if err != nil || n != total {
		t.Fatalf("read %d of %d bytes, err = %v", n, total, err)
	}
}

// timedOutConn is a destination socket the kernel gave up on.
type timedOutConn struct{ net.Conn }

func (timedOutConn) Read([]byte) (int, error) {
	return 0, &net.OpError{Op: "read", Err: syscall.ETIMEDOUT}
}
func (timedOutConn) Close() error { return nil }

type timedOutDialer struct{}

func (timedOutDialer) DialStream(context.Context, StreamType, string, uint16) (net.Conn, error) {
	return timedOutConn{}, nil
}

func TestEstablishedSocketTimeoutIsTransferTimeout(t *testing.T) {
	raw, _ := dialRaw(t, startWisp(t, &Server{Dialer: timedOutDialer{}}))
	raw.send(ConnectPacket(1, ConnectPayload{StreamType: StreamTCP, Port: 80, Hostname: "example.com"}))
	raw.expectClose(1, CloseTransferTimeout)
}
