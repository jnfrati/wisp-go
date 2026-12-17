package wisp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The interop tests run the wisp-js reference implementation with Node. Set
// WISP_JS_DIR to an installed @mercuryworkshop/wisp-js package whose
// dependencies (ws, ipaddr.js) can be resolved from its location.
func wispJSDir(t *testing.T) string {
	dir := os.Getenv("WISP_JS_DIR")
	if dir == "" {
		t.Skip("WISP_JS_DIR is not set")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not installed")
	}
	return dir
}

func startUDPEcho(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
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
	return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

func TestInteropWispJSClient(t *testing.T) {
	dir := wispJSDir(t)
	url := startWisp(t, &Server{Dialer: loopbackDialer, BufferSize: 16})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "interop/client.mjs", dir, url,
		strconv.Itoa(int(startEcho(t))), strconv.Itoa(int(startUDPEcho(t))))
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "ok") {
		t.Fatalf("wisp-js client: %v\n%s", err, out)
	}
}

func TestInteropWispJSServer(t *testing.T) {
	dir := wispJSDir(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "interop/server.mjs", dir)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
	})
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "PORT ") {
		t.Fatalf("wisp-js server did not start: %q %v", line, err)
	}
	url := "ws://127.0.0.1:" + strings.TrimSpace(strings.TrimPrefix(line, "PORT ")) + "/"

	client := dialClient(t, url)
	tcpPort := startEcho(t)
	want := make([]byte, 4<<20)
	rand.Read(want)
	st, err := client.Open(StreamTCP, "127.0.0.1", tcpPort)
	if err != nil {
		t.Fatal(err)
	}
	go st.Write(want)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("TCP echo: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("TCP echo differs")
	}
	st.Close()

	udp, err := client.Open(StreamUDP, "127.0.0.1", startUDPEcho(t))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udp.Write([]byte("ping"))
	buf := make([]byte, 16)
	n, err := udp.Read(buf)
	if err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("UDP echo: %q %v", buf[:n], err)
	}

	// wisp-js reports a refused connection with the right reason.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	ln.Close()
	refused, _ := client.Open(StreamTCP, "127.0.0.1", closedPort)
	if got := readCloseError(t, refused); got != CloseRefused && got != CloseNetworkError {
		t.Fatalf("closed port: %v", got)
	}
}
