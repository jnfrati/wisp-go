package wisp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
)

func TestAddrAllowed(t *testing.T) {
	strict := &NetDialer{}
	loopback := &NetDialer{AllowLoopback: true}
	private := &NetDialer{AllowPrivate: true}
	open := &NetDialer{AllowLoopback: true, AllowPrivate: true}

	cases := []struct {
		ip                                 string
		strict, loopback, private, allOpen bool
	}{
		{"1.1.1.1", true, true, true, true},
		{"2606:4700:4700::1111", true, true, true, true},
		{"127.0.0.1", false, true, false, true},
		{"::1", false, true, false, true},
		{"0.0.0.0", false, true, false, true},
		{"0.1.2.3", false, true, false, true},
		{"::", false, true, false, true},
		{"::ffff:127.0.0.1", false, true, false, true},
		{"10.0.0.1", false, false, true, true},
		{"172.16.5.4", false, false, true, true},
		{"192.168.1.1", false, false, true, true},
		{"169.254.169.254", false, false, true, true},
		{"::ffff:169.254.169.254", false, false, true, true},
		{"100.64.0.1", false, false, true, true},
		{"fdaa::3", false, false, true, true},
		{"fe80::1", false, false, true, true},
		{"224.0.0.1", false, false, true, true},
		{"255.255.255.255", false, false, true, true},
		{"2002:7f00:1::", false, false, false, false},
		{"2001::1", false, false, false, false},
		{"64:ff9b::7f00:1", false, false, false, false},
	}
	for _, c := range cases {
		ip := netip.MustParseAddr(c.ip)
		for _, check := range []struct {
			name   string
			dialer *NetDialer
			want   bool
		}{
			{"strict", strict, c.strict},
			{"loopback", loopback, c.loopback},
			{"private", private, c.private},
			{"open", open, c.allOpen},
		} {
			if got := check.dialer.AddrAllowed(ip); got != check.want {
				t.Errorf("%s dialer: AddrAllowed(%s) = %v, want %v", check.name, c.ip, got, check.want)
			}
		}
	}
}

func TestNetDialerChecksResolvedAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	// "localhost" is a hostname, so only the post-resolution check can catch it.
	_, err = (&NetDialer{}).DialStream(context.Background(), StreamTCP, "localhost", port)
	if closeReasonFor(err) != CloseBlocked {
		t.Fatalf("dial localhost with strict policy: %v", err)
	}
	conn, err := (&NetDialer{AllowLoopback: true}).DialStream(context.Background(), StreamTCP, "localhost", port)
	if err != nil {
		t.Fatalf("dial localhost with loopback allowed: %v", err)
	}
	conn.Close()
}

func TestNetDialerPolicy(t *testing.T) {
	ctx := context.Background()
	if _, err := (&NetDialer{}).DialStream(ctx, StreamUDP, "1.1.1.1", 53); closeReasonFor(err) != CloseBlocked {
		t.Fatalf("UDP with UDP off: %v", err)
	}
	onlyExample := &NetDialer{Allow: func(_ StreamType, host string, port uint16) bool {
		return host == "example.com" && port == 443
	}}
	if _, err := onlyExample.DialStream(ctx, StreamTCP, "example.org", 443); closeReasonFor(err) != CloseBlocked {
		t.Fatalf("host outside allow list: %v", err)
	}
}

func TestCloseReasonFor(t *testing.T) {
	cases := []struct {
		err  error
		want CloseReason
	}{
		{&CloseError{Reason: CloseThrottled}, CloseThrottled},
		{&net.OpError{Op: "dial", Err: ErrBlocked}, CloseBlocked},
		{&net.DNSError{Err: "no such host", IsNotFound: true}, CloseUnreachable},
		{&net.DNSError{Err: "timeout", IsTimeout: true}, CloseTimeout},
		{&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, CloseRefused},
		{context.DeadlineExceeded, CloseTimeout},
		{errors.New("boom"), CloseNetworkError},
	}
	for _, c := range cases {
		if got := closeReasonFor(c.err); got != c.want {
			t.Errorf("closeReasonFor(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

func TestStreamCloseReasonFor(t *testing.T) {
	cases := []struct {
		err  error
		want CloseReason
	}{
		{io.EOF, CloseVoluntary},
		{&net.OpError{Op: "read", Err: syscall.ETIMEDOUT}, CloseTransferTimeout},
		{os.ErrDeadlineExceeded, CloseTransferTimeout},
		{&net.OpError{Op: "read", Err: syscall.ECONNRESET}, CloseNetworkError},
		{errors.New("boom"), CloseNetworkError},
	}
	for _, c := range cases {
		if got := streamCloseReasonFor(c.err); got != c.want {
			t.Errorf("streamCloseReasonFor(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}
