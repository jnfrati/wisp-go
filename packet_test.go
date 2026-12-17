package wisp

import (
	"bytes"
	"errors"
	"testing"
)

func TestPacketRoundTrip(t *testing.T) {
	connect := ConnectPayload{StreamType: StreamTCP, Port: 443, Hostname: "example.com"}
	cases := []Packet{
		ConnectPacket(7, connect),
		DataPacket(7, []byte("hello")),
		DataPacket(7, nil),
		ContinuePacket(0, 128),
		ClosePacket(0xdeadbeef, CloseBlocked),
	}
	for _, want := range cases {
		got, err := ParsePacket(want.Marshal())
		if err != nil {
			t.Fatalf("%v: %v", want.Type, err)
		}
		if got.Type != want.Type || got.StreamID != want.StreamID || !bytes.Equal(got.Payload, want.Payload) {
			t.Fatalf("round trip of %v: got %+v, want %+v", want.Type, got, want)
		}
	}
}

func TestPacketWireFormat(t *testing.T) {
	// CONNECT, stream 1, TCP, port 80 (little-endian), "a".
	got := ConnectPacket(1, ConnectPayload{StreamType: StreamTCP, Port: 80, Hostname: "a"}).Marshal()
	want := []byte{0x01, 0x01, 0x00, 0x00, 0x00, 0x01, 0x50, 0x00, 'a'}
	if !bytes.Equal(got, want) {
		t.Fatalf("CONNECT = % x, want % x", got, want)
	}
	// CONTINUE, stream 0, 128 packets.
	got = ContinuePacket(0, 128).Marshal()
	want = []byte{0x03, 0, 0, 0, 0, 0x80, 0, 0, 0}
	if !bytes.Equal(got, want) {
		t.Fatalf("CONTINUE = % x, want % x", got, want)
	}
}

func TestParseErrors(t *testing.T) {
	if _, err := ParsePacket([]byte{1, 2, 3, 4}); !errors.Is(err, ErrShortPacket) {
		t.Fatalf("short packet: %v", err)
	}
	if _, err := ParseConnect([]byte{1, 2}); !errors.Is(err, ErrShortPayload) {
		t.Fatalf("short CONNECT: %v", err)
	}
	if _, err := ParseConnect([]byte{1, 80, 0, 0xff, 0xfe}); !errors.Is(err, ErrBadHostname) {
		t.Fatalf("bad UTF-8 hostname: %v", err)
	}
	if _, err := ParseContinue([]byte{1, 2, 3}); !errors.Is(err, ErrShortPayload) {
		t.Fatalf("short CONTINUE: %v", err)
	}
	if _, err := ParseClose(nil); !errors.Is(err, ErrShortPayload) {
		t.Fatalf("short CLOSE: %v", err)
	}
}

func TestValidHostname(t *testing.T) {
	for _, host := range []string{"example.com", "example.com.", "a-b_c.d", "127.0.0.1", "::1", "fe80::1%eth0"} {
		if !validHostname(host) {
			t.Errorf("validHostname(%q) = false", host)
		}
	}
	for _, host := range []string{"", ".", "a..b", "a b", "a/b", "exa\x00mple", string(bytes.Repeat([]byte("a"), 64)) + ".com"} {
		if validHostname(host) {
			t.Errorf("validHostname(%q) = true", host)
		}
	}
	if got := normalizeHostname("  [::1] "); got != "::1" {
		t.Errorf("normalizeHostname = %q", got)
	}
}
