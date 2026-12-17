package wisp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"
)

// Dialer opens the destination socket for a stream. The server calls it once
// per CONNECT packet, from the stream's own goroutine. To pick the reason the
// client sees when the stream cannot be opened, return a *CloseError.
type Dialer interface {
	DialStream(ctx context.Context, typ StreamType, host string, port uint16) (net.Conn, error)
}

// ErrBlocked is returned by NetDialer when the policy refuses a destination.
var ErrBlocked error = &CloseError{Reason: CloseBlocked}

// DefaultDialTimeout is the dial timeout NetDialer uses when Timeout is zero.
const DefaultDialTimeout = 10 * time.Second

// NetDialer dials real TCP and UDP sockets with the net package and enforces
// a destination policy. The zero value is the most restrictive policy: TCP
// only, and only to public addresses.
//
// The address check runs on every address the dialer actually connects to,
// after DNS resolution, so a hostname that resolves to a blocked address is
// refused too.
type NetDialer struct {
	// AllowUDP permits UDP streams. The Wisp spec requires servers to support
	// UDP; it is off by default because an open UDP relay is easy to abuse.
	AllowUDP bool

	// AllowLoopback permits loopback and unspecified addresses, such as
	// 127.0.0.1, ::1 and 0.0.0.0.
	AllowLoopback bool

	// AllowPrivate permits private, link-local, shared (CGNAT), multicast and
	// reserved addresses. That includes cloud metadata services such as
	// 169.254.169.254 and private IPv6 networks such as fdaa::/16.
	AllowPrivate bool

	// Allow, if set, must return true for a destination to be dialed. It sees
	// the hostname as the client sent it, before resolution. Use it for an
	// allow list of hosts and ports.
	Allow func(typ StreamType, host string, port uint16) bool

	// Timeout limits how long a dial may take. It does not apply to the
	// connection afterwards: an open stream may stay idle or transfer for as
	// long as the peers like. Zero means DefaultDialTimeout.
	Timeout time.Duration

	// Resolver is used for DNS lookups. Nil means net.DefaultResolver.
	Resolver *net.Resolver
}

// DialStream implements Dialer.
func (d *NetDialer) DialStream(ctx context.Context, typ StreamType, host string, port uint16) (net.Conn, error) {
	var network string
	switch typ {
	case StreamTCP:
		network = "tcp"
	case StreamUDP:
		if !d.AllowUDP {
			return nil, ErrBlocked
		}
		network = "udp"
	default:
		return nil, &CloseError{Reason: CloseInvalidInfo}
	}
	if d.Allow != nil && !d.Allow(typ, host, port) {
		return nil, ErrBlocked
	}

	timeout := d.Timeout
	if timeout <= 0 {
		timeout = DefaultDialTimeout
	}
	dialer := net.Dialer{
		Timeout:  timeout,
		Resolver: d.Resolver,
		// Control runs for each resolved address right before connect, so
		// this is the only place where the final IP can be checked.
		Control: func(_, address string, _ syscall.RawConn) error {
			addrPort, err := netip.ParseAddrPort(address)
			if err != nil || !d.AddrAllowed(addrPort.Addr()) {
				return ErrBlocked
			}
			return nil
		},
	}
	return dialer.DialContext(ctx, network, net.JoinHostPort(host, strconv.Itoa(int(port))))
}

// AddrAllowed reports whether the policy lets the dialer connect to ip.
func (d *NetDialer) AddrAllowed(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}
	for _, prefix := range alwaysBlocked {
		if prefix.Contains(ip) {
			return false
		}
	}
	if isLoopback(ip) {
		return d.AllowLoopback
	}
	if isPrivate(ip) {
		return d.AllowPrivate
	}
	return true
}

// alwaysBlocked holds tunneling prefixes that embed an IPv4 address the
// policy cannot see.
var alwaysBlocked = []netip.Prefix{
	netip.MustParsePrefix("2002::/16"),      // 6to4
	netip.MustParsePrefix("2001::/32"),      // Teredo
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
}

var loopbackPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), // "this network": 0.0.0.0 reaches the local host
}

var privatePrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),   // shared address space (CGNAT)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, including broadcast
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("fec0::/10"),       // deprecated site-local
}

func isLoopback(ip netip.Addr) bool {
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	return containedIn(loopbackPrefixes, ip)
}

func isPrivate(ip netip.Addr) bool {
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return true
	}
	return containedIn(privatePrefixes, ip)
}

func containedIn(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// closeReasonFor maps a dial error to the reason sent to the client.
func closeReasonFor(err error) CloseReason {
	var closeErr *CloseError
	if errors.As(err, &closeErr) {
		return closeErr.Reason
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return CloseTimeout
		}
		return CloseUnreachable
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return CloseRefused
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return CloseUnreachable
	case errors.Is(err, context.DeadlineExceeded):
		return CloseTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return CloseTimeout
	}
	return CloseNetworkError
}

// streamCloseReasonFor maps an error on an established destination socket to
// the reason sent to the client. It differs from closeReasonFor, which
// describes a failed dial: here a timeout means the kernel gave up on a
// connection that had been working (retransmissions or keepalive probes went
// unanswered), which Wisp reports as 0x47 rather than the dial timeout 0x43.
func streamCloseReasonFor(err error) CloseReason {
	var closeErr *CloseError
	switch {
	case errors.Is(err, io.EOF):
		return CloseVoluntary
	case errors.As(err, &closeErr):
		return closeErr.Reason
	case errors.Is(err, syscall.ETIMEDOUT), errors.Is(err, os.ErrDeadlineExceeded):
		return CloseTransferTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return CloseTransferTimeout
	}
	return CloseNetworkError
}
