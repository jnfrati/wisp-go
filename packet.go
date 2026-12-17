package wisp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"
)

// HeaderSize is the size of the header every Wisp packet starts with: a
// one-byte packet type followed by a little-endian uint32 stream ID.
const HeaderSize = 5

// PacketType identifies the kind of a Wisp packet.
type PacketType uint8

// Packet types defined by Wisp v1.
const (
	PacketConnect  PacketType = 0x01
	PacketData     PacketType = 0x02
	PacketContinue PacketType = 0x03
	PacketClose    PacketType = 0x04
)

func (t PacketType) String() string {
	switch t {
	case PacketConnect:
		return "CONNECT"
	case PacketData:
		return "DATA"
	case PacketContinue:
		return "CONTINUE"
	case PacketClose:
		return "CLOSE"
	}
	return fmt.Sprintf("PacketType(%#02x)", uint8(t))
}

// StreamType selects the socket type of a stream.
type StreamType uint8

// Stream types defined by Wisp v1.
const (
	StreamTCP StreamType = 0x01
	StreamUDP StreamType = 0x02
)

func (t StreamType) String() string {
	switch t {
	case StreamTCP:
		return "tcp"
	case StreamUDP:
		return "udp"
	}
	return fmt.Sprintf("StreamType(%#02x)", uint8(t))
}

// CloseReason is the reason carried by a CLOSE packet.
type CloseReason uint8

// Close reasons defined by Wisp v1.
const (
	// Reasons either side may send.
	CloseUnknown      CloseReason = 0x01
	CloseVoluntary    CloseReason = 0x02
	CloseNetworkError CloseReason = 0x03

	// Reasons only the server sends.
	CloseInvalidInfo     CloseReason = 0x41
	CloseUnreachable     CloseReason = 0x42
	CloseTimeout         CloseReason = 0x43
	CloseRefused         CloseReason = 0x44
	CloseTransferTimeout CloseReason = 0x47
	CloseBlocked         CloseReason = 0x48
	CloseThrottled       CloseReason = 0x49

	// Reasons only the client sends.
	CloseClientError CloseReason = 0x81
)

func (r CloseReason) String() string {
	switch r {
	case CloseUnknown:
		return "unknown"
	case CloseVoluntary:
		return "voluntary"
	case CloseNetworkError:
		return "network error"
	case CloseInvalidInfo:
		return "invalid stream information"
	case CloseUnreachable:
		return "destination unreachable"
	case CloseTimeout:
		return "connection timed out"
	case CloseRefused:
		return "connection refused"
	case CloseTransferTimeout:
		return "transfer timed out"
	case CloseBlocked:
		return "destination blocked"
	case CloseThrottled:
		return "throttled"
	case CloseClientError:
		return "client error"
	}
	return fmt.Sprintf("CloseReason(%#02x)", uint8(r))
}

// CloseError reports that a stream was closed with a reason other than a
// voluntary close. A Dialer may also return it to choose the reason the
// server sends when a stream cannot be opened.
type CloseError struct {
	Reason CloseReason
}

func (e *CloseError) Error() string {
	return "wisp: stream closed: " + e.Reason.String()
}

// Errors returned when a packet or payload cannot be parsed.
var (
	ErrShortPacket  = errors.New("wisp: packet is shorter than the header")
	ErrShortPayload = errors.New("wisp: payload is too short for its packet type")
	ErrBadHostname  = errors.New("wisp: hostname is not valid UTF-8")
)

// Packet is one Wisp packet. Payload aliases the buffer it was parsed from.
type Packet struct {
	Type     PacketType
	StreamID uint32
	Payload  []byte
}

// ParsePacket splits a message into its header and payload. It does not
// validate the payload; use the Parse* function for the packet type.
func ParsePacket(b []byte) (Packet, error) {
	if len(b) < HeaderSize {
		return Packet{}, ErrShortPacket
	}
	return Packet{
		Type:     PacketType(b[0]),
		StreamID: binary.LittleEndian.Uint32(b[1:HeaderSize]),
		Payload:  b[HeaderSize:],
	}, nil
}

// Marshal encodes the packet into a new buffer.
func (p Packet) Marshal() []byte {
	b := make([]byte, HeaderSize+len(p.Payload))
	putHeader(b, p.Type, p.StreamID)
	copy(b[HeaderSize:], p.Payload)
	return b
}

func putHeader(b []byte, t PacketType, streamID uint32) {
	b[0] = byte(t)
	binary.LittleEndian.PutUint32(b[1:HeaderSize], streamID)
}

// ConnectPayload is the payload of a CONNECT packet.
type ConnectPayload struct {
	StreamType StreamType
	Port       uint16
	Hostname   string
}

// Marshal encodes the payload.
func (c ConnectPayload) Marshal() []byte {
	b := make([]byte, 3+len(c.Hostname))
	b[0] = byte(c.StreamType)
	binary.LittleEndian.PutUint16(b[1:3], c.Port)
	copy(b[3:], c.Hostname)
	return b
}

// ParseConnect decodes the payload of a CONNECT packet.
func ParseConnect(payload []byte) (ConnectPayload, error) {
	if len(payload) < 3 {
		return ConnectPayload{}, ErrShortPayload
	}
	host := payload[3:]
	if !utf8.Valid(host) {
		return ConnectPayload{}, ErrBadHostname
	}
	return ConnectPayload{
		StreamType: StreamType(payload[0]),
		Port:       binary.LittleEndian.Uint16(payload[1:3]),
		Hostname:   string(host),
	}, nil
}

// ParseContinue decodes the payload of a CONTINUE packet: the number of
// DATA packets the server can buffer for the stream.
func ParseContinue(payload []byte) (uint32, error) {
	if len(payload) < 4 {
		return 0, ErrShortPayload
	}
	return binary.LittleEndian.Uint32(payload[:4]), nil
}

// ParseClose decodes the payload of a CLOSE packet.
func ParseClose(payload []byte) (CloseReason, error) {
	if len(payload) < 1 {
		return 0, ErrShortPayload
	}
	return CloseReason(payload[0]), nil
}

// ConnectPacket builds a CONNECT packet.
func ConnectPacket(streamID uint32, c ConnectPayload) Packet {
	return Packet{Type: PacketConnect, StreamID: streamID, Payload: c.Marshal()}
}

// DataPacket builds a DATA packet. The payload is not copied.
func DataPacket(streamID uint32, data []byte) Packet {
	return Packet{Type: PacketData, StreamID: streamID, Payload: data}
}

// ContinuePacket builds a CONTINUE packet.
func ContinuePacket(streamID, bufferRemaining uint32) Packet {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, bufferRemaining)
	return Packet{Type: PacketContinue, StreamID: streamID, Payload: b}
}

// ClosePacket builds a CLOSE packet.
func ClosePacket(streamID uint32, reason CloseReason) Packet {
	return Packet{Type: PacketClose, StreamID: streamID, Payload: []byte{byte(reason)}}
}
