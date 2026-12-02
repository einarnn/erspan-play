// Package erspan encodes and decodes GRE + Cisco ERSPAN Type II headers.
//
// Wire layout (16 bytes total, follows the outer IP header):
//
//	GRE:    flags/ver (0x1000: S bit) | proto 0x88BE | sequence (32)
//	ERSPAN: Ver(4)=1 VLAN(12) | COS(3) En(2) T(1) SessionID(10) | Reserved(12) Index(20)
package erspan

import (
	"encoding/binary"
	"errors"
)

const (
	GREHeaderLen    = 8  // GRE base header + sequence number
	HeaderLen       = 8  // ERSPAN Type II header
	Overhead        = GREHeaderLen + HeaderLen
	ProtoERSPANII   = 0x88BE
	IPProtoGRE      = 47
	MaxSessionID    = 1023
	MaxIndex        = 1<<20 - 1
	MaxVLAN         = 4095
	versionTypeII   = 1
	greFlagChecksum = 0x8000
	greFlagKey      = 0x2000
	greFlagSeq      = 0x1000
	greVersionMask  = 0x0007
)

// Encap is the ERSPAN "En" field.
type Encap uint8

const (
	EncapUntagged     Encap = 0 // originally without VLAN tag
	EncapISL          Encap = 1
	Encap8021Q        Encap = 2
	EncapTagPreserved Encap = 3 // VLAN tag preserved in the frame
)

var (
	ErrShort       = errors.New("erspan: packet too short")
	ErrNotERSPAN   = errors.New("erspan: GRE payload is not ERSPAN")
	ErrUnsupported = errors.New("erspan: unsupported ERSPAN type/version")
)

// Header is the combined GRE sequence number and ERSPAN Type II header.
type Header struct {
	Seq       uint32
	VLAN      uint16 // 12 bits
	COS       uint8  // 3 bits
	Encap     Encap  // 2 bits
	Truncated bool
	SessionID uint16 // 10 bits
	Index     uint32 // 20 bits
}

// Put writes the 16-byte GRE+ERSPAN header into b, which must be at least
// Overhead bytes long. Out-of-range fields are masked to their bit width.
func (h Header) Put(b []byte) {
	_ = b[Overhead-1]
	binary.BigEndian.PutUint16(b[0:], greFlagSeq)
	binary.BigEndian.PutUint16(b[2:], ProtoERSPANII)
	binary.BigEndian.PutUint32(b[4:], h.Seq)

	binary.BigEndian.PutUint16(b[8:], versionTypeII<<12|h.VLAN&MaxVLAN)
	w := uint16(h.COS&0x7)<<13 | uint16(h.Encap&0x3)<<11 | h.SessionID&MaxSessionID
	if h.Truncated {
		w |= 1 << 10
	}
	binary.BigEndian.PutUint16(b[10:], w)
	binary.BigEndian.PutUint32(b[12:], h.Index&MaxIndex)
}

// Parse decodes a GRE packet (the outer IP payload). It tolerates optional
// GRE checksum and key fields. It returns the header and the inner frame.
func Parse(b []byte) (Header, []byte, error) {
	var h Header
	if len(b) < 4 {
		return h, nil, ErrShort
	}
	flags := binary.BigEndian.Uint16(b[0:])
	if binary.BigEndian.Uint16(b[2:]) != ProtoERSPANII || flags&greVersionMask != 0 {
		return h, nil, ErrNotERSPAN
	}
	off := 4
	if flags&greFlagChecksum != 0 {
		off += 4
	}
	if flags&greFlagKey != 0 {
		off += 4
	}
	if flags&greFlagSeq == 0 {
		// 0x88BE without a sequence number is ERSPAN Type I (no ERSPAN header).
		return h, nil, ErrUnsupported
	}
	if len(b) < off+4+HeaderLen {
		return h, nil, ErrShort
	}
	h.Seq = binary.BigEndian.Uint32(b[off:])
	off += 4

	w0 := binary.BigEndian.Uint16(b[off:])
	if w0>>12 != versionTypeII {
		return h, nil, ErrUnsupported
	}
	h.VLAN = w0 & MaxVLAN
	w1 := binary.BigEndian.Uint16(b[off+2:])
	h.COS = uint8(w1 >> 13)
	h.Encap = Encap(w1 >> 11 & 0x3)
	h.Truncated = w1&(1<<10) != 0
	h.SessionID = w1 & MaxSessionID
	h.Index = binary.BigEndian.Uint32(b[off+4:]) & MaxIndex
	return h, b[off+HeaderLen:], nil
}

// TagInfo inspects the outermost VLAN tag (802.1Q, 802.1ad or legacy 0x9100)
// of an Ethernet frame.
func TagInfo(frame []byte) (vlan uint16, cos uint8, tagged bool) {
	if len(frame) < 16 {
		return 0, 0, false
	}
	switch binary.BigEndian.Uint16(frame[12:]) {
	case 0x8100, 0x88A8, 0x9100:
		tci := binary.BigEndian.Uint16(frame[14:])
		return tci & MaxVLAN, uint8(tci >> 13), true
	}
	return 0, 0, false
}

// HeaderFor builds the ERSPAN header fields derived from the inner frame.
func HeaderFor(frame []byte, seq uint32, session uint16, index uint32, truncated bool) Header {
	h := Header{Seq: seq, SessionID: session, Index: index, Truncated: truncated}
	if vlan, cos, ok := TagInfo(frame); ok {
		h.VLAN, h.COS, h.Encap = vlan, cos, EncapTagPreserved
	}
	return h
}
