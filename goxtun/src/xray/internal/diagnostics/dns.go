package diagnostics

import (
	"encoding/binary"

	"golang.org/x/net/dns/dnsmessage"
)

type dnsPacketInfo struct {
	ID        uint16
	Response  bool
	RCode     uint16
	Truncated bool
	Name      dnsmessage.Name
	Type      uint16
	Class     uint16
}

// parseDNSPacket extracts standard DNS messages with exactly one question.
// It validates names and section boundaries, but does not interpret resource
// bodies. RCode is the header's four-bit code, without an EDNS extension.
// The returned name owns its bytes; neither the packet nor a parser is retained.
func parseDNSPacket(packet []byte) (dnsPacketInfo, bool) {
	// A root question occupies five bytes after the twelve-byte header.
	if len(packet) < 17 || len(packet) > 65535 ||
		binary.BigEndian.Uint16(packet[4:6]) != 1 || packet[3]&0x40 != 0 {
		return dnsPacketInfo{}, false
	}

	var parser dnsmessage.Parser
	header, err := parser.Start(packet)
	if err != nil || header.OpCode != 0 {
		return dnsPacketInfo{}, false
	}
	question, err := parser.Question()
	if err != nil || question.Type == 0 || question.Class == 0 {
		return dnsPacketInfo{}, false
	}
	if err := parser.SkipAllQuestions(); err != nil {
		return dnsPacketInfo{}, false
	}

	// Keep a wire offset as well: Parser does not expose its final offset, so
	// successful section parsing alone would silently accept trailing garbage.
	offset, ok := dnsNameEnd(packet, 12)
	if !ok || len(packet)-offset < 4 {
		return dnsPacketInfo{}, false
	}
	offset += 4
	sections := [...]struct {
		header func() (dnsmessage.ResourceHeader, error)
		skip   func() error
	}{
		{parser.AnswerHeader, parser.SkipAnswer},
		{parser.AuthorityHeader, parser.SkipAuthority},
		{parser.AdditionalHeader, parser.SkipAdditional},
	}
	for _, section := range sections {
		for {
			resource, err := section.header()
			if err == dnsmessage.ErrSectionDone {
				break
			}
			if err != nil {
				return dnsPacketInfo{}, false
			}
			offset, ok = dnsNameEnd(packet, offset)
			if !ok || len(packet)-offset < 10+int(resource.Length) {
				return dnsPacketInfo{}, false
			}
			offset += 10 + int(resource.Length)
			if err := section.skip(); err != nil {
				return dnsPacketInfo{}, false
			}
		}
	}
	if offset != len(packet) {
		return dnsPacketInfo{}, false
	}

	return dnsPacketInfo{
		ID:        header.ID,
		Response:  header.Response,
		RCode:     uint16(header.RCode),
		Truncated: header.Truncated,
		Name:      question.Name,
		Type:      uint16(question.Type),
		Class:     uint16(question.Class),
	}, true
}

// dnsNameEnd finds the end of an encoded name already validated by Parser.
// Compression pointers consume two wire bytes; their targets are not repeated.
func dnsNameEnd(packet []byte, offset int) (int, bool) {
	for offset < len(packet) {
		label := packet[offset]
		offset++
		switch label & 0xc0 {
		case 0:
			if label == 0 {
				return offset, true
			}
			offset += int(label)
		case 0xc0:
			return offset + 1, offset < len(packet)
		default:
			return 0, false
		}
	}
	return 0, false
}
