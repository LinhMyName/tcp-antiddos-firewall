package proxy

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

type mockConn struct {
	net.Conn
	remote net.Addr
	local  net.Addr
}

func (m *mockConn) RemoteAddr() net.Addr { return m.remote }
func (m *mockConn) LocalAddr() net.Addr  { return m.local }
func (m *mockConn) Close() error         { return nil }

func TestBuildProxyHeader_Off(t *testing.T) {
	header := BuildProxyHeader("off", nil, nil)
	if header != nil {
		t.Fatalf("expected nil for off, got %v", header)
	}
	header = BuildProxyHeader("", nil, nil)
	if header != nil {
		t.Fatalf("expected nil for empty, got %v", header)
	}
}

func TestBuildProxyHeader_V1(t *testing.T) {
	client := &mockConn{
		remote: &net.TCPAddr{IP: net.ParseIP("203.0.113.195"), Port: 54321},
		local:  &net.TCPAddr{IP: net.ParseIP("198.51.100.1"), Port: 9999},
	}
	backend := &mockConn{
		local: &net.TCPAddr{IP: net.ParseIP("192.168.1.10"), Port: 40000},
	}

	header := BuildProxyHeader("v1", client, backend)
	expected := "PROXY TCP4 203.0.113.195 198.51.100.1 54321 9999\r\n"
	if string(header) != expected {
		t.Fatalf("expected %q, got %q", expected, string(header))
	}
}

func TestBuildProxyHeader_V2(t *testing.T) {
	client := &mockConn{
		remote: &net.TCPAddr{IP: net.ParseIP("203.0.113.195"), Port: 54321},
		local:  &net.TCPAddr{IP: net.ParseIP("198.51.100.1"), Port: 9999},
	}
	backend := &mockConn{
		local: &net.TCPAddr{IP: net.ParseIP("192.168.1.10"), Port: 40000},
	}

	header := BuildProxyHeader("v2", client, backend)
	if len(header) != 28 {
		t.Fatalf("expected 28 bytes for IPv4 v2 header, got %d", len(header))
	}

	if !bytes.Equal(header[0:12], v2Signature) {
		t.Fatalf("signature mismatch")
	}

	if header[12] != 0x21 { // version 2, PROXY
		t.Fatalf("byte 12 expected 0x21, got 0x%02x", header[12])
	}
	if header[13] != 0x11 { // AF_INET, STREAM
		t.Fatalf("byte 13 expected 0x11, got 0x%02x", header[13])
	}

	addrLen := binary.BigEndian.Uint16(header[14:16])
	if addrLen != 12 {
		t.Fatalf("addrLen expected 12, got %d", addrLen)
	}

	srcIP := net.IP(header[16:20]).String()
	dstIP := net.IP(header[20:24]).String()
	srcPort := binary.BigEndian.Uint16(header[24:26])
	dstPort := binary.BigEndian.Uint16(header[26:28])

	if srcIP != "203.0.113.195" || dstIP != "198.51.100.1" || srcPort != 54321 || dstPort != 9999 {
		t.Fatalf("unmatched address fields: src=%s:%d, dst=%s:%d", srcIP, srcPort, dstIP, dstPort)
	}
}

func TestBuildProxyHeader_V1_IPv6(t *testing.T) {
	client := &mockConn{
		remote: &net.TCPAddr{IP: net.ParseIP("2001:db8::10"), Port: 54321},
		local:  &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 9999},
	}
	header := BuildProxyHeader("v1", client, nil)
	expected := "PROXY TCP6 2001:db8::10 2001:db8::1 54321 9999\r\n"
	if string(header) != expected {
		t.Fatalf("expected %q, got %q", expected, string(header))
	}
}

func TestBuildProxyHeader_V2_IPv6(t *testing.T) {
	client := &mockConn{
		remote: &net.TCPAddr{IP: net.ParseIP("2001:db8::10"), Port: 54321},
		local:  &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 9999},
	}
	header := BuildProxyHeader("v2", client, nil)
	if len(header) != 52 {
		t.Fatalf("expected 52 bytes for IPv6 v2 header, got %d", len(header))
	}
	if !bytes.Equal(header[0:12], v2Signature) || header[12] != 0x21 || header[13] != 0x21 {
		t.Fatalf("unexpected v2 IPv6 header prefix: %x", header[:16])
	}
	if addrLen := binary.BigEndian.Uint16(header[14:16]); addrLen != 36 {
		t.Fatalf("addrLen expected 36, got %d", addrLen)
	}
	srcIP := net.IP(header[16:32]).String()
	dstIP := net.IP(header[32:48]).String()
	srcPort := binary.BigEndian.Uint16(header[48:50])
	dstPort := binary.BigEndian.Uint16(header[50:52])
	if srcIP != "2001:db8::10" || dstIP != "2001:db8::1" || srcPort != 54321 || dstPort != 9999 {
		t.Fatalf("unmatched IPv6 address fields: src=%s:%d, dst=%s:%d", srcIP, srcPort, dstIP, dstPort)
	}
}

func TestBuildProxyHeader_IPv4ClientOnIPv6Listener(t *testing.T) {
	client := &mockConn{
		remote: &net.TCPAddr{IP: net.ParseIP("::ffff:203.0.113.195"), Port: 54321},
		local:  &net.TCPAddr{IP: net.ParseIP("::1"), Port: 9999},
	}
	v1 := string(BuildProxyHeader("v1", client, nil))
	if v1 != "PROXY TCP4 203.0.113.195 127.0.0.1 54321 9999\r\n" {
		t.Fatalf("unexpected v1 for IPv4-mapped client: %q", v1)
	}
	v2 := BuildProxyHeader("v2", client, nil)
	if len(v2) != 28 || v2[13] != 0x11 || net.IP(v2[16:20]).String() != "203.0.113.195" {
		t.Fatalf("unexpected v2 for IPv4-mapped client: len=%d fam=0x%02x ip=%s", len(v2), v2[13], net.IP(v2[16:20]))
	}
}
