package signatures

import (
	"testing"
)

func TestSignatures(t *testing.T) {
	engine := New()

	tests := []struct {
		name      string
		payload   []byte
		wantMatch bool
		wantSig   string
	}{
		{
			name:      "Clean legitimate client handshake",
			payload:   []byte("LOGIN_GAME_CLIENT_V1\n"),
			wantMatch: false,
		},
		{
			name:      "SOCKS4 Proxy detection",
			payload:   []byte{0x04, 0x01, 0x00, 0x50, 0x01, 0x02, 0x03, 0x04, 0x00},
			wantMatch: true,
			wantSig:   "SOCKS4_PROXY",
		},
		{
			name:      "SOCKS5 Proxy detection",
			payload:   []byte{0x05, 0x02, 0x00, 0x02},
			wantMatch: true,
			wantSig:   "SOCKS5_PROXY",
		},
		{
			name:      "HTTP CONNECT Proxy tunnel",
			payload:   []byte("CONNECT 1.2.3.4:443 HTTP/1.1\r\n\r\n"),
			wantMatch: true,
			wantSig:   "HTTP_CONNECT_PROXY",
		},
		{
			name:      "LOIC HTTP Flood",
			payload:   []byte("GET / HTTP/1.0\r\n\r\n"),
			wantMatch: true,
			wantSig:   "LOIC_HTTP_FLOOD",
		},
		{
			name:      "0xFF Protocol Flood",
			payload:   []byte{0xFF, 0xFF, 0xFF, 0xFF, 0x54, 0x53, 0x6F},
			wantMatch: true,
			wantSig:   "PROTOCOL_0xFF_FLOOD",
		},
		{
			name:      "Null Byte Flood",
			payload:   make([]byte, 32),
			wantMatch: true,
			wantSig:   "NULL_BYTE_FLOOD",
		},
		{
			name:      "Uniform Byte Flood",
			payload:   []byte("AAAAAAAAAAAAAAAAAAAA"),
			wantMatch: true,
			wantSig:   "UNIFORM_BYTE_FLOOD",
		},
		{
			name:      "Binary game payload with byte[13]=0x12 must NOT false-positive as SYN-ACK",
			payload:   []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x12, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x20, 0x21},
			wantMatch: false,
		},
		{
			name:      "Binary game payload starting with 0x04/0x05 (non-SOCKS) must NOT false-positive",
			payload:   []byte{0x04, 0x99, 0xAB, 0xCD, 0xEF, 0x11, 0x22, 0x33, 0x44, 0x55},
			wantMatch: false,
		},
		{
			name:      "TLS ClientHello must NOT false-positive",
			payload:   append([]byte{0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00, 0x00, 0x3C, 0x03, 0x03}, bytesOfRange(64)...),
			wantMatch: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := engine.InspectFirstPacket(tt.payload)
			if res.Matched != tt.wantMatch {
				t.Fatalf("expected matched=%v, got %v (sig=%s)", tt.wantMatch, res.Matched, res.Signature)
			}
			if tt.wantMatch && res.Signature != tt.wantSig {
				t.Fatalf("expected signature=%s, got %s", tt.wantSig, res.Signature)
			}
		})
	}
}

func TestUDPSignatures(t *testing.T) {
	engine := New()

	// Memcached UDP amplification
	if res := engine.InspectUDPPayload([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x73}, "UDP"); !res.Matched || res.Signature != "UDP_MEMCACHED_AMP" {
		t.Fatalf("expected UDP_MEMCACHED_AMP, got %+v", res)
	}
	// Undersized QUIC Initial (<1200B RFC 9000 violation)
	if res := engine.InspectUDPPayload(append([]byte{0xC3, 0x00, 0x00, 0x00, 0x01}, make([]byte, 200)...), "UDP-QUIC"); !res.Matched || res.Signature != "UDP_QUIC_INVALID_INITIAL" {
		t.Fatalf("expected UDP_QUIC_INVALID_INITIAL, got %+v", res)
	}
	// Valid padded QUIC Initial (>=1200B)
	validQUIC := append([]byte{0xC3, 0x00, 0x00, 0x00, 0x01}, bytesOfRange(1250)...)
	if res := engine.InspectUDPPayload(validQUIC, "UDP-QUIC"); res.Matched {
		t.Fatalf("expected valid QUIC Initial to pass, got %+v", res)
	}
	// Invalid RakNet ping without offline magic
	if res := engine.InspectUDPPayload([]byte{0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}, "UDP-RAKNET"); !res.Matched || res.Signature != "UDP_RAKNET_INVALID" {
		t.Fatalf("expected UDP_RAKNET_INVALID, got %+v", res)
	}
	// Valid RakNet ping with offline magic
	validRakNet := append([]byte{0x01, 0, 0, 0, 0, 0, 0, 0, 1}, patRakNetMagic...)
	if res := engine.InspectUDPPayload(validRakNet, "UDP-RAKNET"); res.Matched {
		t.Fatalf("expected valid RakNet packet to pass, got %+v", res)
	}
}

func bytesOfRange(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte((i*37 + 13) & 0xFF)
	}
	return out
}

func BenchmarkInspectFirstPacket(b *testing.B) {
	e := New()
	payload := []byte("GET /api/v1/game/status HTTP/1.1\r\nHost: game.vn\r\nUser-Agent: GameClient/4.0\r\n\r\n")
	b.ReportAllocs()
	for b.Loop() {
		_ = e.InspectFirstPacketWithProfile(payload, "GAME-NRO")
	}
}

func TestHTTPRouteDoesNotBanOrdinaryClients(t *testing.T) {
	e := New()
	for name, req := range map[string]string{
		"curl": "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\n\r\n",
		"form": "POST /f HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 10004\r\n\r\na=b",
	} {
		if r := e.InspectFirstPacketWithProfile([]byte(req), "HTTP"); r.Matched {
			t.Errorf("%s flagged as %s on an HTTP route", name, r.Signature)
		}
	}
	if r := e.InspectFirstPacketWithProfile([]byte("GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: MHDDoS\r\n\r\n"), "HTTP"); !r.Matched {
		t.Error("attack tool signature missed on an HTTP route")
	}
}
