package signatures

import (
	"bytes"
	"fmt"
	"math"
	"strings"
)

// ThreatLevel categorizes severity of signature match.
type ThreatLevel string

const (
	ThreatLow      ThreatLevel = "LOW"
	ThreatMedium   ThreatLevel = "MEDIUM"
	ThreatHigh     ThreatLevel = "HIGH"
	ThreatCritical ThreatLevel = "CRITICAL"
)

// MatchResult contains the detection result.
type MatchResult struct {
	Matched     bool
	Signature   string
	Description string
	Threat      ThreatLevel
	Penalty     int
}

// SignatureEngine analyzes initial TCP/UDP packet payloads for known attacks and proxy tunneling.
// All hot-path checks are allocation-free.
type SignatureEngine struct{}

// New creates a new SignatureEngine.
func New() *SignatureEngine {
	return &SignatureEngine{}
}

var (
	patConnect       = []byte("CONNECT ")
	patGET           = []byte("GET ")
	patPOST          = []byte("POST ")
	patCRLF2         = []byte("\r\n\r\n")
	patHTTP11        = []byte("HTTP/1.1")
	patLOIC1         = []byte("GET / HTTP/1.0\r\n\r\n")
	patLOIC2         = []byte("Accept: */*\r\n\r\n")
	patHOIC1         = []byte("User-Agent: HOIC")
	patHOIC2         = []byte("X-Forwarded-For: 127.0.0.1\r\nHost: ")
	patRUDY1         = []byte("Content-Type: application/x-www-form-urlencoded")
	patRUDY2         = []byte("Content-Length: 1000")
	patMHDDoS1       = []byte("MHDDoS")
	patMHDDoS2       = []byte("mhk-ddos")
	patGoldenEye1    = []byte("Keep-Alive: 115")
	patGoldenEye2    = []byte("Cache-Control: no-cache\r\nKeep-Alive: 300")
	patTorsHammer    = []byte(".0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)")
	patXerxes        = []byte("\x00\x01\x02\x03\x04\x05\x06\x07")
	patHammerHead    = []byte("HAMMER_HEAD")
	patT50           = []byte("T50-DDOS")
	patDeadBeef      = []byte{0xDE, 0xAD, 0xBE, 0xEF}
	patMemcachedText = []byte("stats\r\n")
	patMemcachedBin  = []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00}
	patDNSAny        = []byte{0x00, 0x00, 0xff, 0x00, 0x01}
	patSSDP1         = []byte("M-SEARCH * HTTP/1.1")
	patSSDP2         = []byte("ssdp:discover")
	patRakNetMagic   = []byte{
		0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe,
		0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78,
	}
)

// InspectFirstPacket inspects the initial payload of a TCP connection using the default profile.
// Whitelisted connections should skip this inspection.
func (e *SignatureEngine) InspectFirstPacket(payload []byte) MatchResult {
	return e.InspectFirstPacketWithProfile(payload, "")
}

// InspectFirstPacketWithProfile performs protocol-aware, zero-allocation L7 inspection.
// Protocol examples: "TCP", "TCP+SYN", "GAME-NRO", "RAW-TCP", "HTTP", "TLS".
func (e *SignatureEngine) InspectFirstPacketWithProfile(payload []byte, protocol string) MatchResult {
	n := len(payload)
	if n == 0 {
		return MatchResult{}
	}

	protoUpper := strings.ToUpper(strings.TrimSpace(protocol))
	// On HTTP routes these two patterns also match ordinary traffic (curl's header order, a form of ~1000 bytes)
	// and would ban real visitors; the request limiter and slow-body guard cover those attacks there.
	isHTTPRoute := protoUpper == "HTTP" || protoUpper == "HTTPS"
	isTLSClientHello := n >= 6 && payload[0] == 0x16 && payload[1] == 0x03 && payload[2] <= 0x04 && payload[5] == 0x01

	// 1. Strict RFC SOCKS4 / SOCKS4a Proxy Detection (avoids binary game false positives)
	if payload[0] == 0x04 && n >= 9 && (payload[1] == 0x01 || payload[1] == 0x02) && (payload[2]|payload[3]) != 0 {
		if bytes.IndexByte(payload[8:], 0x00) != -1 {
			if payload[4] == 0 && payload[5] == 0 && payload[6] == 0 && payload[7] != 0 {
				return MatchResult{
					Matched:     true,
					Signature:   "SOCKS4A_PROXY",
					Description: "SOCKS4a proxy detected (socket ngoai)",
					Threat:      ThreatCritical,
					Penalty:     150,
				}
			}
			return MatchResult{
				Matched:     true,
				Signature:   "SOCKS4_PROXY",
				Description: "SOCKS4 proxy detected (socket ngoai)",
				Threat:      ThreatCritical,
				Penalty:     150,
			}
		}
	}

	// 2. Strict RFC 1928 SOCKS5 Proxy Detection (exact method-list frame check)
	if payload[0] == 0x05 && n >= 3 {
		numMethods := int(payload[1])
		if numMethods >= 1 && numMethods <= 10 && n == 2+numMethods && validSocks5Methods(payload[2:2+numMethods]) {
			return MatchResult{
				Matched:     true,
				Signature:   "SOCKS5_PROXY",
				Description: "SOCKS5 proxy handshake detected (socket ngoai)",
				Threat:      ThreatCritical,
				Penalty:     150,
			}
		}
	}

	// 3. HTTP CONNECT Proxy Tunneling
	if bytes.HasPrefix(payload, patConnect) {
		return MatchResult{
			Matched:     true,
			Signature:   "HTTP_CONNECT_PROXY",
			Description: "HTTP CONNECT proxy detected (socket ngoai)",
			Threat:      ThreatCritical,
			Penalty:     150,
		}
	}

	// 4. 0xFF Out-of-band Protocol Flood (Game server query spoof / Source engine flood over TCP)
	if n >= 4 && payload[0] == 0xFF && payload[1] == 0xFF && payload[2] == 0xFF && payload[3] == 0xFF {
		return MatchResult{
			Matched:     true,
			Signature:   "PROTOCOL_0xFF_FLOOD",
			Description: "0xFF Out-of-band protocol flood",
			Threat:      ThreatHigh,
			Penalty:     100,
		}
	}

	// 5. Null Byte Flood (all 0x00)
	if n >= 8 && isAllByte(payload, 0x00) {
		return MatchResult{
			Matched:     true,
			Signature:   "NULL_BYTE_FLOOD",
			Description: "Payload contains exclusively null bytes",
			Threat:      ThreatHigh,
			Penalty:     100,
		}
	}

	// 6. Uniform Byte Flood (all bytes identical)
	if n >= 16 && isUniformBytes(payload) {
		return MatchResult{
			Matched:     true,
			Signature:   "UNIFORM_BYTE_FLOOD",
			Description: fmt.Sprintf("Uniform byte flood (byte=0x%02X)", payload[0]),
			Threat:      ThreatHigh,
			Penalty:     100,
		}
	}

	// 7. Single Byte Flood (skip for GAME-NRO / RAW-TCP protocols that may send 1-byte opcodes/pings)
	if n == 1 && protoUpper != "GAME-NRO" && protoUpper != "RAW-TCP" {
		return MatchResult{
			Matched:     true,
			Signature:   "SINGLE_BYTE_FLOOD",
			Description: "Single-byte fragment flood",
			Threat:      ThreatMedium,
			Penalty:     40,
		}
	}

	// 8. Character Repeat Flood (e.g. "XXXXXXXX" or "AAAAAAAA")
	if n >= 32 && isRepeatedChar(payload) {
		return MatchResult{
			Matched:     true,
			Signature:   "CHAR_REPEAT_FLOOD_X",
			Description: "Repeated character pattern flood",
			Threat:      ThreatHigh,
			Penalty:     80,
		}
	}

	// 9. HTTP-specific Flood Signatures (only evaluate when payload looks like ASCII/HTTP or not TLS)
	if !isTLSClientHello {
		// LOIC HTTP Flood
		if bytes.Contains(payload, patLOIC1) || (!isHTTPRoute && bytes.Contains(payload, patLOIC2)) {
			return MatchResult{
				Matched:     true,
				Signature:   "LOIC_HTTP_FLOOD",
				Description: "LOIC HTTP flood signature",
				Threat:      ThreatCritical,
				Penalty:     150,
			}
		}

		// HOIC Post Flood
		if bytes.Contains(payload, patHOIC1) || bytes.Contains(payload, patHOIC2) {
			return MatchResult{
				Matched:     true,
				Signature:   "HOIC_POST_FLOOD",
				Description: "HOIC HTTP flood signature",
				Threat:      ThreatCritical,
				Penalty:     150,
			}
		}

		isHTTPStart := bytes.HasPrefix(payload, patGET) || bytes.HasPrefix(payload, patPOST)

		// Slowloris Header Fragment
		if isHTTPStart && !bytes.Contains(payload, patCRLF2) && n < 64 {
			return MatchResult{
				Matched:     true,
				Signature:   "SLOWLORIS_FRAGMENT",
				Description: "Slowloris incomplete header fragment",
				Threat:      ThreatMedium,
				Penalty:     50,
			}
		}

		// R-U-Dead-Yet (RUDY) Slow POST
		if !isHTTPRoute && bytes.Contains(payload, patRUDY1) && bytes.Contains(payload, patRUDY2) {
			return MatchResult{
				Matched:     true,
				Signature:   "RUDY_SLOW_POST",
				Description: "RUDY slow POST attack detected",
				Threat:      ThreatHigh,
				Penalty:     100,
			}
		}

		// MHDDoS Attack Payload
		if bytes.Contains(payload, patMHDDoS1) || bytes.Contains(payload, patMHDDoS2) {
			return MatchResult{
				Matched:     true,
				Signature:   "MHDDOS_PAYLOAD",
				Description: "MHDDoS botnet toolkit payload",
				Threat:      ThreatCritical,
				Penalty:     150,
			}
		}

		// GoldenEye Keep-Alive Abuse
		if bytes.Contains(payload, patGoldenEye1) || bytes.Contains(payload, patGoldenEye2) {
			return MatchResult{
				Matched:     true,
				Signature:   "GOLDENEYE_KEEPALIVE",
				Description: "GoldenEye keep-alive exhaustion",
				Threat:      ThreatHigh,
				Penalty:     100,
			}
		}

		// Tor's Hammer
		if bytes.Contains(payload, patTorsHammer) && bytes.Contains(payload, patPOST) {
			return MatchResult{
				Matched:     true,
				Signature:   "TORSHAMMER_SLOW",
				Description: "Tor's Hammer DoS signature",
				Threat:      ThreatHigh,
				Penalty:     100,
			}
		}

		// HTTP Pipeline Abuse (zero-allocation bytes.Count)
		if bytes.Count(payload, patGET) > 4 || bytes.Count(payload, patPOST) > 4 {
			return MatchResult{
				Matched:     true,
				Signature:   "HTTP_PIPELINE_ABUSE",
				Description: "Excessive pipelined HTTP requests",
				Threat:      ThreatHigh,
				Penalty:     80,
			}
		}

		// Malformed HTTP/1.1 without Host header (zero-allocation case-insensitive scan)
		if isHTTPStart && bytes.Contains(payload, patHTTP11) && !hasHostHeader(payload) {
			return MatchResult{
				Matched:     true,
				Signature:   "MALFORMED_HTTP_NO_HOST",
				Description: "HTTP/1.1 request missing Host header",
				Threat:      ThreatMedium,
				Penalty:     50,
			}
		}

		// SSDP Reflection over HTTP/TCP
		if bytes.Contains(payload, patSSDP1) && bytes.Contains(payload, patSSDP2) {
			return MatchResult{
				Matched:     true,
				Signature:   "SSDP_REFLECTION",
				Description: "SSDP amplification reflection flood",
				Threat:      ThreatCritical,
				Penalty:     150,
			}
		}

		// Memcached text stats reflection
		if bytes.HasPrefix(payload, patMemcachedText) {
			return MatchResult{
				Matched:     true,
				Signature:   "MEMCACHED_REFLECTION",
				Description: "Memcached amplification / reflection attempt",
				Threat:      ThreatCritical,
				Penalty:     150,
			}
		}
	}

	// 10. Xerxes DoS
	if n >= 16 && bytes.HasPrefix(payload, patXerxes) {
		return MatchResult{
			Matched:     true,
			Signature:   "XERXES_DOS",
			Description: "Xerxes incremental byte flood",
			Threat:      ThreatHigh,
			Penalty:     100,
		}
	}

	// 11. Hammer Head / T50 Flood
	if bytes.Contains(payload, patHammerHead) || bytes.Contains(payload, patT50) {
		return MatchResult{
			Matched:     true,
			Signature:   "HAMMER_HEAD_FLOOD",
			Description: "Hammer Head flood tool signature",
			Threat:      ThreatHigh,
			Penalty:     100,
		}
	}

	// 12. Custom Tool DeadBeef Signature
	if bytes.Contains(payload, patDeadBeef) {
		return MatchResult{
			Matched:     true,
			Signature:   "CUSTOM_TOOL_DEAD",
			Description: "DeadBeef signature tool detected",
			Threat:      ThreatHigh,
			Penalty:     80,
		}
	}

	// 13. Entropy Analysis (stack-allocated [256]uint32, skip valid TLS handshakes)
	if n >= 64 && !isTLSClientHello {
		entropy := calculateShannonEntropy(payload)
		if entropy < 0.3 {
			return MatchResult{
				Matched:     true,
				Signature:   "LOW_ENTROPY_FLOOD",
				Description: fmt.Sprintf("Low entropy flood (entropy=%.2f)", entropy),
				Threat:      ThreatHigh,
				Penalty:     90,
			}
		}
		if entropy > 7.98 && n > 1024 && protoUpper != "TLS" && protoUpper != "GAME-NRO" {
			return MatchResult{
				Matched:     true,
				Signature:   "HIGH_ENTROPY_RANDOM",
				Description: fmt.Sprintf("Synthetic high entropy random flood (entropy=%.2f)", entropy),
				Threat:      ThreatMedium,
				Penalty:     60,
			}
		}
	}

	return MatchResult{}
}

// InspectUDPPayload inspects an incoming UDP datagram for reflection/amplification,
// malformed framing, and protocol-specific anomalies (UDP, UDP-GAME, UDP-A2S, UDP-RAKNET, UDP-QUIC).
func (e *SignatureEngine) InspectUDPPayload(payload []byte, profile string) MatchResult {
	n := len(payload)
	if n == 0 {
		return MatchResult{
			Matched:     true,
			Signature:   "UDP_ZERO_BYTE_FLOOD",
			Description: "Empty 0-byte UDP flood datagram",
			Threat:      ThreatHigh,
			Penalty:     80,
		}
	}

	// 1. Memcached UDP Amplification
	if (n >= 8 && bytes.HasPrefix(payload, patMemcachedBin)) || bytes.HasPrefix(payload, patMemcachedText) {
		return MatchResult{
			Matched:     true,
			Signature:   "UDP_MEMCACHED_AMP",
			Description: "Memcached UDP amplification payload",
			Threat:      ThreatCritical,
			Penalty:     150,
		}
	}

	// 2. DNS ANY Query Amplification
	if n >= 12 && payload[2]&0x80 == 0 && bytes.Contains(payload, patDNSAny) {
		return MatchResult{
			Matched:     true,
			Signature:   "UDP_DNS_AMP",
			Description: "DNS ANY query amplification payload",
			Threat:      ThreatCritical,
			Penalty:     150,
		}
	}

	// 3. NTP Mode 7 Monlist Amplification
	if n >= 8 && (payload[0] == 0x17 || payload[0] == 0x27) && payload[1] == 0x00 && (payload[3] == 0x2a || payload[3] == 0x00) {
		return MatchResult{
			Matched:     true,
			Signature:   "UDP_NTP_AMP",
			Description: "NTP Monlist amplification payload",
			Threat:      ThreatCritical,
			Penalty:     150,
		}
	}

	// 4. SSDP Reflection
	if bytes.Contains(payload, patSSDP1) && bytes.Contains(payload, patSSDP2) {
		return MatchResult{
			Matched:     true,
			Signature:   "UDP_SSDP_AMP",
			Description: "SSDP UDP reflection payload",
			Threat:      ThreatCritical,
			Penalty:     150,
		}
	}

	// 5. Uniform / Null Byte UDP Flood
	if n >= 16 && isAllByte(payload, 0x00) {
		return MatchResult{
			Matched:     true,
			Signature:   "UDP_NULL_FLOOD",
			Description: "UDP null-byte junk flood",
			Threat:      ThreatHigh,
			Penalty:     100,
		}
	}
	if n >= 32 && isUniformBytes(payload) {
		return MatchResult{
			Matched:     true,
			Signature:   "UDP_UNIFORM_FLOOD",
			Description: fmt.Sprintf("UDP uniform junk flood (byte=0x%02X)", payload[0]),
			Threat:      ThreatHigh,
			Penalty:     90,
		}
	}

	// 6. Protocol-specific UDP Validation
	switch strings.ToUpper(strings.TrimSpace(profile)) {
	case "UDP-RAKNET":
		// Unconnected Ping (0x01/0x02) & Open Connection Request 1 (0x05) MUST carry RakNet offline magic
		if payload[0] == 0x01 || payload[0] == 0x02 || payload[0] == 0x05 {
			if !bytes.Contains(payload, patRakNetMagic) {
				return MatchResult{
					Matched:     true,
					Signature:   "UDP_RAKNET_INVALID",
					Description: "Malformed RakNet handshake missing offline magic",
					Threat:      ThreatHigh,
					Penalty:     80,
				}
			}
		}
	case "UDP-QUIC":
		// RFC 9000: Long Header Initial packets (bits 1100xxxx) MUST be padded to at least 1200 bytes
		if (payload[0]&0xF0) == 0xC0 && n < 1200 {
			return MatchResult{
				Matched:     true,
				Signature:   "UDP_QUIC_INVALID_INITIAL",
				Description: "Undersized QUIC Initial packet (< 1200 bytes RFC 9000 violation)",
				Threat:      ThreatHigh,
				Penalty:     90,
			}
		}
	case "UDP-A2S":
		// Source Engine out-of-band packets start with 0xFFFFFFFF; reject malformed tiny fragments
		if n >= 4 && payload[0] == 0xFF && payload[1] == 0xFF && payload[2] == 0xFF && payload[3] == 0xFF && n < 5 {
			return MatchResult{
				Matched:     true,
				Signature:   "UDP_A2S_MALFORMED",
				Description: "Truncated A2S out-of-band query",
				Threat:      ThreatMedium,
				Penalty:     50,
			}
		}
	}

	return MatchResult{}
}

func validSocks5Methods(methods []byte) bool {
	for _, m := range methods {
		if m > 0x09 && m < 0x80 {
			return false
		}
		if m == 0xFF {
			return false
		}
	}
	return true
}

func hasHostHeader(payload []byte) bool {
	// Zero-allocation scan for "\nhost:" or "\rhost:" (case-insensitive)
	n := len(payload)
	for i := 0; i+6 <= n; i++ {
		if payload[i] == '\n' || i == 0 {
			pos := i
			if payload[i] == '\n' {
				pos++
			}
			if pos+5 <= n &&
				(payload[pos] == 'H' || payload[pos] == 'h') &&
				(payload[pos+1] == 'O' || payload[pos+1] == 'o') &&
				(payload[pos+2] == 'S' || payload[pos+2] == 's') &&
				(payload[pos+3] == 'T' || payload[pos+3] == 't') &&
				payload[pos+4] == ':' {
				return true
			}
		}
	}
	return false
}

// calculateShannonEntropy computes byte entropy using a stack-allocated [256]uint32 histogram (0 heap allocs).
func calculateShannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0.0
	}
	var freq [256]uint32
	for _, b := range data {
		freq[b]++
	}
	entropy := 0.0
	invTotal := 1.0 / float64(len(data))
	for _, count := range freq {
		if count == 0 {
			continue
		}
		p := float64(count) * invTotal
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func isAllByte(data []byte, target byte) bool {
	for _, b := range data {
		if b != target {
			return false
		}
	}
	return true
}

func isUniformBytes(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	first := data[0]
	for _, b := range data[1:] {
		if b != first {
			return false
		}
	}
	return true
}

func isRepeatedChar(data []byte) bool {
	first := data[0]
	same := 0
	for _, b := range data {
		if b == first {
			same++
		}
	}
	return same*10 > len(data)*9
}
