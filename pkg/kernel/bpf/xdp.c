/* SPDX-License-Identifier: MIT */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

#define SEC(name) __attribute__((section(name), used))
#define INLINE static __attribute__((always_inline)) inline
#define TYPE(name, value) int (*name)[value]
#define FIELD(name, value) value *name

enum { XDP_DROP = 1, XDP_PASS = 2 };
enum { MAP_HASH = 1, MAP_ARRAY = 2, MAP_PERCPU_ARRAY = 6, MAP_LPM_TRIE = 11 };
enum {
	DROP_BAN,
	DROP_INVALID_UDP,
	DROP_UDP_RATE,
	DROP_INVALID_TCP,
	DROP_TCP_SYNACK,
	DROP_TCP_SYN_RATE,
	DROP_TCP_RST_RATE,
	DROP_REASONS
};

enum {
	TCP_FIN = 0x01,
	TCP_SYN = 0x02,
	TCP_RST = 0x04,
	TCP_PSH = 0x08,
	TCP_ACK = 0x10,
	TCP_URG = 0x20,
};

enum {
	TCP_POLICY_DROP_SYNACK = 1u << 0,
	TCP_POLICY_SYN_LIMIT   = 1u << 1,
};

struct xdp_md {
	u32 data;
	u32 data_end;
};

struct ip_key {
	u32 family;
	u8 address[16];
};

struct prefix_key {
	u32 length;
	struct ip_key ip;
};

struct bpf_spin_lock { u32 val; };

struct udp_limit {
	struct bpf_spin_lock lock;
	u32 window;
	u32 count;
	u32 pps;
};

struct tcp_port_limit {
	struct bpf_spin_lock lock;
	u32 window;
	u32 count;
	u32 syn_pps;
	u32 policy;
};

struct tcp_global_config {
	struct bpf_spin_lock lock;
	u32 drop_invalid_tcp;
	u32 synack_pps;
	u32 syn_pps;
	u32 rst_pps;
	u32 synack_window;
	u32 synack_count;
	u32 syn_window;
	u32 syn_count;
	u32 rst_window;
	u32 rst_count;
};

struct {
	TYPE(type, MAP_HASH);
	TYPE(max_entries, 65536);
	TYPE(map_flags, 1); /* BPF_F_NO_PREALLOC */
	FIELD(key, struct ip_key);
	FIELD(value, u8);
} fw_banned_ips SEC(".maps");

struct {
	TYPE(type, MAP_LPM_TRIE);
	TYPE(max_entries, 16384);
	TYPE(map_flags, 1);
	FIELD(key, struct prefix_key);
	FIELD(value, u8);
} fw_banned_nets SEC(".maps");

/* Management ports (e.g. SSH) that ALWAYS bypass XDP bans/rate limits to prevent VPS lockout. */
struct {
	TYPE(type, MAP_HASH);
	TYPE(max_entries, 64);
	TYPE(map_flags, 1);
	FIELD(key, u16);
	FIELD(value, u8);
} fw_safe_ports SEC(".maps");

struct {
	TYPE(type, MAP_HASH);
	TYPE(max_entries, 65535);
	TYPE(map_flags, 1);
	FIELD(key, u16);
	FIELD(value, struct udp_limit);
} fw_udp_limits SEC(".maps");

struct {
	TYPE(type, MAP_HASH);
	TYPE(max_entries, 65535);
	TYPE(map_flags, 1);
	FIELD(key, u16);
	FIELD(value, struct tcp_port_limit);
} fw_tcp_ports SEC(".maps");

struct {
	TYPE(type, MAP_ARRAY);
	TYPE(max_entries, 1);
	FIELD(key, u32);
	FIELD(value, struct tcp_global_config);
} fw_tcp_global SEC(".maps");

struct {
	TYPE(type, MAP_PERCPU_ARRAY);
	TYPE(max_entries, DROP_REASONS);
	FIELD(key, u32);
	FIELD(value, u64);
} fw_xdp_drops SEC(".maps");

static void *(*const lookup)(const void *, const void *) = (void *)1;
static u64 (*const monotonic_ns)(void) = (void *)5;
static long (*const spin_lock)(struct bpf_spin_lock *) = (void *)93;
static long (*const spin_unlock)(struct bpf_spin_lock *) = (void *)94;

INLINE u16 be16(const u8 *p)
{
	return ((u16)p[0] << 8) | p[1];
}

INLINE int drop(u32 reason)
{
	u64 *count = lookup(&fw_xdp_drops, &reason);
	if (count)
		(*count)++;
	return XDP_DROP;
}

INLINE int banned(struct prefix_key *source)
{
	return lookup(&fw_banned_ips, &source->ip) ||
	       lookup(&fw_banned_nets, source);
}

INLINE int is_safe_tcp_port(u8 *p, const u8 *end, u32 available)
{
	asm volatile("" : "+r"(p));
	if (available < 4 || p + 4 > end)
		return 0;
	u16 dport = be16(p + 2);
	return lookup(&fw_safe_ports, &dport) != 0;
}

INLINE int rate_allow(u32 second, u32 *window, u32 *count, u32 limit)
{
	if ((int)(second - *window) > 0) {
		*window = second;
		*count = 0;
	}
	if (*count < limit) {
		(*count)++;
		return 1;
	}
	return 0;
}

INLINE int udp(u8 *p, const u8 *end, u32 available, int more_fragments)
{
	/* Keep an explicit data_end check for the verifier after variable IP offsets. */
	asm volatile("" : "+r"(p));
	if (available < 4 || p + 4 > end)
		return XDP_PASS;
	u16 port = be16(p + 2);
	struct udp_limit *limit = lookup(&fw_udp_limits, &port);
	if (!limit)
		return XDP_PASS;
	if (available < 8 || p + 8 > end)
		return drop(DROP_INVALID_UDP);
	u16 length = be16(p + 4);
	if (length < 8 || (!more_fragments && length > available))
		return drop(DROP_INVALID_UDP);
	if (!limit->pps)
		return drop(DROP_UDP_RATE);

	u32 second = (u32)(monotonic_ns() / 1000000000ULL);
	spin_lock(&limit->lock);
	int allowed = rate_allow(second, &limit->window, &limit->count, limit->pps);
	spin_unlock(&limit->lock);
	return allowed ? XDP_PASS : drop(DROP_UDP_RATE);
}

INLINE int tcp(u8 *p, const u8 *end, u32 available)
{
	/* Keep an explicit data_end check for the verifier after variable IP offsets. */
	asm volatile("" : "+r"(p));
	u32 zero = 0;
	struct tcp_global_config *g = lookup(&fw_tcp_global, &zero);
	u32 drop_invalid = g ? g->drop_invalid_tcp : 0;

	if (available < 20 || p + 20 > end)
		return drop_invalid ? drop(DROP_INVALID_TCP) : XDP_PASS;

	u32 doff = (u32)(p[12] >> 4) * 4;
	u8 flags = p[13] & 0x3f; /* Mask ECN (ECE/CWR) so RFC 3168 handshakes pass */

	if (drop_invalid) {
		if (doff < 20 || doff > available)
			return drop(DROP_INVALID_TCP);
		/* Drop NULL, SYN+FIN, SYN+RST, FIN+RST, XMAS, FIN/PSH/URG without ACK|RST, SYN+PSH/URG */
		if (flags == 0)
			return drop(DROP_INVALID_TCP);
		if ((flags & (TCP_SYN | TCP_FIN)) == (TCP_SYN | TCP_FIN))
			return drop(DROP_INVALID_TCP);
		if ((flags & (TCP_SYN | TCP_RST)) == (TCP_SYN | TCP_RST))
			return drop(DROP_INVALID_TCP);
		if ((flags & (TCP_FIN | TCP_RST)) == (TCP_FIN | TCP_RST))
			return drop(DROP_INVALID_TCP);
		if ((flags & TCP_SYN) && (flags & (TCP_PSH | TCP_URG)))
			return drop(DROP_INVALID_TCP);
		if ((flags & (TCP_FIN | TCP_PSH | TCP_URG)) && !(flags & (TCP_ACK | TCP_RST)))
			return drop(DROP_INVALID_TCP);
	}

	int is_syn = (flags & TCP_SYN) != 0;
	int is_ack = (flags & TCP_ACK) != 0;
	int is_rst = (flags & TCP_RST) != 0;
	int is_synack = is_syn && is_ack;
	int is_pure_syn = is_syn && !is_ack && !is_rst;

	if (!is_syn && !is_rst)
		return XDP_PASS;

	u16 dport = be16(p + 2);
	struct tcp_port_limit *port = lookup(&fw_tcp_ports, &dport);
	if (port) {
		/* Listening ports never initiate outbound connections:
		 * any inbound SYN+ACK to a protected listening port is reflection/amplification (e.g. tcpamp). */
		if (is_synack && (port->policy & TCP_POLICY_DROP_SYNACK))
			return drop(DROP_TCP_SYNACK);

		if (is_pure_syn && (port->policy & TCP_POLICY_SYN_LIMIT)) {
			if (!port->syn_pps)
				return drop(DROP_TCP_SYN_RATE);
			u32 second = (u32)(monotonic_ns() / 1000000000ULL);
			spin_lock(&port->lock);
			int allowed = rate_allow(second, &port->window, &port->count, port->syn_pps);
			spin_unlock(&port->lock);
			return allowed ? XDP_PASS : drop(DROP_TCP_SYN_RATE);
		}
	}

	if (!g)
		return XDP_PASS;

	/* Global reflection/flood guards for non-protected ports (e.g. tcpamp aimed at random/ephemeral ports). */
	if (is_synack && g->synack_pps) {
		u32 second = (u32)(monotonic_ns() / 1000000000ULL);
		spin_lock(&g->lock);
		int allowed = rate_allow(second, &g->synack_window, &g->synack_count, g->synack_pps);
		spin_unlock(&g->lock);
		if (!allowed)
			return drop(DROP_TCP_SYNACK);
	} else if (is_pure_syn && g->syn_pps) {
		u32 second = (u32)(monotonic_ns() / 1000000000ULL);
		spin_lock(&g->lock);
		int allowed = rate_allow(second, &g->syn_window, &g->syn_count, g->syn_pps);
		spin_unlock(&g->lock);
		if (!allowed)
			return drop(DROP_TCP_SYN_RATE);
	} else if (is_rst && g->rst_pps) {
		u32 second = (u32)(monotonic_ns() / 1000000000ULL);
		spin_lock(&g->lock);
		int allowed = rate_allow(second, &g->rst_window, &g->rst_count, g->rst_pps);
		spin_unlock(&g->lock);
		if (!allowed)
			return drop(DROP_TCP_RST_RATE);
	}

	return XDP_PASS;
}

SEC("xdp")
int firewall_xdp(struct xdp_md *ctx)
{
	u8 *p = (void *)(unsigned long)ctx->data;
	const u8 *end = (void *)(unsigned long)ctx->data_end;
	if (p + 14 > end)
		return XDP_PASS;
	u16 type = be16(p + 12);
	p += 14;
	#pragma clang loop unroll(full)
	for (int tag = 0; tag < 2; tag++) {
		if (type != 0x8100 && type != 0x88a8)
			break;
		if (p + 4 > end)
			return XDP_PASS;
		type = be16(p + 2);
		p += 4;
	}

	struct prefix_key source = {};
	if (type == 0x0800) {
		if (p + 20 > end || p[0] >> 4 != 4)
			return XDP_PASS;
		source.length = 64;
		source.ip.family = 4;
		__builtin_memcpy(source.ip.address, p + 12, 4);
		u32 header = (p[0] & 15) * 4;
		u32 total = be16(p + 2);
		u16 fragment = be16(p + 6);
		if (!(fragment & 0x1fff) && header >= 20 && total >= header && p + total <= end &&
		    p[9] == 6 && is_safe_tcp_port(p + header, end, total - header))
			return XDP_PASS;
		if (banned(&source))
			return drop(DROP_BAN);
		if ((fragment & 0x1fff) || header < 20 ||
		    total < header || p + total > end)
			return XDP_PASS;
		if (p[9] == 17)
			return udp(p + header, end, total - header, fragment & 0x2000);
		if (p[9] == 6)
			return tcp(p + header, end, total - header);
		return XDP_PASS;
	}
	if (type != 0x86dd || p + 40 > end || p[0] >> 4 != 6)
		return XDP_PASS;
	source.length = 160;
	source.ip.family = 6;
	__builtin_memcpy(source.ip.address, p + 8, 16);
	u32 remaining = be16(p + 4);
	u8 next = p[6];
	p += 40;
	if (p + remaining > end) {
		if (banned(&source))
			return drop(DROP_BAN);
		return XDP_PASS;
	}

	int more_fragments = 0;
	#pragma clang loop unroll(full)
	for (int i = 0; i < 6; i++) {
		if (next == 17 || next == 6)
			break;
		if (remaining < 8 || p + 8 > end)
			break;
		u32 length;
		switch (next) {
		case 0: /* Hop-by-hop options */
		case 43: /* Routing */
		case 60: /* Destination options */
			length = ((u32)p[1] + 1) * 8;
			break;
		case 44: {
			u16 fragment = be16(p + 2);
			if (fragment & 0xfff8) {
				next = 255;
				goto check_ban_v6;
			}
			more_fragments = fragment & 1;
			length = 8;
			break;
		}
		case 51: /* Authentication header */
			length = ((u32)p[1] + 2) * 4;
			break;
		default:
			next = 255;
			goto check_ban_v6;
		}
		if (length > remaining || p + length > end) {
			next = 255;
			goto check_ban_v6;
		}
		next = p[0];
		p += length;
		remaining -= length;
	}
check_ban_v6:
	if (next == 6 && is_safe_tcp_port(p, end, remaining))
		return XDP_PASS;
	if (banned(&source))
		return drop(DROP_BAN);
	if (next == 17)
		return udp(p, end, remaining, more_fragments);
	if (next == 6)
		return tcp(p, end, remaining);
	return XDP_PASS;
}

char _license[] SEC("license") = "MIT";
