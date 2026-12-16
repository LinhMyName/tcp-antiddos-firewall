/* SPDX-License-Identifier: MIT */
/* Lock-Free Per-CPU XDP Anti-DDoS Engine v4.0 (TCP + UDP Multi-Layer + GeoIP LPM + Fragment/Amp Shield) */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

#define SEC(name) __attribute__((section(name), used))
#define INLINE static __attribute__((always_inline)) inline
#define TYPE(name, value) int (*name)[value]
#define FIELD(name, value) value *name

#define NS_PER_SEC 1000000000ULL
#define BPS_UNIT   976562ULL /* NS_PER_SEC >> 10 (~1s in 1024ns ticks, prevents u64 overflow) */

enum { XDP_DROP = 1, XDP_PASS = 2 };
enum {
	MAP_HASH            = 1,
	MAP_ARRAY           = 2,
	MAP_PERCPU_ARRAY    = 6,
	MAP_LRU_HASH        = 9,
	MAP_LRU_PERCPU_HASH = 10,
	MAP_LPM_TRIE        = 11,
};

enum {
	BPF_F_NO_PREALLOC   = 1U << 0,
	BPF_F_NO_COMMON_LRU = 1U << 1,
};

enum {
	DROP_BAN = 0,
	DROP_INVALID_UDP,
	DROP_UDP_RATE,
	DROP_INVALID_TCP,
	DROP_TCP_SYNACK,
	DROP_TCP_SYN_RATE,
	DROP_TCP_RST_RATE,
	DROP_IP_FRAGMENT,
	DROP_UDP_AMP,
	DROP_UDP_PER_IP,
	DROP_UDP_DEFAULT,
	DROP_GEOIP,
	DROP_ICMP_RATE,
	DROP_TCP_SYN_FINGERPRINT,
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
	TCP_POLICY_STRICT_SYN  = 1u << 2,
};

enum {
	UDP_POLICY_DROP      = 1u << 0,
	UDP_POLICY_LIMIT     = 1u << 1,
	UDP_POLICY_PROTECTED = 1u << 2,
	UDP_POLICY_ALLOW     = 1u << 3,
};

enum {
	UDP_DEFAULT_PASS      = 0,
	UDP_DEFAULT_RATELIMIT = 1,
	UDP_DEFAULT_DROP      = 2,
};

enum {
	GEOIP_MODE_OFF       = 0,
	GEOIP_MODE_ALLOWLIST = 1,
	GEOIP_MODE_BLOCKLIST = 2,
	GEOIP_MODE_BOTH      = 3,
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

/* Lock-free token bucket state stored in per-CPU maps or per-IP LRU maps (no bpf_spin_lock). */
struct rate_state {
	u64 last_ns;
	u64 tokens;
};

struct ip_udp_state {
	u64 last_ns;
	u64 pps_tokens;
	u64 bps_tokens;
};

struct udp_port_cfg {
	u32 policy;
	u32 pps;        /* per-CPU scaled port PPS cap */
	u32 per_ip_pps; /* optional per-port override */
	u32 per_ip_bps; /* optional per-port override */
	u16 min_len;    /* min UDP payload bytes */
	u16 max_len;    /* max UDP payload bytes */
	u32 pad;
};

struct tcp_port_cfg {
	u32 syn_pps;        /* per-CPU scaled port SYN PPS cap */
	u32 per_ip_syn_pps; /* optional per-source-IP SYN PPS cap */
	u32 policy;
};

struct global_cfg {
	u32 drop_invalid_tcp;
	u32 synack_pps;            /* per-CPU scaled */
	u32 syn_pps;               /* per-CPU scaled */
	u32 rst_pps;               /* per-CPU scaled */
	u32 per_ip_syn_pps;
	u32 strict_syn_fingerprint;
	u32 udp_shield_enabled;
	u32 udp_drop_fragments;
	u32 udp_block_amplifiers;
	u32 udp_default_policy;    /* 0=pass, 1=ratelimit, 2=drop */
	u32 udp_global_pps;        /* per-CPU scaled */
	u32 udp_per_ip_pps;
	u32 udp_per_ip_bps;
	u32 udp_min_payload;
	u32 udp_max_payload;
	u32 icmp_pps;              /* per-CPU scaled */
	u32 geoip_mode;            /* 0=off, 1=allow, 2=block, 3=both */
	u32 pad;
};

struct global_state {
	struct rate_state synack;
	struct rate_state syn;
	struct rate_state rst;
	struct rate_state udp_default;
	struct rate_state icmp;
};

/* LRU ban map: auto-evicts oldest entries under massive botnet flood (never fails with E2BIG). */
struct {
	TYPE(type, MAP_LRU_HASH);
	TYPE(max_entries, 131072);
	FIELD(key, struct ip_key);
	FIELD(value, u8);
} fw_banned_ips SEC(".maps");

struct {
	TYPE(type, MAP_LPM_TRIE);
	TYPE(max_entries, 32768);
	TYPE(map_flags, BPF_F_NO_PREALLOC);
	FIELD(key, struct prefix_key);
	FIELD(value, u8);
} fw_banned_nets SEC(".maps");

struct {
	TYPE(type, MAP_HASH);
	TYPE(max_entries, 16384);
	TYPE(map_flags, BPF_F_NO_PREALLOC);
	FIELD(key, struct ip_key);
	FIELD(value, u8);
} fw_whitelist_ips SEC(".maps");

struct {
	TYPE(type, MAP_LPM_TRIE);
	TYPE(max_entries, 4096);
	TYPE(map_flags, BPF_F_NO_PREALLOC);
	FIELD(key, struct prefix_key);
	FIELD(value, u8);
} fw_whitelist_nets SEC(".maps");

/* GeoIP LPM Tries: enforce country filtering for BOTH TCP & UDP and IPv4 & IPv6 at NIC line rate. */
struct {
	TYPE(type, MAP_LPM_TRIE);
	TYPE(max_entries, 131072);
	TYPE(map_flags, BPF_F_NO_PREALLOC);
	FIELD(key, struct prefix_key);
	FIELD(value, u8);
} fw_geoip_allow SEC(".maps");

struct {
	TYPE(type, MAP_LPM_TRIE);
	TYPE(max_entries, 65536);
	TYPE(map_flags, BPF_F_NO_PREALLOC);
	FIELD(key, struct prefix_key);
	FIELD(value, u8);
} fw_geoip_block SEC(".maps");

/* Management TCP ports (e.g. SSH) bypass IP bans and GeoIP to prevent VPS lockout. */
struct {
	TYPE(type, MAP_HASH);
	TYPE(max_entries, 64);
	TYPE(map_flags, BPF_F_NO_PREALLOC);
	FIELD(key, u16);
	FIELD(value, u8);
} fw_safe_ports SEC(".maps");

/* O(1) direct-indexed amplification source ports: 1=always drop, 2=drop toward protected UDP ports. */
struct {
	TYPE(type, MAP_ARRAY);
	TYPE(max_entries, 65536);
	FIELD(key, u32);
	FIELD(value, u8);
} fw_udp_amp_sports SEC(".maps");

/* O(1) direct-indexed per-port UDP configuration (read-only on hot path). */
struct {
	TYPE(type, MAP_ARRAY);
	TYPE(max_entries, 65536);
	FIELD(key, u32);
	FIELD(value, struct udp_port_cfg);
} fw_udp_ports SEC(".maps");

/* Lock-free per-CPU UDP per-port token bucket state. */
struct {
	TYPE(type, MAP_LRU_PERCPU_HASH);
	TYPE(max_entries, 4096);
	TYPE(map_flags, BPF_F_NO_COMMON_LRU);
	FIELD(key, u16);
	FIELD(value, struct rate_state);
} fw_udp_port_state SEC(".maps");

/* Per-source-IP UDP PPS + BPS token bucket (no common LRU lock contention). */
struct {
	TYPE(type, MAP_LRU_HASH);
	TYPE(max_entries, 65536);
	TYPE(map_flags, BPF_F_NO_COMMON_LRU);
	FIELD(key, struct ip_key);
	FIELD(value, struct ip_udp_state);
} fw_udp_ip_state SEC(".maps");

/* O(1) direct-indexed per-port TCP configuration (read-only on hot path). */
struct {
	TYPE(type, MAP_ARRAY);
	TYPE(max_entries, 65536);
	FIELD(key, u32);
	FIELD(value, struct tcp_port_cfg);
} fw_tcp_ports SEC(".maps");

/* Lock-free per-CPU TCP per-port SYN token bucket state. */
struct {
	TYPE(type, MAP_LRU_PERCPU_HASH);
	TYPE(max_entries, 4096);
	TYPE(map_flags, BPF_F_NO_COMMON_LRU);
	FIELD(key, u16);
	FIELD(value, struct rate_state);
} fw_tcp_port_state SEC(".maps");

/* Per-source-IP TCP SYN token bucket (prevents single flooder starving global port SYN cap). */
struct {
	TYPE(type, MAP_LRU_HASH);
	TYPE(max_entries, 65536);
	TYPE(map_flags, BPF_F_NO_COMMON_LRU);
	FIELD(key, struct ip_key);
	FIELD(value, struct rate_state);
} fw_tcp_ip_syn_state SEC(".maps");

/* Global read-only config written atomically from userspace. */
struct {
	TYPE(type, MAP_ARRAY);
	TYPE(max_entries, 1);
	FIELD(key, u32);
	FIELD(value, struct global_cfg);
} fw_global_cfg SEC(".maps");

/* Lock-free per-CPU global token bucket states (zero cache-line bouncing across cores). */
struct {
	TYPE(type, MAP_PERCPU_ARRAY);
	TYPE(max_entries, 1);
	FIELD(key, u32);
	FIELD(value, struct global_state);
} fw_global_state SEC(".maps");

struct {
	TYPE(type, MAP_PERCPU_ARRAY);
	TYPE(max_entries, DROP_REASONS);
	FIELD(key, u32);
	FIELD(value, u64);
} fw_xdp_drops SEC(".maps");

static void *(*const lookup)(const void *, const void *) = (void *)1;
static long (*const update_elem)(const void *, const void *, const void *, u64) = (void *)2;
static u64 (*const monotonic_ns)(void) = (void *)5;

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

INLINE int is_whitelisted(struct prefix_key *source)
{
	return lookup(&fw_whitelist_ips, &source->ip) ||
	       lookup(&fw_whitelist_nets, source);
}

INLINE int banned(struct prefix_key *source)
{
	return lookup(&fw_banned_ips, &source->ip) ||
	       lookup(&fw_banned_nets, source);
}

INLINE int geoip_denied(struct prefix_key *source, struct global_cfg *g)
{
	if (!g || g->geoip_mode == GEOIP_MODE_OFF)
		return 0;
	if ((g->geoip_mode & GEOIP_MODE_BLOCKLIST) && lookup(&fw_geoip_block, source))
		return 1;
	if ((g->geoip_mode & GEOIP_MODE_ALLOWLIST) && !lookup(&fw_geoip_allow, source))
		return 1;
	return 0;
}

/* Division-free fixed-point token bucket (exact 1.0s nanosecond scale, burst = pps). */
INLINE int tb_allow_pps(struct rate_state *st, u64 now, u32 pps)
{
	if (pps == 0)
		return 0;
	u64 max_tok = (u64)pps * NS_PER_SEC;
	if (st->last_ns == 0) {
		st->last_ns = now;
		st->tokens = max_tok - NS_PER_SEC;
		return 1;
	}
	u64 tok = st->tokens;
	if (now > st->last_ns) {
		u64 dt = now - st->last_ns;
		if (dt > NS_PER_SEC)
			dt = NS_PER_SEC;
		u64 add = dt * (u64)pps;
		u64 next = tok + add;
		tok = (next > max_tok || next < tok) ? max_tok : next;
		st->last_ns = now;
	}
	if (tok >= NS_PER_SEC) {
		st->tokens = tok - NS_PER_SEC;
		return 1;
	}
	st->tokens = tok;
	return 0;
}

/* Per-IP combined PPS + BPS division-free token bucket. */
INLINE int udp_ip_allow(struct ip_key *ip, u64 now, u32 pkt_len, u32 pps, u32 bps)
{
	struct ip_udp_state *st = lookup(&fw_udp_ip_state, ip);
	if (!st) {
		struct ip_udp_state init = {};
		init.last_ns = now;
		if (pps > 0) {
			u64 max_p = (u64)pps * NS_PER_SEC;
			init.pps_tokens = (max_p >= NS_PER_SEC) ? (max_p - NS_PER_SEC) : 0;
		}
		if (bps > 0) {
			u64 max_b = (u64)bps * BPS_UNIT;
			u64 cost = (u64)pkt_len * BPS_UNIT;
			init.bps_tokens = (max_b >= cost) ? (max_b - cost) : 0;
		}
		update_elem(&fw_udp_ip_state, ip, &init, 0);
		return 1;
	}

	u64 dt = 0;
	if (now > st->last_ns) {
		dt = now - st->last_ns;
		if (dt > NS_PER_SEC)
			dt = NS_PER_SEC;
		st->last_ns = now;
	}

	if (pps > 0) {
		u64 max_p = (u64)pps * NS_PER_SEC;
		u64 tok = st->pps_tokens;
		if (dt > 0) {
			u64 next = tok + dt * (u64)pps;
			tok = (next > max_p || next < tok) ? max_p : next;
		}
		if (tok < NS_PER_SEC) {
			st->pps_tokens = tok;
			return 0;
		}
		st->pps_tokens = tok - NS_PER_SEC;
	}

	if (bps > 0) {
		u64 max_b = (u64)bps * BPS_UNIT;
		u64 cost = (u64)pkt_len * BPS_UNIT;
		u64 tok = st->bps_tokens;
		if (dt > 0) {
			u64 dt_scaled = dt >> 10;
			u64 next = tok + dt_scaled * (u64)bps;
			tok = (next > max_b || next < tok) ? max_b : next;
		}
		if (tok < cost) {
			st->bps_tokens = tok;
			return 0;
		}
		st->bps_tokens = tok - cost;
	}

	return 1;
}

INLINE int tcp_ip_syn_allow(struct ip_key *ip, u64 now, u32 pps)
{
	struct rate_state *st = lookup(&fw_tcp_ip_syn_state, ip);
	if (!st) {
		struct rate_state init = {};
		init.last_ns = now;
		u64 max_tok = (u64)pps * NS_PER_SEC;
		init.tokens = (max_tok >= NS_PER_SEC) ? (max_tok - NS_PER_SEC) : 0;
		update_elem(&fw_tcp_ip_syn_state, ip, &init, 0);
		return 1;
	}
	return tb_allow_pps(st, now, pps);
}

INLINE int port_tb_allow(const void *state_map, u16 port, u64 now, u32 pps)
{
	struct rate_state *st = lookup(state_map, &port);
	if (!st) {
		struct rate_state init = {};
		init.last_ns = now;
		u64 max_tok = (u64)pps * NS_PER_SEC;
		init.tokens = (max_tok >= NS_PER_SEC) ? (max_tok - NS_PER_SEC) : 0;
		update_elem(state_map, &port, &init, 0);
		return 1;
	}
	return tb_allow_pps(st, now, pps);
}

INLINE int tcp_has_bogus_flags(u8 *p, const u8 *end, u32 available)
{
	asm volatile("" : "+r"(p));
	if (available < 20 || p + 20 > end)
		return 1;
	u32 doff = (u32)(p[12] >> 4) * 4;
	if (doff < 20 || doff > available)
		return 1;
	u8 flags = p[13] & 0x3f;
	if (flags == 0)
		return 1;
	if ((flags & (TCP_SYN | TCP_FIN)) == (TCP_SYN | TCP_FIN))
		return 1;
	if ((flags & (TCP_SYN | TCP_RST)) == (TCP_SYN | TCP_RST))
		return 1;
	if ((flags & (TCP_FIN | TCP_RST)) == (TCP_FIN | TCP_RST))
		return 1;
	if ((flags & TCP_SYN) && (flags & (TCP_PSH | TCP_URG)))
		return 1;
	if ((flags & (TCP_FIN | TCP_PSH | TCP_URG)) && !(flags & (TCP_ACK | TCP_RST)))
		return 1;
	return 0;
}

INLINE int is_safe_tcp_port(u8 *p, const u8 *end, u32 available)
{
	asm volatile("" : "+r"(p));
	if (available < 4 || p + 4 > end)
		return 0;
	u16 dport = be16(p + 2);
	return lookup(&fw_safe_ports, &dport) != 0;
}

INLINE int handle_icmp(u8 *p, const u8 *end, u32 available, int is_v6,
                       struct global_cfg *g, struct global_state *gs)
{
	asm volatile("" : "+r"(p));
	if (!g || g->icmp_pps == 0)
		return XDP_PASS;
	if (available < 4 || p + 4 > end)
		return drop(DROP_ICMP_RATE);
	u8 icmp_type = p[0];
	if (is_v6) {
		/* Never break IPv6 Packet Too Big (2) or Neighbor Discovery (133..136). */
		if (icmp_type == 2 || (icmp_type >= 133 && icmp_type <= 136))
			return XDP_PASS;
	} else {
		/* Preserve IPv4 Destination Unreachable / Fragmentation Needed (3). */
		if (icmp_type == 3)
			return XDP_PASS;
	}
	if (!gs)
		return XDP_PASS;
	u64 now = monotonic_ns();
	return tb_allow_pps(&gs->icmp, now, g->icmp_pps) ? XDP_PASS : drop(DROP_ICMP_RATE);
}

INLINE int handle_udp(u8 *p, const u8 *end, u32 available, int more_fragments,
                      struct ip_key *src_ip, struct global_cfg *g, struct global_state *gs)
{
	asm volatile("" : "+r"(p));
	if (available < 8 || p + 8 > end) {
		if (available >= 4 && p + 4 <= end) {
			u32 dport_chk = be16(p + 2);
			struct udp_port_cfg *pc_chk = lookup(&fw_udp_ports, &dport_chk);
			if (pc_chk && pc_chk->policy != 0)
				return drop(DROP_INVALID_UDP);
		}
		if (g && g->udp_shield_enabled)
			return drop(DROP_INVALID_UDP);
		return XDP_PASS;
	}

	u16 sport = be16(p);
	u16 dport = be16(p + 2);
	u16 length = be16(p + 4);
	u32 dport_key = dport;
	u32 sport_key = sport;

	struct udp_port_cfg *pc = lookup(&fw_udp_ports, &dport_key);
	u32 policy = pc ? pc->policy : 0;

	/* Header sanity check whenever port is managed or UDP shield is active. */
	if (policy != 0 || (g && g->udp_shield_enabled)) {
		if (length < 8 || (!more_fragments && length > available))
			return drop(DROP_INVALID_UDP);
	}

	/* Explicit per-port block (pps == 0). */
	if (policy & UDP_POLICY_DROP)
		return drop(DROP_UDP_RATE);

	/* 1. UDP Amplification Source-Port Shield. */
	if (g && g->udp_shield_enabled && g->udp_block_amplifiers) {
		u8 *amp = lookup(&fw_udp_amp_sports, &sport_key);
		if (amp && *amp != 0) {
			/* 1 = unconditional reflector (Memcached/SSDP/CLDAP/CharGEN/SNMP/WSD/etc.)
			 * 2 = DNS(53)/NTP(123): drop when aimed at protected/managed port or drop-default mode. */
			if (*amp == 1 || (policy & UDP_POLICY_PROTECTED) || policy != 0 ||
			    g->udp_default_policy == UDP_DEFAULT_DROP)
				return drop(DROP_UDP_AMP);
		}
	}

	/* 2. Payload Length Bounds (drops 0-byte or oversized UDP junk floods). */
	u32 payload_len = (u32)length - 8;
	u32 min_len = (pc && pc->min_len) ? pc->min_len : ((g && g->udp_shield_enabled) ? g->udp_min_payload : 0);
	u32 max_len = (pc && pc->max_len) ? pc->max_len : ((g && g->udp_shield_enabled) ? g->udp_max_payload : 0);
	if (min_len > 0 && payload_len < min_len)
		return drop(DROP_INVALID_UDP);
	if (max_len > 0 && payload_len > max_len)
		return drop(DROP_INVALID_UDP);

	/* 3. Per-Source-IP UDP PPS + BPS Token Bucket (prevents 1 flooder starving legitimate players). */
	u32 ip_pps = (pc && pc->per_ip_pps) ? pc->per_ip_pps : ((g && g->udp_shield_enabled) ? g->udp_per_ip_pps : 0);
	u32 ip_bps = (pc && pc->per_ip_bps) ? pc->per_ip_bps : ((g && g->udp_shield_enabled) ? g->udp_per_ip_bps : 0);
	u64 now = 0;
	if (ip_pps > 0 || ip_bps > 0) {
		now = monotonic_ns();
		if (!udp_ip_allow(src_ip, now, length, ip_pps, ip_bps))
			return drop(DROP_UDP_PER_IP);
	}

	/* 4. Per-Port Lock-Free Per-CPU Token Bucket. */
	if (policy & UDP_POLICY_LIMIT) {
		if (!pc || pc->pps == 0)
			return drop(DROP_UDP_RATE);
		if (now == 0)
			now = monotonic_ns();
		return port_tb_allow(&fw_udp_port_state, dport, now, pc->pps)
			? XDP_PASS : drop(DROP_UDP_RATE);
	}
	if (policy & UDP_POLICY_ALLOW)
		return XDP_PASS;

	/* 5. Unconfigured UDP port default policy. */
	if (g && g->udp_shield_enabled) {
		if (g->udp_default_policy == UDP_DEFAULT_DROP)
			return drop(DROP_UDP_DEFAULT);
		if (g->udp_default_policy == UDP_DEFAULT_RATELIMIT && g->udp_global_pps > 0 && gs) {
			if (now == 0)
				now = monotonic_ns();
			return tb_allow_pps(&gs->udp_default, now, g->udp_global_pps)
				? XDP_PASS : drop(DROP_UDP_DEFAULT);
		}
	}

	return XDP_PASS;
}

INLINE int handle_tcp(u8 *p, const u8 *end, u32 available,
                      struct ip_key *src_ip, struct global_cfg *g, struct global_state *gs)
{
	asm volatile("" : "+r"(p));
	u32 drop_invalid = g ? g->drop_invalid_tcp : 0;

	if (available < 20 || p + 20 > end)
		return drop_invalid ? drop(DROP_INVALID_TCP) : XDP_PASS;

	if (drop_invalid && tcp_has_bogus_flags(p, end, available))
		return drop(DROP_INVALID_TCP);

	u32 doff = (u32)(p[12] >> 4) * 4;
	u8 flags = p[13] & 0x3f; /* Mask ECN (ECE/CWR) so RFC 3168 handshakes pass */

	int is_syn = (flags & TCP_SYN) != 0;
	int is_ack = (flags & TCP_ACK) != 0;
	int is_rst = (flags & TCP_RST) != 0;
	int is_synack = is_syn && is_ack;
	int is_pure_syn = is_syn && !is_ack && !is_rst;

	if (!is_syn && !is_rst)
		return XDP_PASS;

	u16 dport = be16(p + 2);
	u32 dport_key = dport;
	struct tcp_port_cfg *port = lookup(&fw_tcp_ports, &dport_key);
	u32 policy = port ? port->policy : 0;

	/* Tool-grade SYN fingerprint check (optional, enabled via xdp_synproxy_enabled):
	 * Real OS stacks always set TCP options (doff > 20) and non-zero window on SYN. */
	if (is_pure_syn && ((g && g->strict_syn_fingerprint) || (policy & TCP_POLICY_STRICT_SYN))) {
		u16 win = be16(p + 14);
		if (doff == 20 && win == 0)
			return drop(DROP_TCP_SYN_FINGERPRINT);
	}

	u64 now = 0;

	if (policy != 0) {
		if (is_synack && (policy & TCP_POLICY_DROP_SYNACK))
			return drop(DROP_TCP_SYNACK);

		if (is_pure_syn) {
			/* Per-source-IP SYN guard BEFORE shared per-port cap. */
			u32 ip_syn = (port && port->per_ip_syn_pps) ? port->per_ip_syn_pps
				: (g ? g->per_ip_syn_pps : 0);
			if (ip_syn > 0) {
				now = monotonic_ns();
				if (!tcp_ip_syn_allow(src_ip, now, ip_syn))
					return drop(DROP_TCP_SYN_RATE);
			}

			if (policy & TCP_POLICY_SYN_LIMIT) {
				if (!port || port->syn_pps == 0)
					return drop(DROP_TCP_SYN_RATE);
				if (now == 0)
					now = monotonic_ns();
				return port_tb_allow(&fw_tcp_port_state, dport, now, port->syn_pps)
					? XDP_PASS : drop(DROP_TCP_SYN_RATE);
			}
		}
	}

	if (!g || !gs)
		return XDP_PASS;

	/* Global reflection/flood guards for non-protected ports (lock-free per-CPU). */
	if (is_synack && g->synack_pps) {
		if (now == 0)
			now = monotonic_ns();
		if (!tb_allow_pps(&gs->synack, now, g->synack_pps))
			return drop(DROP_TCP_SYNACK);
	} else if (is_pure_syn && g->syn_pps) {
		if (now == 0)
			now = monotonic_ns();
		if (!tb_allow_pps(&gs->syn, now, g->syn_pps))
			return drop(DROP_TCP_SYN_RATE);
	} else if (is_rst && g->rst_pps) {
		if (now == 0)
			now = monotonic_ns();
		if (!tb_allow_pps(&gs->rst, now, g->rst_pps))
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

	u32 zero = 0;
	struct global_cfg *g = lookup(&fw_global_cfg, &zero);
	struct global_state *gs = lookup(&fw_global_state, &zero);

	struct prefix_key source = {};
	if (type == 0x0800) {
		if (p + 20 > end || (p[0] >> 4) != 4)
			return XDP_PASS;
		source.length = 64;
		source.ip.family = 4;
		__builtin_memcpy(source.ip.address, p + 12, 4);

		u32 header = (p[0] & 15) * 4;
		u32 total = be16(p + 2);
		u16 fragment = be16(p + 6);
		u8 proto = p[9];
		int non_first_frag = (fragment & 0x1fff) != 0;
		int more_fragments = (fragment & 0x2000) != 0;

		if (header < 20 || total < header)
			return (g && (g->drop_invalid_tcp || g->udp_drop_fragments))
				? drop(DROP_IP_FRAGMENT) : XDP_PASS;
		if (p + total > end) {
			if (!is_whitelisted(&source) && banned(&source))
				return drop(DROP_BAN);
			return XDP_PASS;
		}

		/* Safe SSH management port: still drop bogus TCP flags, then bypass bans/GeoIP. */
		if (!non_first_frag && proto == 6 && is_safe_tcp_port(p + header, end, total - header)) {
			if (g && g->drop_invalid_tcp && tcp_has_bogus_flags(p + header, end, total - header))
				return drop(DROP_INVALID_TCP);
			return XDP_PASS;
		}

		if (is_whitelisted(&source))
			return XDP_PASS;
		if (banned(&source))
			return drop(DROP_BAN);
		if (geoip_denied(&source, g))
			return drop(DROP_GEOIP);

		/* Drop IPv4 fragmentation floods (UDP/TCP/ICMP fragments) before kernel ip_defrag. */
		if (non_first_frag || (more_fragments && g && g->udp_drop_fragments)) {
			if (g && g->udp_drop_fragments)
				return drop(DROP_IP_FRAGMENT);
			if (non_first_frag)
				return XDP_PASS;
		}

		if (proto == 17)
			return handle_udp(p + header, end, total - header, more_fragments, &source.ip, g, gs);
		if (proto == 6)
			return handle_tcp(p + header, end, total - header, &source.ip, g, gs);
		if (proto == 1)
			return handle_icmp(p + header, end, total - header, 0, g, gs);
		return XDP_PASS;
	}

	if (type != 0x86dd || p + 40 > end || (p[0] >> 4) != 6)
		return XDP_PASS;

	source.length = 160;
	source.ip.family = 6;
	__builtin_memcpy(source.ip.address, p + 8, 16);
	u32 remaining = be16(p + 4);
	u8 next = p[6];
	p += 40;
	if (p + remaining > end) {
		if (!is_whitelisted(&source) && banned(&source))
			return drop(DROP_BAN);
		return XDP_PASS;
	}

	int more_fragments = 0;
	int non_first_frag = 0;
	#pragma clang loop unroll(full)
	for (int i = 0; i < 6; i++) {
		if (next == 17 || next == 6 || next == 58)
			break;
		if (remaining < 8 || p + 8 > end)
			break;
		u32 length;
		switch (next) {
		case 0:  /* Hop-by-hop options */
		case 43: /* Routing */
		case 60: /* Destination options */
			length = ((u32)p[1] + 1) * 8;
			break;
		case 44: { /* IPv6 Fragment header */
			u16 fragment = be16(p + 2);
			if (fragment & 0xfff8) {
				non_first_frag = 1;
				next = 255;
				goto check_v6;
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
			goto check_v6;
		}
		if (length > remaining || p + length > end) {
			next = 255;
			goto check_v6;
		}
		next = p[0];
		p += length;
		remaining -= length;
	}

check_v6:
	if (!non_first_frag && next == 6 && is_safe_tcp_port(p, end, remaining)) {
		if (g && g->drop_invalid_tcp && tcp_has_bogus_flags(p, end, remaining))
			return drop(DROP_INVALID_TCP);
		return XDP_PASS;
	}
	if (is_whitelisted(&source))
		return XDP_PASS;
	if (banned(&source))
		return drop(DROP_BAN);
	if (geoip_denied(&source, g))
		return drop(DROP_GEOIP);

	if (non_first_frag || (more_fragments && g && g->udp_drop_fragments)) {
		if (g && g->udp_drop_fragments)
			return drop(DROP_IP_FRAGMENT);
		if (non_first_frag)
			return XDP_PASS;
	}

	if (next == 17)
		return handle_udp(p, end, remaining, more_fragments, &source.ip, g, gs);
	if (next == 6)
		return handle_tcp(p, end, remaining, &source.ip, g, gs);
	if (next == 58)
		return handle_icmp(p, end, remaining, 1, g, gs);
	return XDP_PASS;
}

char _license[] SEC("license") = "MIT";
