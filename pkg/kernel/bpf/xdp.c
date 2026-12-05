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
enum { MAP_HASH = 1, MAP_PERCPU_ARRAY = 6, MAP_LPM_TRIE = 11 };
enum { DROP_BAN, DROP_INVALID_UDP, DROP_UDP_RATE, DROP_REASONS };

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

struct udp_limit {
	u64 window_count;
	u32 pps;
	u32 reserved;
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

struct {
	TYPE(type, MAP_HASH);
	TYPE(max_entries, 65535);
	TYPE(map_flags, 1);
	FIELD(key, u16);
	FIELD(value, struct udp_limit);
} fw_udp_limits SEC(".maps");

struct {
	TYPE(type, MAP_PERCPU_ARRAY);
	TYPE(max_entries, DROP_REASONS);
	FIELD(key, u32);
	FIELD(value, u64);
} fw_xdp_drops SEC(".maps");

static void *(*const lookup)(const void *, const void *) = (void *)1;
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

INLINE int banned(struct prefix_key *source)
{
	return lookup(&fw_banned_ips, &source->ip) ||
	       lookup(&fw_banned_nets, source);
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

	/* One shared packet budget per port, independent of RSS/CPU count. */
	u32 second = (u32)(monotonic_ns() / 1000000000ULL);
	#pragma clang loop unroll(full)
	for (int attempt = 0; attempt < 4; attempt++) {
		u64 old = *(volatile u64 *)&limit->window_count;
		u32 window = (u32)(old >> 32);
		u32 count = (u32)old;
		if ((int)(second - window) < 0)
			continue;
		if (window == second && count >= limit->pps)
			break;
		u64 next = ((u64)second << 32) | (window == second ? count + 1 : 1);
		if (__sync_val_compare_and_swap(&limit->window_count, old, next) == old)
			return XDP_PASS;
	}
	return drop(DROP_UDP_RATE);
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
		if (banned(&source))
			return drop(DROP_BAN);
		u32 header = (p[0] & 15) * 4;
		u32 total = be16(p + 2);
		u16 fragment = be16(p + 6);
		if (p[9] != 17 || (fragment & 0x1fff) || header < 20 ||
		    total < header || p + total > end)
			return XDP_PASS;
		return udp(p + header, end, total - header, fragment & 0x2000);
	}
	if (type != 0x86dd || p + 40 > end || p[0] >> 4 != 6)
		return XDP_PASS;
	source.length = 160;
	source.ip.family = 6;
	__builtin_memcpy(source.ip.address, p + 8, 16);
	if (banned(&source))
		return drop(DROP_BAN);
	u32 remaining = be16(p + 4);
	u8 next = p[6];
	p += 40;
	if (p + remaining > end)
		return XDP_PASS;

	int more_fragments = 0;
	#pragma clang loop unroll(full)
	for (int i = 0; i < 6; i++) {
		if (next == 17)
			break;
		if (remaining < 8 || p + 8 > end)
			return XDP_PASS;
		u32 length;
		switch (next) {
		case 0: /* Hop-by-hop options */
		case 43: /* Routing */
		case 60: /* Destination options */
			length = ((u32)p[1] + 1) * 8;
			break;
		case 44: {
			u16 fragment = be16(p + 2);
			if (fragment & 0xfff8)
				return XDP_PASS;
			more_fragments = fragment & 1;
			length = 8;
			break;
		}
		case 51: /* Authentication header */
			length = ((u32)p[1] + 2) * 4;
			break;
		default:
			return XDP_PASS;
		}
		if (length > remaining || p + length > end)
			return XDP_PASS;
		next = p[0];
		p += length;
		remaining -= length;
	}
	if (next == 17)
		return udp(p, end, remaining, more_fragments);
	return XDP_PASS;
}

char _license[] SEC("license") = "MIT";
