//go:build linux

package kernel

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

type nftBanManager struct {
	conn     *nftables.Conn
	table    *nftables.Table
	chain    *nftables.Chain
	banV4    *nftables.Set
	banV6    *nftables.Set
	banNetV4 *nftables.Set
	banNetV6 *nftables.Set
	banTTL   time.Duration
}

func newNFTBanManager(safePorts []int, banTTL time.Duration) (*nftBanManager, error) {
	conn, err := nftables.New()
	if err != nil {
		return nil, err
	}
	if banTTL <= 0 {
		banTTL = 24 * time.Hour
	}

	// Clean any stale table left from a previous ungraceful crash
	stale := &nftables.Table{Family: nftables.TableFamilyINet, Name: "antiddos_fw"}
	conn.DelTable(stale)
	_ = conn.Flush()

	table := conn.AddTable(&nftables.Table{
		Family: nftables.TableFamilyINet,
		Name:   "antiddos_fw",
	})

	prio := nftables.ChainPriority(-250) // After raw (-300), before mangle (-150) & conntrack
	policy := nftables.ChainPolicyAccept
	chain := conn.AddChain(&nftables.Chain{
		Name:     "prerouting",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: &prio,
		Policy:   &policy,
	})

	banV4 := &nftables.Set{
		Table:      table,
		Name:       "ban_v4",
		KeyType:    nftables.TypeIPAddr,
		HasTimeout: true,
		Timeout:    banTTL,
	}
	banV6 := &nftables.Set{
		Table:      table,
		Name:       "ban_v6",
		KeyType:    nftables.TypeIP6Addr,
		HasTimeout: true,
		Timeout:    banTTL,
	}
	banNetV4 := &nftables.Set{
		Table:      table,
		Name:       "ban_net_v4",
		KeyType:    nftables.TypeIPAddr,
		Interval:   true,
		HasTimeout: true,
		Timeout:    banTTL,
	}
	banNetV6 := &nftables.Set{
		Table:      table,
		Name:       "ban_net_v6",
		KeyType:    nftables.TypeIP6Addr,
		Interval:   true,
		HasTimeout: true,
		Timeout:    banTTL,
	}
	for _, s := range []*nftables.Set{banV4, banV6, banNetV4, banNetV6} {
		if err := conn.AddSet(s, nil); err != nil {
			return nil, fmt.Errorf("nft add set %s: %w", s.Name, err)
		}
	}

	// Rule 1: Always accept loopback interface ("lo")
	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte("lo\x00")},
			&expr.Verdict{Kind: expr.VerdictAccept},
		},
	})

	// Rule 2: Always accept SSH safe ports to guarantee zero VPS lockout
	for _, sp := range dedupPorts(safePorts) {
		conn.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(uint16(sp))},
				&expr.Verdict{Kind: expr.VerdictAccept},
			},
		})
	}

	// Rule 3-6: O(1) / rbtree set lookups for IPv4 & IPv6 single IPs and CIDR intervals -> DROP
	addDropSetRule := func(nfproto byte, offset, length uint32, set *nftables.Set) {
		conn.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{nfproto}},
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length},
				&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
				&expr.Verdict{Kind: expr.VerdictDrop},
			},
		})
	}
	addDropSetRule(unix.NFPROTO_IPV4, 12, 4, banV4)
	addDropSetRule(unix.NFPROTO_IPV4, 12, 4, banNetV4)
	addDropSetRule(unix.NFPROTO_IPV6, 8, 16, banV6)
	addDropSetRule(unix.NFPROTO_IPV6, 8, 16, banNetV6)

	if err := conn.Flush(); err != nil {
		return nil, fmt.Errorf("nft init flush: %w", err)
	}
	return &nftBanManager{
		conn:     conn,
		table:    table,
		chain:    chain,
		banV4:    banV4,
		banV6:    banV6,
		banNetV4: banNetV4,
		banNetV6: banNetV6,
		banTTL:   banTTL,
	}, nil
}

func (n *nftBanManager) SetTTL(ttl time.Duration) {
	if ttl > 0 {
		n.banTTL = ttl
	}
}

func prefixEndExclusive(p netip.Prefix) ([]byte, bool) {
	p = p.Masked()
	addr := p.Addr().Unmap()
	if addr.Is4() {
		b := addr.As4()
		start := binary.BigEndian.Uint32(b[:])
		size := uint64(1) << uint(32-p.Bits())
		end := uint64(start) + size
		if end > 0xFFFFFFFF {
			return []byte{0, 0, 0, 0}, false
		}
		var out [4]byte
		binary.BigEndian.PutUint32(out[:], uint32(end))
		return out[:], true
	}
	b := addr.As16()
	hi := binary.BigEndian.Uint64(b[0:8])
	lo := binary.BigEndian.Uint64(b[8:16])
	hostBits := 128 - p.Bits()
	var carry uint64
	if hostBits < 64 {
		add := uint64(1) << uint(hostBits)
		nextLo := lo + add
		if nextLo < lo {
			carry = 1
		}
		lo = nextLo
		hi += carry
	} else {
		add := uint64(1) << uint(hostBits-64)
		hi += add
	}
	var out [16]byte
	binary.BigEndian.PutUint64(out[0:8], hi)
	binary.BigEndian.PutUint64(out[8:16], lo)
	return out[:], true
}

func (n *nftBanManager) ApplyBatch(ops []banOp) error {
	if len(ops) == 0 {
		return nil
	}
	var addV4, delV4, addV6, delV6 []nftables.SetElement
	var addNetV4, delNetV4, addNetV6, delNetV6 []nftables.SetElement

	for _, op := range ops {
		p, err := parseBanTarget(op.target)
		if err != nil {
			continue
		}
		addr := p.Addr().Unmap()
		isHost := p.Bits() == addr.BitLen()
		if addr.Is4() {
			b := addr.As4()
			if isHost {
				el := nftables.SetElement{Key: b[:], Timeout: n.banTTL}
				if op.add {
					addV4 = append(addV4, el)
				} else {
					delV4 = append(delV4, nftables.SetElement{Key: b[:]})
				}
			} else {
				endBytes, ok := prefixEndExclusive(p)
				if !ok {
					continue
				}
				startEl := nftables.SetElement{Key: b[:], Timeout: n.banTTL}
				endEl := nftables.SetElement{Key: endBytes, IntervalEnd: true}
				if op.add {
					addNetV4 = append(addNetV4, startEl, endEl)
				} else {
					delNetV4 = append(delNetV4, nftables.SetElement{Key: b[:]}, endEl)
				}
			}
		} else if addr.Is6() {
			b := addr.As16()
			if isHost {
				el := nftables.SetElement{Key: b[:], Timeout: n.banTTL}
				if op.add {
					addV6 = append(addV6, el)
				} else {
					delV6 = append(delV6, nftables.SetElement{Key: b[:]})
				}
			} else {
				endBytes, ok := prefixEndExclusive(p)
				if !ok {
					continue
				}
				startEl := nftables.SetElement{Key: b[:], Timeout: n.banTTL}
				endEl := nftables.SetElement{Key: endBytes, IntervalEnd: true}
				if op.add {
					addNetV6 = append(addNetV6, startEl, endEl)
				} else {
					delNetV6 = append(delNetV6, nftables.SetElement{Key: b[:]}, endEl)
				}
			}
		}
	}

	if len(addV4) > 0 {
		_ = n.conn.SetAddElements(n.banV4, addV4)
	}
	if len(delV4) > 0 {
		_ = n.conn.SetDeleteElements(n.banV4, delV4)
	}
	if len(addV6) > 0 {
		_ = n.conn.SetAddElements(n.banV6, addV6)
	}
	if len(delV6) > 0 {
		_ = n.conn.SetDeleteElements(n.banV6, delV6)
	}
	if len(addNetV4) > 0 {
		_ = n.conn.SetAddElements(n.banNetV4, addNetV4)
	}
	if len(delNetV4) > 0 {
		_ = n.conn.SetDeleteElements(n.banNetV4, delNetV4)
	}
	if len(addNetV6) > 0 {
		_ = n.conn.SetAddElements(n.banNetV6, addNetV6)
	}
	if len(delNetV6) > 0 {
		_ = n.conn.SetDeleteElements(n.banNetV6, delNetV6)
	}
	return n.conn.Flush()
}

func (n *nftBanManager) Close() {
	if n == nil || n.conn == nil {
		return
	}
	n.conn.DelTable(n.table)
	_ = n.conn.Flush()
}
