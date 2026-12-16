//go:build !linux

package kernel

import "time"

type nftBanManager struct{}

func newNFTBanManager(_ []int, _ time.Duration) (*nftBanManager, error) {
	return nil, nil
}

func (n *nftBanManager) SetTTL(_ time.Duration) {}

func (n *nftBanManager) ApplyBatch(_ []banOp) error { return nil }

func (n *nftBanManager) Close() {}
