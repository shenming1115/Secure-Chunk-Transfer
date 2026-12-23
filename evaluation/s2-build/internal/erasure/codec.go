package erasure

import (
	"errors"
	"fmt"

	"github.com/klauspost/reedsolomon"
)

const (
	// MaxShardPlaintextBytes leaves room for the 16-byte Poly1305 tag under the
	// Receiver's default 128 MiB payload limit.
	MaxShardPlaintextBytes = (128 << 20) - 16
	MaxGroupDataBytes      = 512 << 20
)

type Profile struct{ DataShards, ParityShards int }

func (p Profile) Validate() error {
	if p.DataShards < 2 || p.ParityShards < 1 || p.DataShards+p.ParityShards > 256 {
		return errors.New("Reed-Solomon data/parity shards must be >=2/>=1 with total <=256")
	}
	return nil
}

func Encode(group []byte, profile Profile) ([][]byte, int, error) {
	if err := profile.Validate(); err != nil {
		return nil, 0, err
	}
	if len(group) == 0 {
		return nil, 0, errors.New("empty erasure group is not encoded")
	}
	if len(group) > MaxGroupDataBytes {
		return nil, 0, fmt.Errorf("erasure group exceeds %d-byte bound", MaxGroupDataBytes)
	}
	encoder, err := reedsolomon.New(profile.DataShards, profile.ParityShards)
	if err != nil {
		return nil, 0, err
	}
	shardSize := (len(group) + profile.DataShards - 1) / profile.DataShards
	shards := make([][]byte, profile.DataShards+profile.ParityShards)
	for i := range shards {
		shards[i] = make([]byte, shardSize)
	}
	for i := 0; i < profile.DataShards; i++ {
		start := i * shardSize
		if start >= len(group) {
			break
		}
		end := min(start+shardSize, len(group))
		copy(shards[i], group[start:end])
	}
	if err := encoder.Encode(shards); err != nil {
		return nil, 0, err
	}
	return shards, shardSize, nil
}

func Reconstruct(shards [][]byte, originalSize int, profile Profile) ([]byte, error) {
	if err := profile.Validate(); err != nil {
		return nil, err
	}
	if len(shards) != profile.DataShards+profile.ParityShards || originalSize <= 0 {
		return nil, errors.New("invalid erasure shard set")
	}
	if originalSize > MaxGroupDataBytes {
		return nil, fmt.Errorf("erasure group exceeds %d-byte bound", MaxGroupDataBytes)
	}
	encoder, err := reedsolomon.New(profile.DataShards, profile.ParityShards)
	if err != nil {
		return nil, err
	}
	if err := encoder.ReconstructData(shards); err != nil {
		return nil, fmt.Errorf("Reed-Solomon reconstruction: %w", err)
	}
	result := make([]byte, 0, originalSize)
	for i := 0; i < profile.DataShards && len(result) < originalSize; i++ {
		need := originalSize - len(result)
		if need > len(shards[i]) {
			need = len(shards[i])
		}
		result = append(result, shards[i][:need]...)
	}
	if len(result) != originalSize {
		return nil, errors.New("reconstructed group length mismatch")
	}
	return result, nil
}
