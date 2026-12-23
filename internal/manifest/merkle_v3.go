package manifest

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/protocol"
)

var (
	merkleLeafDomain = []byte("secure-transfer-merkle-leaf-v1\x00")
	merkleNodeDomain = []byte("secure-transfer-merkle-node-v1\x00")
)

func MerkleLeafV3(manifestID, sessionID, fileID, fileVersion string, chunk protocol.Chunk) ([]byte, error) {
	if chunk.Index < 0 || chunk.Offset < 0 || chunk.Size <= 0 || chunk.PlaintextSize <= 0 {
		return nil, errors.New("invalid Merkle leaf topology")
	}
	if err := validateDigest("plaintext hash", chunk.PlaintextHash); err != nil {
		return nil, err
	}
	if err := validateDigest("payload hash", chunk.PayloadHash); err != nil {
		return nil, err
	}
	b := append([]byte(nil), merkleLeafDomain...)
	for _, value := range []string{manifestID, sessionID, fileID, fileVersion} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		b = append(b, length[:]...)
		b = append(b, value...)
	}
	var numbers [32]byte
	binary.BigEndian.PutUint64(numbers[0:8], uint64(chunk.Index))
	binary.BigEndian.PutUint64(numbers[8:16], uint64(chunk.Offset))
	binary.BigEndian.PutUint64(numbers[16:24], uint64(chunk.PlaintextSize))
	binary.BigEndian.PutUint64(numbers[24:32], uint64(chunk.Size))
	b = append(b, numbers[:]...)
	for _, value := range []string{chunk.PlaintextHash, chunk.PayloadHash, chunk.AEADNonce} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		b = append(b, length[:]...)
		b = append(b, value...)
	}
	if chunk.DataShards > 0 {
		for _, value := range []string{chunk.ShardRole, chunk.GroupHash} {
			var length [4]byte
			binary.BigEndian.PutUint32(length[:], uint32(len(value)))
			b = append(b, length[:]...)
			b = append(b, value...)
		}
		var coding [48]byte
		binary.BigEndian.PutUint64(coding[0:8], uint64(chunk.GroupID))
		binary.BigEndian.PutUint64(coding[8:16], uint64(chunk.ShardIndex))
		binary.BigEndian.PutUint64(coding[16:24], uint64(chunk.DataShards))
		binary.BigEndian.PutUint64(coding[24:32], uint64(chunk.ParityShards))
		binary.BigEndian.PutUint64(coding[32:40], uint64(chunk.OriginalGroupSize))
		binary.BigEndian.PutUint64(coding[40:48], uint64(chunk.OriginalShardSize))
		b = append(b, coding[:]...)
	}
	digest, _ := hex.DecodeString(transfercrypto.BLAKE3Hex(b))
	return digest, nil
}

func merkleNodeV3(left, right []byte) []byte {
	b := append(append(append([]byte(nil), merkleNodeDomain...), left...), right...)
	digest, _ := hex.DecodeString(transfercrypto.BLAKE3Hex(b))
	return digest
}

// MerkleV3 returns the root and one ordered proof per leaf. Odd levels use
// duplicate-last, which is part of the version-1 tree definition.
func MerkleV3(manifestID, sessionID, fileID, fileVersion string, chunks []protocol.Chunk) (string, [][]protocol.MerkleProofNode, error) {
	if len(chunks) == 0 {
		return "", nil, errors.New("Merkle v3 tree has no empty-file representation")
	}
	level := make([][]byte, len(chunks))
	proofs := make([][]protocol.MerkleProofNode, len(chunks))
	groups := make([][]int, len(chunks))
	for i, chunk := range chunks {
		leaf, err := MerkleLeafV3(manifestID, sessionID, fileID, fileVersion, chunk)
		if err != nil {
			return "", nil, fmt.Errorf("chunk %d: %w", i, err)
		}
		level[i], groups[i] = leaf, []int{i}
	}
	for len(level) > 1 {
		next, nextGroups := make([][]byte, 0, (len(level)+1)/2), make([][]int, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			left, right := level[i], level[i]
			leftGroup, rightGroup := groups[i], groups[i]
			if i+1 < len(level) {
				right, rightGroup = level[i+1], groups[i+1]
			}
			for _, index := range leftGroup {
				proofs[index] = append(proofs[index], protocol.MerkleProofNode{Hash: hex.EncodeToString(right), SiblingLeft: false})
			}
			if i+1 < len(level) {
				for _, index := range rightGroup {
					proofs[index] = append(proofs[index], protocol.MerkleProofNode{Hash: hex.EncodeToString(left), SiblingLeft: true})
				}
			}
			combinedGroup := append([]int(nil), leftGroup...)
			if i+1 < len(level) {
				combinedGroup = append(combinedGroup, rightGroup...)
			}
			next, nextGroups = append(next, merkleNodeV3(left, right)), append(nextGroups, combinedGroup)
		}
		level, groups = next, nextGroups
	}
	return hex.EncodeToString(level[0]), proofs, nil
}

func VerifyMerkleProofV3(manifestID, sessionID, fileID, fileVersion, root string, chunk protocol.Chunk, proof []protocol.MerkleProofNode) bool {
	current, err := MerkleLeafV3(manifestID, sessionID, fileID, fileVersion, chunk)
	if err != nil {
		return false
	}
	for _, node := range proof {
		sibling, err := hex.DecodeString(node.Hash)
		if err != nil || len(sibling) != 32 {
			return false
		}
		if node.SiblingLeft {
			current = merkleNodeV3(sibling, current)
		} else {
			current = merkleNodeV3(current, sibling)
		}
	}
	return hex.EncodeToString(current) == root
}
