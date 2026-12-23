package scheduler

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"sync"
)

const InventoryVersion = 1

type AgentPlacement struct {
	AgentID        string `json:"agent_id"`
	FailureDomain  string `json:"failure_domain"`
	HostGroup      string `json:"host_group,omitempty"`
	NetworkSegment string `json:"network_segment,omitempty"`
	StorageClass   string `json:"storage_class,omitempty"`
	Geography      string `json:"geography,omitempty"`
}

type InventoryFile struct {
	Version    int              `json:"version"`
	Generation uint64           `json:"generation"`
	Agents     []AgentPlacement `json:"agents"`
	Signature  string           `json:"hmac_sha256"`
}

type TrustedInventory struct {
	mu         sync.RWMutex
	generation uint64
	digest     string
	byAgent    map[string]AgentPlacement
}

func LoadTrustedInventory(path string, secret []byte) (*TrustedInventory, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseTrustedInventory(b, secret)
}

func ParseTrustedInventory(b, secret []byte) (*TrustedInventory, error) {
	if len(secret) == 0 {
		return nil, errors.New("inventory authentication secret is required")
	}
	var file InventoryFile
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		return nil, err
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return nil, errors.New("inventory must contain exactly one JSON value")
	}
	if file.Version != InventoryVersion || file.Generation == 0 {
		return nil, errors.New("invalid inventory version or generation")
	}
	expected := inventoryMAC(file, secret)
	provided, err := hex.DecodeString(file.Signature)
	if err != nil || !hmac.Equal(provided, expected) {
		return nil, errors.New("inventory authentication failed")
	}
	byAgent := make(map[string]AgentPlacement, len(file.Agents))
	for _, placement := range file.Agents {
		if placement.AgentID == "" || placement.FailureDomain == "" {
			return nil, errors.New("inventory Agent and failure domain are required")
		}
		if _, exists := byAgent[placement.AgentID]; exists {
			return nil, fmt.Errorf("duplicate inventory Agent %s", placement.AgentID)
		}
		byAgent[placement.AgentID] = placement
	}
	return &TrustedInventory{generation: file.Generation, digest: inventoryDigest(file), byAgent: byAgent}, nil
}

func SignInventoryFile(file *InventoryFile, secret []byte) error {
	if file == nil || len(secret) == 0 {
		return errors.New("inventory and authentication secret are required")
	}
	file.Signature = hex.EncodeToString(inventoryMAC(*file, secret))
	return nil
}

func (i *TrustedInventory) Placement(agentID string) (AgentPlacement, bool) {
	if i == nil {
		return AgentPlacement{}, false
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	p, ok := i.byAgent[agentID]
	return p, ok
}

func (i *TrustedInventory) Metadata() (uint64, string) {
	if i == nil {
		return 0, ""
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.generation, i.digest
}

func (i *TrustedInventory) Replace(candidate *TrustedInventory) error {
	if i == nil || candidate == nil {
		return errors.New("nil trusted inventory")
	}
	candidate.mu.RLock()
	generation, digest := candidate.generation, candidate.digest
	byAgent := make(map[string]AgentPlacement, len(candidate.byAgent))
	for id, p := range candidate.byAgent {
		byAgent[id] = p
	}
	candidate.mu.RUnlock()
	i.mu.Lock()
	defer i.mu.Unlock()
	if generation < i.generation || (generation == i.generation && digest != i.digest) {
		return errors.New("inventory generation downgrade or equivocation rejected")
	}
	i.generation, i.digest, i.byAgent = generation, digest, byAgent
	return nil
}

func inventoryMAC(file InventoryFile, secret []byte) []byte {
	file.Signature = ""
	file.Agents = append([]AgentPlacement(nil), file.Agents...)
	sort.Slice(file.Agents, func(a, b int) bool { return file.Agents[a].AgentID < file.Agents[b].AgentID })
	b, _ := json.Marshal(file)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("secure-transfer/trusted-agent-inventory/v1\n"))
	_, _ = mac.Write(b)
	return mac.Sum(nil)
}

func inventoryDigest(file InventoryFile) string {
	file.Signature = ""
	file.Agents = append([]AgentPlacement(nil), file.Agents...)
	sort.Slice(file.Agents, func(a, b int) bool { return file.Agents[a].AgentID < file.Agents[b].AgentID })
	b, _ := json.Marshal(file)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
