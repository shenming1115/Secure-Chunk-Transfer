package preflight

import (
	"errors"
	"github.com/capstone/secure-transfer/internal/storageutil"
	"os"
	"path/filepath"
)

type spaceBudget struct {
	id, path string
	required uint64
}

func existingVolumePath(path string) (string, error) {
	if path == "" {
		return "", errors.New("missing volume path")
	}
	p, e := filepath.Abs(path)
	if e != nil {
		return "", e
	}
	for {
		info, e := os.Lstat(p)
		if e == nil {
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return "", errors.New("invalid volume directory")
			}
			return p, nil
		}
		if !errors.Is(e, os.ErrNotExist) {
			return "", e
		}
		parent := filepath.Dir(p)
		if parent == p {
			return "", e
		}
		p = parent
	}
}
func groupedSpace(r *Report, role string, budgets ...spaceBudget) {
	groupedSpaceWith(r, role, budgets, volumeIdentity, storageutil.AvailableBytes)
}
func groupedSpaceWith(r *Report, role string, budgets []spaceBudget, identity func(string) (string, error), availableBytes func(string) (uint64, error)) {
	type group struct {
		required uint64
		members  []spaceBudget
	}
	groups := map[string]*group{}
	order := []string{}
	for _, b := range budgets {
		key, e := identity(b.path)
		if e != nil {
			r.add(b.id, role, "unknown", "volume_identity_unavailable", true)
			continue
		}
		g := groups[key]
		if g == nil {
			g = &group{}
			groups[key] = g
			order = append(order, key)
		}
		if !addBytes(&g.required, b.required) {
			r.add(b.id, role, "fail", "size_overflow", true)
			continue
		}
		g.members = append(g.members, b)
	}
	for _, key := range order {
		g := groups[key]
		var available uint64
		known := true
		for i, b := range g.members {
			free, e := availableBytes(b.path)
			if e != nil {
				known = false
				break
			}
			if i == 0 || free < available {
				available = free
			}
		}
		for _, b := range g.members {
			status, code := "pass", "volume_budget_reserved"
			if len(g.members) > 1 {
				code = "shared_volume_budget_reserved"
			}
			if !known {
				status, code = "unknown", "free_space_unavailable"
			} else if available < g.required {
				status, code = "fail", "insufficient_space"
			}
			required := g.required
			c := Check{ID: b.id, Role: role, Status: status, Code: code, Required: true, RequiredBytes: &required}
			if known {
				free := available
				c.AvailableBytes = &free
			}
			r.Checks = append(r.Checks, c)
		}
	}
}
