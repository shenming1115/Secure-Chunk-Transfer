package transferctl

// Host metadata is unsigned presentation context, never evidence of transfer
// completion. Only OS type and an optional product label leave this adapter.
import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const sessionMetadataLimit = 1 << 20

type sessionHostOS struct {
	OS, Product string
}

func sessionMetadataJSON(path string, value any) error {
	// Reject linked ancestors as well as a linked final file. No directory
	// scanning is performed; every candidate is an explicit public JSON name.
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	for parent := filepath.Dir(abs); ; parent = filepath.Dir(parent) {
		info, err := os.Lstat(parent)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return os.ErrInvalid
		}
		if filepath.Dir(parent) == parent {
			break
		}
	}
	data, err := sessionReadPublic(abs, sessionMetadataLimit)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	// Start at depth one: retain the existing duplicate/nesting protections
	// without applying the event schema's top-level field allowlist.
	if err = replayJSONValue(decoder, 1); err != nil {
		return err
	}
	if _, err = decoder.Token(); err != io.EOF {
		return os.ErrInvalid
	}
	return json.Unmarshal(data, value)
}

func sessionOSType(value string) string {
	switch value {
	case "linux", "windows":
		return value
	default:
		return ""
	}
}

func sessionOSProduct(value, kind string) string {
	// Preserve a legitimate product label exactly, including Windows reporting
	// "Windows 10" on Windows 11. Paths, credentials and control text are not OS
	// descriptions and must not turn this tooltip into a raw-text channel.
	if value == "" || len(value) > 160 || value != strings.TrimSpace(value) {
		return ""
	}
	if kind == "windows" && !strings.HasPrefix(value, "Windows ") {
		return ""
	}
	if kind == "linux" {
		known := false
		for _, prefix := range []string{"Linux", "Ubuntu", "Debian", "Red Hat", "RHEL", "Rocky Linux", "AlmaLinux"} {
			known = known || strings.HasPrefix(value, prefix)
		}
		if !known {
			return ""
		}
	}
	// GNU/Linux is a product-name token, not an arbitrary path separator.
	characters := value
	if kind == "linux" {
		characters = strings.ReplaceAll(characters, "GNU/Linux", "GNULinux")
	}
	for _, r := range characters {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(" .()+_-", r)) {
			return ""
		}
	}
	for _, marker := range []string{"password", "private", "secret", "token", "key="} {
		if strings.Contains(strings.ToLower(value), marker) {
			return ""
		}
	}
	return safeReason(value)
}

func sessionHostsMetadata(path string) (map[string]sessionHostOS, error) {
	var doc struct {
		Hosts []struct {
			ID string `json:"id"`
			OS string `json:"os"`
		} `json:"hosts"`
	}
	if err := sessionMetadataJSON(path, &doc); err != nil {
		return nil, err
	}
	if len(doc.Hosts) == 0 || len(doc.Hosts) > maxReplayRuns {
		return nil, os.ErrInvalid
	}
	out := map[string]sessionHostOS{}
	for _, row := range doc.Hosts {
		if row.ID == "" || safeIdentifier(row.ID) != row.ID || row.ID == "unknown" || sessionOSType(row.OS) == "" {
			return nil, os.ErrInvalid
		}
		key := sessionID(row.ID)
		if _, exists := out[key]; exists {
			return nil, os.ErrInvalid
		}
		out[key] = sessionHostOS{OS: row.OS}
	}
	return out, nil
}

func sessionReadOnlyMetadata(path string) (map[string]sessionHostOS, error) {
	type observation struct {
		OK      bool   `json:"ok"`
		OS      string `json:"os"`
		Product string `json:"product_name"`
	}
	var doc struct {
		ReadOnly bool                   `json:"read_only"`
		Hosts    map[string]observation `json:"hosts"`
		HostID   string                 `json:"host_id"`
		Check    *observation           `json:"read_only_check"`
	}
	if err := sessionMetadataJSON(path, &doc); err != nil {
		return nil, err
	}
	if doc.Check != nil && doc.HostID != "" && len(doc.Hosts) == 0 {
		doc.Hosts = map[string]observation{doc.HostID: *doc.Check}
	} else if !doc.ReadOnly {
		return nil, os.ErrInvalid
	}
	if len(doc.Hosts) == 0 || len(doc.Hosts) > maxReplayRuns {
		return nil, os.ErrInvalid
	}
	out := map[string]sessionHostOS{}
	for id, row := range doc.Hosts {
		if id == "" || safeIdentifier(id) != id || id == "unknown" || !row.OK || sessionOSType(row.OS) == "" {
			return nil, os.ErrInvalid
		}
		out[sessionID(id)] = sessionHostOS{OS: row.OS, Product: sessionOSProduct(row.Product, row.OS)}
	}
	return out, nil
}

func (m *SessionModel) hostMetadata(s *SessionSnapshot) {
	root := m.opts.ReplayDir
	if root == "" {
		root = filepath.Dir(m.opts.EventsPath)
	}
	hostPaths := []string{}
	if m.opts.HostsPath != "" {
		hostPaths = append(hostPaths, m.opts.HostsPath)
	} else {
		if filepath.Base(filepath.Dir(root)) == "scenario-runs" {
			hostPaths = append(hostPaths, filepath.Join(filepath.Dir(filepath.Dir(root)), "scenario-records", filepath.Base(root)+".hosts.json"))
		}
		hostPaths = append(hostPaths, filepath.Join(root, "hosts.snapshot.json"), filepath.Join(root, "hosts.json"))
	}
	hosts := map[string]sessionHostOS{}
	for _, path := range hostPaths {
		values, err := sessionHostsMetadata(path)
		if err != nil {
			if path == m.opts.HostsPath {
				s.Warnings = appendSessionWarning(s.Warnings, "public_hosts_metadata_unavailable_or_invalid")
			}
			continue
		}
		hosts = values
		break
	}
	readPaths := []string{}
	if m.opts.ReadOnlyPath != "" {
		readPaths = append(readPaths, m.opts.ReadOnlyPath)
	} else {
		for _, name := range []string{"read-only.json", "read-only-receipt.json", "check-receipt.json"} {
			readPaths = append(readPaths, filepath.Join(root, name))
		}
	}
	for _, path := range readPaths {
		values, err := sessionReadOnlyMetadata(path)
		if err != nil {
			if path == m.opts.ReadOnlyPath {
				s.Warnings = appendSessionWarning(s.Warnings, "read_only_os_metadata_unavailable_or_invalid")
			}
			continue
		}
		for id, observed := range values {
			prior := hosts[id]
			if prior.OS != "" && prior.OS != observed.OS {
				s.Warnings = appendSessionWarning(s.Warnings, "public_os_metadata_conflict")
				continue
			}
			if prior.OS == "" {
				prior.OS = observed.OS
			}
			if prior.Product == "" {
				prior.Product = observed.Product
			}
			hosts[id] = prior
		}
		break
	}
	used := false
	for i := range s.Lanes {
		if observed, exists := hosts[s.Lanes[i].ID]; exists {
			s.Lanes[i].OS, s.Lanes[i].OSDetail = observed.OS, observed.Product
			used = true
		}
	}
	if used {
		s.Warnings = appendSessionWarning(s.Warnings, "os_metadata_is_unsigned_public_context")
	}
}
