package transferctl

// Import only the fixed public session export format. Archive bytes never
// become executable code or authorize an HTTP request to a Receiver.
import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/capstone/secure-transfer/internal/storageutil"
)

const sessionArchiveTotal = 96 << 20

var sessionPortableID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
var sessionArchiveSHA = regexp.MustCompile(`^[0-9a-f]{64}$`)

type sessionExportFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

type sessionExportInventory struct {
	Schema      string              `json:"schema"`
	ScenarioID  string              `json:"scenario_id"`
	ExportedUTC string              `json:"exported_utc"`
	Files       []sessionExportFile `json:"files"`
}

// SessionArchive owns its fresh private extraction directory, not its input.
type SessionArchive struct {
	Options SessionOptions
	root    string
}

func (a *SessionArchive) Close() error {
	if a == nil || a.root == "" {
		return nil
	}
	root := a.root
	if filepath.Dir(root) != filepath.Clean(os.TempDir()) || !strings.HasPrefix(filepath.Base(root), "transfer-session-replay-") {
		return errors.New("session_archive_cleanup_scope")
	}
	if err := os.RemoveAll(root); err != nil {
		return errors.New("session_archive_cleanup_failed")
	}
	a.root = ""
	return nil
}

func sessionArchiveName(name string) bool {
	if name == "" || name != path.Clean(name) || strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\:\x00\r\n") {
		return false
	}
	for _, component := range strings.Split(name, "/") {
		if component == "" || component == "." || component == ".." || strings.HasSuffix(component, ".") || strings.HasSuffix(component, " ") {
			return false
		}
	}
	return true
}

func sessionExportPath(id, name string) bool {
	prefix := "scenario-runs/" + id + "/"
	if strings.HasPrefix(name, prefix) {
		base := strings.TrimPrefix(name, prefix)
		if base == "events.jsonl" || base == "manifest.public.json" {
			return true
		}
		const checkpoint = "coordinator-checkpoint.json."
		return strings.HasPrefix(base, checkpoint) && sessionPortableID.MatchString(strings.TrimPrefix(base, checkpoint))
	}
	return name == "scenario-records/"+id+".hosts.json" || name == "scenario-records/"+id+".receipt.json"
}

func sessionArchiveJSON(data []byte, value any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := replayJSONValue(d, 1); err != nil {
		return errors.New("session_archive_invalid_json")
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("session_archive_invalid_json")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return errors.New("session_archive_invalid_json")
	}
	keys := func(fields map[string]json.RawMessage, names ...string) bool {
		if len(fields) != len(names) {
			return false
		}
		for _, n := range names {
			if _, ok := fields[n]; !ok {
				return false
			}
		}
		return true
	}
	switch value.(type) {
	case *sessionExportInventory:
		if !keys(fields, "schema", "scenario_id", "exported_utc", "files") {
			return errors.New("session_archive_noncanonical_inventory_keys")
		}
		var rows []map[string]json.RawMessage
		if json.Unmarshal(fields["files"], &rows) != nil {
			return errors.New("session_archive_invalid_inventory")
		}
		for _, row := range rows {
			if !keys(row, "path", "sha256", "bytes") {
				return errors.New("session_archive_noncanonical_inventory_keys")
			}
		}
	case *sessionFollowPointer:
		if !keys(fields, "schema", "scenario_id") {
			return errors.New("session_follow_noncanonical_pointer_keys")
		}
	default:
		return errors.New("session_archive_invalid_schema")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return errors.New("session_archive_invalid_inventory")
	}
	return nil
}

func sessionZIPBytes(f *zip.File, limit int64) ([]byte, error) {
	if f.UncompressedSize64 > uint64(limit) {
		return nil, errors.New("session_archive_member_limit")
	}
	r, err := f.Open()
	if err != nil {
		return nil, errors.New("session_archive_read_failed")
	}
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(data)) > limit || uint64(len(data)) != f.UncompressedSize64 {
		return nil, errors.New("session_archive_read_failed")
	}
	return data, nil
}

// OpenSessionArchive validates every name, size, digest and inventory entry
// before creating the extraction directory. No unlisted member is accepted.
func OpenSessionArchive(filename string) (_ *SessionArchive, resultErr error) {
	absolute, err := filepath.Abs(filename)
	if err != nil {
		return nil, errors.New("session_archive_invalid_path")
	}
	filename = absolute
	if storageutil.CheckTrustedPath(filename) != nil {
		return nil, errors.New("session_archive_linked_or_untrusted_path")
	}
	info, err := os.Lstat(filename)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > sessionArchiveTotal {
		return nil, errors.New("session_archive_unavailable_or_limit")
	}
	file, err := storageutil.OpenShared(filename)
	if err != nil {
		return nil, errors.New("session_archive_unavailable")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("session_archive_identity_changed")
	}
	archive, err := zip.NewReader(file, opened.Size())
	if err != nil {
		return nil, errors.New("session_archive_invalid_zip")
	}
	if len(archive.File) < 4 || len(archive.File) > 64 {
		return nil, errors.New("session_archive_member_count")
	}
	files := map[string]*zip.File{}
	folded := map[string]bool{}
	var total uint64
	for _, f := range archive.File {
		// Reject Unix links/special files, directory entries and Windows reparse
		// attributes. Files are recreated with private permissions, never theirs.
		if !sessionArchiveName(f.Name) || !f.Mode().IsRegular() || f.ExternalAttrs&0x400 != 0 || f.Flags&1 != 0 || folded[strings.ToLower(f.Name)] {
			return nil, errors.New("session_archive_unsafe_or_duplicate_member")
		}
		folded[strings.ToLower(f.Name)] = true
		files[f.Name] = f
		if f.UncompressedSize64 > maxReplayBytes || total > sessionArchiveTotal-f.UncompressedSize64 {
			return nil, errors.New("session_archive_total_limit")
		}
		total += f.UncompressedSize64
	}
	if files["session-export.json"] == nil || files["SHA256SUMS"] == nil {
		return nil, errors.New("session_archive_inventory_missing")
	}
	inventoryBytes, err := sessionZIPBytes(files["session-export.json"], 64<<10)
	if err != nil {
		return nil, err
	}
	var inventory sessionExportInventory
	if sessionArchiveJSON(inventoryBytes, &inventory) != nil || inventory.Schema != "capstone-session-export-v1" || !sessionPortableID.MatchString(inventory.ScenarioID) || len(inventory.Files) > 62 || inventory.ExportedUTC == "" {
		return nil, errors.New("session_archive_invalid_inventory")
	}
	stamp, err := time.Parse(time.RFC3339Nano, inventory.ExportedUTC)
	if err != nil {
		return nil, errors.New("session_archive_invalid_timestamp")
	}
	if _, offset := stamp.Zone(); offset != 0 {
		return nil, errors.New("session_archive_timestamp_not_utc")
	}
	payload := map[string][]byte{"session-export.json": inventoryBytes}
	listed := map[string]string{}
	for _, row := range inventory.Files {
		f := files[row.Path]
		if !sessionExportPath(inventory.ScenarioID, row.Path) || f == nil || listed[row.Path] != "" || !sessionArchiveSHA.MatchString(row.SHA256) || row.Bytes < 0 || uint64(row.Bytes) != f.UncompressedSize64 {
			return nil, errors.New("session_archive_nonpublic_or_invalid_inventory_entry")
		}
		limit := int64(8 << 20)
		if strings.HasSuffix(row.Path, "/events.jsonl") {
			limit = maxReplayBytes
		}
		data, err := sessionZIPBytes(f, limit)
		if err != nil {
			return nil, err
		}
		actual := fmt.Sprintf("%x", sha256.Sum256(data))
		if actual != row.SHA256 {
			return nil, errors.New("session_archive_member_sha_mismatch")
		}
		if err := sessionPublicArtifact(row.Path, data); err != nil {
			return nil, err
		}
		payload[row.Path] = data
		listed[row.Path] = row.SHA256
	}
	if len(files) != len(payload)+1 || listed["scenario-runs/"+inventory.ScenarioID+"/events.jsonl"] == "" {
		return nil, errors.New("session_archive_unlisted_or_missing_member")
	}
	listed["session-export.json"] = fmt.Sprintf("%x", sha256.Sum256(inventoryBytes))
	sums, err := sessionZIPBytes(files["SHA256SUMS"], 32<<10)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(sums), "\n"), "\n") {
		pieces := strings.SplitN(line, "  ", 2)
		if len(pieces) != 2 || seen[pieces[1]] || listed[pieces[1]] != pieces[0] || !sessionArchiveSHA.MatchString(pieces[0]) {
			return nil, errors.New("session_archive_manifest_mismatch")
		}
		seen[pieces[1]] = true
	}
	if len(seen) != len(listed) {
		return nil, errors.New("session_archive_manifest_missing_member")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, errors.New("session_archive_random_failed")
	}
	root := filepath.Join(filepath.Clean(os.TempDir()), "transfer-session-replay-"+hex.EncodeToString(nonce[:]))
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		return nil, errors.New("session_archive_temporary_collision")
	}
	if err := storageutil.EnsurePrivateDirectory(root); err != nil {
		return nil, errors.New("session_archive_private_temporary_failed")
	}
	result := &SessionArchive{root: root}
	defer func() {
		if resultErr != nil {
			if err := result.Close(); err != nil {
				resultErr = errors.Join(resultErr, err)
			}
		}
	}()
	for name, data := range payload {
		if name == "session-export.json" {
			continue
		}
		destination := filepath.Join(root, filepath.FromSlash(name))
		if !strings.HasPrefix(destination, root+string(os.PathSeparator)) {
			return nil, errors.New("session_archive_extraction_scope")
		}
		if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
			return nil, errors.New("session_archive_extract_directory_failed")
		}
		f, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return nil, errors.New("session_archive_extract_file_failed")
		}
		_, writeErr := f.Write(data)
		closeErr := f.Close()
		if writeErr != nil || closeErr != nil {
			return nil, errors.New("session_archive_extract_file_failed")
		}
	}
	id := inventory.ScenarioID
	replay := filepath.Join(root, "scenario-runs", id)
	result.Options = SessionOptions{ReplayDir: replay, CheckpointDir: replay}
	if listed["scenario-records/"+id+".hosts.json"] != "" {
		result.Options.HostsPath = filepath.Join(root, "scenario-records", id+".hosts.json")
	}
	if listed["scenario-records/"+id+".receipt.json"] != "" {
		result.Options.ReceiptPath = filepath.Join(root, "scenario-records", id+".receipt.json")
	}
	return result, nil
}
