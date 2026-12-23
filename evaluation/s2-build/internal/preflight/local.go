package preflight

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/sender"
	"github.com/capstone/secure-transfer/internal/storageutil"
)

func local(ctx context.Context, o Options) (Report, *batch.Plan) {
	role := o.Role
	if role == "" {
		role = "coordinator"
	}
	r := Report{Version: Version, GeneratedAt: time.Now().UTC(), Checks: []Check{}, Agents: []Agent{}}
	if role != "coordinator" && role != "sender" && role != "receiver" {
		r.add("configuration", role, "fail", "invalid_role", true)
		return r, nil
	}
	p, err := batch.Load(o.StateRoot, o.Secret, o.Security)
	if err != nil {
		r.add("signed_plan", role, "fail", "plan_or_identity_invalid", true)
		return r, nil
	}
	r.BatchID, r.PlanDigest = p.BatchID, p.Digest()
	if !time.Now().Before(p.ExpiresAt) {
		r.add("signed_plan", role, "fail", "plan_expired", true)
		return r, nil
	}
	rt, err := batch.NewSecurityRuntime(p, o.Security)
	if err != nil {
		r.add("signed_plan", role, "fail", "current_authorization_invalid", true)
		return r, nil
	}
	if role == "coordinator" {
		if err := rt.ValidateIssuer(); err != nil {
			r.add("capability_issuer", role, "fail", "capability_issuer_invalid", true)
		} else {
			r.add("capability_issuer", role, "pass", "policy_checked", true)
		}
	}
	if role == "receiver" {
		if err := batch.ValidateReceiverConfiguration(p, o.Security); err != nil {
			r.add("receiver_private_identity", role, "fail", "receiver_private_identity_unavailable", true)
			return r, p
		}
		r.add("receiver_private_identity", role, "pass", "receiver_startup_identity_verified", true)
	}
	r.add("signed_plan", role, "pass", "plan_profiles_and_current_identities_verified", true)
	rootProbe(&r, "state_access", role, o.StateRoot, true)
	var required uint64 = uint64(len(p.Entries))*65536 + (1 << 20)
	var destRequired, historyRequired uint64
	for _, e := range p.Entries {
		if err := ctx.Err(); err != nil {
			r.add("operation", role, "unknown", "cancelled", true)
			return r, p
		}
		m, err := batch.LoadFile(o.StateRoot, e, o.Secret)
		if err != nil {
			r.add("manifest_profiles", role, "fail", "manifest_binding_invalid", true)
			return r, p
		}
		if role == "sender" {
			path, err := batch.SafeJoin(o.SourceRoot, e.RelativePath)
			if err != nil {
				r.add("source_content", role, "fail", "source_path_unsafe", true)
				return r, p
			}
			hash, size, err := batch.HashStableFile(o.SourceRoot, e.RelativePath)
			if err != nil || size != e.Size || hash != e.FinalHash {
				r.add("source_content", role, "fail", "source_changed_or_unreadable", true)
				return r, p
			}
			if m.FormatVersion >= 3 {
				state, err := batch.SafeJoin(o.StateRoot, "files/"+e.TaskID+"/sender.resume.json")
				if err != nil {
					r.add("source_content", role, "fail", "resume_path_unsafe", true)
					return r, p
				}
				saved, key, err := sender.LoadResumeState(state, path, o.Security.SenderWrapKey)
				clear(key)
				if err != nil || manifest.IdentityDigest(saved) != manifest.IdentityDigest(m) || saved.ManifestSignature != m.ManifestSignature {
					r.add("source_content", role, "fail", "encrypted_resume_binding_invalid", true)
					return r, p
				}
			}
		}
		if role == "receiver" {
			if o.Conflict != "" && o.Conflict != "fail" && o.Conflict != "replace" && o.Conflict != "skip-verified" && o.Conflict != "incremental" {
				r.add("destination_paths", role, "fail", "conflict_policy_invalid", true)
				return r, p
			}
			if p.Security != nil && (o.Conflict == "incremental" || o.Conflict == "skip-verified") && !p.Security.AllowIncrementalReuse {
				r.add("destination_paths", role, "fail", "signed_policy_forbids_reuse", true)
				return r, p
			}
			path, err := batch.SafeJoin(o.DestinationRoot, e.RelativePath)
			if err != nil {
				r.add("destination_paths", role, "fail", "destination_path_unsafe", true)
				return r, p
			}
			for _, rel := range []string{e.RelativePath + ".batch-stage." + e.TaskID + ".partial", e.RelativePath + ".verified-shards"} {
				if _, err := batch.SafeJoin(o.DestinationRoot, rel); err != nil {
					r.add("destination_paths", role, "fail", "staging_path_unsafe", true)
					return r, p
				}
			}
			fi, statErr := os.Lstat(path)
			if statErr == nil && !fi.Mode().IsRegular() {
				r.add("destination_paths", role, "fail", "destination_not_regular", true)
				return r, p
			}
			if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
				r.add("destination_paths", role, "fail", "destination_unreadable", true)
				return r, p
			}
			ledger, err := batch.SafeJoin(o.StateRoot, "files/"+e.TaskID+"/receiver.ledger.json")
			if err != nil {
				r.add("destination_paths", role, "fail", "ledger_path_unsafe", true)
				return r, p
			}
			_, ledgerErr := os.Lstat(ledger)
			if statErr == nil && (o.Conflict == "" || o.Conflict == "fail") && errors.Is(ledgerErr, os.ErrNotExist) {
				r.add("destination_paths", role, "fail", "destination_conflict", true)
				return r, p
			}
			reservation := uint64(e.Size) + uint64(m.ChunkSize) + (1 << 20)
			if e.Size < 0 || m.ChunkSize < 0 || reservation < uint64(e.Size) {
				r.add("space_budget", role, "fail", "size_overflow", true)
				return r, p
			}
			if m.StorageProfile == manifest.StorageProfileErasureCoded {
				for _, c := range m.Chunks {
					if c.Size < 0 || !addBytes(&reservation, uint64(c.Size)) {
						r.add("space_budget", role, "fail", "size_overflow", true)
						return r, p
					}
				}
			}
			if statErr == nil && (o.Conflict == "incremental" || o.Conflict == "skip-verified" || ledgerErr == nil) {
				matched, err := batch.InspectIncrementalTarget(o.DestinationRoot, e)
				if err != nil {
					r.add("destination_paths", role, "fail", "destination_changed_during_hash", true)
					return r, p
				}
				if matched {
					reservation = 0
				} else if o.Conflict == "skip-verified" {
					r.add("destination_paths", role, "fail", "destination_content_differs", true)
					return r, p
				}
			}
			if !addBytes(&destRequired, reservation) {
				r.add("space_budget", role, "fail", "size_overflow", true)
				return r, p
			}
			if o.History != nil {
				n, err := o.History.EstimateAdditionalBytes(e.RelativePath, e.Size)
				if err != nil || !addBytes(&historyRequired, n) {
					r.add("history_budget", role, "fail", "history_estimate_failed", true)
					return r, p
				}
			}
		}
	}
	r.add("manifest_profiles", role, "pass", "all_manifest_bindings_verified", true)
	if role == "sender" {
		rootProbe(&r, "source_access", role, o.SourceRoot, false)
		r.add("source_content", role, "pass", "full_content_and_resume_verified", true)
	}
	if role == "receiver" {
		rootProbe(&r, "destination_access", role, o.DestinationRoot, true)
		r.add("destination_paths", role, "pass", "targets_and_staging_checked", true)
		if o.HistoryDirectory != "" && o.History == nil {
			r.add("history_budget", role, "unknown", "history_estimator_unavailable", true)
		}
		if o.History != nil {
			rootProbe(&r, "history_access", role, o.HistoryDirectory, true)
			r.add("history_budget", role, "pass", "fresh_old_content_and_index_reserved", true)
		}
	}
	budgets := []spaceBudget{{id: "state_space", path: o.StateRoot, required: required}}
	if role == "receiver" {
		budgets = append(budgets, spaceBudget{id: "destination_space", path: o.DestinationRoot, required: destRequired})
		if o.History != nil {
			budgets = append(budgets, spaceBudget{id: "history_space", path: o.HistoryDirectory, required: historyRequired})
		}
	}
	groupedSpace(&r, role, budgets...)
	return r, p
}

func addBytes(total *uint64, n uint64) bool {
	if n > ^uint64(0)-*total {
		return false
	}
	*total += n
	return true
}
func space(r *Report, id, role, path string, required uint64) {
	available, err := storageutil.AvailableBytes(path)
	c := Check{ID: id, Role: role, Required: true, RequiredBytes: &required}
	if err != nil {
		c.Status = "unknown"
		c.Code = "free_space_unavailable"
	} else {
		c.AvailableBytes = &available
		c.Status = "pass"
		c.Code = "conservative_aggregate_reserved"
		if available < required {
			c.Status = "fail"
			c.Code = "insufficient_space"
		}
	}
	r.Checks = append(r.Checks, c)
}
func rootProbe(r *Report, id, role, root string, write bool) {
	if root == "" {
		r.add(id, role, "unknown", "root_not_configured", true)
		return
	}
	if err := probeDirectory(root, write); err != nil {
		code := "directory_access_or_safety_failed"
		status := "fail"
		if errors.Is(err, os.ErrNotExist) {
			status = "unknown"
			code = "directory_not_created_yet"
		}
		r.add(id, role, status, code, true)
		return
	}
	code := "read_access_verified"
	if write {
		code = "temporary_write_sync_replace_verified"
	}
	r.add(id, role, "pass", code, true)
}

// probeDirectory touches only random files it creates. Cleanup verifies file
// identity before unlinking; it never removes an existing destination/history.
func probeDirectory(root string, write bool) error {
	abs, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	if _, err = batch.SafeJoin(abs, ".preflight-safety-check"); err != nil {
		return err
	}
	dir, err := os.Open(abs)
	if err != nil {
		return err
	}
	fi, err := dir.Stat()
	if err != nil || !fi.IsDir() {
		_ = dir.Close()
		return errors.New("not a directory")
	}
	_, err = dir.Readdirnames(1)
	_ = dir.Close()
	if err != nil && err.Error() != "EOF" {
		return err
	}
	if !write {
		return nil
	}
	f, err := os.CreateTemp(abs, ".preflight-*")
	if err != nil {
		return err
	}
	source := f.Name()
	owned, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	cleanup := func(path string) {
		if current, err := os.Lstat(path); err == nil && current.Mode().IsRegular() && os.SameFile(owned, current) {
			_ = os.Remove(path)
		}
	}
	defer cleanup(source)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write([]byte("secure-transfer preflight temporary probe\n"))
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	// The second name derives from the cryptographically random temp name;
	// O_EXCL establishes ownership before AtomicReplace replaces that file.
	destination := source + ".replace"
	d, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	destIdentity, err := d.Stat()
	closeErr = d.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	defer func() {
		if current, err := os.Lstat(destination); err == nil && current.Mode().IsRegular() && (os.SameFile(owned, current) || os.SameFile(destIdentity, current)) {
			_ = os.Remove(destination)
		}
	}()
	if _, err = batch.SafeJoin(abs, filepath.Base(source)); err != nil {
		return err
	}
	if _, err = batch.SafeJoin(abs, filepath.Base(destination)); err != nil {
		return err
	}
	if err = storageutil.AtomicReplace(source, destination); err != nil {
		return err
	}
	b, err := os.ReadFile(destination)
	if err != nil {
		return err
	}
	if !bytes.Equal(b, []byte("secure-transfer preflight temporary probe\n")) {
		return errors.New("probe content changed")
	}
	return nil
}
