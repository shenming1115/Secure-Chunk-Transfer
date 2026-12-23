package batch

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/qos"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/sender"
	"github.com/capstone/secure-transfer/internal/storageutil"
	"github.com/capstone/secure-transfer/internal/tlsutil"
	"github.com/capstone/secure-transfer/internal/versionstore"
)

type ServeOptions struct {
	PreflightHandler                                   http.Handler
	PreflightHandlerFactory                            func(*Plan) http.Handler
	History                                            *versionstore.Store
	StateRoot, Root, Listen, TLSCert, TLSKey, ClientCA string
	RequireClientCert                                  bool
	Conflict                                           string
	QoS                                                qos.Config
	SpaceCheck                                         func(string, uint64) error
	ReceiverLimits                                     receiver.ResourceLimits
	MaxChunkBytes                                      int64
	Security                                           SecurityOptions
}

func ServeSender(ctx context.Context, o ServeOptions, secret []byte) error {
	p, err := Load(o.StateRoot, secret, o.Security)
	if err != nil {
		return err
	}
	if time.Now().After(p.ExpiresAt) {
		return errors.New("batch expired")
	}
	if _, err := NewSecurityRuntime(p, o.Security); err != nil {
		return err
	}
	unlock, err := lockRole(o.StateRoot, "sender")
	if err != nil {
		return err
	}
	defer unlock()
	ctl, err := qos.New(o.QoS)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	var opened []*sender.Server
	defer func() {
		for _, s := range opened {
			_ = s.Close()
		}
	}()
	for _, e := range p.Entries {
		src, err := SafeJoin(o.Root, e.RelativePath)
		if err != nil {
			return err
		}
		h, n, err := HashStableFile(o.Root, e.RelativePath)
		if err != nil {
			return err
		}
		if h != e.FinalHash || n != e.Size {
			return fmt.Errorf("source %s changed; resume requires the original source bytes", e.RelativePath)
		}
		if err := ctl.Register(taskConfig(e)); err != nil {
			return err
		}
		taskID := e.TaskID
		options := sender.ServerOptions{ReadLimiter: func(ctx context.Context, r io.Reader) io.Reader { return ctl.Reader(ctx, taskID, r) }}
		var s *sender.Server
		if e.ManifestVersion >= 3 {
			m, loadErr := LoadFile(o.StateRoot, e, secret)
			if loadErr != nil {
				return loadErr
			}
			bundle, joinErr := SafeJoin(o.StateRoot, "files/"+e.TaskID+"/sender.resume.json")
			if joinErr != nil {
				return joinErr
			}
			saved, dataKey, loadErr := sender.LoadResumeState(bundle, src, o.Security.SenderWrapKey)
			if loadErr != nil {
				return loadErr
			}
			if manifest.IdentityDigest(saved) != manifest.IdentityDigest(m) || saved.ManifestSignature != m.ManifestSignature {
				clear(dataKey)
				return errors.New("Sender recovery bundle differs from signed batch manifest")
			}
			options.CapabilityVerifier = o.Security.CapabilityVerifier
			options.RequireCapabilities = p.Security.RequireCapabilities
			s, err = sender.NewSecureServerWithOptions(src, m, dataKey, options)
			clear(dataKey)
		} else {
			s, err = sender.NewServerWithOptions(src, options)
		}
		if err != nil {
			return err
		}
		opened = append(opened, s)
		prefix := "/files/" + e.TaskID
		mux.Handle(prefix+"/", http.StripPrefix(prefix, s.Handler()))
	}
	if o.PreflightHandlerFactory != nil {
		o.PreflightHandler = o.PreflightHandlerFactory(p)
	}
	if o.PreflightHandler != nil {
		mux.Handle("/batch/preflight", o.PreflightHandler)
	}
	mux.Handle("/batch/qos", NewSenderQoSHandler(p, secret, ctl))
	return serveHTTP(ctx, o, mux)
}

func ServeReceiver(ctx context.Context, o ServeOptions, secret []byte) error {
	resources, err := receiver.NewResourceBudget(o.ReceiverLimits)
	if err != nil {
		return err
	}
	p, err := Load(o.StateRoot, secret, o.Security)
	if err != nil {
		return err
	}
	if time.Now().After(p.ExpiresAt) {
		return errors.New("batch expired")
	}
	if _, err := NewSecurityRuntime(p, o.Security); err != nil {
		return err
	}
	if err := validateReceiverSecurity(p, o.Security); err != nil {
		return err
	}
	if o.History != nil && (!o.History.IndependentFrom(secret) || p.Security != nil && p.Security.ReceiverID != o.History.ReceiverID()) {
		return errors.New("history requires an independent key and the signed Receiver identity")
	}
	unlock, err := lockRole(o.StateRoot, "receiver")
	if err != nil {
		return err
	}
	defer unlock()
	if o.Conflict == "" {
		o.Conflict = "fail"
	}
	switch o.Conflict {
	case "fail", "replace", "skip-verified", "incremental":
	default:
		return errors.New("conflict must be fail, replace, skip-verified or incremental")
	}
	if p.Security != nil && (o.Conflict == "skip-verified" || o.Conflict == "incremental") && !p.Security.AllowIncrementalReuse {
		return errors.New("signed batch policy forbids incremental reuse")
	}
	dest, err := filepath.Abs(o.Root)
	if err != nil {
		return err
	}
	state, err := filepath.Abs(o.StateRoot)
	if err != nil {
		return err
	}
	if within(dest, state) || within(state, dest) {
		return errors.New("destination and batch state roots must not overlap")
	}
	// Validate the whole destination set before creating any output.
	var required uint64
	var resourceManifests []*manifest.Manifest
	allPaths := make([]string, 0, 2*len(p.Entries))
	for _, e := range p.Entries {
		allPaths = append(allPaths, e.RelativePath, stagingRelativePath(e))
		target, joinErr := SafeJoin(dest, e.RelativePath)
		if joinErr != nil {
			return joinErr
		}
		lockPath, lockErr := storageutil.WriterLockPath(target)
		if lockErr != nil {
			return lockErr
		}
		lockRel, relErr := filepath.Rel(dest, lockPath)
		if relErr != nil {
			return relErr
		}
		allPaths = append(allPaths, filepath.ToSlash(lockRel))
		if e.StorageProfile == manifest.StorageProfileErasureCoded {
			allPaths = append(allPaths, e.RelativePath+".verified-shards")
		}
	}
	if err := validatePathSet(allPaths); err != nil {
		return fmt.Errorf("destination/staging path collision: %w", err)
	}
	for _, rel := range allPaths {
		if _, err := SafeJoin(dest, rel); err != nil {
			return err
		}
	}
	for _, e := range p.Entries {
		target, err := SafeJoin(dest, e.RelativePath)
		if err != nil {
			return err
		}
		info, statErr := os.Lstat(target)
		if statErr == nil && !info.Mode().IsRegular() {
			return fmt.Errorf("destination %s is not a regular file", e.RelativePath)
		}
		if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
		ledger, err := SafeJoin(o.StateRoot, "files/"+e.TaskID+"/receiver.ledger.json")
		if err != nil {
			return err
		}
		_, ledgerErr := os.Stat(ledger)
		if statErr == nil && o.Conflict == "fail" && errors.Is(ledgerErr, os.ErrNotExist) {
			return fmt.Errorf("destination already exists: %s (choose replace or skip-verified)", e.RelativePath)
		}
		m, err := LoadFile(o.StateRoot, e, secret)
		if err != nil {
			return err
		}
		resourceManifests = append(resourceManifests, m)
		reservation := uint64(e.Size) + uint64(m.ChunkSize) + (1 << 20)
		if reservation < uint64(e.Size) {
			return errors.New("batch size overflow")
		}
		// Parity and incoming shard files coexist with the staging plaintext.
		if m.StorageProfile == manifest.StorageProfileErasureCoded {
			for _, c := range m.Chunks {
				if c.Size < 0 || uint64(c.Size) > ^uint64(0)-reservation {
					return errors.New("batch shard reservation overflow")
				}
				reservation += uint64(c.Size)
			}
		}
		if statErr == nil && (o.Conflict == "skip-verified" || o.Conflict == "incremental" || ledgerErr == nil) {
			matched, err := InspectIncrementalTarget(dest, e)
			if err != nil {
				return err
			}
			if matched {
				reservation = 0
			} else if o.Conflict == "skip-verified" {
				return fmt.Errorf("existing file %s differs from authenticated manifest", e.RelativePath)
			}
		}
		if reservation > ^uint64(0)-required {
			return errors.New("batch size overflow")
		}
		required += reservation
	}
	if err := resources.ValidateManifests(o.MaxChunkBytes, resourceManifests...); err != nil {
		return err
	}
	if o.SpaceCheck == nil {
		o.SpaceCheck = storageutil.CheckSpace
	}
	if required > 0 {
		if err := resources.CheckDiskReserve(dest, required, o.SpaceCheck); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(dest, 0700); err != nil {
		return err
	}
	mux := http.NewServeMux()
	sources := map[string]AttestationSource{}
	receiverID := "local-receiver"
	if p.Security != nil {
		receiverID = p.Security.ReceiverID
	}
	var opened []*receiver.Store
	defer func() {
		for _, s := range opened {
			_ = s.Close()
		}
	}()
	for _, e := range p.Entries {
		target, err := SafeJoin(dest, e.RelativePath)
		if err != nil {
			return err
		}
		m, err := LoadFile(o.StateRoot, e, secret)
		if err != nil {
			return err
		}
		prefix := "/files/" + e.TaskID
		if o.Conflict == "skip-verified" || o.Conflict == "incremental" {
			matched, err := InspectIncrementalTarget(dest, e)
			if err != nil {
				return err
			}
			if matched {
				if o.History != nil {
					if _, err = o.History.ObserveCurrent(ctx, e.RelativePath, versionstore.Metadata{FileID: m.FileID, FileVersion: m.FileVersion, ManifestDigest: manifest.IdentityDigest(m), SessionID: m.SessionID, Hash: m.FinalFileHash, Size: m.TotalFileSize}); err != nil {
						return err
					}
				}
				handler, err := NewIncrementalHandler(IncrementalHandlerOptions{Plan: p, Entry: e, Manifest: m, DestinationRoot: dest, ReceiverID: receiverID, Secret: secret, Skipped: true})
				if err != nil {
					return err
				}
				mux.Handle(prefix+"/", http.StripPrefix(prefix, handler))
				sources[e.TaskID] = AttestationSource{Manifest: m, Reused: true, Status: func() (receiver.SessionStatus, bool) {
					return existingContentStatus(m, secret, time.Now().UTC(), p.ExpiresAt), true
				}}
				continue
			}
			if o.Conflict == "skip-verified" {
				if _, err := os.Stat(target); err == nil {
					return fmt.Errorf("existing file %s differs from authenticated manifest", e.RelativePath)
				} else if !errors.Is(err, os.ErrNotExist) {
					return err
				}
			}
		}
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		if _, err := SafeJoin(dest, e.RelativePath); err != nil {
			return err
		}
		ledger, err := SafeJoin(o.StateRoot, "files/"+e.TaskID+"/receiver.ledger.json")
		if err != nil {
			return err
		}
		stage, err := SafeJoin(dest, stagingRelativePath(e))
		if err != nil {
			return err
		}
		options := receiver.StoreOptions{ResourceBudget: resources, MaxChunkBytes: o.MaxChunkBytes, LedgerPath: ledger, StagingPath: stage, Retention: time.Until(p.ExpiresAt), RequirePeerIdentity: o.RequireClientCert, SpaceCheck: o.SpaceCheck}
		options.History, options.HistoryRelativePath = o.History, e.RelativePath
		if p.Security != nil {
			options.ReceiverID = receiverID
			options.ReceiverPrivateKeyring = o.Security.ReceiverPrivateKeys
			options.RequireKeyEnvelope = p.Security.Encrypted
			options.EvidenceSigningKey = o.Security.ReceiverSigningKey
			options.EvidenceKeyID = p.Security.ReceiverEvidenceKeyID
			options.RequireProvenanceV2 = true
			options.AgentPublicKeyring = o.Security.AgentKeys
			options.RequireAgentSignatures = true
			options.CapabilityVerifier = o.Security.CapabilityVerifier
			options.RequireCapabilities = p.Security.RequireCapabilities
		}
		store, err := receiver.NewStoreWithOptions(target, secret, options, m)
		if err != nil {
			return fmt.Errorf("receiver %s: %w", e.RelativePath, err)
		}
		opened = append(opened, store)
		handler, err := NewIncrementalHandler(IncrementalHandlerOptions{Plan: p, Entry: e, Manifest: m, DestinationRoot: dest, ReceiverID: receiverID, Secret: secret, Handler: store.Handler(), Status: store.SessionStatus})
		if err != nil {
			return err
		}
		mux.Handle(prefix+"/", http.StripPrefix(prefix, handler))
		sources[e.TaskID] = AttestationSource{Manifest: m, Status: func() (receiver.SessionStatus, bool) { return store.SessionStatus(m.SessionID) }}
	}
	if p.Version == SecureVersion {
		handler, err := NewAttestationHandler(p, dest, sources, secret, o.Security)
		if err != nil {
			return err
		}
		mux.Handle("/batch/attestation", handler)
	}
	mux.Handle(HistoryManagementPath, NewHistoryHandler(p, o.History))
	if o.PreflightHandlerFactory != nil {
		o.PreflightHandler = o.PreflightHandlerFactory(p)
	}
	if o.PreflightHandler != nil {
		mux.Handle("/batch/preflight", o.PreflightHandler)
	}
	return serveHTTP(ctx, o, mux)
}

func stagingRelativePath(e Entry) string {
	dir := path.Dir(e.RelativePath)
	name := ".batch-stage." + e.TaskID + ".partial"
	if dir == "." {
		return name
	}
	return dir + "/" + name
}

func completedStatus(p *Plan, m *manifest.Manifest, secret []byte) receiver.SessionStatus {
	s := existingContentStatus(m, secret, time.Now().UTC(), p.ExpiresAt)
	if m.FormatVersion == 2 {
		s.Version = 2
		s.SatisfiedChunks = nil
		s.Signature = transfercrypto.SignStatus(secret, s.AuthFields())
	}
	return s
}
func taskConfig(e Entry) qos.TaskConfig {
	return qos.TaskConfig{ID: e.TaskID, Priority: e.Priority, Weight: e.Weight, MaxInFlight: e.MaxInFlight, RateBytesPerSecond: e.RateBytesPerSecond}
}
func serveHTTP(ctx context.Context, o ServeOptions, h http.Handler) error {
	if (o.TLSCert == "") != (o.TLSKey == "") {
		return errors.New("both TLS certificate and key are required")
	}
	if o.RequireClientCert && o.TLSCert == "" {
		return errors.New("client certificate enforcement requires HTTPS")
	}
	config, err := tlsutil.ServerTLSConfig(o.ClientCA, o.RequireClientCert)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", o.Listen)
	if err != nil {
		return err
	}
	if o.TLSCert != "" {
		pair, err := tls.LoadX509KeyPair(o.TLSCert, o.TLSKey)
		if err != nil {
			listener.Close()
			return err
		}
		config.Certificates = []tls.Certificate{pair}
		listener = tls.NewListener(listener, config)
	}
	s := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 1 << 20, TLSConfig: config}
	stopped := make(chan struct{})
	defer close(stopped)
	go func() {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = s.Shutdown(shutdown)
		case <-stopped:
		}
	}()
	err = s.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
