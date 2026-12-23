package sender

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/capstone/secure-transfer/internal/capability"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/qos"
)

type Server struct {
	file                *os.File
	size                int64
	mux                 *http.ServeMux
	manifest            *manifest.Manifest
	dataKey             []byte
	secureChunks        []protocol.Chunk
	capabilities        *capability.Verifier
	requireCapabilities bool
	readLimiter         func(context.Context, io.Reader) io.Reader
}

type ServerOptions struct {
	CapabilityVerifier  *capability.Verifier
	RequireCapabilities bool
	RateBytesPerSecond  int64
	RateBurstBytes      int64
	ReadLimiter         func(context.Context, io.Reader) io.Reader
}

func NewSecureServer(path string, m *manifest.Manifest, dataKey []byte) (*Server, error) {
	return NewSecureServerWithOptions(path, m, dataKey, ServerOptions{})
}

func NewSecureServerWithOptions(path string, m *manifest.Manifest, dataKey []byte, options ServerOptions) (*Server, error) {
	s, err := NewServerWithOptions(path, options)
	if err != nil {
		return nil, err
	}
	if m == nil || m.FormatVersion < 3 {
		s.Close()
		return nil, errors.New("secure sender requires a v3 manifest")
	}
	if m.Encryption.Enabled && len(dataKey) != transfercrypto.DataKeySize {
		s.Close()
		return nil, errors.New("encrypted manifest requires a 32-byte data key")
	}
	if m.StorageProfile == manifest.StorageProfileErasureCoded {
		configured, configureErr := configureErasureSecureServer(s, m, dataKey)
		if configureErr == nil {
			configured.capabilities, configured.requireCapabilities = options.CapabilityVerifier, options.RequireCapabilities
		}
		return configured, configureErr
	}
	chunks := make([]protocol.Chunk, len(m.Chunks))
	for i, descriptor := range m.Chunks {
		plain := make([]byte, descriptor.PlaintextSize)
		if _, err := s.file.ReadAt(plain, descriptor.Offset); err != nil && err != io.EOF {
			s.Close()
			return nil, err
		}
		chunk := descriptor
		chunk.PlaintextHash = transfercrypto.BLAKE3Hex(plain)
		payload := plain
		if m.Encryption.Enabled {
			nonce, decodeErr := base64.RawURLEncoding.DecodeString(chunk.AEADNonce)
			if decodeErr != nil {
				s.Close()
				return nil, decodeErr
			}
			fields := transfercrypto.ChunkAADFields{ManifestID: m.ManifestID, SessionID: m.SessionID, FileID: m.FileID, FileVersion: m.FileVersion, ChunkIndex: chunk.Index, Offset: chunk.Offset, PlaintextSize: chunk.PlaintextSize}
			payload, err = transfercrypto.EncryptChunk(dataKey, nonce, plain, fields)
			if err != nil {
				s.Close()
				return nil, err
			}
		}
		chunk.Size = int64(len(payload))
		chunk.PayloadHash = transfercrypto.BLAKE3Hex(payload)
		chunk.BLAKE3Hash = chunk.PayloadHash
		if m.VerificationMode == manifest.VerificationFullList && (chunk.PayloadHash != descriptor.PayloadHash || chunk.PlaintextHash != descriptor.PlaintextHash) {
			s.Close()
			return nil, fmt.Errorf("source file no longer matches manifest at chunk %d", i)
		}
		chunks[i] = chunk
	}
	root, proofs, err := manifest.MerkleV3(m.ManifestID, m.SessionID, m.FileID, m.FileVersion, chunks)
	if err != nil && m.TotalChunks > 0 {
		s.Close()
		return nil, err
	}
	if m.TotalChunks > 0 && root != m.MerkleRoot {
		s.Close()
		return nil, errors.New("source file Merkle root does not match manifest")
	}
	for i := range chunks {
		chunks[i].MerkleProof = proofs[i]
	}
	s.manifest, s.dataKey, s.secureChunks = m, append([]byte(nil), dataKey...), chunks
	s.capabilities, s.requireCapabilities = options.CapabilityVerifier, options.RequireCapabilities
	return s, nil
}

func NewServer(path string) (*Server, error) {
	return NewServerWithOptions(path, ServerOptions{})
}

func NewServerWithOptions(path string, options ServerOptions) (*Server, error) {
	limiter, err := qos.NewLimiter(options.RateBytesPerSecond, options.RateBurstBytes)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}

	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if info.IsDir() {
		_ = f.Close()
		return nil, fmt.Errorf("%s is a directory", path)
	}

	s := &Server{file: f, size: info.Size(), mux: http.NewServeMux()}
	s.readLimiter = options.ReadLimiter
	if options.RateBytesPerSecond > 0 {
		prior := s.readLimiter
		s.readLimiter = func(ctx context.Context, r io.Reader) io.Reader {
			if prior != nil {
				r = prior(ctx, r)
			}
			return limiter.Reader(ctx, r)
		}
	}
	s.mux.HandleFunc("GET /health", s.handleHealth)
	s.mux.HandleFunc("GET /chunk", s.handleChunk)
	return s, nil
}

func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) Close() error {
	return s.file.Close()
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) handleChunk(w http.ResponseWriter, r *http.Request) {
	if s.manifest != nil {
		s.handleSecureChunk(w, r)
		return
	}
	offset, size, err := parseRange(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if offset > s.size || size > s.size-offset {
		http.Error(w, "requested range is out of bounds", http.StatusRequestedRangeNotSatisfiable)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))

	var reader io.Reader = io.NewSectionReader(s.file, offset, size)
	if s.readLimiter != nil {
		reader = s.readLimiter(r.Context(), reader)
	}
	if _, err := io.Copy(w, reader); err != nil {
		if r.Context().Err() != nil {
			return
		}
		http.Error(w, "failed to read chunk", http.StatusInternalServerError)
		return
	}
}

func (s *Server) handleSecureChunk(w http.ResponseWriter, r *http.Request) {
	index, err := strconv.Atoi(r.URL.Query().Get("chunk_index"))
	if err != nil || index < 0 || index >= len(s.secureChunks) {
		http.Error(w, "invalid chunk_index", http.StatusBadRequest)
		return
	}
	chunk := s.secureChunks[index]
	encoded := r.Header.Get(capability.Header)
	if encoded == "" {
		if s.requireCapabilities {
			http.Error(w, "capability required", http.StatusForbidden)
			return
		}
	} else {
		token, decodeErr := capability.Decode(encoded)
		if decodeErr != nil || s.capabilities == nil {
			http.Error(w, "invalid capability", http.StatusForbidden)
			return
		}
		claims := token.Claims
		if r.Header.Get(capability.AgentIDHeader) != claims.AgentID || r.Header.Get(capability.AgentKeyIDHeader) != claims.AgentKeyID {
			http.Error(w, "capability Agent binding mismatch", http.StatusForbidden)
			return
		}
		profile := s.manifest.StorageProfile
		if profile == "" {
			profile = manifest.StorageProfileReplicated
		}
		expected := capability.Context{AgentID: claims.AgentID, AgentKeyID: claims.AgentKeyID, SessionID: s.manifest.SessionID, ManifestDigest: manifest.IdentityDigest(s.manifest), StorageProfile: profile, GroupID: chunk.GroupID, ChunkIndex: chunk.Index, ShardIndex: chunk.ShardIndex, ShardRole: chunk.ShardRole, AssignmentID: claims.AssignmentID, Attempt: claims.Attempt}
		if _, verifyErr := s.capabilities.Validate(encoded, expected, capability.OperationFetch, time.Now().UTC(), true); verifyErr != nil {
			http.Error(w, "invalid capability", http.StatusForbidden)
			return
		}
	}
	payload, err := s.securePayload(chunk)
	if err != nil {
		http.Error(w, "failed to prepare secure chunk", http.StatusInternalServerError)
		return
	}
	metadata, _ := json.Marshal(chunk)
	w.Header().Set(protocol.ChunkMetadataHeader, base64.RawURLEncoding.EncodeToString(metadata))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	var reader io.Reader = bytes.NewReader(payload)
	if s.readLimiter != nil {
		reader = s.readLimiter(r.Context(), reader)
	}
	_, _ = io.Copy(w, reader)
}

func parseRange(r *http.Request) (int64, int64, error) {
	q := r.URL.Query()
	offset, err := strconv.ParseInt(q.Get("offset"), 10, 64)
	if err != nil || offset < 0 {
		return 0, 0, errors.New("invalid offset")
	}

	size, err := strconv.ParseInt(q.Get("size"), 10, 64)
	if err != nil || size <= 0 {
		return 0, 0, errors.New("invalid size")
	}

	return offset, size, nil
}
