package receiver

import (
	"github.com/capstone/secure-transfer/internal/evidence"
	"github.com/capstone/secure-transfer/internal/protocol"
	"time"
)

// Early stream/parser rejection occurs outside Store.mu, but receipts read maps.
func (s *Store) rejectedUnlocked(req UploadRequest, reason protocol.RejectionReason) UploadResponse {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rejected(req, reason)
}

// Called under Store.mu. This flag is internal, never deserialized from a request.
func (s *Store) verifyContentSource(req *UploadRequest, actual string) {
	req.observedPayloadHash = actual
	req.contentSourceAuthenticated = false
	session := s.sessions[req.SessionID]
	if session == nil || !s.validAssignment(*req) {
		return
	}
	if !session.expiresAt.IsZero() && time.Now().After(session.expiresAt) {
		return
	}
	chunk, ok := session.chunks[req.ChunkIndex]
	if req.ContentProof != nil && req.ContentProof.ProtocolVersion == 3 {
		if !s.requireProvenanceV2 {
			return
		}
		expected, err := evidence.VerifyBoundContent(s.agentKeyring, req.ContentProof, session.manifest, req.AgentID, req.ChunkIndex, req.Attempt, actual, s.receiverID, time.Now().UTC())
		if err != nil || !ok {
			return
		}
		w := req.ContentProof.ExpectedChunk
		if req.FileID != session.manifest.FileID || req.FileVersion != session.manifest.FileVersion || req.Offset != w.Offset || req.Size != w.Size || req.Nonce != w.Nonce || req.BLAKE3Hash != expected || req.GroupID != w.GroupID || req.ShardIndex != w.ShardIndex || req.ShardRole != w.ShardRole {
			return
		}
		req.contentSourceAuthenticated = true
		return
	}
	if !ok || req.FileID != session.manifest.FileID || req.FileVersion != session.manifest.FileVersion || req.Offset != chunk.Offset || req.Size != chunk.Size || req.Nonce != chunk.Nonce || req.BLAKE3Hash != chunk.BLAKE3Hash {
		return
	}
	req.contentSourceAuthenticated = evidence.VerifyContentProof(s.agentKeyring, req.ContentProof, session.manifest, req.AgentID, req.ChunkIndex, req.Attempt, actual, time.Now().UTC()) == nil
}
