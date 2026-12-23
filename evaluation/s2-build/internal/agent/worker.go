package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/capstone/secure-transfer/internal/capability"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
)

type Worker struct {
	EvidenceProvenanceV2 bool
	EvidenceProvenance   bool
	ID                   string
	Client               *http.Client
	Faults               *FaultInjector

	replayMu        sync.Mutex
	lastTask        protocol.ChunkTask
	lastData        []byte
	hasLast         bool
	agentKeyID      string
	agentPrivateKey ed25519.PrivateKey
}

func (w *Worker) SetAgentIdentity(keyID string, key ed25519.PrivateKey) {
	w.agentKeyID = keyID
	w.agentPrivateKey = append(ed25519.PrivateKey(nil), key...)
}

func NewWorker(id string, client *http.Client) *Worker {
	return NewWorkerWithFaults(id, client, nil)
}

func NewWorkerWithFaults(id string, client *http.Client, faults *FaultInjector) *Worker {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &Worker{ID: id, Client: client, Faults: faults}
}

func (w *Worker) ShouldDropTask() bool {
	return w.Faults != nil && w.Faults.ShouldDrop()
}

func (w *Worker) ProcessTask(ctx context.Context, task protocol.ChunkTask) (result protocol.ChunkResult) {
	started := time.Now()
	result = protocol.ChunkResult{
		ProtocolVersion: 2,
		TraceID:         task.TraceID,
		ManifestID:      task.ManifestID,
		ManifestDigest:  task.ManifestDigest,
		FileID:          task.FileID,
		SessionID:       task.SessionID,
		ChunkIndex:      task.Chunk.Index,
		Attempt:         task.Attempt,
		AgentID:         w.ID,
		CapabilityToken: task.CapabilityToken,
		StartedAt:       started,
	}
	defer func() {
		result.CompletedAt = time.Now()
		result.DurationMS = result.CompletedAt.Sub(started).Milliseconds()
		if len(w.agentPrivateKey) == ed25519.PrivateKeySize {
			result.AgentKeyID = w.agentKeyID
			result.RequestID, _ = transfercrypto.NewRequestID()
			result.AgentSignature = transfercrypto.SignAgentResult(w.agentPrivateKey, result)
		}
	}()

	if delay := w.Faults.SlowDelay(); delay > 0 {
		time.Sleep(delay)
	}

	if w.Faults != nil && w.Faults.ShouldForgeCompleted() {
		w.Faults.record("forge_completed", "", task)
		result.Status = protocol.ResultCompleted
		result.ReceiverStatus = string(protocol.ResultAccepted)
		result.Error = "fault injection: forged completed result without receiver receipt"
		w.applyStaleDelay()
		return
	}
	config := w.Faults.Config()
	if w.EvidenceProvenanceV2 != (task.EvidenceProtocol == 2) || (w.EvidenceProvenanceV2 && (task.EvidenceDestination == "" || task.AgentHint != w.ID)) {
		result.Status = protocol.ResultFailed
		result.Error = "evidence protocol negotiation failed"
		return
	}
	if !w.EvidenceProvenance && !w.EvidenceProvenanceV2 && config.TamperRate <= 0 && config.ReplayRate <= 0 && config.MetadataTamperRate <= 0 && config.OnOffPeriod <= 0 && config.ClaimedAgentID == "" && config.StaleContentRate <= 0 && config.StaleBundleRate <= 0 {
		uploadResp, err := w.transferChunkStream(ctx, task)
		if err != nil {
			result.Status = protocol.ResultFailed
			result.Error = err.Error()
			w.applyStaleDelay()
			return
		}
		if uploadResp.Receipt == nil {
			result.Status = protocol.ResultFailed
			result.Error = "receiver response missing receipt"
			w.applyStaleDelay()
			return
		}
		result.ReceiverStatus = string(uploadResp.Status)
		result.ReceiverReason = uploadResp.Reason
		result.Receipt = uploadResp.Receipt
		if uploadResp.Status == protocol.ResultAccepted {
			result.Status = protocol.ResultCompleted
		} else {
			result.Status = protocol.ResultRejected
			result.Reason = uploadResp.Reason
		}
		w.applyStaleDelay()
		return
	}

	chunk, deliveredTask, err := w.downloadChunk(ctx, task)
	if err != nil {
		result.Status = protocol.ResultFailed
		result.Error = err.Error()
		w.applyStaleDelay()
		return
	}

	uploadTask := deliveredTask
	if w.EvidenceProvenanceV2 && !transfercrypto.VerifyBLAKE3Hex(chunk, deliveredTask.Chunk.BLAKE3Hash) {
		result.Status = protocol.ResultFailed
		result.Error = "download representation mismatch"
		return
	}
	uploadData := chunk
	// New S2 injections never set result.Error, so they add no oracle signal
	// to what the Coordinator receives.
	if w.Faults != nil && w.Faults.ShouldReplay() {
		if replayTask, replayData, ok := w.lastReplay(); ok {
			uploadTask = replayTask
			uploadData = replayData
			result.Error = "fault injection: replayed previous upload metadata"
			w.Faults.record("replay", "", task)
		}
	} else if w.Faults != nil && w.Faults.ShouldStaleBundle() {
		if staleTask, staleData, ok := config.StaleBundle.upload(deliveredTask); ok {
			uploadTask, uploadData = staleTask, staleData
			w.Faults.record("stale_bundle", "", task)
		}
	} else if w.Faults != nil && w.Faults.ShouldStaleContent() {
		if staleData, ok := staleContent(config.StaleContent, deliveredTask.Chunk); ok {
			uploadData = staleData
			w.Faults.record("stale_content", "", task)
		}
	} else if w.Faults != nil && w.Faults.ShouldTamper() {
		uploadData = TamperBytes(chunk)
		w.Faults.record("tamper", "", task)
	}
	if w.Faults != nil && w.Faults.ShouldTamperMetadata() {
		uploadTask = tamperMetadata(uploadTask, config.MetadataTamperField)
		result.Error = "fault injection: modified authenticated chunk metadata"
		field := config.MetadataTamperField
		if field == "" {
			field = "offset"
		}
		w.Faults.record("metadata_tamper", field, task)
	}

	uploadResp, err := w.uploadChunk(ctx, uploadTask, uploadData)
	if err != nil {
		result.Status = protocol.ResultFailed
		result.Error = err.Error()
		w.applyStaleDelay()
		return
	}
	w.saveReplay(task, chunk)
	if uploadResp.Receipt == nil {
		result.Status = protocol.ResultFailed
		result.Error = "receiver response missing receipt"
		w.applyStaleDelay()
		return
	}

	result.ReceiverStatus = string(uploadResp.Status)
	result.ReceiverReason = uploadResp.Reason
	result.Receipt = uploadResp.Receipt
	if uploadResp.Status == protocol.ResultAccepted {
		result.Status = protocol.ResultCompleted
		w.applyStaleDelay()
		return
	}

	result.Status = protocol.ResultRejected
	result.Reason = uploadResp.Reason
	w.applyStaleDelay()
	return
}

func (w *Worker) transferChunkStream(ctx context.Context, task protocol.ChunkTask) (receiver.UploadResponse, error) {
	endpoint, err := url.Parse(strings.TrimRight(task.SenderURL, "/") + "/chunk")
	if err != nil {
		return receiver.UploadResponse{}, err
	}
	q := endpoint.Query()
	q.Set("offset", strconv.FormatInt(task.Chunk.Offset, 10))
	q.Set("size", strconv.FormatInt(task.Chunk.Size, 10))
	q.Set("chunk_index", strconv.Itoa(task.Chunk.Index))
	endpoint.RawQuery = q.Encode()
	downloadReq, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return receiver.UploadResponse{}, err
	}
	if task.CapabilityToken != "" {
		downloadReq.Header.Set(capability.Header, task.CapabilityToken)
		downloadReq.Header.Set(capability.AgentIDHeader, w.ID)
		downloadReq.Header.Set(capability.AgentKeyIDHeader, w.agentKeyID)
	}
	downloadResp, err := w.Client.Do(downloadReq)
	if err != nil {
		return receiver.UploadResponse{}, err
	}
	defer downloadResp.Body.Close()
	if downloadResp.StatusCode != http.StatusOK {
		return receiver.UploadResponse{}, fmt.Errorf("sender returned HTTP %d", downloadResp.StatusCode)
	}
	if encoded := downloadResp.Header.Get(protocol.ChunkMetadataHeader); encoded != "" {
		metadataJSON, decodeErr := base64.RawURLEncoding.DecodeString(encoded)
		if decodeErr != nil {
			return receiver.UploadResponse{}, fmt.Errorf("invalid sender chunk metadata encoding")
		}
		var delivered protocol.Chunk
		if json.Unmarshal(metadataJSON, &delivered) != nil || delivered.Index != task.Chunk.Index || delivered.Offset != task.Chunk.Offset || delivered.Size != task.Chunk.Size || delivered.Nonce != task.Chunk.Nonce || delivered.AEADNonce != task.Chunk.AEADNonce {
			return receiver.UploadResponse{}, fmt.Errorf("sender chunk metadata does not match authenticated task")
		}
		delivered.HMACSignature = task.Chunk.HMACSignature
		task.Chunk = delivered
	}

	pipeReader, pipeWriter := io.Pipe()
	multipartWriter := multipart.NewWriter(pipeWriter)
	writeDone := make(chan error, 1)
	go func() {
		fields := w.uploadFields(w.claimedAgentID(), task)
		for key, value := range fields {
			if err := multipartWriter.WriteField(key, value); err != nil {
				_ = pipeWriter.CloseWithError(err)
				writeDone <- err
				return
			}
		}
		part, err := multipartWriter.CreateFormFile("chunk", "chunk.bin")
		if err == nil {
			// S2 slow-but-honest Agent: the token bucket throttles the same
			// streaming path every other honest Agent uses (review B3).
			var body io.Reader = downloadResp.Body
			if w.Faults.rateLimited() {
				body = w.Faults.config.RateLimit.Reader(ctx, downloadResp.Body)
			}
			var copied int64
			copied, err = io.CopyN(part, body, task.Chunk.Size)
			if err == nil && copied != task.Chunk.Size {
				err = io.ErrUnexpectedEOF
			}
		}
		if closeErr := multipartWriter.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			_ = pipeWriter.CloseWithError(err)
		} else {
			err = pipeWriter.Close()
		}
		writeDone <- err
	}()
	uploadReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(task.ReceiverURL, "/")+"/upload-chunk", pipeReader)
	if err != nil {
		_ = pipeReader.Close()
		return receiver.UploadResponse{}, err
	}
	uploadReq.Header.Set("Content-Type", multipartWriter.FormDataContentType())
	uploadResp, err := w.Client.Do(uploadReq)
	if err != nil {
		_ = pipeReader.CloseWithError(err)
		<-writeDone
		return receiver.UploadResponse{}, err
	}
	defer uploadResp.Body.Close()
	if writeErr := <-writeDone; writeErr != nil {
		return receiver.UploadResponse{}, writeErr
	}
	var decoded receiver.UploadResponse
	if err := json.NewDecoder(uploadResp.Body).Decode(&decoded); err != nil {
		return receiver.UploadResponse{}, err
	}
	if uploadResp.StatusCode >= 500 {
		return receiver.UploadResponse{}, fmt.Errorf("receiver returned HTTP %d", uploadResp.StatusCode)
	}
	return decoded, nil
}

func uploadFields(agentID string, task protocol.ChunkTask) map[string]string {
	return map[string]string{
		"file_id": task.FileID, "file_version": task.FileVersion, "session_id": task.SessionID,
		"chunk_index": strconv.Itoa(task.Chunk.Index), "attempt": strconv.Itoa(task.Attempt), "agent_id": agentID,
		"assigned_agent": task.AgentHint, "assignment_signature": task.AssignmentSignature,
		"capability_token": task.CapabilityToken,
		"offset":           strconv.FormatInt(task.Chunk.Offset, 10), "size": strconv.FormatInt(task.Chunk.Size, 10),
		"blake3_hash": task.Chunk.BLAKE3Hash, "nonce": task.Chunk.Nonce, "hmac_signature": task.Chunk.HMACSignature,
		"plaintext_size": strconv.FormatInt(task.Chunk.PlaintextSize, 10), "plaintext_blake3": task.Chunk.PlaintextHash,
		"payload_blake3": task.Chunk.PayloadHash, "aead_nonce": task.Chunk.AEADNonce,
		"merkle_proof": encodeMerkleProof(task.Chunk.MerkleProof),
		"group_id":     strconv.Itoa(task.Chunk.GroupID), "shard_index": strconv.Itoa(task.Chunk.ShardIndex), "shard_role": task.Chunk.ShardRole,
		"data_shards": strconv.Itoa(task.Chunk.DataShards), "parity_shards": strconv.Itoa(task.Chunk.ParityShards),
		"original_group_size": strconv.FormatInt(task.Chunk.OriginalGroupSize, 10), "original_shard_size": strconv.FormatInt(task.Chunk.OriginalShardSize, 10), "group_blake3": task.Chunk.GroupHash,
	}
}

func (w *Worker) uploadFields(agentID string, task protocol.ChunkTask) map[string]string {
	fields := uploadFields(agentID, task)
	if len(w.agentPrivateKey) != ed25519.PrivateKeySize {
		return fields
	}
	requestID, err := transfercrypto.NewRequestID()
	if err != nil {
		return fields
	}
	payloadHash := task.Chunk.PayloadHash
	if payloadHash == "" {
		payloadHash = task.Chunk.BLAKE3Hash
	}
	claim := protocol.AgentDeliveryClaim{ProtocolVersion: transfercrypto.AgentSignatureVersion, AgentID: agentID, AgentKeyID: w.agentKeyID, SessionID: task.SessionID, ManifestID: task.ManifestID, ManifestDigest: task.ManifestDigest, ChunkIndex: task.Chunk.Index, Attempt: task.Attempt, PayloadHash: payloadHash,
		GroupID: task.Chunk.GroupID, ShardIndex: task.Chunk.ShardIndex, ShardRole: task.Chunk.ShardRole, DataShards: task.Chunk.DataShards, ParityShards: task.Chunk.ParityShards, OriginalGroupSize: task.Chunk.OriginalGroupSize, OriginalShardSize: task.Chunk.OriginalShardSize, GroupHash: task.Chunk.GroupHash,
		Timestamp: time.Now().UTC(), RequestID: requestID}
	claim.Signature = transfercrypto.SignAgentDeliveryClaim(w.agentPrivateKey, claim)
	b, _ := json.Marshal(claim)
	fields["agent_delivery_claim"] = base64.RawURLEncoding.EncodeToString(b)
	return fields
}

func encodeMerkleProof(proof []protocol.MerkleProofNode) string {
	if len(proof) == 0 {
		return ""
	}
	b, _ := json.Marshal(proof)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (w *Worker) claimedAgentID() string {
	if w.Faults == nil {
		return w.ID
	}
	return w.Faults.ClaimedAgentID(w.ID)
}

func (w *Worker) applyStaleDelay() {
	if delay := w.Faults.StaleDelay(); delay > 0 {
		time.Sleep(delay)
	}
}

func (w *Worker) saveReplay(task protocol.ChunkTask, data []byte) {
	w.replayMu.Lock()
	defer w.replayMu.Unlock()
	w.lastTask = task
	w.lastData = append([]byte(nil), data...)
	w.hasLast = true
}

func (w *Worker) lastReplay() (protocol.ChunkTask, []byte, bool) {
	w.replayMu.Lock()
	defer w.replayMu.Unlock()
	if !w.hasLast {
		return protocol.ChunkTask{}, nil, false
	}
	return w.lastTask, append([]byte(nil), w.lastData...), true
}

func (w *Worker) downloadChunk(ctx context.Context, task protocol.ChunkTask) ([]byte, protocol.ChunkTask, error) {
	endpoint, err := url.Parse(strings.TrimRight(task.SenderURL, "/") + "/chunk")
	if err != nil {
		return nil, task, err
	}
	q := endpoint.Query()
	q.Set("offset", strconv.FormatInt(task.Chunk.Offset, 10))
	q.Set("size", strconv.FormatInt(task.Chunk.Size, 10))
	q.Set("chunk_index", strconv.Itoa(task.Chunk.Index))
	endpoint.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, task, err
	}
	if task.CapabilityToken != "" {
		req.Header.Set(capability.Header, task.CapabilityToken)
		req.Header.Set(capability.AgentIDHeader, w.ID)
		req.Header.Set(capability.AgentKeyIDHeader, w.agentKeyID)
	}
	resp, err := w.Client.Do(req)
	if err != nil {
		return nil, task, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, task, fmt.Errorf("sender returned HTTP %d", resp.StatusCode)
	}
	if encoded := resp.Header.Get(protocol.ChunkMetadataHeader); encoded != "" {
		metadataJSON, decodeErr := base64.RawURLEncoding.DecodeString(encoded)
		if decodeErr != nil {
			return nil, task, fmt.Errorf("invalid sender chunk metadata encoding")
		}
		var delivered protocol.Chunk
		if json.Unmarshal(metadataJSON, &delivered) != nil || delivered.Index != task.Chunk.Index || delivered.Offset != task.Chunk.Offset || delivered.Size != task.Chunk.Size || delivered.Nonce != task.Chunk.Nonce || delivered.AEADNonce != task.Chunk.AEADNonce {
			return nil, task, fmt.Errorf("sender chunk metadata mismatch")
		}
		delivered.HMACSignature = task.Chunk.HMACSignature
		task.Chunk = delivered
	}

	var body io.Reader = resp.Body
	if w.Faults.rateLimited() {
		body = w.Faults.config.RateLimit.Reader(ctx, resp.Body)
	}
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, task, err
	}
	if int64(len(data)) != task.Chunk.Size {
		return nil, task, fmt.Errorf("sender returned %d bytes, expected %d", len(data), task.Chunk.Size)
	}
	return data, task, nil
}

func (w *Worker) uploadChunk(ctx context.Context, task protocol.ChunkTask, data []byte) (receiver.UploadResponse, error) {
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	fields := w.uploadFields(w.claimedAgentID(), task)
	if w.EvidenceProvenance || w.EvidenceProvenanceV2 {
		if len(w.agentPrivateKey) != ed25519.PrivateKeySize {
			return receiver.UploadResponse{}, fmt.Errorf("content provenance requires Agent signing key")
		}
		requestID, err := transfercrypto.NewRequestID()
		if err != nil {
			return receiver.UploadResponse{}, err
		}
		proof := protocol.AgentDeliveryClaim{ProtocolVersion: 2, AgentID: w.ID, AgentKeyID: w.agentKeyID, SessionID: task.SessionID, ManifestID: task.ManifestID, ManifestDigest: task.ManifestDigest, ChunkIndex: task.Chunk.Index, Attempt: task.Attempt, PayloadHash: transfercrypto.BLAKE3Hex(data), RequestID: requestID, Timestamp: time.Now().UTC()}
		if w.EvidenceProvenanceV2 {
			c := task.Chunk
			proof.ProtocolVersion = 3
			proof.DestinationID = task.EvidenceDestination
			proof.ExpectedChunk = &c
			proof.GroupID = c.GroupID
			proof.ShardIndex = c.ShardIndex
			proof.ShardRole = c.ShardRole
			proof.DataShards = c.DataShards
			proof.ParityShards = c.ParityShards
			proof.OriginalGroupSize = c.OriginalGroupSize
			proof.OriginalShardSize = c.OriginalShardSize
			proof.GroupHash = c.GroupHash
		}
		proof.Signature = transfercrypto.SignAgentDeliveryClaim(w.agentPrivateKey, proof)
		encoded, err := json.Marshal(proof)
		if err != nil {
			return receiver.UploadResponse{}, err
		}
		fields["content_proof"] = base64.RawURLEncoding.EncodeToString(encoded)
	}
	for key, value := range fields {
		if err := writer.WriteField(key, value); err != nil {
			return receiver.UploadResponse{}, err
		}
	}
	part, err := writer.CreateFormFile("chunk", "chunk.bin")
	if err != nil {
		return receiver.UploadResponse{}, err
	}
	if _, err := part.Write(data); err != nil {
		return receiver.UploadResponse{}, err
	}
	if err := writer.Close(); err != nil {
		return receiver.UploadResponse{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(task.ReceiverURL, "/")+"/upload-chunk", body)
	if err != nil {
		return receiver.UploadResponse{}, err
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())

	resp, err := w.Client.Do(req)
	if err != nil {
		return receiver.UploadResponse{}, err
	}
	defer resp.Body.Close()

	var uploadResp receiver.UploadResponse
	if err := json.NewDecoder(resp.Body).Decode(&uploadResp); err != nil {
		return receiver.UploadResponse{}, err
	}
	if resp.StatusCode >= 500 {
		return receiver.UploadResponse{}, fmt.Errorf("receiver returned HTTP %d", resp.StatusCode)
	}
	return uploadResp, nil
}
