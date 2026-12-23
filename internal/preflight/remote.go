package preflight

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/capstone/secure-transfer/internal/batch"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const remoteLifetime = 2 * time.Minute
const maxRemoteBody = 2 << 20

type HTTPIdentity struct {
	ReceiverID, ReceiverKeyID string
	PrivateKey                ed25519.PrivateKey
}
type httpProbeRequest struct {
	Kind       string    `json:"kind"`
	Version    int       `json:"version"`
	BatchID    string    `json:"batch_id"`
	PlanDigest string    `json:"plan_digest"`
	Role       string    `json:"role"`
	Nonce      string    `json:"nonce"`
	IssuedAt   time.Time `json:"issued_at"`
	MAC        string    `json:"mac"`
}
type httpProbeResponse struct {
	Kind          string    `json:"kind"`
	Version       int       `json:"version"`
	BatchID       string    `json:"batch_id"`
	PlanDigest    string    `json:"plan_digest"`
	Role          string    `json:"role"`
	Nonce         string    `json:"nonce"`
	ConfirmedAt   time.Time `json:"confirmed_at"`
	Report        Report    `json:"report"`
	ReceiverID    string    `json:"receiver_id,omitempty"`
	ReceiverKeyID string    `json:"receiver_key_id,omitempty"`
	MAC           string    `json:"mac"`
	Signature     string    `json:"signature,omitempty"`
}

func httpCanonical(domain string, value any) []byte {
	b, _ := json.Marshal(value)
	return append([]byte("secure-transfer/preflight/"+domain+"/v1\x00"), b...)
}
func httpMAC(secret, body []byte) string {
	h := hmac.New(sha256.New, secret)
	_, _ = h.Write(body)
	return base64.RawStdEncoding.EncodeToString(h.Sum(nil))
}
func httpVerifyMAC(secret, body []byte, value string) bool {
	got, e := base64.RawStdEncoding.DecodeString(value)
	if e != nil || len(secret) == 0 {
		return false
	}
	h := hmac.New(sha256.New, secret)
	_, _ = h.Write(body)
	return hmac.Equal(got, h.Sum(nil))
}
func httpRequestValue(v httpProbeRequest) httpProbeRequest    { v.MAC = ""; return v }
func httpResponseValue(v httpProbeResponse) httpProbeResponse { v.MAC = ""; v.Signature = ""; return v }
func httpFresh(t, now time.Time) bool {
	return !t.IsZero() && !t.Before(now.Add(-remoteLifetime)) && !t.After(now.Add(time.Second))
}
func httpNonce() (string, error) {
	var b [32]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", e
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}
func httpValidNonce(s string) bool {
	b, e := base64.RawURLEncoding.DecodeString(s)
	return e == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == s
}
func httpDecode(r io.Reader, limit int64, out any) error {
	b, e := io.ReadAll(io.LimitReader(r, limit+1))
	if e != nil {
		return e
	}
	if int64(len(b)) > limit {
		return errors.New("preflight body too large")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e = d.Decode(out); e != nil {
		return e
	}
	var trailing any
	if e = d.Decode(&trailing); e != io.EOF {
		return errors.New("trailing preflight data")
	}
	return nil
}
func httpLoopbackURL(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid preflight endpoint")
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if !(strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()) {
		return nil, errors.New("preflight endpoint must be loopback")
	}
	if u.Path != "" && u.Path != "/" {
		return nil, errors.New("preflight endpoint must be an origin")
	}
	u.Path = "/batch/preflight"
	return u, nil
}
func httpEndpointURL(raw string, allowRemote bool) (*url.URL, error) {
	if u, e := httpLoopbackURL(raw); e == nil {
		return u, nil
	}
	if !allowRemote {
		return nil, errors.New("remote preflight not enabled")
	}
	u, e := url.Parse(raw)
	if e != nil || u == nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("remote preflight requires HTTPS origin")
	}
	u.Path = "/batch/preflight"
	return u, nil
}
func remoteClientIdentity(c *http.Client) bool {
	if c == nil {
		return false
	}
	t, ok := c.Transport.(*http.Transport)
	return ok && t.TLSClientConfig != nil && !t.TLSClientConfig.InsecureSkipVerify && (len(t.TLSClientConfig.Certificates) > 0 || t.TLSClientConfig.GetClientCertificate != nil)
}

// NewHandler performs only the configured role's local checks. Authentication
// binds the complete request and response to the immutable batch identity.
func NewHandler(o Options, identity HTTPIdentity) http.Handler {
	expected, loadErr := batch.Load(o.StateRoot, o.Secret, o.Security)
	return newHandler(o, identity, expected, loadErr)
}

// NewHandlerForPlan binds to the plan actually loaded by the serving role,
// eliminating any constructor/service reload race. Checks still reload state
// and fail closed if its identity changes while the service is running.
func NewHandlerForPlan(o Options, identity HTTPIdentity, expected *batch.Plan) http.Handler {
	var err error
	if expected == nil {
		err = errors.New("preflight service plan unavailable")
	}
	return newHandler(o, identity, expected, err)
}

func newHandler(o Options, identity HTTPIdentity, expected *batch.Plan, loadErr error) http.Handler {
	var expectedID, expectedDigest string
	if loadErr == nil {
		expectedID, expectedDigest = expected.BatchID, expected.Digest()
	}
	var mu sync.Mutex
	seen := make(map[string]time.Time)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if req.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		host, _, e := net.SplitHostPort(req.RemoteAddr)
		if e != nil {
			host = req.RemoteAddr
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			if !o.AllowRemoteEndpoints || req.TLS == nil || len(req.TLS.VerifiedChains) == 0 {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		var q httpProbeRequest
		if httpDecode(req.Body, 4096, &q) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		role := o.Role
		if (role != "sender" && role != "receiver") || q.Kind != "preflight-http-request-v1" || q.Version != Version || q.Role != role || !httpValidNonce(q.Nonce) || !httpFresh(q.IssuedAt, time.Now()) || len(q.BatchID) > 256 || len(q.PlanDigest) != 64 || !httpVerifyMAC(o.Secret, httpCanonical("http-request", httpRequestValue(q)), q.MAC) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if loadErr != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		// The running service cannot silently rebind to a replacement plan.
		// Reject scope mismatches before consuming the bounded nonce cache.
		if q.BatchID != expectedID || q.PlanDigest != expectedDigest {
			w.WriteHeader(http.StatusConflict)
			return
		}
		now := time.Now().UTC()
		mu.Lock()
		for n, t := range seen {
			if now.Sub(t) > 2*remoteLifetime {
				delete(seen, n)
			}
		}
		_, replay := seen[q.Nonce]
		full := len(seen) >= 4096
		if !replay && !full {
			seen[q.Nonce] = now
		}
		mu.Unlock()
		if replay || full {
			w.WriteHeader(http.StatusConflict)
			return
		}
		r, p := local(req.Context(), o)
		r.GeneratedAt = time.Now().UTC()
		r.finish()
		if p == nil || r.BatchID != expectedID || r.PlanDigest != expectedDigest {
			w.WriteHeader(http.StatusConflict)
			return
		}
		v := httpProbeResponse{Kind: "preflight-http-response-v1", Version: Version, BatchID: q.BatchID, PlanDigest: q.PlanDigest, Role: role, Nonce: q.Nonce, ConfirmedAt: time.Now().UTC(), Report: r}
		if role == "receiver" && p.Security != nil {
			if identity.ReceiverID != p.Security.ReceiverID || identity.ReceiverKeyID != p.Security.ReceiverEvidenceKeyID || len(identity.PrivateKey) != ed25519.PrivateKeySize {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			v.ReceiverID = identity.ReceiverID
			v.ReceiverKeyID = identity.ReceiverKeyID
		}
		body := httpCanonical("http-response", httpResponseValue(v))
		v.MAC = httpMAC(o.Secret, body)
		if v.ReceiverID != "" {
			v.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(identity.PrivateKey, body))
		}
		_ = json.NewEncoder(w).Encode(v)
	})
}

func remote(ctx context.Context, o Options, p *batch.Plan, role, endpoint string, r *Report) {
	id := role + ".endpoint"
	u, e := httpEndpointURL(endpoint, o.AllowRemoteEndpoints)
	if e != nil {
		r.add(id, role, "unknown", "endpoint_unavailable", true)
		return
	}
	if _, e := httpLoopbackURL(endpoint); e != nil && !remoteClientIdentity(o.Client) {
		r.add(id, role, "unknown", "remote_client_identity_unconfigured", true)
		return
	}
	nonce, e := httpNonce()
	if e != nil {
		r.add(id, role, "unknown", "nonce_unavailable", true)
		return
	}
	q := httpProbeRequest{Kind: "preflight-http-request-v1", Version: Version, BatchID: r.BatchID, PlanDigest: r.PlanDigest, Role: role, Nonce: nonce, IssuedAt: time.Now().UTC()}
	q.MAC = httpMAC(o.Secret, httpCanonical("http-request", httpRequestValue(q)))
	body, e := json.Marshal(q)
	if e != nil {
		r.add(id, role, "unknown", "request_unavailable", true)
		return
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if e != nil {
		r.add(id, role, "unknown", "request_unavailable", true)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 10 * time.Second}
	if o.Client != nil {
		*client = *o.Client
	}
	if client.Timeout == 0 {
		client.Timeout = 10 * time.Second
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("preflight redirects disabled") }
	res, e := client.Do(req)
	if e != nil {
		r.add(id, role, "unknown", "endpoint_unavailable", true)
		return
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		code := "endpoint_unavailable"
		status := "unknown"
		if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
			code = "endpoint_authentication_failed"
			status = "fail"
		}
		r.add(id, role, status, code, true)
		return
	}
	var v httpProbeResponse
	if httpDecode(res.Body, maxRemoteBody, &v) != nil || v.Kind != "preflight-http-response-v1" || v.Version != Version || v.BatchID != q.BatchID || v.PlanDigest != q.PlanDigest || v.Role != role || v.Nonce != nonce || !httpFresh(v.ConfirmedAt, time.Now()) || v.ConfirmedAt.Before(q.IssuedAt.Add(-time.Second)) || !httpVerifyMAC(o.Secret, httpCanonical("http-response", httpResponseValue(v)), v.MAC) {
		r.add(id, role, "fail", "endpoint_authentication_failed", true)
		return
	}
	if role == "receiver" && p.Security != nil {
		if v.ReceiverID != p.Security.ReceiverID || v.ReceiverKeyID != p.Security.ReceiverEvidenceKeyID || o.Security.ReceiverEvidenceKeys == nil {
			r.add(id, role, "fail", "receiver_identity_failed", true)
			return
		}
		key, e := o.Security.ReceiverEvidenceKeys.PublicKey(v.ReceiverID, v.ReceiverKeyID, time.Now())
		sig, se := base64.RawStdEncoding.DecodeString(v.Signature)
		if e != nil || se != nil || !ed25519.Verify(key, httpCanonical("http-response", httpResponseValue(v)), sig) {
			r.add(id, role, "fail", "receiver_identity_failed", true)
			return
		}
	}
	if !validRemoteReport(v.Report, q.BatchID, q.PlanDigest) {
		r.add(id, role, "fail", "invalid_endpoint_report", true)
		return
	}
	r.add(id, role, "pass", "authenticated_local_role", true)
	r.Checks = append(r.Checks, v.Report.Checks...)
}
func safeCode(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}
func validRemoteReport(v Report, batchID, digest string) bool {
	if v.Version != Version || v.BatchID != batchID || v.PlanDigest != digest || !httpFresh(v.GeneratedAt, time.Now()) || len(v.Checks) == 0 || len(v.Checks) > 256 || len(v.Agents) != 0 {
		return false
	}
	for _, c := range v.Checks {
		if !safeCode(c.ID) || !safeCode(c.Code) || (c.Role != "sender" && c.Role != "receiver" && c.Role != "coordinator" && c.Role != "history") || (c.Status != "pass" && c.Status != "fail" && c.Status != "unknown" && c.Status != "not_applicable") {
			return false
		}
		if c.Required && c.Status == "not_applicable" {
			return false
		}
	}
	return true
}
