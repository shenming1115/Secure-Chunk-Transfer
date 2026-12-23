package batch

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/capstone/secure-transfer/internal/qos"
)

const senderQoSPath = "/batch/qos"
const senderQoSLifetime = 2 * time.Minute

// SenderQoSStats contains actual Sender reader admission counters. Charges and
// refunds do not prove delivery; wait excludes storage, HTTP and crypto time.
type SenderQoSStats struct {
	At     time.Time                      `json:"at"`
	Source string                         `json:"source"`
	Global qos.LimiterSnapshot            `json:"global"`
	Tasks  map[string]qos.LimiterSnapshot `json:"tasks"`
}
type senderQoSRequest struct {
	Kind       string    `json:"kind"`
	Version    int       `json:"version"`
	BatchID    string    `json:"batch_id"`
	PlanDigest string    `json:"plan_digest"`
	Nonce      string    `json:"nonce"`
	IssuedAt   time.Time `json:"issued_at"`
	MAC        string    `json:"mac"`
}
type senderQoSResponse struct {
	Kind        string         `json:"kind"`
	Version     int            `json:"version"`
	BatchID     string         `json:"batch_id"`
	PlanDigest  string         `json:"plan_digest"`
	Nonce       string         `json:"nonce"`
	ConfirmedAt time.Time      `json:"confirmed_at"`
	Stats       SenderQoSStats `json:"stats"`
	MAC         string         `json:"mac"`
}

func senderQoSMAC(domain string, v any, key []byte) string {
	b, _ := json.Marshal(v)
	h := hmac.New(sha256.New, key)
	h.Write([]byte("secure-transfer/sender-qos/" + domain + "/v1\x00"))
	h.Write(b)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}
func senderQoSValidMAC(domain string, v any, signature string, key []byte) bool {
	got, e := base64.RawURLEncoding.Strict().DecodeString(signature)
	want, _ := base64.RawURLEncoding.DecodeString(senderQoSMAC(domain, v, key))
	return len(key) > 0 && e == nil && hmac.Equal(got, want)
}
func senderQoSNonce() (string, error) {
	b := make([]byte, 32)
	_, e := rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b), e
}
func senderQoSValidNonce(s string) bool {
	b, e := base64.RawURLEncoding.Strict().DecodeString(s)
	return e == nil && len(b) == 32
}
func senderQoSFresh(t, now time.Time) bool {
	return !t.IsZero() && !t.Before(now.Add(-senderQoSLifetime)) && !t.After(now.Add(time.Second))
}
func senderQoSDecode(r io.Reader, max int64, v any) error {
	b, e := io.ReadAll(io.LimitReader(r, max+1))
	if e != nil {
		return e
	}
	if int64(len(b)) > max {
		return errors.New("Sender QoS response too large")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e = d.Decode(v); e != nil {
		return e
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing Sender QoS data")
	}
	return nil
}
func senderQoSLocalHost(host string) bool {
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}

func NewSenderQoSHandler(p *Plan, secret []byte, ctl *qos.Controller) http.Handler {
	var mu sync.Mutex
	seen := map[string]time.Time{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		host, _, e := net.SplitHostPort(r.RemoteAddr)
		if e != nil {
			host = r.RemoteAddr
		}
		if !senderQoSLocalHost(host) && (r.TLS == nil || len(r.TLS.VerifiedChains) == 0) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if p == nil || ctl == nil || len(secret) == 0 || !time.Now().Before(p.ExpiresAt) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var q senderQoSRequest
		if senderQoSDecode(r.Body, 4096, &q) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		signature := q.MAC
		q.MAC = ""
		if q.Kind != "sender-qos-request-v1" || q.Version != 1 || q.BatchID != p.BatchID || q.PlanDigest != p.Digest() || !senderQoSValidNonce(q.Nonce) || !senderQoSFresh(q.IssuedAt, time.Now()) || !senderQoSValidMAC("request", q, signature, secret) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		now := time.Now().UTC()
		mu.Lock()
		for nonce, t := range seen {
			if now.Sub(t) > 2*senderQoSLifetime {
				delete(seen, nonce)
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
		s := ctl.Snapshot()
		stats := SenderQoSStats{At: now, Source: "sender_payload_reader", Global: s.GlobalLimiter, Tasks: s.TaskLimiters}
		v := senderQoSResponse{Kind: "sender-qos-response-v1", Version: 1, BatchID: p.BatchID, PlanDigest: p.Digest(), Nonce: q.Nonce, ConfirmedAt: now, Stats: stats}
		v.MAC = senderQoSMAC("response", v, secret)
		_ = json.NewEncoder(w).Encode(v)
	})
}

// FetchSenderQoS is used by the authenticated backend, never the browser. It
// requires a fresh nonce/plan-bound HMAC response and returns no raw endpoint or
// credential text in errors. Remote endpoints require explicit HTTPS/mTLS.
func FetchSenderQoS(ctx context.Context, client *http.Client, endpoint string, p *Plan, secret []byte, allowRemote bool) (SenderQoSStats, error) {
	fail := func() (SenderQoSStats, error) {
		return SenderQoSStats{}, errors.New("actual Sender QoS telemetry unavailable")
	}
	u, e := url.Parse(endpoint)
	if e != nil || p == nil || len(secret) == 0 || u == nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || (u.Scheme != "http" && u.Scheme != "https") {
		return fail()
	}
	if !senderQoSLocalHost(u.Hostname()) {
		if !allowRemote || u.Scheme != "https" || client == nil {
			return fail()
		}
		t, ok := client.Transport.(*http.Transport)
		if !ok || t.TLSClientConfig == nil || t.TLSClientConfig.InsecureSkipVerify || len(t.TLSClientConfig.Certificates) == 0 && t.TLSClientConfig.GetClientCertificate == nil {
			return fail()
		}
	}
	n, e := senderQoSNonce()
	if e != nil {
		return fail()
	}
	q := senderQoSRequest{Kind: "sender-qos-request-v1", Version: 1, BatchID: p.BatchID, PlanDigest: p.Digest(), Nonce: n, IssuedAt: time.Now().UTC()}
	q.MAC = senderQoSMAC("request", q, secret)
	body, e := json.Marshal(q)
	if e != nil {
		return fail()
	}
	u.Path = senderQoSPath
	request, e := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if e != nil {
		return fail()
	}
	request.Header.Set("Content-Type", "application/json")
	c := &http.Client{Timeout: 5 * time.Second}
	if client != nil {
		*c = *client
	}
	if c.Timeout == 0 {
		c.Timeout = 5 * time.Second
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("redirect disabled") }
	response, e := c.Do(request)
	if e != nil {
		return fail()
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fail()
	}
	var v senderQoSResponse
	if senderQoSDecode(response.Body, 4<<20, &v) != nil {
		return fail()
	}
	mac := v.MAC
	v.MAC = ""
	if v.Kind != "sender-qos-response-v1" || v.Version != 1 || v.BatchID != p.BatchID || v.PlanDigest != p.Digest() || v.Nonce != q.Nonce || !senderQoSFresh(v.ConfirmedAt, time.Now()) || v.ConfirmedAt.Before(q.IssuedAt.Add(-time.Second)) || !senderQoSValidMAC("response", v, mac, secret) || v.Stats.Source != "sender_payload_reader" || !senderQoSFresh(v.Stats.At, time.Now()) || len(v.Stats.Tasks) != len(p.Entries) {
		return fail()
	}
	if !validLimiterStats(v.Stats.Global) {
		return fail()
	}
	for _, entry := range p.Entries {
		s, exists := v.Stats.Tasks[entry.TaskID]
		if !exists || !validLimiterStats(s) {
			return fail()
		}
	}
	return v.Stats, nil
}
func validLimiterStats(s qos.LimiterSnapshot) bool {
	return s.RateBytesPerSecond >= 0 && s.BurstBytes >= 0 && s.CurrentWaiters >= 0
}
