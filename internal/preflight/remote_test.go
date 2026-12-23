package preflight

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/identity"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testHTTPReport(q httpProbeRequest) httpProbeResponse {
	return httpProbeResponse{Kind: "preflight-http-response-v1", Version: Version, BatchID: q.BatchID, PlanDigest: q.PlanDigest, Role: q.Role, Nonce: q.Nonce, ConfirmedAt: time.Now().UTC(), Report: Report{Version: Version, GeneratedAt: time.Now().UTC(), BatchID: q.BatchID, PlanDigest: q.PlanDigest, Checks: []Check{{ID: "sender.access", Role: "sender", Status: "pass", Code: "read_access_verified", Required: true}}}}
}
func TestRemoteAuthenticatedReport(t *testing.T) {
	secret := []byte("test-only-preflight-secret-32-byte")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q httpProbeRequest
		if e := httpDecode(r.Body, 4096, &q); e != nil {
			t.Error(e)
			w.WriteHeader(400)
			return
		}
		if !httpVerifyMAC(secret, httpCanonical("http-request", httpRequestValue(q)), q.MAC) {
			t.Error("request not authenticated")
		}
		v := testHTTPReport(q)
		v.MAC = httpMAC(secret, httpCanonical("http-response", httpResponseValue(v)))
		_ = json.NewEncoder(w).Encode(v)
	}))
	defer srv.Close()
	r := Report{Version: Version, BatchID: "batch-test", PlanDigest: strings.Repeat("a", 64)}
	remote(context.Background(), Options{Secret: secret}, &batch.Plan{}, "sender", srv.URL, &r)
	r.finish()
	if !r.Ready || len(r.Checks) != 2 || r.Checks[0].Code != "authenticated_local_role" {
		t.Fatalf("unexpected report: %+v", r)
	}
}
func TestRemoteRejectsTamperingAndWrongBindings(t *testing.T) {
	secret := []byte("test-only-preflight-secret-32-byte")
	for _, which := range []string{"nonce", "plan", "role", "mac", "path"} {
		t.Run(which, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var q httpProbeRequest
				if e := httpDecode(r.Body, 4096, &q); e != nil {
					t.Error(e)
					return
				}
				v := testHTTPReport(q)
				switch which {
				case "nonce":
					v.Nonce = strings.Repeat("x", 43)
				case "plan":
					v.PlanDigest = strings.Repeat("b", 64)
				case "role":
					v.Role = "receiver"
				case "path":
					v.Report.Checks[0].Code = "C:\\private\\key.pem"
				}
				v.MAC = httpMAC(secret, httpCanonical("http-response", httpResponseValue(v)))
				if which == "mac" {
					v.MAC = "invalid"
				}
				_ = json.NewEncoder(w).Encode(v)
			}))
			defer srv.Close()
			r := Report{Version: Version, BatchID: "batch-test", PlanDigest: strings.Repeat("a", 64)}
			remote(context.Background(), Options{Secret: secret}, &batch.Plan{}, "sender", srv.URL, &r)
			r.finish()
			if r.Ready || r.Status != "blocked" || len(r.Checks) != 1 || r.Checks[0].Status != "fail" {
				t.Fatalf("tampering accepted: %+v", r)
			}
		})
	}
}
func TestRemoteUnavailableIsUnknown(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	r := Report{Version: Version, BatchID: "batch-test", PlanDigest: strings.Repeat("a", 64)}
	remote(context.Background(), Options{Secret: []byte("test")}, &batch.Plan{}, "sender", srv.URL, &r)
	r.finish()
	if r.Status != "inconclusive" || r.Ready || r.Checks[0].Status != "unknown" {
		t.Fatalf("missing endpoint became pass: %+v", r)
	}
}
func TestRemoteSecureReceiverRequiresIndependentIdentity(t *testing.T) {
	secret := []byte("test-only-preflight-secret-32-byte")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q httpProbeRequest
		_ = json.NewDecoder(r.Body).Decode(&q)
		v := testHTTPReport(q)
		v.Report.Checks[0].Role = "receiver"
		v.Report.Checks[0].ID = "receiver.access"
		v.MAC = httpMAC(secret, httpCanonical("http-response", httpResponseValue(v)))
		_ = json.NewEncoder(w).Encode(v)
	}))
	defer srv.Close()
	p := &batch.Plan{Security: &batch.SecurityPolicy{ReceiverID: "receiver-a", ReceiverEvidenceKeyID: "receiver-key"}}
	r := Report{Version: Version, BatchID: "batch-test", PlanDigest: strings.Repeat("a", 64)}
	remote(context.Background(), Options{Secret: secret}, p, "receiver", srv.URL, &r)
	r.finish()
	if r.Status != "blocked" || r.Checks[0].Code != "receiver_identity_failed" {
		t.Fatalf("HMAC-only receiver accepted: %+v", r)
	}
}
func TestHTTPProbeRejectsNonLoopbackAndUnauthenticatedRequests(t *testing.T) {
	handler := NewHandler(Options{Role: "sender", Secret: []byte("test")}, HTTPIdentity{})
	for _, addr := range []string{"127.0.0.1:42000", "192.0.2.1:42000"} {
		req := httptest.NewRequest(http.MethodPost, "http://localhost/batch/preflight", strings.NewReader(`{}`))
		req.RemoteAddr = addr
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		want := http.StatusUnauthorized
		if strings.HasPrefix(addr, "192.") {
			want = http.StatusForbidden
		}
		if w.Code != want {
			t.Fatalf("%s: got %d want %d", addr, w.Code, want)
		}
	}
	for _, raw := range []string{"http://192.0.2.1:9000", "http://localhost:9000/?token=secret", "http://user:secret@localhost:9000", "http://localhost:9000/path", "https://localhost:9000/#secret"} {
		if _, e := httpLoopbackURL(raw); e == nil {
			t.Fatalf("unsafe endpoint accepted: %s", raw)
		}
	}
}
func TestHTTPDecodeRejectsTrailingAndOversizedData(t *testing.T) {
	var v httpProbeRequest
	if e := httpDecode(strings.NewReader(`{} {}`), 4096, &v); e == nil {
		t.Fatal("trailing data accepted")
	}
	if e := httpDecode(strings.NewReader(strings.Repeat(" ", 4097)), 4096, &v); e == nil {
		t.Fatal("oversized request accepted")
	}
}

func TestHTTPPreflightIsBoundToRunningPlanAndRejectsNonceReplay(t *testing.T) {
	p, o := probePlan(t)
	o.Role = "sender"
	h := NewHandlerForPlan(o, HTTPIdentity{}, p)
	n, _ := httpNonce()
	q := httpProbeRequest{Kind: "preflight-http-request-v1", Version: Version, BatchID: p.BatchID, PlanDigest: p.Digest(), Role: "sender", Nonce: n, IssuedAt: time.Now().UTC()}
	invoke := func(v httpProbeRequest, want int) {
		t.Helper()
		v.MAC = httpMAC(o.Secret, httpCanonical("http-request", httpRequestValue(v)))
		b, _ := json.Marshal(v)
		r := httptest.NewRequest(http.MethodPost, "http://localhost/batch/preflight", strings.NewReader(string(b)))
		r.RemoteAddr = "127.0.0.1:45678"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("service binding/replay status=%d want=%d", w.Code, want)
		}
	}
	wrong := q
	wrong.PlanDigest = strings.Repeat("b", 64)
	invoke(wrong, http.StatusConflict)
	invoke(q, http.StatusOK) // Wrong scope must not consume a legitimate nonce.
	invoke(q, http.StatusConflict)
	changed := *p
	changed.BatchID = "replacement-authorized-batch"
	changed.MAC = ""
	b, _ := json.Marshal(changed)
	mac := hmac.New(sha256.New, o.Secret)
	mac.Write([]byte("secure-transfer-batch-plan-v1\x00"))
	mac.Write(b)
	changed.MAC = hex.EncodeToString(mac.Sum(nil))
	b, _ = json.Marshal(changed)
	if e := os.WriteFile(filepath.Join(o.StateRoot, "batch.json"), b, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := batch.Load(o.StateRoot, o.Secret); e != nil {
		t.Fatal("replacement fixture is not independently valid", e)
	}
	q.Nonce, _ = httpNonce()
	invoke(q, http.StatusConflict)
	q.BatchID, q.PlanDigest = changed.BatchID, changed.Digest()
	q.Nonce, _ = httpNonce()
	invoke(q, http.StatusConflict)
}

func TestRemoteReceiverProofRequiresCurrentAuthorizedKey(t *testing.T) {
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	secret := []byte("test-private-receiver-preflight-secret")
	now := time.Now().UTC()
	record := identity.PublicKeyRecord{AgentID: "receiver-a", KeyID: "receiver-key", PublicKey: base64.RawStdEncoding.EncodeToString(pub), ActivatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Status: identity.KeyActive}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q httpProbeRequest
		if e := json.NewDecoder(r.Body).Decode(&q); e != nil {
			t.Error(e)
			return
		}
		v := testHTTPReport(q)
		v.ReceiverID = "receiver-a"
		v.ReceiverKeyID = "receiver-key"
		v.Report.Checks[0].Role = "receiver"
		v.Report.Checks[0].ID = "receiver.access"
		body := httpCanonical("http-response", httpResponseValue(v))
		v.MAC = httpMAC(secret, body)
		v.Signature = base64.RawStdEncoding.EncodeToString(ed25519.Sign(priv, body))
		_ = json.NewEncoder(w).Encode(v)
	}))
	defer srv.Close()
	for _, revoked := range []bool{false, true} {
		rkey := record
		if revoked {
			rkey.Status = identity.KeyRevoked
			rkey.RevokedAt = now.Add(-time.Second)
		}
		ring, e := identity.New(identity.File{Version: 1, Keys: []identity.PublicKeyRecord{rkey}})
		if e != nil {
			t.Fatal(e)
		}
		p := &batch.Plan{Security: &batch.SecurityPolicy{ReceiverID: "receiver-a", ReceiverEvidenceKeyID: "receiver-key"}}
		r := Report{Version: Version, BatchID: "batch-test", PlanDigest: strings.Repeat("a", 64)}
		remote(context.Background(), Options{Secret: secret, Security: batch.SecurityOptions{ReceiverEvidenceKeys: ring}}, p, "receiver", srv.URL, &r)
		r.finish()
		if r.Ready == revoked {
			t.Fatalf("receiver current authorization incorrect revoked=%v report=%+v", revoked, r)
		}
	}
}
