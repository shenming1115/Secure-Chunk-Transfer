package sender

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/capstone/secure-transfer/internal/manifest"
	"golang.org/x/crypto/chacha20poly1305"
)

func TestResumeStateRoundTripPreservesManifestSessionAndDataKey(t *testing.T) {
	state, source, m, dataKey, wrapKey := resumeStateFixture(t)
	if err := SaveResumeState(state, source, m, dataKey, wrapKey); err != nil {
		t.Fatal(err)
	}
	gotManifest, gotKey, err := LoadResumeState(state, source, wrapKey)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotManifest, m) || manifest.IdentityDigest(gotManifest) != manifest.IdentityDigest(m) {
		t.Fatal("restored manifest differs from the saved manifest")
	}
	if gotManifest.SessionID != "original-session-do-not-regenerate" || !bytes.Equal(gotKey, dataKey) {
		t.Fatal("restored session or data key differs")
	}
	encoded := readResumeTestFile(t, state)
	for _, secret := range [][]byte{
		dataKey,
		[]byte(base64.RawStdEncoding.EncodeToString(dataKey)),
		[]byte(base64.StdEncoding.EncodeToString(dataKey)),
		[]byte(hex.EncodeToString(dataKey)),
		[]byte(m.SessionID), []byte(m.FinalFileHash),
	} {
		if bytes.Contains(encoded, secret) {
			t.Fatal("resume state exposes a plaintext secret or manifest identity")
		}
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &envelope); err != nil {
		t.Fatal(err)
	}
	if len(envelope) != 3 || envelope["version"] == nil || envelope["nonce"] == nil || envelope["ciphertext"] == nil {
		t.Fatal("resume envelope exposes fields beyond version/nonce/ciphertext")
	}
	if err := SaveResumeState(state, source, m, dataKey, wrapKey); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(encoded, readResumeTestFile(t, state)) {
		t.Fatal("saving again reused the same encrypted envelope")
	}
}

func TestResumeStateRejectsWrongWrapKeyAndTampering(t *testing.T) {
	state, source, m, dataKey, wrapKey := resumeStateFixture(t)
	if err := SaveResumeState(state, source, m, dataKey, wrapKey); err != nil {
		t.Fatal(err)
	}
	wrongKey := append([]byte(nil), wrapKey...)
	wrongKey[0] ^= 1
	assertResumeLoadFailure(t, state, source, wrongKey)
	encoded := readResumeTestFile(t, state)
	for _, field := range []string{"nonce", "ciphertext"} {
		t.Run(field, func(t *testing.T) {
			var envelope senderResumeEnvelope
			if err := json.Unmarshal(encoded, &envelope); err != nil {
				t.Fatal(err)
			}
			value := &envelope.Nonce
			if field == "ciphertext" {
				value = &envelope.Ciphertext
			}
			decoded, err := base64.RawStdEncoding.DecodeString(*value)
			if err != nil {
				t.Fatal(err)
			}
			decoded[0] ^= 1
			*value = base64.RawStdEncoding.EncodeToString(decoded)
			writeResumeTestJSON(t, state, envelope)
			assertResumeLoadFailure(t, state, source, wrapKey)
		})
	}
}

func TestResumeStateRejectsSameSizeSourceChangeWithRestoredTimestamp(t *testing.T) {
	state, source, m, dataKey, wrapKey := resumeStateFixture(t)
	if err := SaveResumeState(state, source, m, dataKey, wrapKey); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(source)
	if err != nil {
		t.Fatal(err)
	}
	changed := readResumeTestFile(t, source)
	changed[len(changed)/2] ^= 1
	if err := os.WriteFile(source, changed, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(source, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(source)
	if err != nil {
		t.Fatal(err)
	}
	if after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
		t.Fatal("test did not restore source size and modification time")
	}
	assertResumeLoadFailure(t, state, source, wrapKey)
	previous := readResumeTestFile(t, state)
	if err := SaveResumeState(state, source, m, dataKey, wrapKey); err == nil {
		t.Fatal("save accepted source that no longer matches manifest")
	}
	if !bytes.Equal(previous, readResumeTestFile(t, state)) {
		t.Fatal("failed save replaced the previously saved state")
	}
}

func TestResumeStateRejectsChangedSourceSize(t *testing.T) {
	state, source, m, dataKey, wrapKey := resumeStateFixture(t)
	if err := SaveResumeState(state, source, m, dataKey, wrapKey); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, append(readResumeTestFile(t, source), 1), 0600); err != nil {
		t.Fatal(err)
	}
	assertResumeLoadFailure(t, state, source, wrapKey)
	if err := SaveResumeState(state, source, m, dataKey, wrapKey); err == nil {
		t.Fatal("save accepted mismatched source size")
	}
}

func TestResumeStateRejectsMalformedEnvelope(t *testing.T) {
	state, source, m, dataKey, wrapKey := resumeStateFixture(t)
	if err := SaveResumeState(state, source, m, dataKey, wrapKey); err != nil {
		t.Fatal(err)
	}
	encoded := readResumeTestFile(t, state)
	var envelope senderResumeEnvelope
	if err := json.Unmarshal(encoded, &envelope); err != nil {
		t.Fatal(err)
	}
	tests := map[string][]byte{
		"trailing JSON": append(append([]byte(nil), encoded...), []byte("{}")...),
		"empty":         nil,
		"null":          []byte("null"),
		"unknown field": []byte(`{"version":1,"nonce":"","ciphertext":"","source_path":"private"}`),
	}
	badVersion := envelope
	badVersion.Version++
	tests["unsupported version"], _ = json.Marshal(badVersion)
	badNonce := envelope
	badNonce.Nonce = base64.RawStdEncoding.EncodeToString([]byte("short"))
	tests["short nonce"], _ = json.Marshal(badNonce)
	badCiphertext := envelope
	badCiphertext.Ciphertext = "invalid base64!"
	tests["invalid ciphertext"], _ = json.Marshal(badCiphertext)
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(state, data, 0600); err != nil {
				t.Fatal(err)
			}
			assertResumeLoadFailure(t, state, source, wrapKey)
		})
	}
}

func TestResumeStateRejectsInvalidAuthenticatedPayload(t *testing.T) {
	state, source, m, dataKey, wrapKey := resumeStateFixture(t)
	payload := senderResumePayload{
		Manifest: m, DataKey: base64.RawStdEncoding.EncodeToString(dataKey),
		SourceHash: m.FinalFileHash, SourceSize: m.TotalFileSize,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]struct {
		plaintext []byte
		domain    string
	}{
		"trailing plaintext JSON": {append(append([]byte(nil), encoded...), []byte("{}")...), senderResumeStateDomain},
		"wrong domain":            {encoded, "another-protocol-domain"},
	}
	for name, change := range map[string]func(*senderResumePayload){
		"nil manifest":               func(p *senderResumePayload) { p.Manifest = nil },
		"wrong source hash":          func(p *senderResumePayload) { p.SourceHash = "different" },
		"wrong source size":          func(p *senderResumePayload) { p.SourceSize++ },
		"missing encrypted data key": func(p *senderResumePayload) { p.DataKey = "" },
		"invalid data key":           func(p *senderResumePayload) { p.DataKey = "!" },
	} {
		changed := payload
		change(&changed)
		data, err := json.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		tests[name] = struct {
			plaintext []byte
			domain    string
		}{data, senderResumeStateDomain}
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			sealResumeTestPayload(t, state, test.plaintext, wrapKey, test.domain)
			assertResumeLoadFailure(t, state, source, wrapKey)
		})
	}
}

func TestResumeStateRejectsOversizedFile(t *testing.T) {
	state, source, _, _, wrapKey := resumeStateFixture(t)
	file, err := os.Create(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(senderResumeStateMaxBytes + 1); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	assertResumeLoadFailure(t, state, source, wrapKey)
}

func TestResumeStateValidatesKeysAndPreservesSource(t *testing.T) {
	state, source, m, dataKey, wrapKey := resumeStateFixture(t)
	for _, invalidWrap := range [][]byte{nil, wrapKey[:31], append(append([]byte(nil), wrapKey...), 1)} {
		if err := SaveResumeState(state, source, m, dataKey, invalidWrap); err == nil {
			t.Fatal("save accepted invalid wrap key length")
		}
		assertResumeLoadFailure(t, state, source, invalidWrap)
	}
	if err := SaveResumeState(state, source, nil, dataKey, wrapKey); err == nil {
		t.Fatal("save accepted nil manifest")
	}
	for _, invalidDataKey := range [][]byte{nil, dataKey[:31]} {
		if err := SaveResumeState(state, source, m, invalidDataKey, wrapKey); err == nil {
			t.Fatal("save accepted invalid encrypted data key")
		}
	}
	before := readResumeTestFile(t, source)
	if err := SaveResumeState(source, source, m, dataKey, wrapKey); err == nil {
		t.Fatal("save accepted resume state path that overwrites its source")
	}
	if !bytes.Equal(before, readResumeTestFile(t, source)) {
		t.Fatal("failed save overwrote source contents")
	}
}

func TestResumeStateRoundTripWithoutPayloadEncryption(t *testing.T) {
	state, source, _, _, wrapKey := resumeStateFixture(t)
	m, err := manifest.GenerateFromFile(context.Background(), source, 32, "unencrypted-original-session", []byte("auth-secret"))
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveResumeState(state, source, m, nil, wrapKey); err != nil {
		t.Fatal(err)
	}
	got, key, err := LoadResumeState(state, source, wrapKey)
	if err != nil || len(key) != 0 || !reflect.DeepEqual(got, m) {
		t.Fatalf("unencrypted resume mismatch: key=%d, error=%v", len(key), err)
	}
}

func TestResumeStateRejectsSourcePathAliases(t *testing.T) {
	state, source, m, dataKey, wrapKey := resumeStateFixture(t)
	alias := filepath.Join(filepath.Dir(source), "source-alias.bin")
	if err := os.Link(source, alias); err != nil {
		t.Fatal(err)
	}
	if err := SaveResumeState(alias, source, m, dataKey, wrapKey); err == nil {
		t.Fatal("save accepted hard-linked state/source paths")
	}
	assertResumeLoadFailure(t, alias, source, wrapKey)
	if runtime.GOOS == "windows" {
		if err := SaveResumeState(strings.ToUpper(source), source, m, dataKey, wrapKey); err == nil {
			t.Fatal("save accepted state/source paths differing only in case")
		}
		assertResumeLoadFailure(t, strings.ToUpper(source), source, wrapKey)
	}
	// Relative path segments normalize to the same file before comparison.
	normalizedAlias := filepath.Dir(source) + string(filepath.Separator) + "." + string(filepath.Separator) + filepath.Base(source)
	if err := SaveResumeState(normalizedAlias, source, m, dataKey, wrapKey); err == nil {
		t.Fatal("save accepted normalized aliases of the source path")
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatal("rejected alias saves unexpectedly created resume state")
	}
}

func TestResumeStateRejectsSymbolicLinkState(t *testing.T) {
	state, source, m, dataKey, wrapKey := resumeStateFixture(t)
	if err := SaveResumeState(state, source, m, dataKey, wrapKey); err != nil {
		t.Fatal(err)
	}
	before := readResumeTestFile(t, state)
	link := filepath.Join(filepath.Dir(state), "state-link.json")
	if err := os.Symlink(state, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("Windows symlink creation unavailable: %v", err)
		}
		t.Fatal(err)
	}
	if err := SaveResumeState(link, source, m, dataKey, wrapKey); err == nil {
		t.Fatal("save accepted symlink state destination")
	}
	assertResumeLoadFailure(t, link, source, wrapKey)
	if !bytes.Equal(before, readResumeTestFile(t, state)) {
		t.Fatal("rejected symlink save modified its target")
	}
}

func resumeStateFixture(t *testing.T) (state, source string, m *manifest.Manifest, dataKey, wrapKey []byte) {
	t.Helper()
	dir := t.TempDir()
	state, source = filepath.Join(dir, "resume.json"), filepath.Join(dir, "source.bin")
	if err := os.WriteFile(source, bytes.Repeat([]byte("source plaintext "), 20), 0600); err != nil {
		t.Fatal(err)
	}
	dataKey, wrapKey = bytes.Repeat([]byte{0x42}, 32), bytes.Repeat([]byte{0x91}, 32)
	var err error
	m, err = manifest.GenerateV3(context.Background(), source, 32, "original-session-do-not-regenerate", "source-version", "auth-key", []byte("auth-secret"), manifest.GenerateOptions{DataKey: dataKey, VerificationMode: manifest.VerificationFullList})
	if err != nil {
		t.Fatal(err)
	}
	return
}

func readResumeTestFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeResumeTestJSON(t *testing.T, path string, value any) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
}

func assertResumeLoadFailure(t *testing.T, state, source string, wrapKey []byte) {
	t.Helper()
	m, key, err := LoadResumeState(state, source, wrapKey)
	if err == nil || m != nil || key != nil {
		t.Fatalf("invalid state returned manifest or key: manifest=%v key=%d err=%v", m != nil, len(key), err)
	}
}

func sealResumeTestPayload(t *testing.T, state string, plaintext, wrapKey []byte, domain string) {
	t.Helper()
	aead, err := chacha20poly1305.NewX(wrapKey)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{0x37}, aead.NonceSize())
	writeResumeTestJSON(t, state, senderResumeEnvelope{
		Version:    senderResumeStateVersion,
		Nonce:      base64.RawStdEncoding.EncodeToString(nonce),
		Ciphertext: base64.RawStdEncoding.EncodeToString(aead.Seal(nil, nonce, plaintext, []byte(domain))),
	})
}
