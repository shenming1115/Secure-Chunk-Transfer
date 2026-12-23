package evaluation

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/keyenvelope"
	"github.com/capstone/secure-transfer/internal/storageutil"
)

// Keys belong to an isolated comparison attempt, never to the console's
// current transfer. The existing platform-private credential creator supplies
// a protected Windows DACL before the file is filled with key material.
func comparisonPrivateFile(path string, data []byte) error {
	if _, err := batch.LoadControlToken(path, true); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}
func comparisonKeys(root string) (map[string]string, error) {
	if err := storageutil.EnsurePrivateDirectory(root); err != nil {
		return nil, err
	}
	out := map[string]string{}
	now := time.Now().UTC()
	records := map[string][]identity.PublicKeyRecord{}
	for _, person := range []struct{ id, key, group string }{{"comparison-coordinator", "coordinator-key", "coordinator"}, {"comparison-receiver", "receiver-key", "receiver"}, {"comparison-agent-a", "agent-a-key", "agents"}, {"comparison-agent-b", "agent-b-key", "agents"}} {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		path := filepath.Join(root, person.id+".key")
		err = comparisonPrivateFile(path, []byte(base64.RawStdEncoding.EncodeToString(priv)+"\n"))
		clear(priv)
		if err != nil {
			return nil, err
		}
		out[person.id] = path
		records[person.group] = append(records[person.group], identity.PublicKeyRecord{AgentID: person.id, KeyID: person.key, PublicKey: base64.RawStdEncoding.EncodeToString(pub), ActivatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), Status: identity.KeyActive})
	}
	for group, keys := range records {
		path := filepath.Join(root, group+"-public.json")
		data, err := json.Marshal(identity.File{Version: 1, Keys: keys})
		if err != nil {
			return nil, err
		}
		if err = os.WriteFile(path, data, 0600); err != nil {
			return nil, err
		}
		out[group+"-public"] = path
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	record := keyenvelope.PublicKeyRecord{ReceiverID: "comparison-receiver", KeyID: "envelope-key", PublicKey: base64.RawStdEncoding.EncodeToString(x.PublicKey().Bytes()), ActivatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), Status: keyenvelope.KeyActive}
	data, err := json.Marshal(keyenvelope.PublicFile{Version: 1, Keys: []keyenvelope.PublicKeyRecord{record}})
	if err != nil {
		return nil, err
	}
	out["envelope-public"] = filepath.Join(root, "envelope-public.json")
	if err = os.WriteFile(out["envelope-public"], data, 0600); err != nil {
		return nil, err
	}
	data, err = json.Marshal(keyenvelope.PrivateFile{Version: 1, Keys: []keyenvelope.PrivateKeyRecord{{PublicKeyRecord: record, PrivateKey: base64.RawStdEncoding.EncodeToString(x.Bytes())}}})
	if err != nil {
		return nil, err
	}
	out["envelope-private"] = filepath.Join(root, "envelope-private.json")
	if err = comparisonPrivateFile(out["envelope-private"], data); err != nil {
		return nil, err
	}
	for _, name := range []string{"secret", "wrap"} {
		var raw [32]byte
		if _, err = rand.Read(raw[:]); err != nil {
			return nil, err
		}
		out[name] = filepath.Join(root, name+".key")
		if err = comparisonPrivateFile(out[name], []byte(base64.RawStdEncoding.EncodeToString(raw[:])+"\n")); err != nil {
			return nil, err
		}
		clear(raw[:])
	}
	return out, nil
}
func comparisonCommonArgs(keys map[string]string) []string {
	return []string{"--secret-file", keys["secret"], "--coordinator-public-keyring", keys["coordinator-public"], "--agent-public-keyring", keys["agents-public"], "--receiver-evidence-public-keyring", keys["receiver-public"], "--receiver-public-keyring", keys["envelope-public"]}
}
