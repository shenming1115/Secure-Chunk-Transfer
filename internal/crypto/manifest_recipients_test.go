package transfercrypto

import "testing"

func TestManifestRecipientsDigestOnlyAffectsSignatureWhenPresent(t *testing.T) {
	secret := []byte("secret")
	fields := ManifestAuthFields{FormatVersion: 3, KeyID: "k", FileID: "f", FileVersion: "1", SessionID: "s", ManifestID: "m", EnvelopeDigest: "e"}
	base := SignManifest(secret, fields)
	withEmpty := fields
	withEmpty.RecipientsDigest = ""
	if SignManifest(secret, withEmpty) != base {
		t.Fatal("empty recipients digest changed the stage0 manifest signature")
	}
	withDigest := fields
	withDigest.RecipientsDigest = "abc"
	signed := SignManifest(secret, withDigest)
	if signed == base {
		t.Fatal("recipients digest is not authenticated")
	}
	if !VerifyManifestSignature(secret, withDigest, signed) || VerifyManifestSignature(secret, fields, signed) {
		t.Fatal("recipients digest verification mismatch")
	}
}
