package receiver

import "testing"

func FuzzAssignUploadField(f *testing.F) {
	f.Add("chunk_index", "1")
	f.Add("offset", "-999999999999999999999")
	f.Add("agent_id", "agent-a")
	f.Fuzz(func(t *testing.T, name, value string) {
		var request UploadRequest
		_ = assignUploadField(&request, name, value)
	})
}
