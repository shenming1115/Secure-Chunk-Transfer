//go:build !windows

package liveexperiment

func processResources(pid int) map[string]any {
	return map[string]any{"available": false, "reason": "Windows-only experiment resource adapter"}
}
