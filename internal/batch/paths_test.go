package batch

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestValidRelativePath(t *testing.T) {
	valid := []string{"report.txt", "folder/report.txt", ".hidden", "文件/报告.txt", "COM10", "LPT0.txt", "COMLPT1", "LPTCOM1", "normal..name"}
	for _, rel := range valid {
		if err := ValidRelativePath(rel); err != nil {
			t.Errorf("ValidRelativePath(%q): %v", rel, err)
		}
	}
	invalid := []string{
		"", ".", "..", "../escape", "a/../escape", "a/./b", "./a", "a//b", "a/", "/absolute",
		`C:/drive`, `C:drive`, `\\server\share\file`, `a\b`, "file:stream", "dir/file::$DATA",
		"CON", "con.txt", "pRn.log", "AUX", "nul", "COM1", "com9.txt", "LPT1", "lpt9.log",
		"COM¹.txt", "LPT²", "CON .txt", "directory/NUL.txt", "tail.", "tail ", "dir./file", "dir /file",
		"a\x00b", "a\nb", "a\tb", "a\x7fb", "a\u0085b", "a?b", "a*b", "a|b", "a<b", `a"b`,
		string([]byte{'a', 0xff}),
	}
	for _, rel := range invalid {
		if err := ValidRelativePath(rel); err == nil {
			t.Errorf("ValidRelativePath(%q) accepted an unsafe path", rel)
		}
	}
}

func TestSafeJoin(t *testing.T) {
	root := t.TempDir()
	joined, err := SafeJoin(root, "new/sub/file.txt")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(root, "new", "sub", "file.txt"); joined != want {
		t.Fatalf("joined = %q, want %q", joined, want)
	}
	if _, err := SafeJoin("relative", "file.txt"); err == nil {
		t.Fatal("relative root accepted")
	}
	for _, rel := range []string{"../escape", "../" + filepath.Base(root) + "-other/file", "file:stream", "a/./b"} {
		if _, err := SafeJoin(root, rel); err == nil {
			t.Errorf("unsafe path %q accepted", rel)
		}
	}
	writePathTestFile(t, root, "file.txt")
	if _, err := SafeJoin(root, "file.txt/child"); err == nil {
		t.Fatal("non-directory ancestor accepted")
	}
}

func TestSafeJoinRejectsSymlinksAndLinkedRootAncestors(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(filepath.Join(real, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	for _, root := range []string{link, filepath.Join(link, "nested"), filepath.Join(link, "missing-root")} {
		if _, err := SafeJoin(root, "file.txt"); err == nil {
			t.Errorf("linked root or ancestor %q accepted", root)
		}
	}
	if _, err := SafeJoin(base, "link/nested/file.txt"); err == nil {
		t.Fatal("linked relative ancestor accepted")
	}
	broken := filepath.Join(base, "broken")
	if err := os.Symlink(filepath.Join(base, "missing"), broken); err != nil {
		t.Fatal(err)
	}
	if _, err := SafeJoin(base, "broken/file.txt"); err == nil {
		t.Fatal("broken symlink ancestor accepted")
	}
}

func TestSafeJoinRejectsWindowsJunction(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows junction test")
	}
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(filepath.Join(real, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(base, "junction")
	if output, err := exec.Command("cmd.exe", "/c", "mklink", "/J", junction, real).CombinedOutput(); err != nil {
		t.Skipf("junction creation unavailable: %v: %s", err, output)
	}
	t.Cleanup(func() {
		if err := os.Remove(junction); err != nil {
			t.Errorf("remove test junction: %v", err)
		}
	})
	for _, root := range []string{junction, filepath.Join(junction, "nested")} {
		if _, err := SafeJoin(root, "file.txt"); err == nil {
			t.Errorf("junction ancestor %q accepted", root)
		}
	}
	if _, err := Discover(base, []string{"junction"}); err == nil {
		t.Fatal("junction selected for discovery accepted")
	}
}

func TestDiscover(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{"z.txt", "tree/b.txt", "tree/sub/a.txt", "other/ignored.txt"} {
		writePathTestFile(t, root, rel)
	}
	if err := os.MkdirAll(filepath.Join(root, "empty"), 0o700); err != nil {
		t.Fatal(err)
	}
	files, err := Discover(root, []string{"z.txt", "tree", "empty"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"tree/b.txt", "tree/sub/a.txt", "z.txt"}; !reflect.DeepEqual(files, want) {
		t.Fatalf("files = %v, want %v", files, want)
	}
	files, err = Discover(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"other/ignored.txt", "tree/b.txt", "tree/sub/a.txt", "z.txt"}; !reflect.DeepEqual(files, want) {
		t.Fatalf("whole-root files = %v, want %v", files, want)
	}
	files, err = Discover(root, []string{"empty"})
	if err != nil || len(files) != 0 {
		t.Fatalf("empty-directory discovery = %v, %v", files, err)
	}
	for _, selected := range [][]string{{"../outside"}, {"missing"}, {"z.txt", "z.txt"}, {"tree", "tree/sub"}, {"tree/sub/a.txt", "tree"}, {".", "z.txt"}} {
		if _, err := Discover(root, selected); err == nil {
			t.Errorf("invalid selections %v accepted", selected)
		}
	}
}

func TestDiscoverRejectsCaseDuplicateSelections(t *testing.T) {
	root := t.TempDir()
	writePathTestFile(t, root, "File.txt")
	if runtime.GOOS != "windows" {
		writePathTestFile(t, root, "file.txt")
	}
	if _, err := Discover(root, []string{"File.txt", "file.txt"}); err == nil {
		t.Fatal("case-insensitive duplicate selections accepted")
	}
}

func TestDiscoverRejectsCaseConflictingDirectories(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires case-sensitive filesystem")
	}
	root := t.TempDir()
	writePathTestFile(t, root, "Tree/a.txt")
	writePathTestFile(t, root, "tree/b.txt")
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Skip("requires case-sensitive filesystem")
	}
	if _, err := Discover(root, nil); err == nil {
		t.Fatal("case-conflicting directories accepted")
	}
}

func TestDiscoverRejectsSymlinks(t *testing.T) {
	root := t.TempDir()
	writePathTestFile(t, root, "real.txt")
	if err := os.Symlink(filepath.Join(root, "real.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if _, err := Discover(root, nil); err == nil {
		t.Fatal("symlink in recursively discovered root accepted")
	}
}

func TestDiscoverRejectsNonRegularFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("named FIFO test requires a Unix filesystem")
	}
	root := t.TempDir()
	if output, err := exec.Command("mkfifo", filepath.Join(root, "pipe")).CombinedOutput(); err != nil {
		t.Skipf("FIFO creation unavailable: %v: %s", err, output)
	}
	if _, err := Discover(root, nil); err == nil {
		t.Fatal("non-regular FIFO accepted")
	}
}

func TestValidatePathSet(t *testing.T) {
	for _, paths := range [][]string{{"a.txt", "dir/b.txt", "dir/c.txt"}, {"a/b.txt", "a/c/d.txt"}} {
		if err := validatePathSet(paths); err != nil {
			t.Errorf("valid path set %v rejected: %v", paths, err)
		}
	}
	invalid := [][]string{
		{"file", "file"}, {"File", "file"}, {"dir/File", "DIR/other"},
		{"file", "file/child"}, {"File/child", "file"}, {"a/b", "a"},
		{"σ.txt", "ς.txt"}, {"CON.txt"}, {"file:stream"}, {"../escape"},
	}
	for _, paths := range invalid {
		if err := validatePathSet(paths); err == nil {
			t.Errorf("unsafe path set %v accepted", paths)
		}
	}
}

func TestRegisterDiscoveredPathConflict(t *testing.T) {
	registry := make(map[string]discoveredPath)
	if err := registerDiscoveredPath(registry, "file", false); err != nil {
		t.Fatal(err)
	}
	if err := registerDiscoveredPath(registry, "file/child", false); err == nil || !strings.Contains(err.Error(), "prefix conflict") {
		t.Fatalf("expected file/directory prefix conflict, got %v", err)
	}
}

func writePathTestFile(t *testing.T, root, rel string) {
	t.Helper()
	abs := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, []byte(rel), 0o600); err != nil {
		t.Fatal(err)
	}
}
