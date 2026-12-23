package batch

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ValidRelativePath accepts only canonical, portable slash-separated paths.
// Names that Windows treats as devices, streams, or ambiguous names are rejected
// on every platform so a manifest has the same meaning on each endpoint.
func ValidRelativePath(rel string) error {
	if rel == "" || !utf8.ValidString(rel) {
		return fmt.Errorf("invalid relative path %q: empty or invalid UTF-8", rel)
	}
	if strings.ContainsAny(rel, "\\:<>\"|?*") || strings.HasPrefix(rel, "/") || path.Clean(rel) != rel {
		return fmt.Errorf("invalid relative path %q: expected canonical portable relative path", rel)
	}
	for _, component := range strings.Split(rel, "/") {
		if component == "" || component == "." || component == ".." {
			return fmt.Errorf("invalid relative path %q: invalid path component", rel)
		}
		if strings.HasSuffix(component, ".") || strings.HasSuffix(component, " ") {
			return fmt.Errorf("invalid relative path %q: trailing dot or space", rel)
		}
		for _, r := range component {
			if unicode.IsControl(r) {
				return fmt.Errorf("invalid relative path %q: control character", rel)
			}
		}
		device := component
		if before, _, found := strings.Cut(device, "."); found {
			device = before
		}
		device = strings.ToUpper(strings.TrimRight(device, " "))
		if device == "CON" || device == "PRN" || device == "AUX" || device == "NUL" || isNumberedDevice(device) {
			return fmt.Errorf("invalid relative path %q: Windows device name", rel)
		}
	}
	return nil
}

func isNumberedDevice(component string) bool {
	if !strings.HasPrefix(component, "COM") && !strings.HasPrefix(component, "LPT") {
		return false
	}
	suffix := component[3:]
	return len(suffix) == 1 && suffix[0] >= '1' && suffix[0] <= '9' || suffix == "¹" || suffix == "²" || suffix == "³"
}

// SafeJoin validates rel, joins it under an absolute root, and rejects links or
// reparse points in every existing path component, including root's ancestors.
// Missing descendants are allowed. It does not pin directory handles against
// concurrent filesystem changes; callers must protect roots from other writers.
func SafeJoin(root, rel string) (string, error) {
	if err := ValidRelativePath(rel); err != nil {
		return "", err
	}
	if !filepath.IsAbs(root) {
		return "", fmt.Errorf("root %q must be absolute", root)
	}
	root = filepath.Clean(root)
	joined := filepath.Join(root, filepath.FromSlash(rel))
	within, err := filepath.Rel(root, joined)
	if err != nil || within == "." || within == ".." || strings.HasPrefix(within, ".."+string(filepath.Separator)) || filepath.IsAbs(within) {
		return "", fmt.Errorf("path %q escapes root %q", rel, root)
	}
	if err := checkPathAncestors(joined); err != nil {
		return "", err
	}
	return joined, nil
}

// checkPathAncestors checks from the filesystem root downwards. Once a path is
// missing, its descendants cannot exist without following a link; checking stops.
func checkPathAncestors(target string) error {
	var ancestors []string
	for current := filepath.Clean(target); ; current = filepath.Dir(current) {
		ancestors = append(ancestors, current)
		if parent := filepath.Dir(current); parent == current {
			break
		}
	}
	for i := len(ancestors) - 1; i >= 0; i-- {
		info, err := os.Lstat(ancestors[i])
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("inspect path %q: %w", ancestors[i], err)
		}
		if info.Mode()&os.ModeSymlink != 0 || isReparsePoint(info) {
			return fmt.Errorf("unsafe link or reparse point at %q", ancestors[i])
		}
		if i != 0 && !info.IsDir() {
			return fmt.Errorf("path ancestor %q is not a directory", ancestors[i])
		}
	}
	return nil
}

// Discover expands selected files and directories into sorted portable relative
// file paths. Directories are walked recursively, but empty directories produce
// no entries. An empty selection discovers the entire root. Overlapping selections,
// case-insensitive collisions, links, and non-regular files are errors.
func Discover(root string, selected []string) ([]string, error) {
	if !filepath.IsAbs(root) {
		return nil, fmt.Errorf("root %q must be absolute", root)
	}
	root = filepath.Clean(root)
	if err := checkPathAncestors(root); err != nil {
		return nil, err
	}
	info, err := os.Lstat(root)
	if err != nil {
		return nil, fmt.Errorf("inspect discovery root: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("discovery root %q is not a directory", root)
	}
	registry := make(map[string]discoveredPath)
	files := make([]string, 0)
	visit := func(abs string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("discover %q: %w", abs, walkErr)
		}
		if abs == root {
			if err := checkPathAncestors(root); err != nil {
				return err
			}
			info, err := os.Lstat(root)
			if err != nil {
				return fmt.Errorf("inspect discovery root: %w", err)
			}
			if !info.IsDir() {
				return fmt.Errorf("discovery root %q is not a directory", root)
			}
			return nil
		}
		rel, err := filepath.Rel(root, abs)
		if err != nil {
			return fmt.Errorf("relative discovery path: %w", err)
		}
		rel = filepath.ToSlash(rel)
		if _, err := SafeJoin(root, rel); err != nil {
			return err
		}
		// Lstat independently rather than relying on a cached directory entry.
		info, err := os.Lstat(abs)
		if err != nil {
			return fmt.Errorf("inspect discovered path %q: %w", rel, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || isReparsePoint(info) {
			return fmt.Errorf("unsafe link or reparse point at %q", rel)
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return fmt.Errorf("discovered path %q is not a regular file or directory", rel)
		}
		if err := registerDiscoveredPath(registry, rel, info.IsDir()); err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			files = append(files, rel)
		}
		return nil
	}
	if len(selected) == 0 {
		if err := filepath.WalkDir(root, visit); err != nil {
			return nil, err
		}
	}
	for _, rel := range selected {
		if rel == "." {
			if err := filepath.WalkDir(root, visit); err != nil {
				return nil, err
			}
			continue
		}
		abs, err := SafeJoin(root, rel)
		if err != nil {
			return nil, err
		}
		if err := filepath.WalkDir(abs, visit); err != nil {
			return nil, err
		}
	}
	sort.Strings(files)
	return files, nil
}

func validatePathSet(paths []string) error {
	registry := make(map[string]discoveredPath)
	for _, rel := range paths {
		if err := ValidRelativePath(rel); err != nil {
			return err
		}
		if err := registerDiscoveredPath(registry, rel, false); err != nil {
			return err
		}
	}
	return nil
}

type discoveredPath struct {
	relative string
	dir      bool
	visited  bool
}

func registerDiscoveredPath(registry map[string]discoveredPath, rel string, dir bool) error {
	components := strings.Split(rel, "/")
	for i := range components {
		name := strings.Join(components[:i+1], "/")
		isLast := i == len(components)-1
		isDir := !isLast || dir
		key := foldPath(name)
		if previous, exists := registry[key]; exists {
			if previous.relative != name {
				return fmt.Errorf("case-insensitive path collision between %q and %q", previous.relative, name)
			}
			if previous.dir != isDir {
				return fmt.Errorf("file/directory prefix conflict at %q", name)
			}
			if isLast && previous.visited {
				return fmt.Errorf("duplicate or overlapping selection at %q", name)
			}
			previous.visited = previous.visited || isLast
			registry[key] = previous
		} else {
			registry[key] = discoveredPath{relative: name, dir: isDir, visited: isLast}
		}
	}
	return nil
}

// A SimpleFold cycle also covers pairs such as Greek final sigma, which
// strings.ToLower alone does not group together.
func foldPath(value string) string {
	var folded strings.Builder
	for _, r := range value {
		minimum := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if next < minimum {
				minimum = next
			}
		}
		folded.WriteRune(minimum)
	}
	return folded.String()
}
