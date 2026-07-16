package securefile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteJSONUsesPrivatePermissionsAndReplacesAtomically(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission assertion")
	}
	directory := filepath.Join(t.TempDir(), "private")
	if err := WriteJSON(directory, "transactions.json", map[string]int{"run": 1}); err != nil {
		t.Fatalf("WriteJSON() first write error = %v", err)
	}
	if err := WriteJSON(directory, "transactions.json", map[string]int{"run": 2}); err != nil {
		t.Fatalf("WriteJSON() replacement error = %v", err)
	}
	directoryInfo, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	if got := directoryInfo.Mode().Perm(); got != 0o700 {
		t.Errorf("directory permissions = %o, want 700", got)
	}
	path := filepath.Join(directory, "transactions.json")
	fileInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fileInfo.Mode().Perm(); got != 0o600 {
		t.Errorf("file permissions = %o, want 600", got)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]int
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["run"] != 2 {
		t.Errorf("stored run = %d, want 2", decoded["run"])
	}
	matches, err := filepath.Glob(filepath.Join(directory, ".sync-*.tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Errorf("temporary files remain: %v", matches)
	}
}

func TestWriteJSONRejectsSymlinkDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink behavior differs")
	}
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSON(link, "transactions.json", map[string]int{"run": 1}); err == nil {
		t.Fatal("WriteJSON() accepted a symlink output directory")
	}
}
