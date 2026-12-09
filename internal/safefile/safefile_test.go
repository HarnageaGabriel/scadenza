package safefile

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// devicePath names a character device on this platform.
func devicePath(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return "NUL"
	}
	return "/dev/null"
}

func TestReadReadsARegularFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input.txt")
	if err := os.WriteFile(path, []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := Read(path, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "hello\n" {
		t.Fatalf("data = %q", data)
	}
}

func TestReadRejectsAMissingFile(t *testing.T) {
	_, err := Read(filepath.Join(t.TempDir(), "missing.txt"), 1024)
	if err == nil {
		t.Fatal("expected an error")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v, want a not-exist error", err)
	}
}

func TestReadRejectsADirectory(t *testing.T) {
	directory := t.TempDir()
	_, err := Read(directory, 1024)
	if !errors.Is(err, ErrNotRegular) {
		t.Fatalf("err = %v, want ErrNotRegular", err)
	}
	if !strings.Contains(err.Error(), directory) {
		t.Fatalf("err = %v, want the path in the message", err)
	}
}

func TestReadRejectsADevice(t *testing.T) {
	_, err := Read(devicePath(t), 1024)
	if !errors.Is(err, ErrNotRegular) {
		t.Fatalf("err = %v, want ErrNotRegular", err)
	}
}

func TestReadRejectsANamedPipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipe")
	if err := CreatePipe(path); err != nil {
		t.Skipf("named pipes are not available: %v", err)
	}
	_, err := Read(path, 1024)
	if !errors.Is(err, ErrNotRegular) {
		t.Fatalf("err = %v, want ErrNotRegular", err)
	}
}

// TestReadRejectsAFileWhoseSizeUnderstatesItsContent proves the promise that
// a file over the limit is rejected even when its reported size is smaller
// than its content: the reader reads one byte more than the limit, and that
// extra byte is what proves the file is over the limit.
//
// The pseudo files under /proc report a size of zero while holding content,
// so they are the regular files that understate their size. The test is
// skipped where such a file does not exist.
func TestReadRejectsAFileWhoseSizeUnderstatesItsContent(t *testing.T) {
	const path = "/proc/version"
	info, err := os.Stat(path)
	if err != nil {
		t.Skipf("pseudo files are not available: %v", err)
	}
	if !info.Mode().IsRegular() || info.Size() != 0 {
		t.Skipf("%s does not understate its size", path)
	}
	_, err = Read(path, 1)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

// TestReadRejectsANamedPipeWithoutOpeningIt proves the promise that a named
// pipe is refused instead of read: the type is checked before the file is
// opened, because opening a pipe waits for a writer that may never come. The
// read runs in a goroutine, so a reader that opened the pipe fails the test
// instead of hanging it.
func TestReadRejectsANamedPipeWithoutOpeningIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipe")
	if err := CreatePipe(path); err != nil {
		t.Skipf("named pipes are not available: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := Read(path, 1024)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Fatalf("err = %v, want ErrNotRegular", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the read did not return within 2s: the pipe was opened")
	}
}

func TestReadAcceptsAFileAtTheLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input.txt")
	content := strings.Repeat("a", 4096)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := Read(path, int64(len(content)))
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != len(content) {
		t.Fatalf("len(data) = %d, want %d", len(data), len(content))
	}
}

func TestReadRejectsAFileOverTheLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input.txt")
	content := strings.Repeat("a", 4096)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Read(path, int64(len(content))-1)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	if !strings.Contains(err.Error(), path) {
		t.Errorf("err = %v, want the path in the message", err)
	}
	if !strings.Contains(err.Error(), "4095") {
		t.Errorf("err = %v, want the limit in the message", err)
	}
}

func TestReadFollowsASymlink(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "target.txt")
	if err := os.WriteFile(target, []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks are not available: %v", err)
	}
	data, err := Read(link, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "hello\n" {
		t.Fatalf("data = %q", data)
	}
}

func TestReadRejectsASymlinkToADirectory(t *testing.T) {
	directory := t.TempDir()
	link := filepath.Join(directory, "link")
	if err := os.Symlink(directory, link); err != nil {
		t.Skipf("symlinks are not available: %v", err)
	}
	_, err := Read(link, 1024)
	if !errors.Is(err, ErrNotRegular) {
		t.Fatalf("err = %v, want ErrNotRegular", err)
	}
}
