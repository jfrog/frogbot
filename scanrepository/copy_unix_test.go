//go:build !windows

package scanrepository

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCopyRepositorySkipsSpecialFiles(t *testing.T) {
	source, destination := t.TempDir(), t.TempDir()
	require.NoError(t, syscall.Mkfifo(filepath.Join(source, "pipe"), 0600))

	done := make(chan error, 1)
	go func() { done <- copyRepository(source, destination) }()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("copyRepository blocked on a named pipe")
	}
	_, err := os.Lstat(filepath.Join(destination, "pipe"))
	require.True(t, os.IsNotExist(err))
}
