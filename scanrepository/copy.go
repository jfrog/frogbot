package scanrepository

import (
	"io/fs"
	"os"
	"path/filepath"

	biutils "github.com/jfrog/build-info-go/utils"
)

// copyRepository preserves symbolic links without following them, including links
// to directories and links whose targets do not exist in the working tree.
// Special files (named pipes, sockets, devices) are skipped, as is the destination
// itself when it is located inside the source tree.
func copyRepository(source, destination string) error {
	if err := os.MkdirAll(destination, 0755); err != nil {
		return err
	}
	destinationInfo, err := os.Stat(destination)
	if err != nil {
		return err
	}
	return filepath.WalkDir(source, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		target := filepath.Join(destination, relative)
		if entry.IsDir() {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if os.SameFile(info, destinationInfo) {
				return fs.SkipDir
			}
			return os.MkdirAll(target, 0755)
		}
		if entry.Type()&os.ModeSymlink != 0 {
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			if err = os.Remove(target); err != nil && !os.IsNotExist(err) {
				return err
			}
			return os.Symlink(link, target)
		}
		if !entry.Type().IsRegular() {
			// Opening a named pipe blocks until a writer shows up, and git doesn't track special files.
			return nil
		}
		return biutils.CopyFile(filepath.Dir(target), path)
	})
}
