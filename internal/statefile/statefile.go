// Package statefile stores small control-plane records in operator-owned directories.
package statefile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

func check(dir, name string) error {
	if !filepath.IsAbs(dir) || !filepath.IsLocal(name) || filepath.Base(name) != name || name == "." {
		return errors.New("invalid state path")
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("unsafe state directory %s", dir)
	}
	return nil
}

// Read returns nil, nil only when the directory exists but the file does not.
func Read(dir, name string, limit int64) ([]byte, error) {
	if err := check(dir, name); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("invalid state file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || int64(len(data)) > limit {
		return nil, errors.New("invalid state file size")
	}
	return data, nil
}

func Write(dir, name string, data []byte) error {
	if err := check(dir, name); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
