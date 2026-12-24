// Package maintenance persists the last explicit routing instruction per node.
package maintenance

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const Header = "X-Arca-Node-Policy"

var validID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// A new revision prevents an old acknowledgement from confirming a later drain.
func New(id string, hold bool) string {
	action := "serve"
	if hold {
		action = "hold"
	}
	var revision [16]byte
	// crypto/rand.Read always fills the buffer or terminates the process.
	_, _ = rand.Read(revision[:])
	return id + ":" + action + ":" + hex.EncodeToString(revision[:])
}

func Valid(id, policy string) bool {
	parts := strings.Split(policy, ":")
	if len(parts) != 3 || parts[0] != id || (parts[1] != "serve" && parts[1] != "hold") || len(parts[2]) != 32 {
		return false
	}
	_, err := hex.DecodeString(parts[2])
	return err == nil
}

func Held(policy string) bool { return strings.Contains(policy, ":hold:") }

func checkDir(dir, id string) error {
	if !validID.MatchString(id) || !filepath.IsAbs(dir) {
		return errors.New("invalid maintenance path or node ID")
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("unsafe maintenance directory %s", dir)
	}
	return nil
}

// Read returns an empty policy for a node that has not been initialized.
func Read(dir, id string) (string, error) {
	if err := checkDir(dir, id); err != nil {
		return "", err
	}
	path := filepath.Join(dir, id+".policy")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > 128 {
		return "", errors.New("invalid maintenance file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 129))
	if err != nil || !Valid(id, string(data)) {
		return "", errors.New("invalid maintenance policy")
	}
	return string(data), nil
}

func Write(dir, id, policy string) error {
	if !Valid(id, policy) {
		return errors.New("invalid maintenance policy")
	}
	if err := checkDir(dir, id); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".policy-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.WriteString(policy); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	if err := os.Rename(f.Name(), filepath.Join(dir, id+".policy")); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
