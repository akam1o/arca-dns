// Package maintenance persists the last explicit routing instruction per node.
package maintenance

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"

	"github.com/akam1o/arca-dns/internal/statefile"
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

// Read returns an empty policy for a node that has not been initialized.
func Read(dir, id string) (string, error) {
	if !validID.MatchString(id) {
		return "", errors.New("invalid maintenance node ID")
	}
	data, err := statefile.Read(dir, id+".policy", 128)
	if err != nil || data == nil {
		return "", err
	}
	if !Valid(id, string(data)) {
		return "", errors.New("invalid maintenance policy")
	}
	return string(data), nil
}

func Write(dir, id, policy string) error {
	if !validID.MatchString(id) || !Valid(id, policy) {
		return errors.New("invalid maintenance policy")
	}
	return statefile.Write(dir, id+".policy", []byte(policy))
}
