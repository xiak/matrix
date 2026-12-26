package productdiscovery

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"

	installationv1 "github.com/xiak/matrix/api/installation/v1"
)

// Directory is the minimum public projection of a committed installation.
// It carries neither provider files nor tenant authority. The two collections
// are authenticated and replaced together, so discovery and forwarding use
// the same decision even across process restarts.
type Directory struct {
	Generation     uint64                            `json:"generation"`
	Fenced         bool                              `json:"fenced"`
	Services       []installationv1.InstalledService `json:"services"`
	PausedServices []installationv1.InstalledService `json:"pausedServices,omitzero"`
}

func (snapshot Directory) Seal(installation string, key []byte) ([]byte, error) {
	if installation == "" || len(key) < 32 || snapshot.Services == nil ||
		installationv1.ValidateServiceDirectory(snapshot.Services, snapshot.PausedServices) != nil ||
		snapshot.PausedServices != nil && snapshot.Fenced != (len(snapshot.Services) == 0) {
		return nil, ErrInvalidArgument
	}
	body, err := json.Marshal(snapshot)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("matrix/installed-services/v1\x00" + installation + "\x00"))
	mac.Write(body)
	return append(body, mac.Sum(nil)...), nil
}

func OpenDirectory(content []byte, installation string, key []byte) (Directory, error) {
	var snapshot Directory
	if len(content) <= sha256.Size || len(content) > 65536 || json.Unmarshal(content[:len(content)-sha256.Size], &snapshot) != nil {
		return Directory{}, ErrUnavailable
	}
	expected, err := snapshot.Seal(installation, key)
	if err != nil || !hmac.Equal(content[len(content)-sha256.Size:], expected[len(expected)-sha256.Size:]) || !bytes.Equal(content, expected) {
		return Directory{}, ErrUnavailable
	}
	return snapshot, nil
}
