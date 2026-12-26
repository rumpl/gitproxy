package gate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Credential says where the real login comes from. It is never written down.
type Credential struct {
	// One of these has the token.
	Command List   `yaml:"command"`
	Env     string `yaml:"env"`
	File    string `yaml:"file"`
	// Refresh is how long a token is used before it is looked up again.
	Refresh Duration `yaml:"refresh"`
}

// Set reports whether there is any.
func (c Credential) Set() bool { return len(c.Command) > 0 || c.Env != "" || c.File != "" }

// Keychain looks up a credential and remembers it for a while.
type Keychain struct {
	from Credential

	mu    sync.Mutex
	token string
	until time.Time
}

// NewKeychain returns a keychain for one credential.
func NewKeychain(from Credential) *Keychain { return &Keychain{from: from} }

// Token returns the token, or nothing when no credential is set.
func (k *Keychain) Token(ctx context.Context) (string, error) {
	if !k.from.Set() {
		return "", nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.token != "" && time.Now().Before(k.until) {
		return k.token, nil
	}
	token, err := k.lookup(ctx)
	if err != nil {
		return "", err
	}
	if token = strings.TrimSpace(token); token == "" {
		return "", errors.New("the credential is empty")
	}
	k.token, k.until = token, time.Now().Add(k.from.Refresh.Or(10*time.Minute))
	return token, nil
}

// Forget makes the next Token look it up again. The server refused this one.
func (k *Keychain) Forget() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.token = ""
}

func (k *Keychain) lookup(ctx context.Context) (string, error) {
	switch {
	case k.from.Env != "":
		return os.Getenv(k.from.Env), nil
	case k.from.File != "":
		data, err := os.ReadFile(k.from.File)
		return string(data), err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, k.from.Command[0], k.from.Command[1:]...)
	var out bytes.Buffer
	cmd.Stdout = &out // stderr could have a secret in it
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("credential command %s: %w", k.from.Command[0], err)
	}
	return out.String(), nil
}

// Lookup returns the token once.
func (c Credential) Lookup(ctx context.Context) (string, error) { return NewKeychain(c).Token(ctx) }
