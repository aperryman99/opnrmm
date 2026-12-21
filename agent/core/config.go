package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
)

// Config is persisted on the device after installation. It holds the agent's
// credentials, so it is written with owner-only permissions.
type Config struct {
	ServerURL   string `json:"server_url"`
	EnrollToken string `json:"enroll_token,omitempty"` // cleared after enrollment
	AgentID     string `json:"agent_id,omitempty"`
	AgentSecret string `json:"agent_secret,omitempty"`
	// ServerKey is the server's command-signing public key, pinned on first
	// connection. Commands not signed with it are refused.
	ServerKey string `json:"server_key,omitempty"`
}

// DefaultConfigPath is where the installed agent keeps its config.
func DefaultConfigPath() string {
	switch runtime.GOOS {
	case "windows":
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "OPNRMM", "agent.json")
	case "darwin":
		return "/Library/Application Support/OPNRMM/agent.json"
	default:
		return "/etc/opnrmm/agent.json"
	}
}

func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{}
	return c, json.Unmarshal(b, c)
}

// Save writes the config atomically with 0600 permissions.
func (c *Config) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
