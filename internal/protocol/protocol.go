// Package protocol defines the JSON messages exchanged between the OPNRMM
// agent and server over the agent WebSocket (agent-initiated, outbound only).
package protocol

import "encoding/json"

// Message types sent by the agent.
const (
	TypeHello     = "hello"      // first message: identity + inventory
	TypeMetrics   = "metrics"    // periodic metrics sample
	TypeJobResult = "job_result" // result of a script job
	TypeProcList  = "proc_list"  // response to a process list request
	TypeError     = "error"
)

// Message types sent by the server.
const (
	TypeWelcome       = "welcome"        // enrollment / auth accepted
	TypeRunScript     = "run_script"     // run a script
	TypeListProcesses = "list_processes" // request a process list
	TypeKillProcess   = "kill_process"   // terminate a process
)

// Envelope wraps every message on the wire.
type Envelope struct {
	Type    string          `json:"type"`
	ID      string          `json:"id,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`

	// Commands from the server are signed (see signing.go).
	TS  int64  `json:"ts,omitempty"`  // unix seconds when the server signed it
	Sig string `json:"sig,omitempty"` // base64 Ed25519 signature
}

// Hello is sent by the agent right after connecting. On first run the agent
// sends EnrollToken; afterwards it sends AgentID + AgentSecret.
type Hello struct {
	EnrollToken  string    `json:"enroll_token,omitempty"`
	AgentID      string    `json:"agent_id,omitempty"`
	AgentSecret  string    `json:"agent_secret,omitempty"`
	AgentVersion string    `json:"agent_version"`
	Inventory    Inventory `json:"inventory"`
}

// Welcome is the server's reply to Hello.
type Welcome struct {
	AgentID         string `json:"agent_id"`
	AgentSecret     string `json:"agent_secret,omitempty"` // only on enrollment
	MetricsInterval int    `json:"metrics_interval"`       // seconds
	// ServerKey is the server's Ed25519 public key (base64). The agent pins it
	// on first sight and from then on only runs commands signed with it.
	ServerKey string `json:"server_key,omitempty"`
}

// Inventory is the static-ish description of the device.
type Inventory struct {
	Hostname        string   `json:"hostname"`
	OS              string   `json:"os"` // windows, darwin, linux
	Platform        string   `json:"platform"`
	PlatformVersion string   `json:"platform_version"`
	KernelVersion   string   `json:"kernel_version"`
	Arch            string   `json:"arch"`
	CPUModel        string   `json:"cpu_model"`
	CPUCores        int      `json:"cpu_cores"`
	MemoryTotal     uint64   `json:"memory_total"`
	BootTime        uint64   `json:"boot_time"`
	IPAddresses     []string `json:"ip_addresses"`
	MACAddresses    []string `json:"mac_addresses"`
	Disks           []Disk   `json:"disks"`
	LoggedInUsers   []string `json:"logged_in_users"`
}

// Disk describes one mounted filesystem.
type Disk struct {
	Mount   string  `json:"mount"`
	FSType  string  `json:"fstype"`
	Total   uint64  `json:"total"`
	Used    uint64  `json:"used"`
	Percent float64 `json:"percent"`
}

// Metrics is a periodic sample.
type Metrics struct {
	CPUPercent  float64 `json:"cpu_percent"`
	MemPercent  float64 `json:"mem_percent"`
	MemUsed     uint64  `json:"mem_used"`
	DiskPercent float64 `json:"disk_percent"` // highest-used disk
	Uptime      uint64  `json:"uptime"`
	ProcCount   int     `json:"proc_count"`
	NetSent     uint64  `json:"net_sent"`
	NetRecv     uint64  `json:"net_recv"`
}

// RunScript asks the agent to execute a script.
type RunScript struct {
	JobID      string `json:"job_id"`
	Shell      string `json:"shell"` // auto, bash, sh, zsh, powershell, pwsh, cmd, python
	Script     string `json:"script"`
	TimeoutSec int    `json:"timeout_sec"`
}

// JobResult is the outcome of a RunScript.
type JobResult struct {
	JobID      string `json:"job_id"`
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

// Process is one entry in a process list.
type Process struct {
	PID        int32   `json:"pid"`
	Name       string  `json:"name"`
	User       string  `json:"user"`
	CPUPercent float64 `json:"cpu_percent"`
	MemRSS     uint64  `json:"mem_rss"`
	Cmdline    string  `json:"cmdline"`
}

// ProcList answers TypeListProcesses (Envelope.ID matches the request).
type ProcList struct {
	Processes []Process `json:"processes"`
	Error     string    `json:"error,omitempty"`
}

// KillProcess asks the agent to terminate a PID.
type KillProcess struct {
	PID int32 `json:"pid"`
}

// Encode builds an Envelope with a marshalled payload.
func Encode(typ, id string, payload any) ([]byte, error) {
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	return json.Marshal(Envelope{Type: typ, ID: id, Payload: raw})
}
