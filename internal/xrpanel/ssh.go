package xrpanel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// SSHRunner executes a shell script on a remote server over the system
// OpenSSH client. The interface exists so the deployer can be tested
// without a network.
type SSHRunner interface {
	// Run executes script on server via `bash -s` over SSH and returns
	// combined stdout+stderr. A non-zero exit returns *SSHDialError with
	// the full output attached.
	Run(ctx context.Context, server *XRServer, script string) (string, error)
}

// SSHDialError is a deploy failure that carries everything an admin needs
// to fix it without re-running the deploy by hand: which stage failed,
// the panel's egress IP (so firewall allow-lists can be checked), and a
// concrete fix direction.
type SSHDialError struct {
	Stage    string // "connect", "auth", "exec"
	EgressIP string // panel egress IP as seen when dialing this server
	Hint     string // what to check / change
	Output   string // full remote output / ssh -v tail
	Err      error
}

func (e *SSHDialError) Error() string {
	return fmt.Sprintf("ssh %s failed (panel egress IP %s): %v; fix: %s", e.Stage, e.EgressIP, e.Err, e.Hint)
}

func (e *SSHDialError) Unwrap() error { return e.Err }

// SystemSSHRunner runs the real `ssh` binary from PATH.
type SystemSSHRunner struct {
	// ControlPersist controls how long the multiplexed master connection
	// is kept after the first use. 60s is enough for a deploy's several
	// sequential calls without leaving stale sockets around.
	ControlPersist string
	// ConnectTimeoutSeconds is passed to ssh -o ConnectTimeout.
	ConnectTimeoutSeconds int
	// KnownHostsFile, when set, overrides the panel-managed known-hosts
	// file (default /etc/x-ui/xrpanel_known_hosts). ssh writes the
	// target's host key there on first connect
	// (StrictHostKeyChecking=accept-new), so the deploy log never again
	// shows "Failed to add the host to the list of known hosts
	// (/root/.ssh/known_hosts)" — the panel never writes to
	// /root/.ssh/known_hosts.
	KnownHostsFile string
}

// egressIP returns the panel's local address used to reach host:port —
// i.e. the egress IP the remote sshd (and its firewall) sees. The UDP
// dial sends no traffic.
func egressIP(host string, port int) string {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(host, fmt.Sprint(port)), 5*time.Second)
	if err != nil {
		return "unknown"
	}
	defer conn.Close()
	if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		return addr.IP.String()
	}
	return conn.LocalAddr().String()
}

func (r SystemSSHRunner) timeout() int {
	if r.ConnectTimeoutSeconds > 0 {
		return r.ConnectTimeoutSeconds
	}
	return 10
}

func (r SystemSSHRunner) persist() string {
	if r.ControlPersist != "" {
		return r.ControlPersist
	}
	return "60s"
}

// controlPath returns a stable ControlPath for multiplexing. The %C hash
// form keeps the socket path short enough for the unix-socket limit.
func controlPath(server *XRServer) string {
	return filepath.Join(os.TempDir(), fmt.Sprintf("xrpanel-ssh-%%C-%d", server.Id))
}

// knownHostsFile returns the file ssh should write accepted host keys
// to. It is created (and its directory) on first use so ssh never fails
// to record a host key. If the preferred location cannot be created
// (read-only filesystem, missing permissions), it falls back to a file
// under the OS temp dir rather than failing the deploy.
func (r SystemSSHRunner) knownHostsFile() string {
	if f := strings.TrimSpace(r.KnownHostsFile); f != "" {
		return f
	}
	return "/etc/x-ui/xrpanel_known_hosts"
}

func (r SystemSSHRunner) ensureKnownHostsFile() string {
	f := r.knownHostsFile()
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err == nil {
		if fh, err := os.OpenFile(f, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			fh.Close()
			return f
		}
	}
	fallback := filepath.Join(os.TempDir(), "xrpanel-known_hosts")
	if fh, err := os.OpenFile(fallback, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		fh.Close()
		return fallback
	}
	return f
}

func sshBaseArgs(server *XRServer, persist string, connectTimeout int, knownHostsFile string) []string {
	args := []string{
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", fmt.Sprintf("ConnectTimeout=%d", connectTimeout),
		"-o", "ControlMaster=auto",
		"-o", "ControlPath=" + controlPath(server),
		"-o", "ControlPersist=" + persist,
		"-o", "BatchMode=yes",
		"-p", fmt.Sprint(server.SSHPort),
	}
	if knownHostsFile != "" {
		args = append(args, "-o", "UserKnownHostsFile="+knownHostsFile)
	}
	return args
}

// Run executes script on the server. Password auth uses SSH_ASKPASS with a
// throwaway helper script (the password is passed via environment, never
// on the command line); key auth uses a throwaway 0600 key file. Both
// throwaway files are removed before Run returns.
func (r SystemSSHRunner) Run(ctx context.Context, server *XRServer, script string) (string, error) {
	egress := egressIP(server.Address, server.SSHPort)

	var tmpFiles []string
	defer func() {
		for _, f := range tmpFiles {
			_ = os.Remove(f)
		}
	}()

	args := sshBaseArgs(server, r.persist(), r.timeout(), r.ensureKnownHostsFile())
	env := append([]string{}, os.Environ()...)

	switch server.AuthType {
	case "key":
		key, err := DecryptSecret(server.PrivateKeyEncrypted)
		if err != nil {
			return "", &SSHDialError{Stage: "auth", EgressIP: egress, Hint: "stored private key cannot be decrypted — re-enter the key in the panel", Err: err}
		}
		if strings.TrimSpace(key) == "" {
			return "", &SSHDialError{Stage: "auth", EgressIP: egress, Hint: "server auth type is 'key' but no private key is stored — upload one or switch to password auth", Err: errors.New("no private key configured")}
		}
		f, err := os.CreateTemp("", "xrpanel-key-*")
		if err != nil {
			return "", err
		}
		tmpFiles = append(tmpFiles, f.Name())
		if _, err := f.WriteString(key); err != nil {
			_ = f.Close()
			return "", err
		}
		_ = f.Close()
		_ = os.Chmod(f.Name(), 0o600)
		args = append(args, "-i", f.Name())
	default: // password
		password, err := DecryptSecret(server.PasswordEncrypted)
		if err != nil {
			return "", &SSHDialError{Stage: "auth", EgressIP: egress, Hint: "stored password cannot be decrypted — re-enter the password in the panel", Err: err}
		}
		if password == "" {
			return "", &SSHDialError{Stage: "auth", EgressIP: egress, Hint: "server auth type is 'password' but no password is stored — enter one in the panel", Err: errors.New("no password configured")}
		}
		askpass, err := os.CreateTemp("", "xrpanel-askpass-*")
		if err != nil {
			return "", err
		}
		tmpFiles = append(tmpFiles, askpass.Name())
		if _, err := askpass.WriteString("#!/bin/sh\necho \"$XR_SSH_ASKPASS_PW\"\n"); err != nil {
			_ = askpass.Close()
			return "", err
		}
		_ = askpass.Close()
		_ = os.Chmod(askpass.Name(), 0o700)
		args = append(args,
			"-o", "PreferredAuthentications=password",
			"-o", "PubkeyAuthentication=no",
		)
		env = append(env,
			"SSH_ASKPASS="+askpass.Name(),
			"SSH_ASKPASS_REQUIRE=force",
			"XR_SSH_ASKPASS_PW="+password,
			"DISPLAY=dummy",
		)
		// BatchMode=yes blocks askpass; drop it for password auth so the
		// helper is actually used.
		args = dropBatchMode(args)
	}

	target := server.Username + "@" + server.Address
	args = append(args, target, "bash -s")

	cmd := exec.CommandContext(ctx, "ssh", args...)
	cmd.Env = env
	cmd.Stdin = strings.NewReader(script)
	// No TTY: stdin is a pipe, so ssh falls back to SSH_ASKPASS for
	// password auth instead of prompting on a terminal that isn't there.
	out, err := cmd.CombinedOutput()
	output := string(out)
	if err != nil {
		stage, hint := classifySSHFailure(output, err)
		return output, &SSHDialError{Stage: stage, EgressIP: egress, Hint: hint, Output: output, Err: err}
	}
	return output, nil
}

func dropBatchMode(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if args[i] == "-o" && i+1 < len(args) && args[i+1] == "BatchMode=yes" {
			i++ // skip the "-o BatchMode=yes" pair
			continue
		}
		out = append(out, args[i])
	}
	return out
}

// classifySSHFailure maps ssh stderr to a stage and a fix direction.
func classifySSHFailure(output string, err error) (stage, hint string) {
	lower := strings.ToLower(output)
	switch {
	case strings.Contains(lower, "permission denied"):
		return "auth", "server rejected the credential — check username/password (or key) in the panel; on the server check /var/log/auth.log and that password auth is enabled (PasswordAuthentication yes)"
	case strings.Contains(lower, "connection timed out"), strings.Contains(lower, "connection refused"):
		return "connect", "panel cannot reach the server's SSH port — check the address/SSH port, the server firewall (ufw/firewalld) and the provider security group; allow the panel egress IP"
	case strings.Contains(lower, "no route to host"), strings.Contains(lower, "network is unreachable"):
		return "connect", "no route from the panel to the server — check the address and the panel host's network"
	case strings.Contains(lower, "host key verification failed"):
		return "connect", "remote host key changed — remove the stale key from the panel-managed known-hosts file (/etc/x-ui/xrpanel_known_hosts) and retry"
	case strings.Contains(lower, "operation timed out"), strings.Contains(lower, "timed out"):
		return "connect", "SSH handshake timed out — check the SSH port and firewall rules"
	default:
		return "exec", "remote command failed — see the saved deploy log for the failing command"
	}
}

// TestSSH runs `echo xrpanel-ok` on the server as a connectivity check.
func TestSSH(ctx context.Context, runner SSHRunner, server *XRServer) (string, error) {
	return runner.Run(ctx, server, "echo xrpanel-ok\n")
}
