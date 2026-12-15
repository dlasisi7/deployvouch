package gate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const checkovImage = "docker.io/bridgecrew/checkov@sha256:acd111fb24e3d81856817aa2fbd113f39f0d40fcc895fb7670e5421731a053bc"
const trivyImage = "ghcr.io/aquasecurity/trivy@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c"

type scanner struct {
	name, image string
	args        []string
	parse       func([]byte, int) (ScanReport, error)
}

var tools = []scanner{
	{"Checkov", checkovImage, []string{"-d", "/work", "--framework", "terraform", "kubernetes", "dockerfile", "--config-file", "/dev/null", "--skip-download", "--download-external-modules", "false", "--output", "json", "--compact"}, checkovReport},
	{"Trivy", trivyImage, []string{"config", "--misconfig-scanners", "terraform,kubernetes,dockerfile", "--skip-check-update", "--config", "", "--ignorefile", "", "--format", "json", "/work"}, trivyReport},
}

type runner func(context.Context, []string) ([]byte, string, int, error)

// Scan runs both tools against a caller-selected read-only directory. No
// registry token, cloud key, Docker socket or caller environment enters them.
func Scan(dir string) ([]ScanReport, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	return scanWith(ctx, dir, dockerScan)
}

func scanWith(ctx context.Context, dir string, run runner) ([]ScanReport, error) {
	path, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() || path == filepath.Dir(path) || strings.ContainsAny(path, ",\"\n\r") || strings.TrimSpace(dir) == "" {
		return nil, errors.New("choose a project directory with a simple local path")
	}
	var reports []ScanReport
	for _, t := range tools {
		args := []string{"run", "--rm", "--pull=missing", "--network=none",
			"--cap-drop=ALL", "--security-opt=no-new-privileges", "--read-only",
			"--tmpfs", "/tmp:rw,noexec,nosuid,size=256m", "--env", "HOME=/tmp",
			"--env", "PYTHONHASHSEED=0", "--env", "CHECKOV_PARALLELIZATION_TYPE=none",
			"--mount", "type=bind,src=" + path + ",dst=/work,readonly"}
		// A capability-free root process can't read a private checkout owned
		// by the runner. Keep the calling user's access on Unix hosts.
		if uid, gid := os.Getuid(), os.Getgid(); uid >= 0 && gid >= 0 {
			args = append(args, "--user", fmt.Sprintf("%d:%d", uid, gid))
		}
		args = append(args, t.image)
		raw, log, code, err := run(ctx, append(args, t.args...))
		if err != nil {
			return nil, fmt.Errorf("%s could not run: %w", t.name, err)
		}
		if code > 1 || code < 0 {
			return nil, fmt.Errorf("%s exited %d. Check Docker access and the pinned image", t.name, code)
		}
		for _, line := range strings.Split(log, "\n") {
			// The pinned Trivy image carries embedded checks for offline operation.
			if strings.Contains(line, "ERROR") && !(t.name == "Trivy" && strings.Contains(line, "[misconfig] Falling back to embedded checks")) {
				return nil, fmt.Errorf("%s reported an error. Check file syntax and make modules available locally before retrying", t.name)
			}
		}
		report, err := t.parse(raw, code)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", t.name, err)
		}
		reports = append(reports, report)
	}
	return reports, nil
}

// Refuse oversized scanner output instead of parsing a truncated report.
type boundedBuffer struct{ buf bytes.Buffer }

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > 128<<20 {
		return 0, errors.New("scanner output exceeds 128 MiB. Scan a smaller directory")
	}
	return b.buf.Write(p)
}

func dockerScan(ctx context.Context, args []string) ([]byte, string, int, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	// Image retrieval may need Docker's own credential helpers. The
	// deployment signing key and CI tokens have no role in that process.
	cmd.Env = []string{}
	for _, pair := range os.Environ() {
		name, _, _ := strings.Cut(pair, "=")
		switch name {
		case "HOME", "PATH", "USER", "TMPDIR", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "SystemRoot", "USERPROFILE", "APPDATA":
			cmd.Env = append(cmd.Env, pair)
		default:
			if strings.HasPrefix(name, "DOCKER_") {
				cmd.Env = append(cmd.Env, pair)
			}
		}
	}
	var out, log boundedBuffer
	cmd.Stdout, cmd.Stderr = &out, &log
	err := cmd.Run()
	if ctx.Err() != nil {
		return nil, "", 0, ctx.Err()
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return nil, "", 0, err
	}
	return out.buf.Bytes(), log.buf.String(), cmd.ProcessState.ExitCode(), nil
}
