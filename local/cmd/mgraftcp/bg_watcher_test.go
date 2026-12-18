package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

var bgPIDLineRe = regexp.MustCompile(`^graftcp:   PID (\d+) \((.+)\)$`)

func runTracedHelper(t *testing.T, cmdArgs ...string) (stdout, stderr string, exitCode int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	args := append([]string{startupHelperTest, "--", "--"}, cmdArgs...)
	cmd := exec.CommandContext(ctx, os.Args[0], args...)
	cmd.Env = append(os.Environ(), startupHelperEnv)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	err := cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run helper %v: %v\nstdout: %s\nstderr: %s", cmdArgs, err, outBuf.String(), errBuf.String())
		}
		exitCode = exitErr.ExitCode()
	}
	return outBuf.String(), errBuf.String(), exitCode
}

func parsePIDLines(stderr string) []struct {
	pid  int
	name string
} {
	var result []struct {
		pid  int
		name string
	}
	for _, line := range strings.Split(stderr, "\n") {
		m := bgPIDLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		pid, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		result = append(result, struct {
			pid  int
			name string
		}{pid: pid, name: m[2]})
	}
	return result
}

func TestBackgroundTraceeWarning(t *testing.T) {
	t.Run("silent_sleep_warns_once_after_1s_boundary_and_preserves_exit_code", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()

		cmd := exec.CommandContext(ctx, os.Args[0], startupHelperTest, "--", "--",
			"/bin/sh", "-c", `sleep 1.6 >/dev/null 2>&1 & printf '%d\n' "$!"; exit 23`)
		cmd.Env = append(os.Environ(), startupHelperEnv)

		stdoutPipe, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		stderrPipe, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}

		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}

		// Record the time right when the root shell finishes printing the child PID.
		outScanner := bufio.NewScanner(stdoutPipe)
		if !outScanner.Scan() {
			t.Fatalf("expected child PID on stdout, err=%v", outScanner.Err())
		}
		childPID, err := strconv.Atoi(strings.TrimSpace(outScanner.Text()))
		if err != nil {
			t.Fatalf("parse child PID %q: %v", outScanner.Text(), err)
		}
		rootDoneAt := time.Now()

		var firstWarnAt time.Time
		var stderrLines []string
		errScanner := bufio.NewScanner(stderrPipe)
		for errScanner.Scan() {
			line := errScanner.Text()
			if firstWarnAt.IsZero() && strings.Contains(line, "graftcp: warning:") {
				firstWarnAt = time.Now()
			}
			stderrLines = append(stderrLines, line)
		}
		if err := errScanner.Err(); err != nil {
			t.Fatalf("read stderr: %v", err)
		}

		waitErr := cmd.Wait()
		finishedAt := time.Now()
		stderr := strings.Join(stderrLines, "\n")

		var exitErr *exec.ExitError
		if !errors.As(waitErr, &exitErr) || exitErr.ExitCode() != 23 {
			t.Fatalf("exit = %v, want exit code 23\nstderr:\n%s", waitErr, stderr)
		}
		if firstWarnAt.IsZero() {
			t.Fatalf("expected background warning on stderr, got:\n%s", stderr)
		}
		warnDelay := firstWarnAt.Sub(rootDoneAt)
		if warnDelay < 850*time.Millisecond {
			t.Fatalf("warning arrived too early (%v after root exit), want ~1s\nstderr:\n%s", warnDelay, stderr)
		}
		if finishedAt.Sub(firstWarnAt) < 200*time.Millisecond {
			t.Fatalf("warning arrived too late (%v before sleep finished), blocking waitpid may have stalled it\nstderr:\n%s",
				finishedAt.Sub(firstWarnAt), stderr)
		}
		if got := strings.Count(stderr, "graftcp: warning:"); got != 1 {
			t.Fatalf("warning count = %d, want 1\nstderr:\n%s", got, stderr)
		}
		if !strings.Contains(stderr, "waiting for 1 traced process") {
			t.Fatalf("missing process count header:\n%s", stderr)
		}
		wantPIDLine := fmt.Sprintf("graftcp:   PID %d (sleep)", childPID)
		if !strings.Contains(stderr, wantPIDLine) {
			t.Fatalf("missing %q in stderr:\n%s", wantPIDLine, stderr)
		}
		if !strings.Contains(stderr, "proxying remains active") {
			t.Fatalf("missing active-proxy footer:\n%s", stderr)
		}
	})

	t.Run("signal_exit_code_preserved_with_background_child", func(t *testing.T) {
		t.Parallel()
		_, stderr, code := runTracedHelper(t,
			"/bin/sh", "-c", `sleep 1.3 >/dev/null 2>&1 & kill -TERM $$`)
		if code != 143 {
			t.Fatalf("exit code = %d, want 143 (128+SIGTERM)\nstderr:\n%s", code, stderr)
		}
		if strings.Count(stderr, "graftcp: warning:") != 1 || !strings.Contains(stderr, "(sleep)") {
			t.Fatalf("unexpected stderr:\n%s", stderr)
		}
	})

	t.Run("short_lived_background_child_stays_silent", func(t *testing.T) {
		t.Parallel()
		_, stderr, code := runTracedHelper(t,
			"/bin/sh", "-c", `sleep 0.25 >/dev/null 2>&1 & exit 7`)
		if code != 7 {
			t.Fatalf("exit code = %d, want 7\nstderr:\n%s", code, stderr)
		}
		if stderr != "" {
			t.Fatalf("expected silent stderr for short-lived background job, got:\n%s", stderr)
		}
	})

	t.Run("long_foreground_command_stays_silent", func(t *testing.T) {
		t.Parallel()
		_, stderr, code := runTracedHelper(t, "/bin/sh", "-c", `sleep 1.3`)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0\nstderr:\n%s", code, stderr)
		}
		if stderr != "" {
			t.Fatalf("expected silent stderr for foreground sleep, got:\n%s", stderr)
		}
	})

	t.Run("multithreaded_dedup_and_leader_exit", func(t *testing.T) {
		t.Parallel()
		probe := filepath.Join(t.TempDir(), "bg-worker")
		buildTracerProbe(t, probe, "-pthread", filepath.Join("testdata", "bg-worker.c"))

		t.Run("multi_threads_grouped", func(t *testing.T) {
			t.Parallel()
			stdout, stderr, code := runTracedHelper(t,
				"/bin/sh", "-c", fmt.Sprintf(`%q multi 1400 >/dev/null 2>&1 & printf '%%d\n' "$!"; exit 11`, probe))
			if code != 11 {
				t.Fatalf("exit code = %d, want 11\nstderr:\n%s", code, stderr)
			}
			childPID, err := strconv.Atoi(strings.TrimSpace(stdout))
			if err != nil {
				t.Fatalf("parse child PID %q: %v", stdout, err)
			}
			if !strings.Contains(stderr, "waiting for 1 traced process\n") {
				t.Fatalf("expected threads merged into 1 process:\n%s", stderr)
			}
			entries := parsePIDLines(stderr)
			if len(entries) != 1 || entries[0].pid != childPID || entries[0].name != "bg-worker" {
				t.Fatalf("got entries %+v, want [{pid:%d name:bg-worker}]\nstderr:\n%s", entries, childPID, stderr)
			}
		})

		t.Run("leader_exits_first", func(t *testing.T) {
			t.Parallel()
			stdout, stderr, code := runTracedHelper(t,
				"/bin/sh", "-c", fmt.Sprintf(`%q leader-exit 1400 >/dev/null 2>&1 & printf '%%d\n' "$!"; exit 12`, probe))
			if code != 12 {
				t.Fatalf("exit code = %d, want 12\nstderr:\n%s", code, stderr)
			}
			childPID, err := strconv.Atoi(strings.TrimSpace(stdout))
			if err != nil {
				t.Fatalf("parse child PID %q: %v", stdout, err)
			}
			if !strings.Contains(stderr, "waiting for 1 traced process\n") {
				t.Fatalf("expected living worker thread to keep process reported:\n%s", stderr)
			}
			entries := parsePIDLines(stderr)
			if len(entries) != 1 || entries[0].pid != childPID || entries[0].name != "bg-worker" {
				t.Fatalf("got entries %+v, want [{pid:%d name:bg-worker}]\nstderr:\n%s", entries, childPID, stderr)
			}
		})
	})

	t.Run("pid_replacement_during_grace_period", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		oldPIDFile := filepath.Join(tmpDir, "old.pid")
		newPIDFile := filepath.Join(tmpDir, "new.pid")

		script := fmt.Sprintf(
			`(sleep 0.2; sleep 1.4 >/dev/null 2>&1 & printf '%%d\n' "$!" > %q) >/dev/null 2>&1 & printf '%%d\n' "$!" > %q; exit 5`,
			newPIDFile, oldPIDFile)
		_, stderr, code := runTracedHelper(t, "/bin/sh", "-c", script)
		if code != 5 {
			t.Fatalf("exit code = %d, want 5\nstderr:\n%s", code, stderr)
		}
		oldRaw, err := os.ReadFile(oldPIDFile)
		if err != nil {
			t.Fatalf("read old pid: %v", err)
		}
		newRaw, err := os.ReadFile(newPIDFile)
		if err != nil {
			t.Fatalf("read new pid: %v", err)
		}
		oldPID, err := strconv.Atoi(strings.TrimSpace(string(oldRaw)))
		if err != nil {
			t.Fatalf("parse old pid %q: %v", oldRaw, err)
		}
		newPID, err := strconv.Atoi(strings.TrimSpace(string(newRaw)))
		if err != nil {
			t.Fatalf("parse new pid %q: %v", newRaw, err)
		}
		if oldPID == newPID {
			t.Fatalf("expected replacement PID to differ from old PID %d", oldPID)
		}
		entries := parsePIDLines(stderr)
		if len(entries) != 1 || entries[0].pid != newPID || entries[0].name != "sleep" {
			t.Fatalf("got entries %+v, want replaced [{pid:%d name:sleep}] (old=%d)\nstderr:\n%s",
				entries, newPID, oldPID, stderr)
		}
	})

	t.Run("list_limit_sorted_and_warned_only_once", func(t *testing.T) {
		t.Parallel()
		script := `i=0; while [ "$i" -lt 12 ]; do sleep 2.2 >/dev/null 2>&1 & printf '%d\n' "$!"; i=$((i+1)); done; exit 0`
		stdout, stderr, code := runTracedHelper(t, "/bin/sh", "-c", script)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0\nstderr:\n%s", code, stderr)
		}
		var pids []int
		for _, field := range strings.Fields(stdout) {
			pid, err := strconv.Atoi(field)
			if err != nil {
				t.Fatalf("parse pid %q: %v", field, err)
			}
			pids = append(pids, pid)
		}
		if len(pids) != 12 {
			t.Fatalf("got %d spawned pids, want 12", len(pids))
		}
		slices.Sort(pids)

		if got := strings.Count(stderr, "graftcp: warning:"); got != 1 {
			t.Fatalf("warning count = %d, want 1\nstderr:\n%s", got, stderr)
		}
		if !strings.Contains(stderr, "waiting for 12 traced processes\n") {
			t.Fatalf("missing 12-process header:\n%s", stderr)
		}
		if !strings.Contains(stderr, "graftcp:   ... and 2 more\n") {
			t.Fatalf("missing overflow footer:\n%s", stderr)
		}
		entries := parsePIDLines(stderr)
		if len(entries) != 10 {
			t.Fatalf("got %d PID lines, want 10\nstderr:\n%s", len(entries), stderr)
		}
		for i, entry := range entries {
			if entry.pid != pids[i] || entry.name != "sleep" {
				t.Fatalf("entry[%d] = %+v, want {pid:%d name:sleep}\nstderr:\n%s", i, entry, pids[i], stderr)
			}
		}
	})

	t.Run("full_stderr_pipe_does_not_hang_and_preserves_exit_code_and_flags", func(t *testing.T) {
		t.Parallel()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		defer w.Close()

		// Fill the pipe completely to F_GETPIPE_SZ while leaving the read end open
		// and unread, then restore blocking mode on the shared write end.
		wfd := int(w.Fd())
		pipeSz, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(wfd), uintptr(syscall.F_GETPIPE_SZ), 0)
		if errno != 0 || pipeSz == 0 {
			t.Fatalf("F_GETPIPE_SZ: size=%d errno=%v", pipeSz, errno)
		}
		origFlags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(wfd), uintptr(syscall.F_GETFL), 0)
		if errno != 0 {
			t.Fatalf("F_GETFL: %v", errno)
		}
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(wfd), uintptr(syscall.F_SETFL), origFlags|syscall.O_NONBLOCK); errno != 0 {
			t.Fatalf("set O_NONBLOCK: %v", errno)
		}
		filler := bytes.Repeat([]byte("X"), 4096)
		for {
			_, err := syscall.Write(wfd, filler)
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				break
			}
			if err != nil {
				t.Fatalf("fill pipe: %v", err)
			}
		}
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(wfd), uintptr(syscall.F_SETFL), origFlags&^uintptr(syscall.O_NONBLOCK)); errno != 0 {
			t.Fatalf("restore blocking flags: %v", errno)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], startupHelperTest, "--", "--",
			"/bin/sh", "-c", `sleep 1.35 >/dev/null 2>&1 & exit 23`)
		cmd.Env = append(os.Environ(), startupHelperEnv)
		cmd.Stderr = w
		cmd.WaitDelay = time.Second

		start := time.Now()
		err = cmd.Run()
		elapsed := time.Since(start)

		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 23 {
			t.Fatalf("full-pipe run returned %v after %v, want exit code 23", err, elapsed)
		}
		if elapsed > 3*time.Second {
			t.Fatalf("full-pipe run took %v, expected prompt exit after ~1.35s sleep", elapsed)
		}

		afterFlags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(wfd), uintptr(syscall.F_GETFL), 0)
		if errno != 0 {
			t.Fatalf("F_GETFL after run: %v", errno)
		}
		if afterFlags&syscall.O_NONBLOCK != 0 {
			t.Fatalf("shared stderr pipe had O_NONBLOCK mutated (flags=0x%x)", afterFlags)
		}
	})

	t.Run("readonly_stderr_pipe_receives_no_warning", func(t *testing.T) {
		t.Parallel()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		defer w.Close()

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], startupHelperTest, "--", "--",
			"/bin/sh", "-c", `sleep 1.35 >/dev/null 2>&1 & exit 23`)
		cmd.Env = append(os.Environ(), startupHelperEnv)
		cmd.Stderr = r // Pass read-only pipe end as stderr.
		cmd.WaitDelay = time.Second

		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		err = cmd.Run()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 23 {
			t.Fatalf("read-only stderr run returned %v, want exit code 23", err)
		}
		data, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("read r: %v", err)
		}
		if len(data) != 0 {
			t.Fatalf("read-only pipe end received injected output: %q", data)
		}
	})

	t.Run("truncated_utf8_comm_produces_valid_utf8", func(t *testing.T) {
		t.Parallel()
		sleepPath, err := exec.LookPath("sleep")
		if err != nil {
			t.Skip("sleep binary not found")
		}
		tmpDir := t.TempDir()
		linkPath := filepath.Join(tmpDir, "a五个字以上名称")
		if err := os.Symlink(sleepPath, linkPath); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := runTracedHelper(t,
			"/bin/sh", "-c", fmt.Sprintf(`%q 1.3 >/dev/null 2>&1 & exit 23`, linkPath))
		if code != 23 {
			t.Fatalf("exit code = %d, want 23\nstderr:\n%s", code, stderr)
		}
		if !utf8.ValidString(stderr) {
			t.Fatalf("stderr contains invalid UTF-8: %q", stderr)
		}
		if !strings.Contains(stderr, "(a五个字以?)") {
			t.Fatalf("expected truncated UTF-8 name '(a五个字以?)', got:\n%s", stderr)
		}
	})
}
