//go:build linux && lattice_testnet

package testnet

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestUML boots a User-Mode Linux kernel with this test binary as init and runs the
// scenarios inside it. The host needs no root; the guest kernel has netem and
// netfilter; with time-travel=inf-cpu the guest runs in virtual time, so CPU load on
// the host cannot stretch the timing the scenarios assert.
//
//	LATTICE_UML_KERNEL=path/to/linux go test -tags lattice_testnet -run TestUML -v ./transport/lattice/testnet/
//
// LATTICE_UML_RUN selects scenarios (a -test.run pattern) and LATTICE_UML_TIME
// is "inf-cpu" (default) or "off" for real time.

var (
	guestBox = flag.String("testnet.box", "", "sing-box binary prebuilt by the host (guest mode)")
	guestOut = flag.String("testnet.out", "", "host directory for guest logs (guest mode)")
)

const exitMarker = "LATTICE-UML-EXIT "

func TestUML(t *testing.T) {
	if os.Getpid() == 1 {
		t.Skip("already inside the guest")
	}
	kernel := os.Getenv("LATTICE_UML_KERNEL")
	if kernel == "" {
		t.Skip("set LATTICE_UML_KERNEL to a UML kernel built with build-uml.sh")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := os.Getenv("LATTICE_UML_RUN")
	if run == "" {
		run = "."
	}
	timeTravel := os.Getenv("LATTICE_UML_TIME")
	if timeTravel == "" {
		timeTravel = "inf-cpu"
	}
	out := keepOnFailure(t)
	args := []string{
		"mem=2048M", "rootfstype=hostfs", "rootflags=/", "ro", "init=" + self,
		"con=null", "con0=null,fd:1", "--",
		"-test.run=" + run, "-test.skip=^TestUML$", "-test.v", "-test.timeout=60m",
		"-testnet.box=" + singBox(t), "-testnet.out=" + out,
	}
	if timeTravel != "off" {
		args = append([]string{"time-travel=" + timeTravel}, args...)
	}
	cmd := exec.Command(kernel, args...)
	cmd.Env = append(os.Environ(), "TMPDIR="+out)
	cmd.SysProcAttr = &unix.SysProcAttr{Setpgid: true}
	console, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	start := time.Now()
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
	code := -1
	scanner := bufio.NewScanner(console)
	for scanner.Scan() {
		line := scanner.Text()
		if rest, ok := strings.CutPrefix(line, exitMarker); ok {
			code, _ = strconv.Atoi(strings.TrimSpace(rest))
			continue
		}
		t.Log(line)
	}
	cmd.Wait()
	t.Logf("guest finished in %v of host time; logs in %s", time.Since(start).Round(time.Second), out)
	if code != 0 {
		t.Fatalf("guest scenarios failed (exit %d)", code)
	}
}

// guestInit runs when this binary is PID 1 in the UML guest: it prepares the
// filesystems the scenarios need on the read-only host root, runs the tests,
// reports the result and powers off.
func guestInit(m *testing.M) {
	code := 1
	defer func() {
		fmt.Printf("\n%s%d\n", exitMarker, code)
		unix.Sync()
		unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	}()
	steps := []struct {
		source, target, fstype string
	}{
		{"proc", "/proc", "proc"},
		{"sysfs", "/sys", "sysfs"},
		{"devtmpfs", "/dev", "devtmpfs"},
		{"tmpfs", "/run", "tmpfs"},
		{"tmpfs", "/root", "tmpfs"},
	}
	for _, s := range steps {
		// the kernel may have mounted devtmpfs itself
		if err := unix.Mount(s.source, s.target, s.fstype, 0, ""); err != nil && err != unix.EBUSY {
			fmt.Println("mount", s.target+":", err)
			return
		}
	}
	for name, target := range map[string]string{"/dev/fd": "/proc/self/fd", "/dev/stdin": "/proc/self/fd/0", "/dev/stdout": "/proc/self/fd/1", "/dev/stderr": "/proc/self/fd/2"} {
		os.Symlink(target, name)
	}
	// the host's /tmp holds this binary and sing-box, so scratch space goes elsewhere
	if err := os.Mkdir("/run/tmp", 0o1777); err != nil {
		fmt.Println("scratch:", err)
		return
	}
	os.Setenv("TMPDIR", "/run/tmp")
	os.Setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	os.Setenv("HOME", "/root")
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		fmt.Printf("lo: %v %s\n", err, out)
		return
	}
	flag.Parse()
	if *guestOut != "" {
		if err := unix.Mount("none", "/mnt", "hostfs", 0, *guestOut); err != nil {
			fmt.Println("mount output:", err)
			return
		}
	}
	code = m.Run()
	if *guestOut != "" {
		copyLogs("/run/tmp", "/mnt")
	}
}

// copyLogs keeps the logs of failed worlds, which keepOnFailure left in scratch space.
func copyLogs(from, to string) {
	entries, _ := os.ReadDir(from)
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "lattice-") {
			continue
		}
		dir := filepath.Join(from, e.Name())
		files, _ := os.ReadDir(dir)
		os.MkdirAll(filepath.Join(to, e.Name()), 0o755)
		for _, f := range files {
			src, err := os.Open(filepath.Join(dir, f.Name()))
			if err != nil {
				continue
			}
			if dst, err := os.Create(filepath.Join(to, e.Name(), f.Name())); err == nil {
				io.Copy(dst, src)
				dst.Close()
			}
			src.Close()
		}
	}
}

// virtualTime reports whether this process runs inside the UML guest.
func virtualTime() bool {
	b, _ := os.ReadFile("/proc/cpuinfo")
	return strings.Contains(string(b), "User Mode Linux")
}
