package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"debug/pe"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
)

const bootstrapVersion = 1

type startupRequest struct {
	Version int
	Address string
	Nonce   string
}

type startupReport struct {
	Version int
	PID     int
	Nonce   string
	Stage   string
}

func validateStartup(req startupRequest) error {
	if req.Version != bootstrapVersion {
		return fmt.Errorf("bootstrap version %d is unsupported", req.Version)
	}
	host, _, err := net.SplitHostPort(req.Address)
	if err != nil || host != "127.0.0.1" {
		return errors.New("bootstrap endpoint must use IPv4 loopback")
	}
	nonce, err := hex.DecodeString(req.Nonce)
	if err != nil || len(nonce) != 16 {
		return errors.New("invalid bootstrap nonce")
	}
	return nil
}

func worker() error {
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 4097))
	if err != nil {
		return fmt.Errorf("read startup request: %w", err)
	}
	if len(data) > 4096 {
		return errors.New("startup request exceeds 4096 bytes")
	}

	var req startupRequest
	if err := json.Unmarshal(data, &req); err != nil {
		return fmt.Errorf("decode startup request: %w", err)
	}
	if err := validateStartup(req); err != nil {
		return err
	}

	cfg, err := tlsConfig("certs", "client")
	if err != nil {
		return fmt.Errorf("load isolated client credentials: %w", err)
	}
	err = session(req.Address, cfg, func(_ context.Context, _ *quic.Conn, s *quic.Stream) error {
		if err := greeting(s); err != nil {
			return fmt.Errorf("Thor protocol greeting: %w", err)
		}
		challenge := frame{kind: reliable, seq: 1, body: []byte(req.Nonce)}
		if err := send(s, encode(challenge)); err != nil {
			return err
		}
		return expect(s, challenge)
	})
	if err != nil {
		return fmt.Errorf("authenticated Thor session: %w", err)
	}

	return json.NewEncoder(os.Stdout).Encode(startupReport{
		Version: bootstrapVersion,
		PID:     os.Getpid(),
		Nonce:   req.Nonce,
		Stage:   "transport-ready",
	})
}

func smoke() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	server := filepath.Join(filepath.Dir(self), "thor-bootstrap-server.exe")
	dir, err := os.MkdirTemp("", "mta-thor-bootstrap-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	if err := makeCredentials(filepath.Join(dir, "certs")); err != nil {
		return fmt.Errorf("create disposable credentials: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	serverProcess := exec.CommandContext(ctx, server, "serve", "certs")
	serverProcess.Dir, serverProcess.Stderr = dir, os.Stderr
	stdout, err := serverProcess.StdoutPipe()
	if err != nil {
		return err
	}
	if err := serverProcess.Start(); err != nil {
		return fmt.Errorf("start Thor server sidecar: %w", err)
	}
	defer func() {
		_ = serverProcess.Process.Kill()
		_ = serverProcess.Wait()
	}()

	ready := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(io.LimitReader(stdout, 256)).ReadString('\n')
		ready <- strings.TrimSpace(line)
	}()

	var address string
	select {
	case address = <-ready:
		if address == "" {
			return errors.New("Thor server did not announce an endpoint")
		}
	case <-ctx.Done():
		return fmt.Errorf("wait for Thor server endpoint: %w", ctx.Err())
	}

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	req := startupRequest{
		Version: bootstrapVersion,
		Address: address,
		Nonce:   hex.EncodeToString(nonce[:]),
	}
	if err := validateStartup(req); err != nil {
		return fmt.Errorf("server announced an invalid endpoint: %w", err)
	}

	invoke := func(request startupRequest, workingDir string) (startupReport, string, error) {
		input, err := json.Marshal(request)
		if err != nil {
			return startupReport{}, "", err
		}
		child := exec.CommandContext(ctx, self, "worker")
		child.Dir, child.Stdin = workingDir, bytes.NewReader(input)
		var stderr bytes.Buffer
		child.Stderr = &stderr

		output, err := child.Output()
		if err != nil {
			if len(bytes.TrimSpace(output)) != 0 {
				return startupReport{}, "", errors.New("failed worker emitted a readiness response")
			}
			return startupReport{}, stderr.String(), err
		}
		var report startupReport
		if err := json.Unmarshal(output, &report); err != nil {
			return report, stderr.String(), fmt.Errorf("decode worker response: %w", err)
		}
		if report.PID != child.Process.Pid {
			return report, stderr.String(), errors.New("worker response has the wrong PID")
		}
		return report, stderr.String(), nil
	}

	report, detail, err := invoke(req, dir)
	if err != nil {
		return fmt.Errorf("initialize worker: %w: %s", err, detail)
	}
	if report.Version != req.Version || report.Nonce != req.Nonce || report.Stage != "transport-ready" {
		return errors.New("worker response did not match the startup request")
	}
	fmt.Println("PASS separate worker verified the nonce over authenticated Thor transport")

	emptyDir := filepath.Join(dir, "no-credentials")
	if err := os.Mkdir(emptyDir, 0700); err != nil {
		return err
	}

	for _, tc := range []struct {
		name       string
		req        startupRequest
		dir        string
		diagnostic string
	}{
		{
			"unsupported version",
			startupRequest{req.Version + 1, req.Address, req.Nonce},
			dir, "is unsupported",
		},
		{
			"external endpoint",
			startupRequest{req.Version, "192.0.2.1:443", req.Nonce},
			dir, "must use IPv4 loopback",
		},
		{
			"missing credentials",
			req, emptyDir, "load isolated client credentials",
		},
	} {
		_, detail, err := invoke(tc.req, tc.dir)
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 || !strings.Contains(detail, tc.diagnostic) {
			return fmt.Errorf("%s: expected worker failure, got %v: %s", tc.name, err, detail)
		}
		fmt.Println("PASS rejected", tc.name)
	}

	fmt.Println("PASS bootstrap smoke test: process handoff and Thor transport")
	return nil
}

func inspectGame(dir string) error {
	exe := filepath.Join(dir, "gta_sa.exe")
	f, err := pe.Open(exe)
	if err != nil {
		return fmt.Errorf("read GTA executable: %w", err)
	}
	defer f.Close()
	if f.Machine != pe.IMAGE_FILE_MACHINE_I386 || f.Characteristics&pe.IMAGE_FILE_DLL != 0 {
		return errors.New("expected a Win32 x86 GTA executable")
	}
	if _, ok := f.OptionalHeader.(*pe.OptionalHeader32); !ok {
		return errors.New("GTA executable is missing the PE32 optional header")
	}

	archive, err := os.Open(filepath.Join(dir, "models", "gta3.img"))
	if err != nil {
		return fmt.Errorf("open GTA models archive: %w", err)
	}
	defer archive.Close()
	var magic [4]byte
	if _, err := io.ReadFull(archive, magic[:]); err != nil || string(magic[:]) != "VER2" {
		return errors.New("expected a readable GTA IMG v2 header")
	}

	fmt.Println("GTA files passed the structural probe. Compatibility and gameplay startup remain unverified.")
	return nil
}

func bootstrap(args []string) error {
	switch {
	case len(args) == 1 && args[0] == "smoke":
		return smoke()
	case len(args) == 1 && args[0] == "worker":
		return worker()
	case len(args) == 2 && args[0] == "inspect-game":
		return inspectGame(args[1])
	case len(args) > 0 && args[0] == "launch-game":
		return errors.New("game launch is unavailable: Thor core initialization is not implemented")
	default:
		return errors.New("usage: thor-bootstrap smoke | thor-bootstrap inspect-game <GTA-directory>")
	}
}

func main() {
	if err := bootstrap(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
