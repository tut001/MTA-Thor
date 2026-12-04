package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/sys/windows"
)

const maxExecutable = 64 << 20

func thorImage(image []byte) ([]byte, error) {
	f, err := pe.NewFile(bytes.NewReader(image))
	if err != nil {
		return nil, err
	}
	defer f.Close()

	h, ok := f.OptionalHeader.(*pe.OptionalHeader32)
	if !ok || f.Machine != pe.IMAGE_FILE_MACHINE_I386 || f.Characteristics&pe.IMAGE_FILE_DLL != 0 {
		return nil, errors.New("expected a Win32 x86 executable")
	}

	raw := func(rva uint32, size uint64) ([]byte, error) {
		for _, section := range f.Sections {
			if rva < section.VirtualAddress {
				continue
			}
			delta := uint64(rva - section.VirtualAddress)
			pos := uint64(section.Offset) + delta
			if delta+size <= uint64(section.Size) && pos+size <= uint64(len(image)) {
				return image[pos : pos+size], nil
			}
		}
		return nil, fmt.Errorf("unmapped PE RVA %#x", rva)
	}

	if h.NumberOfRvaAndSizes <= pe.IMAGE_DIRECTORY_ENTRY_IMPORT {
		return nil, errors.New("PE has no import directory")
	}
	imports := h.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_IMPORT]
	if imports.Size < 20 || imports.Size > 65536 {
		return nil, errors.New("invalid PE import directory size")
	}
	descriptors, err := raw(imports.VirtualAddress, uint64(imports.Size))
	if err != nil {
		return nil, err
	}

	u32 := binary.LittleEndian.Uint32
	allowed := map[string]bool{
		"timeBeginPeriod": true,
		"timeEndPeriod":   true,
		"timeGetDevCaps":  true,
		"timeGetTime":     true,
	}

	var selected []byte
	var empty [20]byte
	terminated := false

	for offset := 0; offset+20 <= len(descriptors); offset += 20 {
		descriptor := descriptors[offset : offset+20]
		if bytes.Equal(descriptor, empty[:]) {
			terminated = true
			break
		}

		name, err := raw(u32(descriptor[12:16]), 10)
		if err != nil {
			return nil, err
		}
		if bytes.EqualFold(name[:9], []byte("thor.dll\x00")) {
			return nil, errors.New("input already imports thor.dll")
		}
		if !bytes.EqualFold(name, []byte("winmm.dll\x00")) {
			continue
		}
		if selected != nil || u32(descriptor[4:8]) != 0 || u32(descriptor[8:12]) != 0 {
			return nil, errors.New("unsupported duplicate or bound WinMM import")
		}

		thunk := u32(descriptor[:4])
		if thunk == 0 {
			return nil, errors.New("missing named WinMM import table")
		}
		hasClock, thunkEnd := false, false
		for i := uint32(0); i < 32; i++ {
			if thunk > ^uint32(0)-i*4 {
				return nil, errors.New("invalid WinMM thunk RVA")
			}
			entry, err := raw(thunk+i*4, 4)
			if err != nil {
				return nil, err
			}
			ref := u32(entry)
			if ref == 0 {
				thunkEnd = true
				break
			}
			if ref&0x80000000 != 0 {
				return nil, errors.New("WinMM imports by ordinal are unsupported")
			}

			symbol, err := raw(ref+2, 16)
			if err != nil {
				return nil, err
			}
			end := bytes.IndexByte(symbol, 0)
			if end < 0 || !allowed[string(symbol[:end])] {
				return nil, errors.New("unsupported WinMM symbol")
			}
			hasClock = hasClock || string(symbol[:end]) == "timeGetTime"
		}
		if !thunkEnd || !hasClock {
			return nil, errors.New("expected a terminated WinMM import table with timeGetTime")
		}
		selected = name
	}

	if !terminated || selected == nil {
		return nil, errors.New("missing validated WinMM import descriptor")
	}
	copy(selected, "thor.dll\x00\x00")
	return image, nil
}

func readImage(path, hash string) ([]byte, error) {
	expected, err := hex.DecodeString(hash)
	if err != nil || len(expected) != sha256.Size {
		return nil, errors.New("expected a SHA-256 digest")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxExecutable+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxExecutable {
		return nil, errors.New("executable exceeds size limit")
	}
	actual := sha256.Sum256(data)
	if !bytes.Equal(actual[:], expected) {
		return nil, errors.New("input executable SHA-256 mismatch")
	}
	return thorImage(data)
}

func thorRoundTrip(nonce string) error {
	dir, err := os.MkdirTemp("", "thor-game-session-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	certs := filepath.Join(dir, "certs")

	if err := makeCredentials(certs); err != nil {
		return err
	}
	serverTLS, err := tlsConfig(certs, "server")
	if err != nil {
		return err
	}
	clientTLS, err := tlsConfig(certs, "client")
	if err != nil {
		return err
	}

	listener, err := quic.ListenAddr("127.0.0.1:0", serverTLS, transport(1))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := listener.Accept(ctx)
		if err != nil {
			return
		}
		if err := serveSession(conn); err != nil {
			_ = conn.CloseWithError(rejected, "Thor game startup session rejected")
		} else {
			_ = conn.CloseWithError(0, "Thor game startup session finished")
		}
	}()

	err = session(listener.Addr().String(), clientTLS, func(_ context.Context, _ *quic.Conn, s *quic.Stream) error {
		if err := greeting(s); err != nil {
			return err
		}
		challenge := frame{kind: reliable, seq: 1, body: []byte(nonce)}
		if err := send(s, encode(challenge)); err != nil {
			return err
		}
		return expect(s, challenge)
	})
	cancel()
	_ = listener.Close()
	<-serverDone
	return err
}

func writeExclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func launch(dir, hash string, fixture bool) error {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil || !strings.EqualFold(resolved, dir) {
		return errors.New("use a dedicated game copy at a direct filesystem path")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		switch strings.ToLower(entry.Name()) {
		case "mta", "mtasa.dll", "netc.dll", "winmm.dll", "dinput8.dll", "dsound.dll",
			"d3d9.dll", "vorbisfile.dll.bak", "multi theft auto.exe", "thor.dll", "thor-gta.exe":
			return fmt.Errorf("staging directory contains a conflicting entry: %s", entry.Name())
		}
		if strings.EqualFold(filepath.Ext(entry.Name()), ".asi") {
			return fmt.Errorf("staging directory contains an ASI plugin: %s", entry.Name())
		}
	}

	original := "gta_sa.exe"
	if fixture {
		original = "fixture.exe"
	} else {
		archive, err := os.Open(filepath.Join(dir, "models", "gta3.img"))
		if err != nil {
			return fmt.Errorf("open GTA models archive: %w", err)
		}
		var magic [4]byte
		_, err = io.ReadFull(archive, magic[:])
		_ = archive.Close()
		if err != nil || string(magic[:]) != "VER2" {
			return errors.New("expected a readable GTA IMG v2 archive")
		}
	}

	image, err := readImage(filepath.Join(dir, original), hash)
	if err != nil {
		return fmt.Errorf("validate %s: %w", original, err)
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	dll, err := os.ReadFile(filepath.Join(filepath.Dir(self), "thor.dll"))
	if err != nil {
		return fmt.Errorf("read Thor bridge DLL: %w", err)
	}

	copyExe := filepath.Join(dir, "thor-gta.exe")
	copyDLL := filepath.Join(dir, "thor.dll")
	if err := writeExclusive(copyExe, image); err != nil {
		return err
	}
	defer os.Remove(copyExe)
	if err := writeExclusive(copyDLL, dll); err != nil {
		return err
	}
	defer os.Remove(copyDLL)

	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	nonce := hex.EncodeToString(random[:])
	prefix := "Local\\MTA.Thor.Startup." + nonce

	handles := make(map[string]windows.Handle)
	for _, stage := range []string{"Mapped", "Ready", "Ack"} {
		name, err := windows.UTF16PtrFromString(prefix + "." + stage)
		if err != nil {
			return err
		}
		handle, err := windows.CreateEvent(nil, 1, 0, name)
		if err != nil {
			return fmt.Errorf("create %s event: %w", stage, err)
		}
		defer windows.CloseHandle(handle)
		handles[stage] = handle
	}

	cmd := exec.Command(copyExe)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "THOR_BOOTSTRAP_EVENT="+prefix)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start staged game: %w", err)
	}
	done := make(chan struct{})
	var exitErr error
	go func() {
		exitErr = cmd.Wait()
		close(done)
	}()
	defer func() {
		_ = cmd.Process.Kill()
		<-done
	}()

	wait := func(stage string) error {
		until := time.Now().Add(20 * time.Second)
		for time.Now().Before(until) {
			result, err := windows.WaitForSingleObject(handles[stage], 50)
			if err != nil {
				return err
			}
			if result == windows.WAIT_OBJECT_0 {
				return nil
			}
			select {
			case <-done:
				return fmt.Errorf("process exited before %s: %v", stage, exitErr)
			default:
			}
		}
		return fmt.Errorf("timed out waiting for %s", stage)
	}

	if err := wait("Mapped"); err != nil {
		return err
	}
	fmt.Printf("Thor DLL attached inside staged process PID %d\n", cmd.Process.Pid)

	if err := thorRoundTrip(nonce); err != nil {
		return fmt.Errorf("authenticated Thor transport: %w", err)
	}
	if err := windows.SetEvent(handles["Ready"]); err != nil {
		return err
	}
	if err := wait("Ack"); err != nil {
		return err
	}
	fmt.Println("Thor acknowledged authenticated startup from the game's WinMM clock call")

	<-done
	return exitErr
}

func main() {
	if len(os.Args) != 4 || (os.Args[1] != "game" && os.Args[1] != "fixture") {
		fmt.Fprintln(os.Stderr, "usage: thor-startup game <dedicated GTA copy> <gta_sa.exe SHA-256>")
		os.Exit(2)
	}
	if err := launch(os.Args[2], os.Args[3], os.Args[1] == "fixture"); err != nil {
		fmt.Fprintln(os.Stderr, "Thor startup:", err)
		os.Exit(1)
	}
}
