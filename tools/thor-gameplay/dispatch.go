package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/quic-go/quic-go"
	"golang.org/x/sys/windows"
)

const (
	sampleSize    = 7
	sampleVersion = 1
	sampleRequest = 1
	sampleAck     = 2
	ackFrame      = 6
)

type sample struct {
	kind uint32
	pid  uint32
	tick uint32
}

// The startup message is fixed-width and MSB-first: kind (3 bits),
// version (5 bits), process ID (32 bits), and Lua sample (16 bits).
type bitstream struct {
	data [sampleSize]byte
	pos  int
}

func (b *bitstream) write(value uint32, width int) {
	for i := width - 1; i >= 0; i-- {
		b.data[b.pos/8] |= byte((value>>i)&1) << (7 - b.pos%8)
		b.pos++
	}
}

func (b *bitstream) read(width int) uint32 {
	var value uint32
	for i := 0; i < width; i++ {
		value = (value << 1) | uint32((b.data[b.pos/8]>>(7-b.pos%8))&1)
		b.pos++
	}
	return value
}

func encodeSample(s sample) []byte {
	var b bitstream
	b.write(s.kind, 3)
	b.write(sampleVersion, 5)
	b.write(s.pid, 32)
	b.write(s.tick, 16)
	return b.data[:]
}

func decodeSample(data []byte, kind, pid uint32) (sample, error) {
	if len(data) != sampleSize {
		return sample{}, errors.New("invalid sample length")
	}

	var b bitstream
	copy(b.data[:], data)
	gotKind, version := b.read(3), b.read(5)
	s := sample{kind: gotKind, pid: b.read(32), tick: b.read(16)}
	if version != sampleVersion || s.kind != kind || pid == 0 || s.pid != pid {
		return sample{}, errors.New("invalid sample version, kind, or process")
	}
	return s, nil
}

type gameMailbox struct {
	state uint32
	data  [sampleSize]byte
}

func openGameMailbox(prefix string) (*gameMailbox, func(), error) {
	name, err := windows.UTF16PtrFromString(prefix + ".Packet")
	if err != nil {
		return nil, nil, err
	}
	mapping, err := windows.CreateFileMapping(
		windows.InvalidHandle, nil, windows.PAGE_READWRITE, 0, 4096, name,
	)
	if err != nil {
		if mapping != 0 {
			_ = windows.CloseHandle(mapping)
		}
		return nil, nil, err
	}
	address, err := windows.MapViewOfFile(mapping, windows.FILE_MAP_WRITE, 0, 0, 4096)
	if err != nil {
		_ = windows.CloseHandle(mapping)
		return nil, nil, err
	}

	closeMailbox := func() {
		_ = windows.UnmapViewOfFile(address)
		_ = windows.CloseHandle(mapping)
	}
	return (*gameMailbox)(unsafe.Pointer(address)), closeMailbox, nil
}

func waitForSample(mailbox *gameMailbox, pid uint32, done <-chan struct{}) (sample, error) {
	timeout := time.NewTimer(8 * time.Second)
	defer timeout.Stop()
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()

	for {
		switch atomic.LoadUint32(&mailbox.state) {
		case 1:
			return decodeSample(mailbox.data[:], sampleRequest, pid)
		case 2:
			return sample{}, errors.New("in-game Lua VM could not initialize")
		case 3:
			return sample{}, errors.New("game bridge could not start its Lua worker")
		case 4:
			return sample{}, errors.New("in-game Lua chunk failed or returned an invalid sample")
		}

		select {
		case <-done:
			return sample{}, errors.New("game exited before publishing the Lua sample")
		case <-timeout.C:
			return sample{}, errors.New("timed out waiting for the in-game Lua sample")
		case <-poll.C:
		}
	}
}

func dispatchSample(c *quic.Conn, nonce []byte, pid uint32) error {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()

	s, err := c.AcceptStream(ctx)
	if err != nil {
		return err
	}
	if err := s.SetDeadline(time.Now().Add(budget)); err != nil {
		return err
	}
	if err := expect(s, frame{kind: hello}); err != nil {
		return err
	}
	if err := send(s, encode(frame{kind: hello})); err != nil {
		return err
	}

	request, err := decode(s)
	if err != nil {
		return err
	}
	if request.kind != reliable || request.seq != 1 ||
		len(request.body) != len(nonce)+sampleSize ||
		!bytes.Equal(request.body[:len(nonce)], nonce) {
		return errors.New("invalid Thor game dispatch envelope")
	}
	payload, err := decodeSample(request.body[len(nonce):], sampleRequest, pid)
	if err != nil {
		return err
	}
	payload.kind = sampleAck
	body := append(bytes.Clone(nonce), encodeSample(payload)...)
	return send(s, encode(frame{kind: ackFrame, seq: 1, body: body}))
}

func thorGameDispatch(nonce string, mailbox *gameMailbox, pid uint32, done <-chan struct{}) error {
	packet, err := waitForSample(mailbox, pid, done)
	if err != nil {
		return err
	}
	challenge, err := hex.DecodeString(nonce)
	if err != nil || len(challenge) != 16 {
		return errors.New("invalid launcher challenge")
	}

	dir, err := os.MkdirTemp("", "thor-game-dispatch-")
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
	defer listener.Close()

	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()

	serverResult := make(chan error, 1)
	go func() {
		c, err := listener.Accept(ctx)
		if err != nil {
			serverResult <- err
			return
		}
		err = dispatchSample(c, challenge, pid)
		if err != nil {
			_ = c.CloseWithError(rejected, "Thor game dispatch rejected")
		}
		serverResult <- err
	}()

	err = session(listener.Addr().String(), clientTLS, func(_ context.Context, _ *quic.Conn, s *quic.Stream) error {
		if err := greeting(s); err != nil {
			return err
		}
		body := append(bytes.Clone(challenge), encodeSample(packet)...)
		if err := send(s, encode(frame{kind: reliable, seq: 1, body: body})); err != nil {
			return err
		}

		expected := packet
		expected.kind = sampleAck
		body = append(bytes.Clone(challenge), encodeSample(expected)...)
		return expect(s, frame{kind: ackFrame, seq: 1, body: body})
	})
	cancel()
	_ = listener.Close()
	if err := errors.Join(err, <-serverResult); err != nil {
		return err
	}

	fmt.Printf("Thor packet dispatched: in-game Lua initialized in PID %d, tick16=%d\n", packet.pid, packet.tick)
	return nil
}
