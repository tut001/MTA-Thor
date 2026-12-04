package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/quic-go/quic-go"
)

var role = "client" // Set by the build for each executable.

const (
	alpn       = "mta-thor/1"
	serverName = "thor-test.local"
	version    = 1
	headerSize = 12
	maxPayload = 4096
	budget     = 8 * time.Second

	hello    = 1
	reliable = 2
	probe    = 3
	datagram = 4

	rejected quic.ApplicationErrorCode = 0x100
)

type frame struct {
	kind byte
	seq  uint32
	body []byte
}

func encode(f frame) []byte {
	b := make([]byte, headerSize+len(f.body))
	copy(b, "THOR")
	b[4], b[5] = version, f.kind
	binary.BigEndian.PutUint16(b[6:8], uint16(len(f.body)))
	binary.BigEndian.PutUint32(b[8:12], f.seq)
	copy(b[headerSize:], f.body)
	return b
}

func decode(r io.Reader) (frame, error) {
	var h [headerSize]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return frame{}, err
	}
	length := int(binary.BigEndian.Uint16(h[6:8]))
	if string(h[:4]) != "THOR" || h[4] != version || length > maxPayload {
		return frame{}, errors.New("invalid Thor magic, version, or length")
	}

	f := frame{h[5], binary.BigEndian.Uint32(h[8:12]), make([]byte, length)}
	_, err := io.ReadFull(r, f.body)
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return f, err
}

func send(w io.Writer, b []byte) error {
	n, err := w.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

func expect(r io.Reader, want frame) error {
	got, err := decode(r)
	if err != nil {
		return err
	}
	if got.kind != want.kind || got.seq != want.seq || !bytes.Equal(got.body, want.body) {
		return fmt.Errorf("unexpected frame: kind %d sequence %d", got.kind, got.seq)
	}
	return nil
}

// Test credentials are isolated to the harness. Only the CA certificate is
// saved; the filesystem never receives the CA's private signing key.
func makeCredentials(dir string) error {
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}

	now := time.Now()
	template := func(serial int64, usage x509.KeyUsage) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			KeyUsage:              usage,
			BasicConstraintsValid: true,
		}
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	ca := template(1, x509.KeyUsageCertSign)
	ca.IsCA = true
	ca.Subject.CommonName = "MTA Thor Gate 1 test CA"
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	writePEM := func(name, typ string, der []byte) error {
		data := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
		return os.WriteFile(filepath.Join(dir, name), data, 0600)
	}
	if err := writePEM("ca.pem", "CERTIFICATE", caDER); err != nil {
		return err
	}

	for i, name := range []string{"server", "client"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		leaf := template(int64(i+2), x509.KeyUsageDigitalSignature)
		leaf.Subject.CommonName = "MTA Thor test " + name
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		if name == "server" {
			leaf.DNSNames = []string{serverName}
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}

		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
		if err != nil {
			return err
		}
		private, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return err
		}
		if err := writePEM(name+".pem", "CERTIFICATE", der); err != nil {
			return err
		}
		if err := writePEM(name+".key", "PRIVATE KEY", private); err != nil {
			return err
		}
	}
	return nil
}

func tlsConfig(dir, endpoint string) (*tls.Config, error) {
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, endpoint+".pem"), filepath.Join(dir, endpoint+".key"))
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid harness CA")
	}

	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{alpn},
		Certificates: []tls.Certificate{pair},
	}
	if endpoint == "server" {
		cfg.ClientAuth, cfg.ClientCAs = tls.RequireAndVerifyClientCert, pool
	} else {
		cfg.ServerName, cfg.RootCAs = serverName, pool
	}
	return cfg, nil
}

func transport(incoming int64) *quic.Config {
	return &quic.Config{
		EnableDatagrams:       true,
		HandshakeIdleTimeout: budget,
		MaxIdleTimeout:       2 * budget,
		MaxIncomingStreams:   incoming,
		MaxIncomingUniStreams: -1,
	}
}

func serveSession(c *quic.Conn) error {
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

	for sequence := uint32(1); ; sequence++ {
		f, err := decode(s)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if f.seq != sequence {
			return errors.New("out-of-order stream frame")
		}

		switch f.kind {
		case reliable:
			if err := send(s, encode(f)); err != nil {
				return err
			}
		case probe:
			if len(f.body) != 0 {
				return errors.New("unexpected probe payload")
			}
			raw, err := c.ReceiveDatagram(ctx)
			if err != nil {
				return err
			}
			r := bytes.NewReader(raw)
			d, err := decode(r)
			if err != nil || r.Len() != 0 || d.kind != datagram || len(d.body) > 512 {
				return errors.New("malformed Thor datagram")
			}
			if err := c.SendDatagram(raw); err != nil {
				return err
			}
			if err := send(s, encode(f)); err != nil {
				return err
			}
		default:
			return errors.New("unknown Thor stream frame type")
		}
	}
}

func serve(cfg *tls.Config) error {
	listener, err := quic.ListenAddr("127.0.0.1:0", cfg, transport(1))
	if err != nil {
		return err
	}
	defer listener.Close()

	fmt.Println(listener.Addr())
	for {
		c, err := listener.Accept(context.Background())
		if err != nil {
			return err
		}
		go func() {
			if err := serveSession(c); err != nil {
				log.Printf("session rejected: %v", err)
				_ = c.CloseWithError(rejected, "Thor session rejected")
			} else {
				_ = c.CloseWithError(0, "Thor session finished")
			}
		}()
	}
}

func session(addr string, cfg *tls.Config, test func(context.Context, *quic.Conn, *quic.Stream) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()

	c, err := quic.DialAddr(ctx, addr, cfg, transport(-1))
	if err != nil {
		return err
	}
	defer c.CloseWithError(0, "test finished")

	s, err := c.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	if err := s.SetDeadline(time.Now().Add(budget)); err != nil {
		return err
	}
	return test(ctx, c, s)
}

func greeting(s *quic.Stream) error {
	if err := send(s, encode(frame{kind: hello})); err != nil {
		return err
	}
	return expect(s, frame{kind: hello})
}

func exercise(addr string, cfg *tls.Config) error {
	for round := 1; round <= 2; round++ {
		err := session(addr, cfg, func(ctx context.Context, c *quic.Conn, s *quic.Stream) error {
			if err := greeting(s); err != nil {
				return err
			}
			for seq := uint32(1); seq <= 16; seq++ {
				f := frame{reliable, seq, bytes.Repeat([]byte{byte(seq)}, 1024)}
				if err := send(s, encode(f)); err != nil {
					return err
				}
			}
			for seq := uint32(1); seq <= 16; seq++ {
				f := frame{reliable, seq, bytes.Repeat([]byte{byte(seq)}, 1024)}
				if err := expect(s, f); err != nil {
					return err
				}
			}
			if !c.ConnectionState().SupportsDatagrams.Remote {
				return errors.New("peer did not negotiate datagrams")
			}
			for i, id := range []uint32{7, 9} {
				d := encode(frame{datagram, id, []byte("unordered channel")})
				p := frame{kind: probe, seq: uint32(17 + i)}
				if err := send(s, encode(p)); err != nil {
					return err
				}
				if err := c.SendDatagram(d); err != nil {
					return err
				}
				if err := expect(s, p); err != nil {
					return err
				}
				got, err := c.ReceiveDatagram(ctx)
				if err != nil {
					return err
				}
				if !bytes.Equal(got, d) {
					return errors.New("datagram payload or sequence changed")
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("connection %d: %w", round, err)
		}
		fmt.Printf("PASS connection %d: reliable delivery, ordering, datagrams\n", round)
	}
	fmt.Println("PASS reconnect with fresh stream state")

	for _, name := range []string{"magic", "version", "length", "truncated", "sequence", "kind"} {
		err := session(addr, cfg, func(_ context.Context, _ *quic.Conn, s *quic.Stream) error {
			if err := greeting(s); err != nil {
				return err
			}
			bad := encode(frame{kind: reliable, seq: 1})
			switch name {
			case "magic":
				bad[0] = 'X'
			case "version":
				bad[4]++
			case "length":
				binary.BigEndian.PutUint16(bad[6:8], maxPayload+1)
			case "truncated":
				binary.BigEndian.PutUint16(bad[6:8], 4)
			case "sequence":
				bad[11] = 2
			case "kind":
				bad[5] = 255
			}
			if err := send(s, bad); err != nil {
				return err
			}
			if name == "truncated" {
				if err := s.Close(); err != nil {
					return err
				}
			}
			_, err := decode(s)
			var appErr *quic.ApplicationError
			if !errors.As(err, &appErr) || appErr.ErrorCode != rejected || !appErr.Remote {
				return fmt.Errorf("expected server rejection, got %v", err)
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("malformed %s: %w", name, err)
		}
		fmt.Println("PASS rejected malformed", name)
	}

	for _, name := range []string{"unknown server CA", "missing client certificate", "wrong ALPN"} {
		invalid := cfg.Clone()
		switch name {
		case "unknown server CA":
			invalid.RootCAs = x509.NewCertPool()
		case "missing client certificate":
			invalid.Certificates = nil
		case "wrong ALPN":
			invalid.NextProtos = []string{"unrelated/1"}
		}
		err := session(addr, invalid, func(_ context.Context, _ *quic.Conn, s *quic.Stream) error {
			return greeting(s)
		})
		var transportErr *quic.TransportError
		if !errors.As(err, &transportErr) || transportErr.ErrorCode < 0x100 || transportErr.ErrorCode >= 0x200 {
			return fmt.Errorf("%s: expected TLS handshake rejection, got %v", name, err)
		}
		fmt.Println("PASS authentication rejected:", name)
	}
	return nil
}

func run(args []string) error {
	if role == "server" && len(args) == 2 && args[0] == "certs" {
		return makeCredentials(args[1])
	}
	if role == "server" && len(args) == 2 && args[0] == "serve" {
		cfg, err := tlsConfig(args[1], role)
		if err != nil {
			return err
		}
		return serve(cfg)
	}
	if role == "client" && len(args) == 3 && args[0] == "test" {
		host, _, err := net.SplitHostPort(args[2])
		ip := net.ParseIP(host)
		if err != nil || ip == nil || !ip.IsLoopback() {
			return errors.New("the harness accepts only a loopback IP and port")
		}
		cfg, err := tlsConfig(args[1], role)
		if err != nil {
			return err
		}
		return exercise(args[2], cfg)
	}
	return errors.New("usage: thor-server certs <new-dir> | thor-server serve <dir> | thor-client test <dir> <loopback-ip:port>")
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}
