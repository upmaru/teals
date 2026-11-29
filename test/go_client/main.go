// Command go_client is the Go crypto/tls client of the interoperability tests
// in test/teals/go_client_test.exs. Each case plays the client's side of one
// scripted exchange with a teals server, then prints a JSON summary of what it
// sent and received as its last line. Go's client can send close_notify and
// keep reading, which OTP's client cannot.
//
// Data is random; both sides compare lengths and SHA-256 digests.
package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// spyConn sits between the TLS client and TCP. It records whether TCP reached
// EOF, which tells a peer's close_notify (TLS returns io.EOF before TCP ends)
// from a cut stream (Go's client returns io.EOF for both), and it can hold
// written bytes to send them in one TCP write.
type spyConn struct {
	net.Conn
	mu     sync.Mutex
	tcpEOF bool
	hold   bool
	held   []byte
}

func (c *spyConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if errors.Is(err, io.EOF) {
		c.mu.Lock()
		c.tcpEOF = true
		c.mu.Unlock()
	}
	return n, err
}

func (c *spyConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if c.hold {
		c.held = append(c.held, b...)
		c.mu.Unlock()
		return len(b), nil
	}
	c.mu.Unlock()
	return c.Conn.Write(b)
}

// release stops holding and writes what was held in one call, leaving out the
// last cut bytes.
func (c *spyConn) release(cut int) error {
	c.mu.Lock()
	held := c.held[:len(c.held)-cut]
	c.hold, c.held = false, nil
	c.mu.Unlock()
	_, err := c.Conn.Write(held)
	return err
}

func (c *spyConn) sawTCPEOF() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tcpEOF
}

// stream counts and hashes the bytes going one way.
type stream struct {
	n int64
	h hash.Hash
}

func newStream() *stream { return &stream{h: sha256.New()} }

func (s *stream) add(b []byte) {
	s.n += int64(len(b))
	s.h.Write(b)
}

type result struct {
	Sent        int64  `json:"sent"`
	SentSHA     string `json:"sent_sha256"`
	Received    int64  `json:"received"`
	ReceivedSHA string `json:"received_sha256"`
	// How reading ended: "close_notify+fin" when the server's close_notify
	// came and TCP then ended with nothing after it, "truncated" when TCP
	// ended first, or the error.
	End string `json:"end"`
}

type client struct {
	tls  *tls.Conn
	spy  *spyConn
	sent *stream
	recv *stream
	end  string
}

func main() {
	addr := flag.String("addr", "", "server address")
	ca := flag.String("ca", "", "PEM file of the certificate to trust")
	name := flag.String("case", "", "case to run")
	send := flag.Int64("send", 0, "bytes to send")
	after := flag.Int64("after", 0, "reverse: bytes to send after the server's close_notify")
	delay := flag.Duration("delay", 0, "reverse: wait before sending them")
	cut := flag.Int("cut", 0, "truncate: send one more record but its last cut bytes")
	read := flag.Int64("read", 0, "abandon: bytes to read before closing")
	fin := flag.Bool("fin", false, "reply: shut down the TCP write side after close_notify")
	wait := flag.Bool("wait", false, "reply: read a line from stdin before sending, and another before reading")
	flag.Parse()

	c, err := dial(*addr, *ca)
	if err != nil {
		fail(err)
	}

	switch *name {
	case "reply":
		err = c.reply(*send, *fin, *wait)
	case "together":
		err = c.together(*send)
	case "load":
		err = c.load(*send)
	case "reverse":
		err = c.reverse(*send, *after, *delay)
	case "truncate":
		err = c.truncate(*send, *cut)
	case "abandon":
		err = c.abandon(*send, *read)
	default:
		err = fmt.Errorf("unknown case %q", *name)
	}
	if err != nil {
		fail(err)
	}

	out, _ := json.Marshal(result{
		Sent:        c.sent.n,
		SentSHA:     hex.EncodeToString(c.sent.h.Sum(nil)),
		Received:    c.recv.n,
		ReceivedSHA: hex.EncodeToString(c.recv.h.Sum(nil)),
		End:         c.end,
	})
	fmt.Println(string(out))
}

func fail(err error) {
	fmt.Println("error:", err)
	os.Exit(1)
}

func dial(addr, ca string) (*client, error) {
	pem, err := os.ReadFile(ca)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("no certificate in " + ca)
	}

	tcp, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	// No case should take this long; a stalled one fails instead of hanging.
	if err := tcp.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return nil, err
	}

	spy := &spyConn{Conn: tcp}
	conn := tls.Client(spy, &tls.Config{
		RootCAs:    roots,
		ServerName: "localhost",
		MinVersion: tls.VersionTLS13,
	})
	if err := conn.Handshake(); err != nil {
		return nil, err
	}
	return &client{tls: conn, spy: spy, sent: newStream(), recv: newStream()}, nil
}

// write sends n random bytes in 64 KiB writes.
func (c *client) write(n int64) error {
	buf := make([]byte, 64*1024)
	for n > 0 {
		chunk := buf[:min(n, int64(len(buf)))]
		rand.Read(chunk)
		if _, err := c.tls.Write(chunk); err != nil {
			return err
		}
		c.sent.add(chunk)
		n -= int64(len(chunk))
	}
	return nil
}

// readToEnd reads until the server's close_notify or an error, then records
// how reading ended. After close_notify it reads TCP itself: the server must
// send nothing more and then end TCP.
func (c *client) readToEnd() {
	buf := make([]byte, 64*1024)
	for {
		n, err := c.tls.Read(buf)
		c.recv.add(buf[:n])
		if err == nil {
			continue
		}
		switch {
		case !errors.Is(err, io.EOF):
			c.end = err.Error()
		case c.spy.sawTCPEOF():
			c.end = "truncated"
		default:
			if err := c.spy.Conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				c.end = "close_notify+" + err.Error()
				return
			}
			n, err := c.spy.Conn.Read(buf)
			switch {
			case n > 0:
				c.end = fmt.Sprintf("close_notify+%d bytes", n)
			case errors.Is(err, io.EOF):
				c.end = "close_notify+fin"
			default:
				c.end = "close_notify+" + err.Error()
			}
		}
		return
	}
}

// closeTCPWrite sends a FIN.
func (c *client) closeTCPWrite() error {
	return c.spy.Conn.(*net.TCPConn).CloseWrite()
}

// reply: send a request, close_notify (and a FIN with fin), then read the
// whole reply. With wait, each step starts when the test writes a line to
// stdin.
func (c *client) reply(n int64, fin, wait bool) error {
	stdin := bufio.NewReader(os.Stdin)
	if wait {
		if _, err := stdin.ReadString('\n'); err != nil {
			return err
		}
	}
	if err := c.write(n); err != nil {
		return err
	}
	if err := c.tls.CloseWrite(); err != nil {
		return err
	}
	if fin {
		if err := c.closeTCPWrite(); err != nil {
			return err
		}
	}
	if wait {
		if _, err := stdin.ReadString('\n'); err != nil {
			return err
		}
	}
	c.readToEnd()
	return nil
}

// together: the data and close_notify leave in one TCP write.
func (c *client) together(n int64) error {
	c.spy.hold = true
	if err := c.write(n); err != nil {
		return err
	}
	if err := c.tls.CloseWrite(); err != nil {
		return err
	}
	// CloseWrite ends with the write deadline set to now, to stop later
	// writes; the held bytes still have to go.
	if err := c.spy.Conn.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	if err := c.spy.release(0); err != nil {
		return err
	}
	c.readToEnd()
	return nil
}

// load: send n bytes and close_notify while reading everything the server
// sends.
func (c *client) load(n int64) error {
	done := make(chan struct{})
	go func() {
		c.readToEnd()
		close(done)
	}()
	err := c.write(n)
	if err == nil {
		err = c.tls.CloseWrite()
	}
	<-done
	return err
}

// reverse: the server closes first. Send n bytes while reading to the end,
// then, once the server's close_notify has come, more bytes, then
// close_notify.
func (c *client) reverse(n, after int64, delay time.Duration) error {
	done := make(chan struct{})
	go func() {
		c.readToEnd()
		close(done)
	}()
	if err := c.write(n); err != nil {
		return err
	}
	<-done
	time.Sleep(delay)
	if err := c.write(after); err != nil {
		return err
	}
	return c.tls.CloseWrite()
}

// truncate: send n bytes, then a FIN without close_notify. With cut, one more
// record goes first without its last cut bytes; it is not counted as sent.
func (c *client) truncate(n int64, cut int) error {
	if err := c.write(n); err != nil {
		return err
	}
	if cut > 0 {
		c.spy.hold = true
		if _, err := c.tls.Write(make([]byte, 1000)); err != nil {
			return err
		}
		if err := c.spy.release(cut); err != nil {
			return err
		}
	}
	if err := c.closeTCPWrite(); err != nil {
		return err
	}
	c.readToEnd()
	return nil
}

// abandon: send a request and close_notify, read part of the reply, then
// close the TCP connection while the server is still sending.
func (c *client) abandon(n, read int64) error {
	if err := c.write(n); err != nil {
		return err
	}
	if err := c.tls.CloseWrite(); err != nil {
		return err
	}
	buf := make([]byte, 64*1024)
	for c.recv.n < read {
		k, err := c.tls.Read(buf[:min(read-c.recv.n, int64(len(buf)))])
		c.recv.add(buf[:k])
		if err != nil {
			return err
		}
	}
	c.end = "abandoned"
	return c.spy.Conn.Close()
}
