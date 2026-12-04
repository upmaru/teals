package main

// The fleet cases of the load tests in test/teals/load_test.exs run many
// connections at once against a server that follows this protocol. Each
// connection starts with a header, one mode byte then a big-endian uint64 n:
//
//   - 'e': the client sends n bytes and close_notify; the server reads to its
//     read EOF, then sends the bytes back and closes.
//   - 'w': the server sends back what it reads as it reads it, and closes at
//     read EOF; the client sends n bytes and close_notify while reading.
//   - 's': the server closes first. It reads n bytes, sends them back and
//     shuts down writing; once its close_notify has come, the client sends
//     1024 bytes more and close_notify.
//   - 'a': the client sends n bytes, then ends TCP without close_notify.
//
// Except in 'a', the client checks it got back exactly what it sent, and that
// the server's close_notify came, then a TCP FIN with nothing after it.

import (
	"bufio"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// The bytes a client sends in mode 's' after the server's close_notify.
const afterServerClose = 1024

type fleet struct {
	addr     string
	roots    *x509.CertPool
	parallel int
	start    time.Time

	mu         sync.Mutex
	started    int
	completed  int
	errors     map[string]int
	handshakes []time.Duration
	groups     map[string]int
	modes      map[string]int
	bytes      int64
}

type fleetResult struct {
	Started   int            `json:"started"`
	Completed int            `json:"completed"`
	Failed    int            `json:"failed"`
	Errors    map[string]int `json:"errors"`
	Groups    map[string]int `json:"groups"`
	Modes     map[string]int `json:"modes"`
	Bytes     int64          `json:"bytes"`
	Seconds   float64        `json:"seconds"`
	// Handshake times seen by the client, in microseconds.
	HandshakeP50 int64 `json:"handshake_p50_us"`
	HandshakeP99 int64 `json:"handshake_p99_us"`
	HandshakeMax int64 `json:"handshake_max_us"`
}

func newFleet(addr, ca string, parallel int) (*fleet, error) {
	roots, err := loadRoots(ca)
	if err != nil {
		return nil, err
	}
	return &fleet{
		addr:     addr,
		roots:    roots,
		parallel: max(parallel, 1),
		start:    time.Now(),
		errors:   map[string]int{},
		groups:   map[string]int{},
		modes:    map[string]int{},
	}, nil
}

// open connects and records the handshake time.
func (f *fleet) open(deadline time.Time) (*client, error) {
	begin := time.Now()
	c, err := connect(f.addr, f.roots, deadline)
	elapsed := time.Since(begin)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started++
	if err == nil {
		f.handshakes = append(f.handshakes, elapsed)
		f.groups[c.tls.ConnectionState().CurveID.String()]++
	}
	return c, err
}

func (f *fleet) done(mode byte, bytes int64, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err != nil {
		f.errors[fmt.Sprintf("%c: %v", mode, err)]++
		return
	}
	f.completed++
	f.modes[string(mode)]++
	f.bytes += bytes
}

func (f *fleet) report() {
	f.mu.Lock()
	defer f.mu.Unlock()
	failed := 0
	for _, n := range f.errors {
		failed += n
	}
	slices.Sort(f.handshakes)
	at := func(q float64) int64 {
		if len(f.handshakes) == 0 {
			return 0
		}
		return f.handshakes[int(q*float64(len(f.handshakes)-1))].Microseconds()
	}
	out, _ := json.Marshal(fleetResult{
		Started:      f.started,
		Completed:    f.completed,
		Failed:       failed,
		Errors:       f.errors,
		Groups:       f.groups,
		Modes:        f.modes,
		Bytes:        f.bytes,
		Seconds:      time.Since(f.start).Seconds(),
		HandshakeP50: at(0.50),
		HandshakeP99: at(0.99),
		HandshakeMax: at(1),
	})
	fmt.Println(string(out))
}

// each runs work(i) for i in [0, n) on f.parallel goroutines, until work
// returns false.
func (f *fleet) each(n int, work func(i int) bool) {
	var next atomic.Int64
	var wg sync.WaitGroup
	for range f.parallel {
		wg.Go(func() {
			for i := int(next.Add(1)) - 1; i < n && work(i); i = int(next.Add(1)) - 1 {
			}
		})
	}
	wg.Wait()
}

// hold opens conns connections and keeps them. Each step after that starts
// when the test writes a line to stdin: every connection sends a 'w' header
// and n bytes and reads them back (then "echoed" is printed), and then every
// connection sends close_notify and reads to the end.
func (f *fleet) hold(conns int, n int64) error {
	stdin := bufio.NewReader(os.Stdin)
	clients := make([]*client, conns)
	f.each(conns, func(i int) bool {
		c, err := f.open(time.Time{})
		if err != nil {
			f.done('h', 0, err)
		}
		clients[i] = c
		return true
	})
	fmt.Println("connected")

	if _, err := stdin.ReadString('\n'); err != nil {
		return err
	}
	failed := make([]error, conns)
	f.each(conns, func(i int) bool {
		if c := clients[i]; c != nil {
			failed[i] = c.echo(n)
		}
		return true
	})
	fmt.Println("echoed")

	if _, err := stdin.ReadString('\n'); err != nil {
		return err
	}
	f.each(conns, func(i int) bool {
		if c := clients[i]; c != nil {
			err := failed[i]
			if err == nil {
				err = c.finish()
			}
			c.spy.Conn.Close()
			f.done('w', 2*n, err)
		}
		return true
	})
	return nil
}

// echo sends a 'w' header and n bytes and reads them back, within a minute.
func (c *client) echo(n int64) error {
	if err := c.spy.Conn.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		return err
	}
	if err := c.header('w', n); err != nil {
		return err
	}
	read := make(chan error, 1)
	go func() {
		buf := make([]byte, 64*1024)
		for c.recv.n < n {
			k, err := c.tls.Read(buf[:min(n-c.recv.n, int64(len(buf)))])
			c.recv.add(buf[:k])
			if err != nil {
				read <- err
				return
			}
		}
		read <- nil
	}()
	err := c.write(n)
	if rerr := <-read; err == nil {
		err = rerr
	}
	return err
}

// finish sends close_notify, reads to the end and checks the exchange.
func (c *client) finish() error {
	if err := c.spy.Conn.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		return err
	}
	if err := c.tls.CloseWrite(); err != nil {
		return err
	}
	// CloseWrite sets the write deadline to now; reading goes on.
	c.readToEnd()
	return c.check(c.sent)
}

// check compares what came back with want, and how reading ended.
func (c *client) check(want *stream) error {
	if c.recv.n != want.n || string(c.recv.h.Sum(nil)) != string(want.h.Sum(nil)) {
		return fmt.Errorf("sent %d bytes, got back %d different ones", want.n, c.recv.n)
	}
	if c.end != "close_notify+fin" {
		return fmt.Errorf("reading ended with %s", c.end)
	}
	return nil
}

func (c *client) header(mode byte, n int64) error {
	var h [9]byte
	h[0] = mode
	binary.BigEndian.PutUint64(h[1:], uint64(n))
	_, err := c.tls.Write(h[:])
	return err
}

// churn runs exchanges on f.parallel connections at a time, each on a new
// connection, cycling through modes with random sizes up to n, until conns
// connections have started or duration has passed, whichever is set and
// comes first.
func (f *fleet) churn(conns int, duration time.Duration, n int64, modes string) error {
	if conns <= 0 && duration <= 0 {
		return fmt.Errorf("churn needs -conns or -duration")
	}
	for _, m := range modes {
		if !slices.Contains([]rune("ewsa"), m) {
			return fmt.Errorf("unknown mode %q", m)
		}
	}
	limit := conns
	if limit <= 0 {
		limit = int(^uint(0) >> 1)
	}
	stop := f.start.Add(duration)
	f.each(limit, func(i int) bool {
		if duration > 0 && time.Now().After(stop) {
			return false
		}
		mode := modes[i%len(modes)]
		size := rand.Int64N(n + 1)
		c, err := f.open(time.Now().Add(30 * time.Second))
		if err != nil {
			f.done(mode, 0, err)
			return true
		}
		err = c.exchange(mode, size)
		c.spy.Conn.Close()
		f.done(mode, c.sent.n+c.recv.n, err)
		return true
	})
	return nil
}

func (c *client) exchange(mode byte, n int64) error {
	if err := c.header(mode, n); err != nil {
		return err
	}
	switch mode {
	case 'e':
		if err := c.write(n); err != nil {
			return err
		}
		if err := c.tls.CloseWrite(); err != nil {
			return err
		}
		c.readToEnd()
		return c.check(c.sent)
	case 'w':
		if err := c.load(n); err != nil {
			return err
		}
		return c.check(c.sent)
	case 's':
		done := make(chan struct{})
		go func() {
			c.readToEnd()
			close(done)
		}()
		err := c.write(n)
		<-done
		if err != nil {
			return err
		}
		// Sum leaves the hash running.
		if err := c.check(c.sent); err != nil {
			return err
		}
		if err := c.write(afterServerClose); err != nil {
			return err
		}
		return c.tls.CloseWrite()
	default: // 'a'
		if err := c.write(n); err != nil {
			return err
		}
		return c.closeTCPWrite()
	}
}
