// Command bench_client is the Go crypto/tls client of bench/run.exs. The same
// client drives every server under test, from its own OS process, so the
// servers differ only in their TLS implementation.
//
// After the handshake each connection sends a header, one mode byte then a
// big-endian uint64 n:
//
//   - 'h': the server sends one byte; the client then resets the connection.
//   - 'd': the server sends n bytes.
//   - 'u': the client sends n bytes; the server answers one byte once it has
//     them all.
//   - 'p': the client sends n bytes and the server sends them back, again and
//     again.
//
// Except in hold mode, the client prints "ready" once its connections are
// open and starts timing at the next line on stdin. The last line printed is a
// JSON summary.
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

type result struct {
	Mode      string  `json:"mode"`
	Ops       int64   `json:"ops"`
	Errors    int64   `json:"errors"`
	FirstErr  string  `json:"first_error,omitempty"`
	Bytes     int64   `json:"bytes"`
	Seconds   float64 `json:"seconds"`
	P50us     int64   `json:"p50_us"`
	P99us     int64   `json:"p99_us"`
	Cipher    string  `json:"cipher"`
	Group     string  `json:"group"`
	Resumed   bool    `json:"resumed"`
	PerSecond float64 `json:"per_second"`
}

type bench struct {
	addr  string
	tls   *tls.Config
	mu    sync.Mutex
	lat   []time.Duration
	errs  atomic.Int64
	first atomic.Value
	state atomic.Value
}

func (b *bench) fail(err error) {
	b.errs.Add(1)
	b.first.CompareAndSwap(nil, err.Error())
}

func (b *bench) record(d time.Duration) {
	b.mu.Lock()
	b.lat = append(b.lat, d)
	b.mu.Unlock()
}

func (b *bench) dial() (*tls.Conn, error) {
	tcp, err := net.DialTimeout("tcp", b.addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	tcp.(*net.TCPConn).SetNoDelay(true)
	tcp.SetDeadline(time.Now().Add(60 * time.Second))
	c := tls.Client(tcp, b.tls)
	if err := c.Handshake(); err != nil {
		tcp.Close()
		return nil, err
	}
	b.state.CompareAndSwap(nil, c.ConnectionState())
	return c, nil
}

func header(c *tls.Conn, mode byte, n int64) error {
	var h [9]byte
	h[0] = mode
	binary.BigEndian.PutUint64(h[1:], uint64(n))
	_, err := c.Write(h[:])
	return err
}

// reset closes TCP without TIME_WAIT, so that many short connections do not
// run out of ephemeral ports.
func reset(c *tls.Conn) {
	if tcp, ok := c.NetConn().(*net.TCPConn); ok {
		tcp.SetLinger(0)
	}
	c.NetConn().Close()
}

// handshakes opens conns connections, parallel at a time, each with a full
// handshake and a one-byte exchange. Latency is from dial to the byte.
func (b *bench) handshakes(conns, parallel int) int64 {
	var next atomic.Int64
	var done atomic.Int64
	var wg sync.WaitGroup
	for range parallel {
		wg.Go(func() {
			one := make([]byte, 1)
			for next.Add(1) <= int64(conns) {
				begin := time.Now()
				c, err := b.dial()
				if err != nil {
					b.fail(err)
					continue
				}
				if err := header(c, 'h', 0); err != nil {
					b.fail(err)
					reset(c)
					continue
				}
				if _, err := io.ReadFull(c, one); err != nil {
					b.fail(err)
					reset(c)
					continue
				}
				b.record(time.Since(begin))
				reset(c)
				done.Add(1)
			}
		})
	}
	wg.Wait()
	return done.Load()
}

// open makes conns connections before any timing starts.
func (b *bench) open(conns int) ([]*tls.Conn, error) {
	out := make([]*tls.Conn, conns)
	for i := range out {
		c, err := b.dial()
		if err != nil {
			return nil, err
		}
		c.SetDeadline(time.Now().Add(10 * time.Minute))
		out[i] = c
	}
	return out, nil
}

// transfer moves n bytes on each connection at once, down ('d') or up ('u').
func (b *bench) transfer(cs []*tls.Conn, mode byte, n int64) int64 {
	var wg sync.WaitGroup
	var total atomic.Int64
	for _, c := range cs {
		wg.Go(func() {
			buf := make([]byte, 64*1024)
			if err := header(c, mode, n); err != nil {
				b.fail(err)
				return
			}
			begin := time.Now()
			var moved int64
			if mode == 'd' {
				for moved < n {
					k, err := c.Read(buf[:min(n-moved, int64(len(buf)))])
					moved += int64(k)
					if err != nil {
						b.fail(err)
						return
					}
				}
			} else {
				for moved < n {
					k, err := c.Write(buf[:min(n-moved, int64(len(buf)))])
					moved += int64(k)
					if err != nil {
						b.fail(err)
						return
					}
				}
				if _, err := io.ReadFull(c, buf[:1]); err != nil {
					b.fail(err)
					return
				}
			}
			b.record(time.Since(begin))
			total.Add(moved)
		})
	}
	wg.Wait()
	for _, c := range cs {
		c.Close()
	}
	return total.Load()
}

// pingpong sends size-byte messages on each connection and waits for each to
// come back, for duration. Latency is per round trip.
func (b *bench) pingpong(cs []*tls.Conn, size int64, duration time.Duration) int64 {
	var wg sync.WaitGroup
	var trips atomic.Int64
	stop := time.Now().Add(duration)
	for _, c := range cs {
		wg.Go(func() {
			msg := make([]byte, size)
			back := make([]byte, size)
			if err := header(c, 'p', size); err != nil {
				b.fail(err)
				return
			}
			lat := make([]time.Duration, 0, 1<<16)
			for time.Now().Before(stop) {
				begin := time.Now()
				if _, err := c.Write(msg); err != nil {
					b.fail(err)
					break
				}
				if _, err := io.ReadFull(c, back); err != nil {
					b.fail(err)
					break
				}
				lat = append(lat, time.Since(begin))
			}
			trips.Add(int64(len(lat)))
			b.mu.Lock()
			b.lat = append(b.lat, lat...)
			b.mu.Unlock()
		})
	}
	wg.Wait()
	for _, c := range cs {
		c.Close()
	}
	return trips.Load()
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "server address")
	ca := flag.String("ca", "", "CA certificate (PEM) that issued the server's")
	mode := flag.String("mode", "handshake", "handshake, download, upload, pingpong or hold")
	conns := flag.Int("conns", 1000, "connections")
	parallel := flag.Int("parallel", 64, "concurrent handshakes (handshake mode)")
	size := flag.Int64("size", 64<<20, "bytes per connection, or per message in pingpong")
	duration := flag.Duration("duration", 5*time.Second, "pingpong duration")
	flag.Parse()

	pem, err := os.ReadFile(*ca)
	if err != nil {
		fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		fatal(errors.New("no certificate in " + *ca))
	}
	b := &bench{addr: *addr, tls: &tls.Config{
		RootCAs:          roots,
		ServerName:       "localhost",
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
		// No session cache: every handshake is a full one.
	}}

	// ready says that setup is done and waits for a line on stdin, so that the
	// caller measures the same interval as the client's timer.
	stdin := bufio.NewReader(os.Stdin)
	ready := func() {
		fmt.Println("ready")
		if _, err := stdin.ReadString('\n'); err != nil {
			fatal(err)
		}
	}

	var ops, bytes int64
	var seconds float64
	switch *mode {
	case "handshake":
		ready()
		begin := time.Now()
		ops = b.handshakes(*conns, *parallel)
		seconds = time.Since(begin).Seconds()
	case "download", "upload", "pingpong":
		cs, err := b.open(*conns)
		if err != nil {
			fatal(err)
		}
		ready()
		begin := time.Now()
		switch *mode {
		case "download":
			bytes = b.transfer(cs, 'd', *size)
			ops = int64(len(cs))
		case "upload":
			bytes = b.transfer(cs, 'u', *size)
			ops = int64(len(cs))
		default:
			ops = b.pingpong(cs, *size, *duration)
		}
		seconds = time.Since(begin).Seconds()
	case "hold":
		// Opens conns idle connections, says so, and closes them after a line
		// on stdin.
		cs, err := b.open(*conns)
		if err != nil {
			fatal(err)
		}
		fmt.Println("connected")
		stdin.ReadString('\n')
		for _, c := range cs {
			c.Close()
		}
		ops = int64(len(cs))
	default:
		fatal(fmt.Errorf("unknown mode %q", *mode))
	}

	slices.Sort(b.lat)
	at := func(q float64) int64 {
		if len(b.lat) == 0 {
			return 0
		}
		return b.lat[int(q*float64(len(b.lat)-1))].Microseconds()
	}
	r := result{Mode: *mode, Ops: ops, Errors: b.errs.Load(), Bytes: bytes,
		Seconds: seconds, P50us: at(0.5), P99us: at(0.99)}
	if f := b.first.Load(); f != nil {
		r.FirstErr = f.(string)
	}
	if s, ok := b.state.Load().(tls.ConnectionState); ok {
		r.Cipher = tls.CipherSuiteName(s.CipherSuite)
		r.Group = s.CurveID.String()
		r.Resumed = s.DidResume
	}
	if bytes > 0 {
		r.PerSecond = float64(bytes) / seconds
	} else if seconds > 0 {
		r.PerSecond = float64(ops) / seconds
	}
	out, _ := json.Marshal(r)
	fmt.Println(string(out))
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
