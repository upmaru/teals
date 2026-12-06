package main

import (
	"bytes"
	"fmt"
	"time"
)

// upgrade: ask for a raw protocol upgrade at path, as the Docker CLI hijacks a
// stream, then send n bytes and close_notify and read the whole reply. The
// bytes after the 101 response's head count as received; the request does not
// count as sent.
//
// early decides when the n bytes and close_notify go: "" after the 101
// response has been read; "separate" right after the request, before the
// response, in their own TCP writes; "together" in the request's TCP write.
//
// With websocket the request asks for a WebSocket instead, and with
// readfirst the client reads the whole reply after the 101 and only then
// sends n bytes and close_notify, which the server may no longer read.
// With abort the client closes TCP after the 101 without a TLS alert.
func (c *client) upgrade(path string, n int64, early string, websocket, readfirst, abort bool) error {
	protocol := "Upgrade: raw\r\n"
	if websocket {
		protocol = "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
	}
	request := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n%s\r\n", path, protocol)

	switch {
	case readfirst && early == "":
		if _, err := c.tls.Write([]byte(request)); err != nil {
			return err
		}
		if err := c.readHead(); err != nil {
			return err
		}
		c.readToEnd()
		// The server may have closed TCP by now.
		if err := c.write(n); err == nil {
			_ = c.tls.CloseWrite()
		}
		return nil
	case readfirst:
		return fmt.Errorf("readfirst with early %q", early)
	}

	switch early {
	case "":
		if _, err := c.tls.Write([]byte(request)); err != nil {
			return err
		}
		if err := c.readHead(); err != nil {
			return err
		}
		if abort {
			return c.spy.Conn.Close()
		}
		if err := c.write(n); err != nil {
			return err
		}
		if err := c.tls.CloseWrite(); err != nil {
			return err
		}
	case "separate", "together":
		c.spy.hold = early == "together"
		if _, err := c.tls.Write([]byte(request)); err != nil {
			return err
		}
		if err := c.write(n); err != nil {
			return err
		}
		if err := c.tls.CloseWrite(); err != nil {
			return err
		}
		if early == "together" {
			// CloseWrite ends with the write deadline set to now.
			if err := c.spy.Conn.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
				return err
			}
			if err := c.spy.release(nil); err != nil {
				return err
			}
		}
		if err := c.readHead(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown early %q", early)
	}

	c.readToEnd()
	return nil
}

// readHead reads a response head, which must be a 101, and counts any bytes
// read after it as received.
func (c *client) readHead() error {
	var head []byte
	buf := make([]byte, 4096)
	for {
		k, err := c.tls.Read(buf)
		head = append(head, buf[:k]...)
		if i := bytes.Index(head, []byte("\r\n\r\n")); i >= 0 {
			if !bytes.HasPrefix(head, []byte("HTTP/1.1 101 ")) {
				return fmt.Errorf("not upgraded: %q", head[:i])
			}
			c.recv.add(head[i+4:])
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading the response head: %w (%q)", err, head)
		}
	}
}
