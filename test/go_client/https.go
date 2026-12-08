package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

// https uses Go's HTTP/2 client, offering h2 and http/1.1, and reports
// both the negotiated TLS parameters and the HTTP response.
func https(addr, ca, path, group string) error {
	roots, err := loadRoots(ca)
	if err != nil {
		return err
	}

	config := tlsConfig(roots)
	switch group {
	case "":
	case "X25519MLKEM768":
		config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	case "X25519":
		config.CurvePreferences = []tls.CurveID{tls.X25519}
	default:
		return fmt.Errorf("unknown TLS group %q", group)
	}

	transport := &http.Transport{TLSClientConfig: config, ForceAttemptHTTP2: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}

	response, err := client.Get("https://" + addr + path)
	if err != nil {
		return err
	}
	defer response.Body.Close()

	body, err := io.ReadAll(response.Body)
	if err != nil {
		return err
	}

	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"alpn":     response.TLS.NegotiatedProtocol,
		"body":     string(body),
		"curve_id": response.TLS.CurveID.String(),
		"protocol": response.Proto,
		"status":   response.StatusCode,
	})
}
