package tlsutil

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"
)

func HTTPClient(caFile, certFile, keyFile, serverName string, timeout time.Duration) (*http.Client, error) {
	if (certFile == "") != (keyFile == "") {
		return nil, errors.New("both HTTP client certificate and key are required")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: serverName}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("HTTP CA file contains no certificates")
		}
		tlsConfig.RootCAs = pool
	}
	if certFile != "" {
		certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	return &http.Client{Transport: transport, Timeout: timeout}, nil
}

func ServerTLSConfig(clientCAFile string, requireClientCertificate bool) (*tls.Config, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS13}
	if !requireClientCertificate {
		return config, nil
	}
	if clientCAFile == "" {
		return nil, errors.New("client CA is required when client certificates are enforced")
	}
	pem, err := os.ReadFile(clientCAFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("client CA file contains no certificates")
	}
	config.ClientCAs = pool
	config.ClientAuth = tls.RequireAndVerifyClientCert
	return config, nil
}
