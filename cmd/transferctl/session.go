package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/transferctl"
)

type sessionFlags struct {
	events, checkpoints, replay, receipt, receivers, secretFile, tokenFile, listen string
	hosts, readOnly                                                                string
	replayZIP, follow                                                              string
	sessionTTL, sessionIdle                                                        time.Duration
}

func parseSessionFlags(args []string) (sessionFlags, error) {
	var c sessionFlags
	fs := flag.NewFlagSet("session", flag.ContinueOnError)
	// Parsing errors must not echo arbitrary arguments or credential paths.
	fs.SetOutput(io.Discard)
	fs.StringVar(&c.events, "events", "", "Coordinator events JSONL")
	fs.StringVar(&c.checkpoints, "checkpoint-dir", "", "read-only per-lane checkpoint directory")
	fs.StringVar(&c.replay, "replay", "", "saved session directory")
	fs.StringVar(&c.replayZIP, "replay-zip", "", "validated public session export ZIP (local offline replay)")
	fs.StringVar(&c.follow, "follow-dir", "", "private local demo base containing a public scenario pointer")
	fs.DurationVar(&c.sessionTTL, "session-ttl", transferctl.DefaultSessionTTL, "absolute browser session lifetime, positive and at most 24h")
	fs.DurationVar(&c.sessionIdle, "session-idle-timeout", transferctl.DefaultSessionIdleTimeout, "idle time since authenticated request, positive and at most 24h")
	fs.StringVar(&c.receipt, "receipt-file", "", "optional public scenario run receipt")
	fs.StringVar(&c.hosts, "hosts-file", "", "optional public scenario hosts snapshot")
	fs.StringVar(&c.readOnly, "read-only-file", "", "optional public OS read-only check receipt")
	fs.StringVar(&c.receivers, "receivers", "", "optional r1=URL,r2=URL read-only status sources")
	fs.StringVar(&c.secretFile, "secret-file", "", "optional private audit MAC secret file")
	fs.StringVar(&c.tokenFile, "control-token-file", "", "independent private console login token file")
	fs.StringVar(&c.listen, "listen", "127.0.0.1:8788", "explicit loopback address only")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return c, errors.New("invalid_session_arguments")
	}
	host, port, err := net.SplitHostPort(c.listen)
	if err != nil || port == "" || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return c, errors.New("session_requires_explicit_loopback")
	}
	modes := 0
	for _, value := range []string{c.replay, c.replayZIP, c.follow} {
		if value != "" {
			modes++
		}
	}
	if c.events != "" || c.checkpoints != "" {
		modes++
		if c.events == "" || c.checkpoints == "" {
			return c, errors.New("invalid_session_sources")
		}
	}
	if modes != 1 || (c.tokenFile == "" && c.replayZIP == "") || ((c.replay != "" || c.replayZIP != "" || c.follow != "") && c.receivers != "") || ((c.replayZIP != "" || c.follow != "") && (c.hosts != "" || c.readOnly != "" || c.receipt != "")) {
		return c, errors.New("invalid_session_sources")
	}
	if err := transferctl.ValidateSessionAuthOptions(transferctl.SessionAuthOptions{SessionTTL: c.sessionTTL, IdleTimeout: c.sessionIdle}); err != nil {
		return c, errors.New("invalid_session_auth_duration")
	}
	if _, err := transferctl.ParseSessionReceivers(c.receivers); err != nil {
		return c, err
	}
	return c, nil
}

func readSessionSecret(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	i, err := os.Lstat(path)
	if err != nil || !i.Mode().IsRegular() || i.Mode()&os.ModeSymlink != 0 || i.Size() > 4096 || (runtime.GOOS != "windows" && i.Mode().Perm()&0077 != 0) {
		return nil, errors.New("session_secret_file_unavailable_or_not_private")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("session_secret_file_unavailable")
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(i, actual) {
		return nil, errors.New("session_secret_identity_changed")
	}
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 {
		return nil, errors.New("session_secret_read_failed")
	}
	value := []byte(strings.TrimSpace(string(b)))
	clear(b)
	if len(value) == 0 {
		return nil, errors.New("session_secret_empty")
	}
	return value, nil
}

func runSession(args []string) {
	fatal(serveSession(args, os.Stdout))
}

func serveSession(args []string, terminal io.Writer) (resultErr error) {
	c, err := parseSessionFlags(args)
	if err != nil {
		return err
	}
	secret, err := readSessionSecret(c.secretFile)
	if err != nil {
		return err
	}
	defer clear(secret)
	var token []byte
	autoToken := c.replayZIP != "" && c.tokenFile == ""
	if autoToken {
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return errors.New("session_local_token_generation_failed")
		}
		token = []byte(base64.RawURLEncoding.EncodeToString(raw[:]))
		clear(raw[:])
	} else {
		token, err = batch.LoadControlToken(c.tokenFile, false)
	}
	if err != nil {
		return errors.New("session_control_token_unavailable_or_not_private")
	}
	defer clear(token)
	if err := validateSessionCredentials(secret, token); err != nil {
		return err
	}
	var source transferctl.SessionViewSource
	if c.follow != "" {
		follower, err := transferctl.NewSessionFollower(c.follow, secret)
		if err != nil {
			return err
		}
		defer follower.Close()
		source = follower
	} else {
		opts := transferctl.SessionOptions{EventsPath: c.events, CheckpointDir: c.checkpoints, ReplayDir: c.replay, ReceiptPath: c.receipt, HostsPath: c.hosts, ReadOnlyPath: c.readOnly, Secret: secret}
		if c.replayZIP != "" {
			archive, err := transferctl.OpenSessionArchive(c.replayZIP)
			if err != nil {
				return err
			}
			defer func() {
				if err := archive.Close(); err != nil {
					resultErr = errors.Join(resultErr, err)
				}
			}()
			opts = archive.Options
			opts.Secret = secret
		}
		model, err := transferctl.NewSessionModel(opts)
		if err != nil {
			return err
		}
		defer model.Close()
		source = model
		if c.receivers != "" {
			observations, err := transferctl.NewSessionReceiverSource(model, c.receivers, secret)
			if err != nil {
				return err
			}
			defer observations.Close()
			source = observations
		}
	}
	loading, err := transferctl.NewSessionLoader(source)
	if err != nil {
		return err
	}
	// Registered after all source cleanups: stop/join the reader first, then
	// zero source secrets and close an extracted replay archive.
	defer loading.Close()
	source = loading
	listener, err := net.Listen("tcp", c.listen)
	if err != nil {
		return errors.New("session_loopback_listener_unavailable")
	}
	defer listener.Close()
	handler, err := transferctl.NewSessionHandlerWithOptions(source, token, listener.Addr().String(), transferctl.SessionAuthOptions{SessionTTL: c.sessionTTL, IdleTimeout: c.sessionIdle})
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	server.BaseContext = func(net.Listener) context.Context { return ctx }
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			shutdown, finish := context.WithTimeout(context.Background(), 5*time.Second)
			defer finish()
			_ = server.Shutdown(shutdown)
		case <-done:
		}
	}()
	if autoToken {
		if _, err := fmt.Fprintf(terminal, "\n=== LOCAL REPLAY LOGIN TOKEN — OPERATOR TERMINAL ONLY ===\nThis intentional local-only display is not written to receipts or evidence. Do not record or share this terminal.\n%s\n=== END LOCAL REPLAY LOGIN TOKEN ===\n", token); err != nil {
			return errors.New("session_local_terminal_unavailable")
		}
	}
	if _, err := fmt.Fprintf(terminal, "Read-only session view: http://%s\n", listener.Addr()); err != nil {
		return errors.New("session_terminal_unavailable")
	}
	err = server.Serve(listener)
	close(done)
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return errors.New("session_http_server_failed")
	}
	return nil
}

func validateSessionCredentials(secret, token []byte) error {
	if len(secret) > 0 && hmac.Equal(secret, token) {
		return errors.New("session_login_token_must_be_independent")
	}
	return nil
}
