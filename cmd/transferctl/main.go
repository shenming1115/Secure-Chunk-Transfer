package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/configutil"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/natsutil"
	"github.com/capstone/secure-transfer/internal/transferctl"
)

type flags struct {
	view                                                                                            int
	receiver, manifest, secret, secretFile, ca, cert, key, serverName, events, checkpoint, evidence string
	refresh, stale                                                                                  time.Duration
	eventBuffer                                                                                     int
	noColor, offline, once                                                                          bool
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "monitor":
		runMonitor(os.Args[2:])
	case "status":
		runStatus(os.Args[2:])
	case "console":
		runConsole(os.Args[2:])
	case "session":
		runSession(os.Args[2:])
	case "publish-replay":
		runPublishReplay(os.Args[2:])
	case "diagnose":
		runDiagnose(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func common(name string, args []string) (flags, *flag.FlagSet) {
	var c flags
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	fs.IntVar(&c.view, "view", 1, "initial view, 1 overview through 5 evidence")
	fs.StringVar(&c.receiver, "receiver", "http://localhost:9001", "receiver base URL")
	fs.StringVar(&c.manifest, "manifest", "", "authenticated manifest path")
	fs.StringVar(&c.secret, "secret", "", "shared authentication secret (prefer --secret-file or TRANSFER_SECRET)")
	fs.StringVar(&c.secretFile, "secret-file", "", "authentication secret file")
	fs.StringVar(&c.ca, "ca", "", "receiver TLS CA file")
	fs.StringVar(&c.cert, "cert", "", "mTLS client certificate")
	fs.StringVar(&c.key, "key", "", "mTLS client key")
	fs.StringVar(&c.serverName, "server-name", "", "TLS server name")
	fs.StringVar(&c.events, "events", "", "audit events JSONL path")
	fs.StringVar(&c.checkpoint, "checkpoint", "", "coordinator checkpoint path")
	fs.StringVar(&c.evidence, "evidence", "", "evidence root or result-bundle path")
	fs.DurationVar(&c.refresh, "refresh", 2*time.Second, "refresh interval")
	fs.DurationVar(&c.refresh, "refresh-interval", 2*time.Second, "refresh interval")
	fs.DurationVar(&c.stale, "stale-after", 15*time.Second, "age before a failed source becomes disconnected")
	fs.IntVar(&c.eventBuffer, "event-buffer", 200, "maximum validated events held in memory")
	fs.BoolVar(&c.noColor, "no-color", false, "disable ANSI colors")
	fs.BoolVar(&c.offline, "offline", false, "disable receiver access and use local replay sources only")
	fs.BoolVar(&c.once, "once", false, "render one no-color terminal frame and exit (monitor)")
	_ = fs.Parse(args)
	if c.view < 1 || c.view > 5 {
		fatal(fmt.Errorf("view must be between 1 and 5"))
	}
	if c.offline {
		c.receiver = ""
	}
	return c, fs
}

func options(c flags) transferctl.Options {
	return transferctl.Options{ReceiverURL: c.receiver, ManifestPath: c.manifest, Secret: c.secret, SecretFile: c.secretFile, CAFile: c.ca, CertFile: c.cert, KeyFile: c.key, ServerName: c.serverName, EventsPath: c.events, CheckpointPath: c.checkpoint, EvidencePath: c.evidence, EventBuffer: c.eventBuffer, StaleAfter: c.stale}
}

func runMonitor(args []string) {
	c, _ := common("monitor", args)
	mon, err := transferctl.NewMonitor(options(c))
	fatal(err)
	if c.once {
		fmt.Print(transferctl.RenderOnce(mon, transferctl.TUIConfig{View: transferctl.View(c.view), NoColor: true, Width: 120, Height: 36}))
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	fatal(transferctl.Run(ctx, mon, os.Stdin, os.Stdout, transferctl.TUIConfig{View: transferctl.View(c.view), RefreshInterval: c.refresh, NoColor: c.noColor}))
}

func runStatus(args []string) {
	jsonOutput := false
	filtered := make([]string, 0, len(args))
	for _, arg := range args {
		if arg == "--json" || arg == "-json" {
			jsonOutput = true
		} else {
			filtered = append(filtered, arg)
		}
	}
	c, _ := common("status", filtered)
	mon, err := transferctl.NewMonitor(options(c))
	fatal(err)
	snapshot := mon.Refresh(context.Background())
	if jsonOutput {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		fatal(enc.Encode(snapshot))
		return
	}
	fmt.Print(transferctl.Render(snapshot, transferctl.UIState{View: transferctl.OverviewView}, 120, 36, true), "\n")
}

func fatal(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "transferctl:", err)
		os.Exit(1)
	}
}
func usage() {
	fmt.Fprintln(os.Stderr, "usage: transferctl monitor [options]\n       transferctl status [--json] [options]\n       transferctl console --state DIR --control-token-file FILE [options]\n       transferctl session (--events FILE --checkpoint-dir DIR | --replay DIR) --control-token-file FILE [options]\n       transferctl publish-replay -replay DIR -secret-file FILE -out DIR [public metadata options]\n       transferctl diagnose --state DIR --secret-file FILE [public keyring options]")
}

func runConsole(args []string) {
	fs := flag.NewFlagSet("console", flag.ExitOnError)
	var root, tokenFile, listen, receiverURL, secretFile, secret, coordinatorKeys, ca, cert, key, serverName string
	var refresh time.Duration
	var senderURL, sourceRoot, destinationRoot, agentKeys, receiverEvidenceKeys, natsURL string
	var comparisonRoot, comparisonAssets, comparisonProject, comparisonNATS string
	var replayRoot string
	var historyManagementKey string
	var historyReceiverID string
	var coordinatorSigningFile string
	var natsUser, natsPassword, natsToken, natsCreds, natsCA, natsCert, natsKey string
	fs.StringVar(&root, "state", "", "batch state directory")
	fs.StringVar(&tokenFile, "control-token-file", "", "independent private local console token file")
	fs.StringVar(&listen, "listen", "127.0.0.1:8787", "loopback address only")
	fs.StringVar(&receiverURL, "receiver", "http://127.0.0.1:9001", "batch receiver base URL")
	fs.StringVar(&secretFile, "secret-file", "", "transfer authentication secret file")
	fs.StringVar(&secret, "secret", "", "transfer authentication secret (prefer --secret-file)")
	fs.StringVar(&coordinatorKeys, "coordinator-keyring", "", "trusted Coordinator public keyring for secure batch plan")
	fs.StringVar(&agentKeys, "agent-public-keyring", "", "trusted Agent Ed25519 public identities for preflight")
	fs.StringVar(&receiverEvidenceKeys, "receiver-evidence-public-keyring", "", "trusted Receiver Ed25519 public evidence identities")
	fs.StringVar(&senderURL, "sender", "", "Sender base URL; enables active preflight with trusted CLI configuration")
	fs.StringVar(&sourceRoot, "source-root", "", "optional local source root for preflight")
	fs.StringVar(&destinationRoot, "destination-root", "", "optional local Receiver destination root for space preflight")
	fs.StringVar(&natsURL, "nats", "nats://127.0.0.1:4222", "Coordinator preflight NATS endpoint")
	fs.StringVar(&coordinatorSigningFile, "coordinator-signing-key-file", "", "private Coordinator Ed25519 key for authenticated preflight route probes")
	fs.StringVar(&natsUser, "nats-user", "", "preflight NATS username")
	fs.StringVar(&natsPassword, "nats-password", "", "preflight NATS password; prefer NATS_PASSWORD environment")
	fs.StringVar(&natsToken, "nats-token", "", "preflight NATS token; prefer NATS_TOKEN environment")
	fs.StringVar(&natsCreds, "nats-creds", "", "preflight NATS credentials file")
	fs.StringVar(&natsCA, "nats-ca", "", "preflight NATS TLS CA")
	fs.StringVar(&natsCert, "nats-cert", "", "preflight NATS client certificate")
	fs.StringVar(&natsKey, "nats-key", "", "preflight NATS client key")
	fs.StringVar(&comparisonRoot, "comparison-work-root", "", "private local comparison job storage; enables genuine process experiments")
	fs.StringVar(&replayRoot, "replay-root", "", "trusted saved batch-state directory or parent of saved states; enables read-only authenticated replay")
	fs.StringVar(&comparisonAssets, "comparison-assets", "", "trusted local experiment executable directory")
	fs.StringVar(&comparisonProject, "comparison-project-root", ".", "trusted project source directory for comparison fingerprints")
	fs.StringVar(&comparisonNATS, "comparison-nats-server", "", "trusted nats-server executable for isolated comparisons")
	fs.StringVar(&historyManagementKey, "history-management-key-file", "", "independent Receiver history-management credential, never the transfer secret")
	fs.StringVar(&historyReceiverID, "history-receiver-id", "", "explicit Receiver history identity for legacy plans; secure plans bind their own Receiver ID")
	fs.StringVar(&ca, "ca", "", "receiver CA file")
	fs.StringVar(&cert, "cert", "", "mTLS client certificate")
	fs.StringVar(&key, "key", "", "mTLS client key")
	fs.StringVar(&serverName, "server-name", "", "receiver TLS server name")
	fs.DurationVar(&refresh, "refresh", time.Second, "status refresh interval")
	_ = fs.Parse(args)
	if root == "" || tokenFile == "" || refresh <= 0 {
		fatal(fmt.Errorf("state, control-token-file and positive refresh are required"))
	}
	host, _, err := net.SplitHostPort(listen)
	fatal(err)
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		fatal(fmt.Errorf("console requires an explicit loopback IP"))
	}
	credential, err := configutil.LoadSecret(secret, secretFile, "TRANSFER_SECRET")
	fatal(err)
	token, err := batch.LoadControlToken(tokenFile, false)
	fatal(err)
	sec := batch.SecurityOptions{}
	if coordinatorKeys != "" {
		sec.CoordinatorKeys, err = identity.Load(coordinatorKeys)
		fatal(err)
	}
	if agentKeys != "" {
		sec.AgentKeys, err = identity.Load(agentKeys)
		fatal(err)
	}
	if receiverEvidenceKeys != "" {
		sec.ReceiverEvidenceKeys, err = identity.Load(receiverEvidenceKeys)
		fatal(err)
	}
	if coordinatorSigningFile != "" {
		sec.CoordinatorSigningKey, err = transfercrypto.LoadAgentPrivateKey(coordinatorSigningFile)
		fatal(err)
		defer clear(sec.CoordinatorSigningKey)
	}
	if natsPassword == "" {
		natsPassword = os.Getenv("NATS_PASSWORD")
	}
	if natsToken == "" {
		natsToken = os.Getenv("NATS_TOKEN")
	}
	mon, err := transferctl.NewBatchMonitor(transferctl.BatchMonitorOptions{StateRoot: root, ControlTokenFile: tokenFile, Security: sec, Options: transferctl.Options{ReceiverURL: receiverURL, CAFile: ca, CertFile: cert, KeyFile: key, ServerName: serverName, EventBuffer: 200}}, credential)
	fatal(err)
	listener, err := net.Listen("tcp", listen)
	fatal(err)
	defer listener.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	features, closeFeatures, err := consoleFeatures(ctx, consoleFeatureOptions{ReplayRoot: replayRoot, StateRoot: root, SenderURL: senderURL, ReceiverURL: receiverURL, SourceRoot: sourceRoot, DestinationRoot: destinationRoot, NATS: natsutil.Config{URL: natsURL, Name: "transferctl-preflight", User: natsUser, Password: natsPassword, Token: natsToken, Creds: natsCreds, CA: natsCA, Cert: natsCert, Key: natsKey}, ComparisonRoot: comparisonRoot, ComparisonAssets: comparisonAssets, ComparisonProject: comparisonProject, ComparisonNATS: comparisonNATS, HistoryManagementKeyFile: historyManagementKey, HistoryReceiverID: historyReceiverID, Secret: credential, Security: sec, CA: ca, Cert: cert, Key: key, ServerName: serverName}, mon)
	fatal(err)
	defer closeFeatures()
	handler, err := transferctl.NewConsoleHandlerWithFeatures(mon, token, listener.Addr().String(), features)
	fatal(err)
	var handlerGate sync.RWMutex
	handlersClosed := false
	guardedHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerGate.RLock()
		defer handlerGate.RUnlock()
		if handlersClosed {
			http.Error(w, "Console closed", http.StatusServiceUnavailable)
			return
		}
		handler.ServeHTTP(w, r)
	})
	server := &http.Server{Handler: guardedHandler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	server.BaseContext = func(net.Listener) context.Context { return ctx }
	mon.Refresh(ctx)
	go func() {
		ticker := time.NewTicker(refresh)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				mon.Refresh(ctx)
			}
		}
	}()
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shutdown, done := context.WithTimeout(context.Background(), 3*time.Second)
		defer done()
		_ = server.Shutdown(shutdown)
	}()
	fmt.Fprintf(os.Stdout, "console listening http://%s\n", listener.Addr())
	err = server.Serve(listener)
	cancel()
	<-shutdownDone
	// Shutdown may reach its deadline; join credential-using handlers before
	// deferred cleanup can clear private signing keys or replay authentication.
	handlerGate.Lock()
	handlersClosed = true
	handlerGate.Unlock()
	if err != nil && err != http.ErrServerClosed {
		fatal(err)
	}
}
