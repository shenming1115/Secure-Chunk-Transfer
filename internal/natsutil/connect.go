package natsutil

import (
	"fmt"
	"time"

	"github.com/nats-io/nats.go"
)

type Config struct {
	URL      string
	Name     string
	User     string
	Password string
	Token    string
	Creds    string
	CA       string
	Cert     string
	Key      string
}

func Connect(cfg Config) (*nats.Conn, error) {
	options := []nats.Option{
		nats.Name(cfg.Name),
		nats.MaxReconnects(-1),
		nats.ReconnectWait(time.Second),
		nats.Timeout(5 * time.Second),
	}
	if cfg.Creds != "" {
		options = append(options, nats.UserCredentials(cfg.Creds))
	} else if cfg.Token != "" {
		options = append(options, nats.Token(cfg.Token))
	} else if cfg.User != "" {
		options = append(options, nats.UserInfo(cfg.User, cfg.Password))
	}
	if cfg.CA != "" {
		options = append(options, nats.RootCAs(cfg.CA))
	}
	if cfg.Cert != "" || cfg.Key != "" {
		if cfg.Cert == "" || cfg.Key == "" {
			return nil, fmt.Errorf("both NATS client certificate and key are required")
		}
		options = append(options, nats.ClientCert(cfg.Cert, cfg.Key))
	}
	return nats.Connect(cfg.URL, options...)
}
