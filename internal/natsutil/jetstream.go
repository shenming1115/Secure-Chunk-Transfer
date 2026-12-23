package natsutil

import (
	"errors"
	"time"

	"github.com/nats-io/nats.go"
)

const TransferStream = "SECURE_TRANSFER"

func EnsureTransferStream(js nats.JetStreamContext) error {
	info, err := js.StreamInfo(TransferStream)
	if err == nil {
		config := info.Config
		config.Subjects = []string{"transfer.task", "transfer.task.*", "transfer.result", "transfer.dlq"}
		config.Duplicates = 10 * time.Minute
		_, err = js.UpdateStream(&config)
		return err
	}
	if !errors.Is(err, nats.ErrStreamNotFound) {
		return err
	}
	_, err = js.AddStream(&nats.StreamConfig{
		Name:       TransferStream,
		Subjects:   []string{"transfer.task", "transfer.task.*", "transfer.result", "transfer.dlq"},
		Retention:  nats.LimitsPolicy,
		Storage:    nats.FileStorage,
		MaxAge:     24 * time.Hour,
		Duplicates: 10 * time.Minute,
		Discard:    nats.DiscardOld,
	})
	return err
}

func Publish(nc *nats.Conn, js nats.JetStreamContext, durable bool, subject string, data []byte) error {
	return PublishWithID(nc, js, durable, subject, "", data)
}

func PublishWithID(nc *nats.Conn, js nats.JetStreamContext, durable bool, subject, messageID string, data []byte) error {
	if durable {
		msg := nats.NewMsg(subject)
		msg.Data = data
		if messageID != "" {
			msg.Header.Set(nats.MsgIdHdr, messageID)
		}
		_, err := js.PublishMsg(msg)
		return err
	}
	return nc.Publish(subject, data)
}
