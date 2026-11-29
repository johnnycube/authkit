package authkit

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/johnnycube/authkit/mail"
)

type pgxTx = pgx.Tx

type mailerFunc func()

func (f mailerFunc) Send(context.Context, mail.Message) error { f(); return nil }

func mailData() mail.Data { return mail.Data{Link: "https://x/y", ValidFor: time.Hour} }
