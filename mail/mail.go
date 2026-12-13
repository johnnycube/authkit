// Package mail renders authkit's transactional mails and delivers them through a pluggable Mailer.
//
// Every mail kind ships in the languages of SupportedLanguages as HTML and plain text. A host brands them through
// authkit.Config (product name, accent color) and replaces texts or layouts with an overlay fs.FS
// (authkit.Config.MailOverlay). SMTP is the built-in Mailer; MailerFunc adapts any other delivery.
package mail

import (
	"context"
	"slices"
)

// Message is a rendered mail ready for delivery.
type Message struct {
	// From is the sender, e.g. "Example <noreply@example.com>".
	From string
	// To is the recipient address.
	To string
	// Subject is the rendered subject line.
	Subject string
	// Text is the plain-text body.
	Text string
	// HTML is the HTML body.
	HTML string
	// Kind is the template the message was rendered from.
	Kind Kind
	// Language is the language the message was rendered in.
	Language string
}

// Mailer delivers messages; implementations must be safe for concurrent use.
type Mailer interface {
	// Send delivers m once; authkit does not retry a failed send.
	Send(ctx context.Context, m Message) error
}

// Kind identifies a mail template.
type Kind string

// Mail kinds sent by authkit.
const (
	KindVerifyEmail       Kind = "verify_email"
	KindAccountExists     Kind = "account_exists"
	KindPasswordReset     Kind = "password_reset"
	KindPasswordChanged   Kind = "password_changed"
	KindEmailChangeVerify Kind = "email_change_verify"
	KindEmailChangeNotice Kind = "email_change_notice"
	// KindEmailChangedBack replaces KindEmailChangeNotice, without a link, when the account returns to an address that
	// still has a revert link.
	KindEmailChangedBack  Kind = "email_changed_back"
	KindDeletionScheduled Kind = "deletion_scheduled"
	KindDeletionCompleted Kind = "deletion_completed"
	// KindEmailReverted goes to the restored address after a revert; its link sets a new password.
	KindEmailReverted Kind = "email_reverted"
)

var kinds = []Kind{
	KindVerifyEmail, KindAccountExists, KindPasswordReset, KindPasswordChanged,
	KindEmailChangeVerify, KindEmailChangeNotice, KindEmailChangedBack, KindDeletionScheduled, KindDeletionCompleted,
	KindEmailReverted,
}

// AllKinds returns every mail kind.
func AllKinds() []Kind { return slices.Clone(kinds) }

// MailerFunc adapts a function to Mailer.
type MailerFunc func(ctx context.Context, m Message) error

// Send implements Mailer.
func (f MailerFunc) Send(ctx context.Context, m Message) error { return f(ctx, m) }
