---
title: Mail delivery, texts and languages
linkTitle: Mail
description: Send the mails of authkit over SMTP or with a function of your own, choose the languages, and replace single texts or the whole layout.
weight: 130
---

authkit sends ten kinds of mail: links to confirm something, and notices about changes. It brings the texts in nine
languages, as HTML and plain text. You bring the delivery.

## Send over SMTP

```go
var smtp mail.SMTPConfig
if err := envconfig.Process(ctx, &smtp); err != nil { // SMTP_HOST, SMTP_PORT, …
	return err
}
mailer, err := mail.NewSMTP(smtp)
if err != nil {
	return err
}
auth, err := authkit.New(cfg, authkit.Deps{Pool: pool, Mailer: mailer})
```

`authkit.LoadEnv` reads `Config` and `SMTPConfig` in one call. The [configuration](/docs/configuration/#smtp) has the
variables. The connection uses STARTTLS on port 587 and fails if the server does not offer it. The sender is
`SMTP_FROM`.

## Send in another way

A function is enough. This one could hand the mail to a queue or to the API of a provider:

```go
mailer := mail.MailerFunc(func(ctx context.Context, m mail.Message) error {
	return queue.Push(ctx, m.From, m.To, m.Subject, m.Text, m.HTML)
})
```

With a mailer of your own, read the settings with `envconfig.Process(ctx, &cfg)`. `authkit.LoadEnv` demands `SMTP_HOST`
in any case.

authkit calls the mailer in the background, after the request, and gives it one minute. It tries once. If that fails,
the log has `authkit: send mail` and the [observer](/docs/hooks/#observer) gets the error. The user can ask for most
links again. If the notice about a changed address is lost, however, so is the only link that undoes the change. If your
server is often unreachable, use a queue that retries.

The messages contain links that open an account. Do not log them on a server.

## The messages {#kinds}

| Kind | Goes to | Link leads to |
| --- | --- | --- |
| `verify_email` | The address that was registered | `/verify` |
| `account_exists` | The owner, when somebody registers the address again | `/login` |
| `password_reset` | The address of the account | `/reset-password` |
| `password_changed` | The same, after a change or a reset | `/reset-password`, without a token |
| `email_change_verify` | The new address | `/email-change` |
| `email_change_notice` | The old address | `/email-revert` |
| `email_changed_back` | The address an account leaves when it [goes back](/docs/email-change/#by-hand) to one whose revert link is still open | none |
| `email_reverted` | The restored address | `/reset-password` |
| `deletion_scheduled` | The address of the account | `/cancel-deletion` |
| `deletion_completed` | The same, after the purge | none |

authkit sends no mail when a passkey, TOTP or an OAuth provider is added, and none about a sign-in from a new device.

## Languages

The built-in languages are `en`, `de`, `fr`, `es`, `it`, `pt`, `ja`, `nb` and `zh`. `Config.Languages` limits them to
those your service has, and `DefaultLanguage` is used for the rest.

Each account has a language. It comes from the registration and can be changed with `auth.updateAccount({ language: "de"
})`. At registration, an unknown one becomes the default. In an update it is the error `unsupported_language`.

## Name and color

`Config.ProductName` is in every subject and text. `Config.AccentColor` is the background of the button, `#2563eb` by
default. Its label is white, so choose a dark color.

## Replace texts {#overlay}

`Config.MailOverlay` is a file system with files you want to replace. A message in it replaces the whole message of that
kind, and all others keep their text.

```json {filename="mails/en.json"}
{
  "greeting": "Hi,",
  "messages": {
    "verify_email": {
      "subject": "One click and your notebook is ready",
      "intro": ["You asked for an account at {{.Product}}. Open the link to confirm your address."],
      "action": "Confirm my address",
      "outro": [
        "The link works for {{.ValidFor}}.",
        "If you did not create an account, you can ignore this email."
      ]
    }
  }
}
```

```go
//go:embed mails
var mailFiles embed.FS

func withMailTexts(cfg *authkit.Config) error {
	overlay, err := fs.Sub(mailFiles, "mails")
	cfg.MailOverlay = overlay
	return err
}
```

Keep two things when you replace texts for an email change. `email_change_verify` has to say that the user must be
signed in to confirm, until then with the old address. And `email_changed_back` is the same notice as
`email_change_notice` without a link, so replace both or neither.

The texts are Go templates. They know `{{.Product}}`, `{{.Link}}`, `{{.Email}}`, `{{.NewEmail}}`, `{{.ValidFor}}` and
`{{.Date}}`. Which ones have a value depends on the message: look at the [built-in
texts](https://github.com/johnnycube/authkit/tree/main/mail/templates) of the same kind.

A file for a language that authkit does not have, such as `pl.json`, adds it. Add it to `Config.Languages` too. Messages
it lacks come from the default language, and the log names them at the start.

`layout.html.tmpl` and `layout.text.tmpl` in the overlay replace the layouts. authkit renders every message in every
language when it starts, so a mistake in a template stops `authkit.New` and not a mail.
