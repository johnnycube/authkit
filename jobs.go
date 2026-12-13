package authkit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/johnnycube/authkit/internal/db"
	"github.com/johnnycube/authkit/mail"
)

// jobLockKey is the advisory lock that keeps the jobs on one replica at a time.
const jobLockKey int64 = 0x617574686b6974 // "authkit"

const purgeBatch = 100

// JobReport counts what one job run removed.
type JobReport struct {
	// UnverifiedPurged counts accounts deleted for never verifying their address within UnverifiedTTL.
	UnverifiedPurged int64
	// DeletedPurged counts accounts deleted after their deletion grace period.
	DeletedPurged int64
	// PurgeFailed counts users whose purge failed (e.g. OnUserDeleted returned an error); they are retried next run.
	PurgeFailed int64
	// SessionsExpired counts removed expired sessions.
	SessionsExpired int64
	// TokensExpired counts removed expired or used mail tokens.
	TokensExpired int64
	// FlowsExpired counts removed expired multi-step flows (second factor, passkey, OAuth).
	FlowsExpired int64
	// AltchaExpired counts removed expired ALTCHA replay records.
	AltchaExpired int64
	// Skipped reports that another instance held the job lock, so nothing ran.
	Skipped bool
}

// RunJobs runs the purge and cleanup jobs every JobInterval until ctx ends.
func (a *Auth) RunJobs(ctx context.Context) error {
	t := time.NewTicker(a.cfg.JobInterval)
	defer t.Stop()
	for {
		rep, err := a.RunJobsOnce(ctx)
		if err != nil {
			a.log.ErrorContext(ctx, "authkit: jobs failed", slog.Any("err", err), slog.Int64("purge_failed", rep.PurgeFailed))
		}
		if !rep.Skipped {
			a.log.InfoContext(ctx, "authkit: jobs done", slog.Int64("unverified_purged", rep.UnverifiedPurged), slog.Int64("deleted_purged", rep.DeletedPurged),
				slog.Int64("purge_failed", rep.PurgeFailed), slog.Int64("sessions_expired", rep.SessionsExpired), slog.Int64("tokens_expired", rep.TokensExpired))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// RunJobsOnce purges unverified accounts past UnverifiedTTL and deleted accounts past DeletionGrace, then removes
// expired sessions, tokens, flows and ALTCHA records. A failing user or step does not stop the others: every step
// runs, and the joined error and JobReport.PurgeFailed say what failed. It is skipped while another replica holds
// the lock.
func (a *Auth) RunJobsOnce(ctx context.Context) (JobReport, error) {
	rep, err := a.runJobs(ctx)
	if !rep.Skipped && a.observe.Jobs != nil {
		a.observe.Jobs(ctx, rep, err)
	}
	return rep, err
}

func (a *Auth) runJobs(ctx context.Context) (JobReport, error) {
	var rep JobReport
	conn, err := a.pool.Acquire(ctx)
	if err != nil {
		return rep, err
	}
	defer conn.Release()
	var locked bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", jobLockKey).Scan(&locked); err != nil {
		return rep, err
	}
	if !locked {
		rep.Skipped = true
		return rep, nil
	}
	defer func() { _, _ = conn.Exec(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock($1)", jobLockKey) }()

	now := a.now()
	var errs []error
	step := func(n *int64, run func() (int64, error)) {
		v, err := run()
		*n += v
		if err != nil {
			errs = append(errs, err)
		}
	}
	purge := func(before time.Time, deletion bool) func() (int64, error) {
		return func() (int64, error) {
			done, failed, err := a.purge(ctx, before, deletion)
			rep.PurgeFailed += failed
			return done, err
		}
	}
	step(&rep.UnverifiedPurged, purge(now.Add(-a.cfg.UnverifiedTTL), false))
	step(&rep.DeletedPurged, purge(now.Add(-a.cfg.DeletionGrace), true))
	step(&rep.SessionsExpired, func() (int64, error) { return a.q.DeleteExpiredSessions(ctx, now) })
	step(&rep.TokensExpired, func() (int64, error) {
		return a.q.DeleteExpiredEmailTokens(ctx, db.DeleteExpiredEmailTokensParams{Now: now, UsedBefore: now.Add(-24 * time.Hour)})
	})
	step(&rep.FlowsExpired, func() (int64, error) { return a.q.DeleteExpiredFlows(ctx, now) })
	step(&rep.AltchaExpired, func() (int64, error) { return a.q.DeleteExpiredAltcha(ctx, now) })
	return rep, errors.Join(errs...)
}

// purge walks the candidates with a keyset cursor, so users whose purge fails are skipped instead of retried in a
// loop; it returns the purged and failed counts and the failures joined.
func (a *Auth) purge(ctx context.Context, before time.Time, deletion bool) (purged, failed int64, err error) {
	var errs []error
	cur := purgeCursor{}
	for {
		users, err := a.purgeCandidates(ctx, before, deletion, cur)
		if err != nil {
			return purged, failed, errors.Join(append(errs, err)...)
		}
		for _, u := range users {
			cur = cursorOf(u, deletion)
			ok, err := a.purgeUser(ctx, u, before, deletion)
			switch {
			case err != nil:
				failed++
				errs = append(errs, fmt.Errorf("purge user %s: %w", u.ID, err))
				a.log.ErrorContext(ctx, "authkit: purge failed", slog.String("user_id", u.ID.String()), slog.Any("err", err))
			case ok:
				purged++
			}
		}
		if len(users) < purgeBatch || ctx.Err() != nil {
			return purged, failed, errors.Join(append(errs, ctx.Err())...)
		}
	}
}

type purgeCursor struct {
	at time.Time
	id uuid.UUID
}

func cursorOf(u db.AuthkitUser, deletion bool) purgeCursor {
	if deletion && u.DeletionRequestedAt != nil {
		return purgeCursor{at: *u.DeletionRequestedAt, id: u.ID}
	}
	return purgeCursor{at: u.CreatedAt, id: u.ID}
}

func (a *Auth) purgeCandidates(ctx context.Context, before time.Time, deletion bool, cur purgeCursor) ([]db.AuthkitUser, error) {
	if deletion {
		return a.q.ListDeletionDueBefore(ctx, db.ListDeletionDueBeforeParams{Before: before, AfterAt: cur.at, AfterID: cur.id, MaxRows: purgeBatch})
	}
	return a.q.ListUnverifiedBefore(ctx, db.ListUnverifiedBeforeParams{Before: before, AfterAt: cur.at, AfterID: cur.id, MaxRows: purgeBatch})
}

// purgeDue re-checks a locked row against the purge condition.
func purgeDue(u db.AuthkitUser, before time.Time, deletion bool) bool {
	if deletion {
		return u.DeletionRequestedAt != nil && u.DeletionRequestedAt.Before(before)
	}
	return u.EmailVerifiedAt == nil && u.CreatedAt.Before(before)
}

// deleteUser removes a user whose row the caller holds with LockUserForPurge.
func (a *Auth) deleteUser(ctx context.Context, q *db.Queries, tx pgx.Tx, u db.AuthkitUser) error {
	if a.hooks.OnUserDeleted != nil {
		if err := a.hooks.OnUserDeleted(ctx, tx, publicUser(u)); err != nil {
			return err
		}
	}
	_, err := q.DeleteUser(ctx, u.ID)
	return err
}

var errNoLongerDue = errors.New("no longer due")

// purgeUser hard-deletes one user after re-checking it under a row lock; OnUserDeleted runs in the same transaction.
func (a *Auth) purgeUser(ctx context.Context, u db.AuthkitUser, before time.Time, deletion bool) (bool, error) {
	err := a.inTx(ctx, func(q *db.Queries, tx pgx.Tx) error {
		cur, err := q.LockUserForPurge(ctx, u.ID)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNoLongerDue
		}
		if err != nil {
			return err
		}
		if !purgeDue(cur, before, deletion) {
			return errNoLongerDue
		}
		u = cur
		return a.deleteUser(ctx, q, tx, cur)
	})
	if errors.Is(err, errNoLongerDue) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	a.audit(ctx, "user_purged", u.ID, slog.Bool("requested", deletion))
	if deletion {
		a.sendMail(mail.KindDeletionCompleted, u.ID, u.Language, u.Email, mail.Data{})
	}
	return true, nil
}
