package core

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
)

// default retries intervals (in ms)
var defaultRetryIntervals = []int{50, 100, 150, 200, 300, 400, 500, 700, 1000}

// default max retry attempts
const defaultMaxLockRetries = 12

func execLockRetry(app *BaseApp, maxRetries int) dbx.ExecHookFunc {
	return func(q *dbx.Query, op func() error) error {
		// wrap with the default timeout context if no custom context is set
		qCtx := q.Context()
		activeCtx := qCtx
		if qCtx == nil || qCtx == baseAppCtx {
			cancelCtx, cancel := context.WithTimeout(app.Context(), app.config.QueryTimeout)
			defer func() {
				cancel()
				q.WithContext(qCtx) // restore
			}()
			q.WithContext(cancelCtx)
			activeCtx = cancelCtx
		}

		execErr := baseLockRetryWithContext(activeCtx, func(attempt int) error {
			return op()
		}, maxRetries)
		if execErr != nil && !errors.Is(execErr, sql.ErrNoRows) {
			execErr = fmt.Errorf("%w; failed query: %s", execErr, q.SQL())
		}

		return execErr
	}
}

func baseLockRetry(op func(attempt int) error, maxRetries int) error {
	return baseLockRetryWithContext(context.Background(), op, maxRetries)
}

func baseLockRetryWithContext(ctx context.Context, op func(attempt int) error, maxRetries int) error {
	attempt := 1

Retry:
	err := op(attempt)

	if err != nil && attempt <= maxRetries {
		// Never retry once a context deadline or cancellation has already occurred
		// (prevents nested retry loops from multiplying QueryTimeout).
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}

		errStr := err.Error()
		// we are checking the error against the plain error texts since the codes could vary between drivers
		if strings.Contains(errStr, "database is locked") ||
			strings.Contains(errStr, "table is locked") {
			// wait with randomized jitter and respect context cancellation
			base := getDefaultRetryInterval(attempt)
			jittered := base/2 + time.Duration(rand.Int64N(int64(base/2)+1))

			if ctx != nil && ctx.Done() != nil {
				timer := time.NewTimer(jittered)
				select {
				case <-ctx.Done():
					timer.Stop()
					return errors.Join(err, ctx.Err())
				case <-timer.C:
				}
			} else {
				time.Sleep(jittered)
			}

			attempt++
			goto Retry
		}
	}

	return err
}

func getDefaultRetryInterval(attempt int) time.Duration {
	if attempt < 0 || attempt > len(defaultRetryIntervals)-1 {
		return time.Duration(defaultRetryIntervals[len(defaultRetryIntervals)-1]) * time.Millisecond
	}

	return time.Duration(defaultRetryIntervals[attempt]) * time.Millisecond
}
