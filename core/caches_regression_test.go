package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/filesystem"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/logger"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

func TestCollectionSnapshotConcurrentRemoveAndReload(t *testing.T) {
	dir := t.TempDir()
	app := NewBaseApp(BaseAppConfig{DataDir: dir})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	defer app.ClearBootstrap()

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Readers hammering FindCachedCollectionByNameOrId and Record.Get
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					col, err := app.FindCachedCollectionByNameOrId(CollectionNameSuperusers)
					if err != nil {
						t.Errorf("unexpected error: %v", err)
						return
					}
					rec := NewRecord(col)
					_ = rec.Get("email")
					_ = rec.SetIfFieldExists("email", "a@example.com")
				}
			}
		}()
	}

	// Writers removing unrelated store keys and reloading collections concurrently
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 100 {
			app.Store().Set("ephemeral_key", 1)
			app.Store().Remove("ephemeral_key")
		}
	}()
	go func() {
		defer wg.Done()
		for range 30 {
			if err := app.ReloadCachedCollections(); err != nil {
				t.Errorf("ReloadCachedCollections failed: %v", err)
				return
			}
		}
	}()

	time.Sleep(150 * time.Millisecond)
	close(stop)
	wg.Wait()
}

func TestAuthTokenRevocationImmediate(t *testing.T) {
	dir := t.TempDir()
	app := NewBaseApp(BaseAppConfig{DataDir: dir})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	defer app.ClearBootstrap()

	suCol, err := app.FindCollectionByNameOrId(CollectionNameSuperusers)
	if err != nil {
		t.Fatal(err)
	}

	su := NewRecord(suCol)
	su.SetEmail("revoke@example.com")
	su.SetPassword("1234567890")
	if err := app.Save(su); err != nil {
		t.Fatal(err)
	}

	token, err := su.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	// Valid initially
	if _, err := app.FindAuthRecordByToken(token, TokenTypeAuth); err != nil {
		t.Fatalf("expected valid token, got %v", err)
	}

	// Revoke via raw SQL (bypassing hooks)
	_, err = app.NonconcurrentDB().Update(CollectionNameSuperusers, dbx.Params{
		"tokenKey": "revoked_token_key_value_1234567890",
	}, dbx.HashExp{"id": su.Id}).Execute()
	if err != nil {
		t.Fatal(err)
	}

	if _, err := app.FindAuthRecordByToken(token, TokenTypeAuth); err == nil {
		t.Fatal("expected revoked token to be rejected immediately after raw SQL update")
	}

	// Issue new token, then revoke via UnsafeWithoutHooks().SaveNoValidate()
	su, err = app.FindRecordById(suCol, su.Id)
	if err != nil {
		t.Fatal(err)
	}
	token2, err := su.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.FindAuthRecordByToken(token2, TokenTypeAuth); err != nil {
		t.Fatalf("expected token2 valid, got %v", err)
	}

	su.RefreshTokenKey()
	if err := app.UnsafeWithoutHooks().SaveNoValidate(su); err != nil {
		t.Fatal(err)
	}
	if _, err := app.FindAuthRecordByToken(token2, TokenTypeAuth); err == nil {
		t.Fatal("expected revoked token to be rejected immediately after UnsafeWithoutHooks save")
	}
}

func TestBulkInsertLogsAndRowFallback(t *testing.T) {
	dir := t.TempDir()
	app := NewBaseApp(BaseAppConfig{DataDir: dir})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	defer app.ClearBootstrap()

	// 1. Direct bulk insert of 150 rows including placeholder-like text
	batch := make([]*logger.Log, 150)
	now := time.Now()
	for i := range batch {
		batch[i] = &logger.Log{
			Time:    now,
			Level:   slog.LevelInfo,
			Message: "msg with {:placeholder} text",
			Data:    types.JSONMap[any]{"idx": i},
		}
	}

	err := app.AuxRunInTransaction(func(txApp App) error {
		return bulkInsertLogs(txApp, batch)
	})
	if err != nil {
		t.Fatal(err)
	}

	count, err := app.CountLogs()
	if err != nil {
		t.Fatal(err)
	}
	if count != 150 {
		t.Fatalf("expected 150 bulk-inserted logs, got %d", count)
	}

	// 2. Verify row-by-row fallback when one row in a chunk fails (trigger constraint error)
	_, err = app.AuxNonconcurrentDB().NewQuery(`
		CREATE TRIGGER reject_bad_log BEFORE INSERT ON _logs
		WHEN NEW.message = 'BAD_LOG_ROW'
		BEGIN
			SELECT RAISE(ABORT, 'bad log row');
		END;
	`).Execute()
	if err != nil {
		t.Fatal(err)
	}

	mixed := []*logger.Log{
		{Time: now, Level: slog.LevelInfo, Message: "good_1"},
		{Time: now, Level: slog.LevelInfo, Message: "BAD_LOG_ROW"},
		{Time: now, Level: slog.LevelInfo, Message: "good_2"},
	}

	err = app.AuxRunInTransaction(func(txApp App) error {
		return bulkInsertLogs(txApp, mixed)
	})
	if err != nil {
		t.Fatal(err)
	}

	countAfter, err := app.CountLogs()
	if err != nil {
		t.Fatal(err)
	}
	if countAfter != 152 {
		t.Fatalf("expected 152 logs after chunk fallback (2 good rows preserved, 1 bad rejected), got %d", countAfter)
	}
}

func TestLockRetryDoesNotRetryContextDeadlineOrCancel(t *testing.T) {
	for _, ctxErr := range []error{context.DeadlineExceeded, context.Canceled} {
		attempts := 0
		joined := errors.Join(errors.New("database is locked"), ctxErr)

		err := baseLockRetryWithContext(context.Background(), func(attempt int) error {
			attempts = attempt
			return joined
		}, 10)

		if attempts != 1 {
			t.Fatalf("expected 1 attempt for %v, got %d", ctxErr, attempts)
		}
		if !errors.Is(err, ctxErr) {
			t.Fatalf("expected error to wrap %v, got %v", ctxErr, err)
		}
	}
}

func TestExpandBackRelationBatchedRespects1000Cap(t *testing.T) {
	dir := t.TempDir()
	app := NewBaseApp(BaseAppConfig{DataDir: dir})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	defer app.ClearBootstrap()

	parentCol := NewBaseCollection("parents")
	parentCol.Fields.Add(&TextField{Name: "name"})
	if err := app.Save(parentCol); err != nil {
		t.Fatal(err)
	}

	childCol := NewBaseCollection("children")
	childCol.Fields.Add(&RelationField{
		Name:         "parent",
		CollectionId: parentCol.Id,
		MaxSelect:    1,
	})
	if err := app.Save(childCol); err != nil {
		t.Fatal(err)
	}

	p1 := NewRecord(parentCol)
	p1.Set("name", "p1")
	p2 := NewRecord(parentCol)
	p2.Set("name", "p2")
	if err := app.Save(p1); err != nil {
		t.Fatal(err)
	}
	if err := app.Save(p2); err != nil {
		t.Fatal(err)
	}

	// Insert 1005 children for p1 and 3 children for p2 via fast SQL inside a transaction
	err := app.RunInTransaction(func(txApp App) error {
		for i := range 1005 {
			_, err := txApp.NonconcurrentDB().Insert("children", dbx.Params{
				"id":     fmt.Sprintf("c1_%012d", i),
				"parent": p1.Id,
			}).Execute()
			if err != nil {
				return err
			}
		}
		for i := range 3 {
			_, err := txApp.NonconcurrentDB().Insert("children", dbx.Params{
				"id":     fmt.Sprintf("c2_%012d", i),
				"parent": p2.Id,
			}).Execute()
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	failed := app.ExpandRecords([]*Record{p1, p2}, []string{"children_via_parent"}, nil)
	if len(failed) != 0 {
		t.Fatalf("unexpected expand failures: %v", failed)
	}

	if got := len(p1.ExpandedAll("children_via_parent")); got != 1000 {
		t.Fatalf("expected p1 back-relation expand capped at 1000, got %d", got)
	}
	if got := len(p2.ExpandedAll("children_via_parent")); got != 3 {
		t.Fatalf("expected p2 back-relation expand to have 3 items, got %d", got)
	}
}

func TestFileFieldConcurrentUploadCanceledContextFails(t *testing.T) {
	dir := t.TempDir()
	app := NewBaseApp(BaseAppConfig{DataDir: dir})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	defer app.ClearBootstrap()

	col := NewBaseCollection("docs")
	col.Fields.Add(&FileField{Name: "files", MaxSelect: 5})
	if err := app.Save(col); err != nil {
		t.Fatal(err)
	}

	f1, err := filesystem.NewFileFromBytes([]byte("hello 1"), "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	f2, err := filesystem.NewFileFromBytes([]byte("hello 2"), "b.txt")
	if err != nil {
		t.Fatal(err)
	}

	rec := NewRecord(col)
	rec.Set("files", []*filesystem.File{f1, f2})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := app.WithContext(ctx).Save(rec); err == nil {
		t.Fatal("expected Save with pre-canceled context and multiple files to fail, got nil")
	}
}
