package apis_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tests"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/subscriptions"
)

func BenchmarkRecordsList(b *testing.B) {
	app, err := tests.NewTestApp()
	if err != nil {
		b.Fatal(err)
	}
	defer app.Cleanup()
	app.Settings().Logs.MaxDays = 0

	col, err := app.FindCollectionByNameOrId("demo1")
	if err != nil {
		b.Fatal(err)
	}
	emptyRule := ""
	col.ListRule = &emptyRule
	if err := app.Save(col); err != nil {
		b.Fatal(err)
	}

	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		b.Fatal(err)
	}
	mux, err := pbRouter.BuildMux()
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		req := httptest.NewRequest(http.MethodGet, "/api/collections/demo1/records?page=1&perPage=30", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkRecordsList_Authenticated(b *testing.B) {
	app, err := tests.NewTestApp()
	if err != nil {
		b.Fatal(err)
	}
	defer app.Cleanup()
	app.Settings().Logs.MaxDays = 0

	user, err := app.FindAuthRecordByEmail("users", "test@example.com")
	if err != nil {
		b.Fatal(err)
	}
	token, err := user.NewAuthToken()
	if err != nil {
		b.Fatal(err)
	}

	col, err := app.FindCollectionByNameOrId("demo1")
	if err != nil {
		b.Fatal(err)
	}
	emptyRule := ""
	col.ListRule = &emptyRule
	if err := app.Save(col); err != nil {
		b.Fatal(err)
	}

	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		b.Fatal(err)
	}
	mux, err := pbRouter.BuildMux()
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		req := httptest.NewRequest(http.MethodGet, "/api/collections/demo1/records?page=1&perPage=30", nil)
		req.Header.Set("Authorization", token)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkRecordUpdate_WithIdleRealtimeClients(b *testing.B) {
	app, err := tests.NewTestApp()
	if err != nil {
		b.Fatal(err)
	}
	defer app.Cleanup()
	app.Settings().Logs.MaxDays = 0

	col, err := app.FindCollectionByNameOrId("demo1")
	if err != nil {
		b.Fatal(err)
	}
	emptyRule := ""
	col.ListRule = &emptyRule
	if err := app.Save(col); err != nil {
		b.Fatal(err)
	}

	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		b.Fatal(err)
	}
	mux, err := pbRouter.BuildMux()
	if err != nil {
		b.Fatal(err)
	}

	// Register 500 realtime clients subscribed to an UNRELATED collection
	for i := range 500 {
		c := subscriptions.NewDefaultClient()
		c.Subscribe("demo2/*", fmt.Sprintf("demo3/%d", i))
		app.SubscriptionsBroker().Register(c)
	}

	superuser, err := app.FindAuthRecordByEmail(core.CollectionNameSuperusers, "test@example.com")
	if err != nil {
		b.Fatal(err)
	}
	token, err := superuser.NewAuthToken()
	if err != nil {
		b.Fatal(err)
	}

	body := []byte(`{"text":"updated bench value"}`)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		req := httptest.NewRequest(http.MethodPatch, "/api/collections/demo1/records/84nmscqy84lsi1t", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", token)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkFindCachedCollection(b *testing.B) {
	app, err := tests.NewTestApp()
	if err != nil {
		b.Fatal(err)
	}
	defer app.Cleanup()

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			c, err := app.FindCachedCollectionByNameOrId("demo5")
			if err != nil || c == nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkBatchCreate(b *testing.B) {
	app, err := tests.NewTestApp()
	if err != nil {
		b.Fatal(err)
	}
	defer app.Cleanup()
	app.Settings().Logs.MaxDays = 0
	app.Settings().Batch.Enabled = true
	app.Settings().Batch.MaxRequests = 50

	col, err := app.FindCollectionByNameOrId("demo1")
	if err != nil {
		b.Fatal(err)
	}
	emptyRule := ""
	col.ListRule = &emptyRule
	if err := app.Save(col); err != nil {
		b.Fatal(err)
	}

	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		b.Fatal(err)
	}
	mux, err := pbRouter.BuildMux()
	if err != nil {
		b.Fatal(err)
	}

	superuser, err := app.FindAuthRecordByEmail(core.CollectionNameSuperusers, "test@example.com")
	if err != nil {
		b.Fatal(err)
	}
	token, err := superuser.NewAuthToken()
	if err != nil {
		b.Fatal(err)
	}

	payload := func(n int) []byte {
		return []byte(fmt.Sprintf(`{"requests":[
			{"method":"POST","url":"/api/collections/demo2/records","body":{"title":"b1_%d"}},
			{"method":"POST","url":"/api/collections/demo2/records","body":{"title":"b2_%d"}},
			{"method":"POST","url":"/api/collections/demo2/records","body":{"title":"b3_%d"}},
			{"method":"POST","url":"/api/collections/demo2/records","body":{"title":"b4_%d"}},
			{"method":"POST","url":"/api/collections/demo2/records","body":{"title":"b5_%d"}}
		]}`, n, n, n, n, n))
	}

	b.ReportAllocs()
	b.ResetTimer()
	i := 0
	for b.Loop() {
		i++
		req := httptest.NewRequest(http.MethodPost, "/api/batch", bytes.NewReader(payload(i)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", token)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
	}
}
