package apis_test

import (
	"bufio"
	"bytes"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tests"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/subscriptions"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

func TestRecordsListAcceptsMalformedUnrelatedQueryPairs(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	urls := []string{
		"/api/collections/demo2/records?x=%zz",
		"/api/collections/demo2/records?utm=a;b",
		"/api/collections/demo2/records?filter=title~'a%'",
	}

	for _, u := range urls {
		t.Run(u, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, u, nil)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200 for %s, got %d: %s", u, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestRealtimeStalledSubscribersDoNotBlockWrites(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()

	if _, err := apis.NewRouter(app); err != nil {
		t.Fatal(err)
	}

	// Register two stalled subscribers whose fast-path buffers are already full
	c1 := subscriptions.NewDefaultClient()
	c2 := subscriptions.NewDefaultClient()
	c1.Subscribe("demo2/*")
	c2.Subscribe("demo2/*")
	app.SubscriptionsBroker().Register(c1)
	app.SubscriptionsBroker().Register(c2)
	defer func() {
		app.SubscriptionsBroker().Unregister(c1.Id())
		app.SubscriptionsBroker().Unregister(c2.Id())
	}()

	for i := range subscriptions.DefaultClientChannelBufferSize {
		c1.Send(subscriptions.Message{Name: "fill", Data: []byte(fmt.Sprintf("%d", i))})
		c2.Send(subscriptions.Message{Name: "fill", Data: []byte(fmt.Sprintf("%d", i))})
	}

	col, err := app.FindCollectionByNameOrId("demo2")
	if err != nil {
		t.Fatal(err)
	}

	rec := core.NewRecord(col)
	rec.Set("title", "stalled_sub_write_test")

	start := time.Now()
	if err := app.Save(rec); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)

	if elapsed > 500*time.Millisecond {
		t.Fatalf("expected app.Save() not to block on stalled realtime subscribers, took %v", elapsed)
	}
}

func TestRealtimeActiveReaderBurstDelivery(t *testing.T) {
	app, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Cleanup()
	app.Settings().Logs.MaxDays = 0

	// Create a lightweight public collection for burst testing
	col := core.NewBaseCollection("burst_test")
	col.ListRule = types.Pointer("")
	col.ViewRule = types.Pointer("")
	col.Fields.Add(&core.TextField{Name: "val"})
	if err := app.Save(col); err != nil {
		t.Fatal(err)
	}

	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		t.Fatal(err)
	}
	mux, err := pbRouter.BuildMux()
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(mux)
	defer srv.Close()

	subscribeSSE := func(t *testing.T, topic string) (*http.Response, *bufio.Scanner, string) {
		t.Helper()

		resp, err := http.Get(srv.URL + "/api/realtime")
		if err != nil {
			t.Fatal(err)
		}

		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)

		var clientId string
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "data:") {
				var payload struct {
					ClientId string `json:"clientId"`
				}
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data:")), &payload); err == nil && payload.ClientId != "" {
					clientId = payload.ClientId
					break
				}
			}
		}
		if clientId == "" {
			resp.Body.Close()
			t.Fatal("failed to read PB_CONNECT clientId")
		}

		subBody := fmt.Sprintf(`{"clientId":%q,"subscriptions":[%q]}`, clientId, topic)
		subResp, err := http.Post(srv.URL+"/api/realtime", "application/json", bytes.NewBufferString(subBody))
		if err != nil {
			resp.Body.Close()
			t.Fatal(err)
		}
		subResp.Body.Close()
		if subResp.StatusCode != http.StatusNoContent {
			resp.Body.Close()
			t.Fatalf("expected 204 subscribe, got %d", subResp.StatusCode)
		}

		return resp, scanner, clientId
	}

	t.Run("1000 deletes in one transaction with active SSE reader", func(t *testing.T) {
		const n = 1000
		records := make([]*core.Record, n)
		err := app.RunInTransaction(func(txApp core.App) error {
			for i := range n {
				r := core.NewRecord(col)
				r.Set("val", fmt.Sprintf("del_%d", i))
				if err := txApp.SaveNoValidate(r); err != nil {
					return err
				}
				records[i] = r
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}

		resp, scanner, _ := subscribeSSE(t, "burst_test/*")
		defer resp.Body.Close()

		gotCh := make(chan int, 1)
		go func() {
			count := 0
			for scanner.Scan() {
				line := scanner.Text()
				if strings.HasPrefix(line, "data:") && strings.Contains(line, `"action":"delete"`) {
					count++
					if count == n {
						break
					}
				}
			}
			gotCh <- count
		}()

		err = app.RunInTransaction(func(txApp core.App) error {
			for _, r := range records {
				if err := txApp.Delete(r); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}

		select {
		case count := <-gotCh:
			if count != n {
				t.Fatalf("expected all %d delete events delivered without disconnect, got %d", n, count)
			}
		case <-time.After(15 * time.Second):
			t.Fatal("timed out waiting for 1000 delete SSE events")
		}
	})

	t.Run("200 creates in one transaction with 2ms per-event consumer delay", func(t *testing.T) {
		const n = 200

		resp, scanner, _ := subscribeSSE(t, "burst_test/*")
		defer resp.Body.Close()

		gotCh := make(chan int, 1)
		go func() {
			count := 0
			for scanner.Scan() {
				line := scanner.Text()
				if strings.HasPrefix(line, "data:") && strings.Contains(line, `"action":"create"`) {
					count++
					time.Sleep(2 * time.Millisecond)
					if count == n {
						break
					}
				}
			}
			gotCh <- count
		}()

		err := app.RunInTransaction(func(txApp core.App) error {
			for i := range n {
				r := core.NewRecord(col)
				r.Set("val", fmt.Sprintf("slow_%d", i))
				if err := txApp.SaveNoValidate(r); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}

		select {
		case count := <-gotCh:
			if count != n {
				t.Fatalf("expected all %d create events delivered with 2ms delay, got %d", n, count)
			}
		case <-time.After(15 * time.Second):
			t.Fatal("timed out waiting for 200 create SSE events")
		}
	})
}
