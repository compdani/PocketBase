package migrations_test

import (
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"ganigeorgiev.com/pocketbase/pocketbase/tests"
)

func TestPasskeySessionsIndexesMigrationDownUp(t *testing.T) {
	app, _ := tests.NewTestApp()
	defer app.Cleanup()

	for _, m := range core.SystemMigrations.Items() {
		if m.File == "1794000007_passkey_sessions_indexes.go" {
			if err := m.Down(app); err != nil {
				t.Fatal("down:", err)
			}
			col, _ := app.FindCollectionByNameOrId(core.CollectionNamePasskeySessions)
			if col.Fields.GetByName("challengeHash") != nil {
				t.Fatal("challengeHash field still present after down")
			}
			if col.GetIndex("idx_passkeySessions_challengeHash") != "" || col.GetIndex("idx_passkeySessions_kind_created") != "" {
				t.Fatal("indexes still present after down")
			}

			if err := m.Up(app); err != nil {
				t.Fatal("up:", err)
			}
			col, _ = app.FindCollectionByNameOrId(core.CollectionNamePasskeySessions)
			if f := col.Fields.GetByName("challengeHash"); f == nil || !f.GetSystem() {
				t.Fatal("challengeHash not restored as system field")
			}
			if col.GetIndex("idx_passkeySessions_challengeHash") == "" || col.GetIndex("idx_passkeySessions_kind_created") == "" {
				t.Fatal("indexes not restored after up")
			}
			return
		}
	}
	t.Fatal("migration not found")
}
