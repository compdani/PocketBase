package migrations_test

import (
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations"
	"ganigeorgiev.com/pocketbase/pocketbase/tests"
)

func TestOAuth2CodesAuthTimeIssuerMigrationDownUp(t *testing.T) {
	app, _ := tests.NewTestApp()
	defer app.Cleanup()
	for _, m := range core.SystemMigrations.Items() {
		if m.File == "1794000006_oauth2_server_codes_auth_time_issuer.go" {
			if err := m.Down(app); err != nil {
				t.Fatal("down:", err)
			}
			col, _ := app.FindCollectionByNameOrId(core.CollectionNameOAuth2Codes)
			if col.Fields.GetByName("authTime") != nil || col.Fields.GetByName("issuer") != nil {
				t.Fatal("fields still there")
			}
			if err := m.Up(app); err != nil {
				t.Fatal("up:", err)
			}
			col, _ = app.FindCollectionByNameOrId(core.CollectionNameOAuth2Codes)
			if f := col.Fields.GetByName("issuer"); f == nil || !f.GetSystem() {
				t.Fatal("issuer not restored as system field")
			}
			return
		}
	}
	t.Fatal("migration not found")
}
