package migrations

import "ganigeorgiev.com/pocketbase/pocketbase/core"

func init() {
	core.SystemMigrations.Register(func(app core.App) error {
		if _, err := app.DB().NewQuery(`
			CREATE UNIQUE INDEX idx_oauth2_root_discovery ON {{_collections}} ((1))
			WHERE json_extract([[options]], '$.oauth2Server.enabled') = 1
				AND json_extract([[options]], '$.oauth2Server.rootDiscovery') = 1
		`).Execute(); err != nil {
			return err
		}
		col := core.NewBaseCollection("_oauth2ServerClients")
		col.System = true
		col.Fields.Add(&core.TextField{Name: "collectionRef", System: true, Required: true})
		col.Fields.Add(&core.TextField{Name: "clientId", System: true, Required: true})
		col.Fields.Add(&core.TextField{Name: "name", System: true, Max: 255})
		col.Fields.Add(&core.JSONField{Name: "redirectURIs", System: true, Required: true, MaxSize: 16384})
		col.Fields.Add(&core.TextField{Name: "tokenAuthMethod", System: true})
		col.Fields.Add(&core.TextField{Name: "secretHash", System: true, Hidden: true})
		col.Fields.Add(&core.BoolField{Name: "revoked", System: true})
		col.Fields.Add(&core.AutodateField{Name: "created", System: true, OnCreate: true})
		col.AddIndex("idx_oauth2ServerClients_clientId", true, "clientId", "")
		return app.Save(col)
	}, func(app core.App) error {
		col, err := app.FindCollectionByNameOrId("_oauth2ServerClients")
		if err != nil {
			return err
		}
		col.System = false
		if err := app.Delete(col); err != nil {
			return err
		}
		_, err = app.DB().NewQuery("DROP INDEX IF EXISTS idx_oauth2_root_discovery").Execute()
		return err
	})
}
