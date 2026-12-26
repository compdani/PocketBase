package migrations

import (
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// adds indexed challengeHash and cleanup indexes to _passkeySessions so
// passkey login replay checks don't full-scan JSON payloads inside write transactions
func init() {
	core.SystemMigrations.Register(func(txApp core.App) error {
		col, err := txApp.FindCollectionByNameOrId(core.CollectionNamePasskeySessions)
		if err != nil {
			return err
		}

		if col.Fields.GetByName("challengeHash") == nil {
			col.Fields.Add(&core.TextField{
				Name:   "challengeHash",
				System: true,
				Hidden: true,
			})
		}

		col.AddIndex("idx_passkeySessions_challengeHash", true, "collectionRef,challengeHash", "challengeHash != ''")
		col.AddIndex("idx_passkeySessions_kind_created", false, "kind,created", "")

		return txApp.Save(col)
	}, func(txApp core.App) error {
		col, err := txApp.FindCollectionByNameOrId(core.CollectionNamePasskeySessions)
		if err != nil {
			return nil
		}

		col.RemoveIndex("idx_passkeySessions_challengeHash")
		col.RemoveIndex("idx_passkeySessions_kind_created")
		col.Fields.RemoveByName("challengeHash")

		return txApp.SaveNoValidate(col)
	})
}
