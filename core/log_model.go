package core

import (
	"encoding/json/v2"
	"fmt"
	"log"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/logger"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

// knownSystemLogBypassHookIds lists built-in hook IDs on OnModel* hooks
// that are known to ignore _logs models.
var knownSystemLogBypassHookIds = map[string]struct{}{
	systemHookIdRecord:               {},
	systemHookIdCollection:           {},
	systemHookIdNotifyWatcher:        {},
	systemHookIdSettings:             {},
	"__pbRealtimeModelAfterCreate__": {},
}

func canBulkInsertLogs(app *BaseApp) bool {
	return app.hooks.onModelValidate.HasOnlyIds(knownSystemLogBypassHookIds) &&
		app.hooks.onModelCreate.HasOnlyIds(knownSystemLogBypassHookIds) &&
		app.hooks.onModelCreateExecute.HasOnlyIds(knownSystemLogBypassHookIds) &&
		app.hooks.onModelAfterCreateSuccess.HasOnlyIds(knownSystemLogBypassHookIds) &&
		app.hooks.onModelAfterCreateError.HasOnlyIds(knownSystemLogBypassHookIds)
}

func bulkInsertLogs(txApp App, logs []*logger.Log) error {
	const chunkSize = 100

	model := &Log{}
	db := txApp.AuxNonconcurrentDB()

	for start := 0; start < len(logs); start += chunkSize {
		end := min(start+chunkSize, len(logs))
		chunk := logs[start:end]

		var b strings.Builder
		b.Grow(64 + len(chunk)*40)
		b.WriteString("INSERT INTO {{_logs}} ([[id]], [[level]], [[message]], [[data]], [[created]]) VALUES ")

		params := make(dbx.Params, len(chunk)*5)
		exportedRows := make([]map[string]any, 0, len(chunk))

		for i, l := range chunk {
			model.MarkAsNew()
			model.Id = GenerateDefaultRandomId()
			model.Level = int(l.Level)
			model.Message = l.Message
			model.Data = l.Data
			model.Created, _ = types.ParseDateTime(l.Time)

			exported, err := model.DBExport(txApp)
			if err != nil {
				log.Println("Failed to export log", model, err)
				continue
			}

			if len(exportedRows) > 0 {
				b.WriteByte(',')
			}
			exportedRows = append(exportedRows, exported)

			idKey := fmt.Sprintf("i%d", i)
			lvlKey := fmt.Sprintf("l%d", i)
			msgKey := fmt.Sprintf("m%d", i)
			dataKey := fmt.Sprintf("d%d", i)
			createdKey := fmt.Sprintf("c%d", i)

			b.WriteString("({:")
			b.WriteString(idKey)
			b.WriteString("},{:")
			b.WriteString(lvlKey)
			b.WriteString("},{:")
			b.WriteString(msgKey)
			b.WriteString("},{:")
			b.WriteString(dataKey)
			b.WriteString("},{:")
			b.WriteString(createdKey)
			b.WriteString("})")

			params[idKey] = exported["id"]
			params[lvlKey] = exported["level"]
			params[msgKey] = exported["message"]
			params[dataKey] = exported["data"]
			params[createdKey] = exported["created"]
		}

		if len(exportedRows) == 0 {
			continue
		}

		if _, err := db.NewQuery(b.String()).Bind(params).Execute(); err != nil {
			// Fall back to row-by-row inserts so a single failing row never drops the rest of the chunk.
			for _, row := range exportedRows {
				if _, rowErr := db.Insert(LogsTableName, row).Execute(); rowErr != nil {
					log.Println("Failed to write log", row["id"], rowErr)
				}
			}
		}
	}

	return nil
}

var (
	_ Model      = (*Log)(nil)
	_ DBExporter = (*Log)(nil)
)

const LogsTableName = "_logs"

const (
	defaultMaxLogDataSize    = 16 << 10 // ~16kb
	defaultMaxLogMessageSize = 8000
)

type Log struct {
	BaseModel

	Created types.DateTime     `db:"created" json:"created"`
	Data    types.JSONMap[any] `db:"data" json:"data"`
	Message string             `db:"message" json:"message"`
	Level   int                `db:"level" json:"level"`
}

func (l *Log) TableName() string {
	return LogsTableName
}

// DBExport prepares and exports the current log model for db persistence.
//
// It also truncates the log's message and data to ensure that it is
// under app.Settings().Logs.MaxDataSize.
func (l *Log) DBExport(app App) (map[string]any, error) {
	result := map[string]any{
		"id":      l.Id,
		"created": l.Created,
		"level":   l.Level,
	}

	// truncate the raw message bytes
	// (this is expected to be very rare so it is ok even if multi-byte chars)
	if int64(len(l.Message)) > defaultMaxLogMessageSize {
		result["message"] = l.Message[:defaultMaxLogMessageSize]
	} else {
		result["message"] = l.Message
	}

	// @todo once added in the standard library consider replacing with
	// WithByteLimit and WithDepthLimit as suggested in https://github.com/golang/go/issues/56733
	if len(l.Data) == 0 {
		result["data"] = l.Data
	} else {
		maxDataSize := app.Settings().Logs.MaxDataSize
		if maxDataSize == 0 {
			maxDataSize = defaultMaxLogDataSize
		}

		rawData, err := l.Data.MarshalJSON()
		if err != nil {
			return nil, err
		}

		if int64(len(rawData)) > maxDataSize {
			truncatedData := types.JSONMap[any]{}

			// ignore syntax errors in case of truncated incomplete json
			//
			// jsonv2 stream decodes and all "valid" attrs read up to the
			// invalid part will be populated in truncatedData
			_ = json.Unmarshal(rawData[:maxDataSize], &truncatedData)

			truncatedData["__pb_truncated__"] = true

			rawData, err = truncatedData.MarshalJSON()
			if err != nil {
				return nil, err
			}
		}

		result["data"] = types.JSONRaw(rawData)
	}

	return result, nil
}
