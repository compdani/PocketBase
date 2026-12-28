package search_test

import (
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/search"
)

func TestFilterDataParameterizedEdgeCases(t *testing.T) {
	resolver := search.NewSimpleFieldResolver("a", "created", "field1", "lon", "lat")
	dummyDB := &dbx.DB{}

	t.Run("strftime with parameterized format", func(t *testing.T) {
		f := search.FilterData(`strftime({:fmt}, created) = '2024'`)
		expr, err := f.BuildExpr(resolver, dbx.Params{"fmt": "%Y"})
		if err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		params := dbx.Params{}
		sqlStr := expr.Build(dummyDB, params)
		if !strings.Contains(sqlStr, "strftime(") {
			t.Fatalf("expected strftime SQL, got %q", sqlStr)
		}
		foundFmt := false
		for _, v := range params {
			if v == "%Y" {
				foundFmt = true
				break
			}
		}
		if !foundFmt {
			t.Fatalf("expected bound param '%%Y' in %#v", params)
		}
	})

	t.Run("strftime with parameterized modifier", func(t *testing.T) {
		f := search.FilterData(`strftime('%Y', created, {:m}) = '2024'`)
		expr, err := f.BuildExpr(resolver, dbx.Params{"m": "+1 day"})
		if err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		params := dbx.Params{}
		sqlStr := expr.Build(dummyDB, params)
		if !strings.Contains(sqlStr, "strftime(") {
			t.Fatalf("expected strftime SQL, got %q", sqlStr)
		}
		foundMod := false
		for _, v := range params {
			if v == "+1 day" {
				foundMod = true
				break
			}
		}
		if !foundMod {
			t.Fatalf("expected bound param '+1 day' in %#v", params)
		}
	})

	t.Run("placeholder adjacent to identifier characters", func(t *testing.T) {
		f := search.FilterData(`field{:n} = 1`)
		expr, err := f.BuildExpr(resolver, dbx.Params{"n": 1})
		if err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		params := dbx.Params{}
		sqlStr := expr.Build(dummyDB, params)
		if !strings.Contains(sqlStr, "[[field1]]") {
			t.Fatalf("expected field1 identifier, got %q", sqlStr)
		}
	})

	t.Run("adjacent placeholders concatenate identically to legacy replacement", func(t *testing.T) {
		f := search.FilterData(`a = {:x}{:y}`)
		expr, err := f.BuildExpr(resolver, dbx.Params{"x": 1, "y": 2})
		if err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		params := dbx.Params{}
		_ = expr.Build(dummyDB, params)
		foundTwelve := false
		for _, v := range params {
			if v == float64(12) {
				foundTwelve = true
				break
			}
		}
		if !foundTwelve {
			t.Fatalf("expected bound numeric value 12 in %#v", params)
		}
	})

	t.Run("geoDistance rejects string parameter", func(t *testing.T) {
		f := search.FilterData(`geoDistance(lon, lat, {:x}, 1) < 10`)
		if _, err := f.BuildExpr(resolver, dbx.Params{"x": "not-a-number"}); err == nil {
			t.Fatal("expected error when passing text param to geoDistance, got nil")
		}
	})

	t.Run("comment with apostrophe before quoted placeholder", func(t *testing.T) {
		f := search.FilterData("a = 1 // it's\n && a = 'v {:x}'")
		expr, err := f.BuildExpr(resolver, dbx.Params{"x": "hello"})
		if err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		params := dbx.Params{}
		_ = expr.Build(dummyDB, params)

		found := false
		for _, v := range params {
			if s, ok := v.(string); ok && strings.Contains(s, "hello") && !strings.Contains(s, "__pb_fp_") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected substituted param value containing 'hello', got params %#v", params)
		}
	})
}
