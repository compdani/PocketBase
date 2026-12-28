package search_test

import (
	"fmt"
	"testing"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/search"
)

func BenchmarkFilterBuildExpr_ParameterizedUniqueValues(b *testing.B) {
	resolver := search.NewSimpleFieldResolver("id", "status", "author", "created")
	filter := search.FilterData("author = {:author} && status = {:status}")

	b.ReportAllocs()
	b.ResetTimer()
	i := 0
	for b.Loop() {
		i++
		_, err := filter.BuildExpr(resolver, dbx.Params{
			"author": fmt.Sprintf("user_%010d", i),
			"status": "published",
		})
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFilterBuildExpr_RepeatedRule(b *testing.B) {
	resolver := search.NewSimpleFieldResolver("id", "status", "author", "created")
	filter := search.FilterData("(status = 'public' || author = 'abc123456789012') && id != ''")

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_, err := filter.BuildExpr(resolver)
		if err != nil {
			b.Fatal(err)
		}
	}
}
