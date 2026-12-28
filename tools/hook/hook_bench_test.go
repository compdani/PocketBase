package hook_test

import (
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/tools/hook"
)

func BenchmarkHookTrigger_ZeroHandlers(b *testing.B) {
	h := hook.Hook[*hook.Event]{}
	e := &hook.Event{}
	oneOff := func(e *hook.Event) error { return nil }

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = h.Trigger(e, oneOff)
	}
}

func BenchmarkHookTrigger_FiveHandlers(b *testing.B) {
	h := hook.Hook[*hook.Event]{}
	for range 5 {
		h.BindFunc(func(e *hook.Event) error { return e.Next() })
	}
	e := &hook.Event{}
	oneOff := func(e *hook.Event) error { return nil }

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = h.Trigger(e, oneOff)
	}
}

func BenchmarkHookTrigger_Parallel(b *testing.B) {
	h := hook.Hook[*hook.Event]{}
	for range 5 {
		h.BindFunc(func(e *hook.Event) error { return e.Next() })
	}
	oneOff := func(e *hook.Event) error { return nil }

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		e := &hook.Event{}
		for pb.Next() {
			_ = h.Trigger(e, oneOff)
		}
	})
}
