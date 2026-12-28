package core

import (
	"strings"
	"sync"
	"sync/atomic"
)

// appCaches holds shared lock-free in-memory caches attached by pointer
// to BaseApp so shallow clones (WithContext, RunInTransaction, UnsafeWithoutHooks)
// transparently share the same cache state.
type appCaches struct {
	collectionsMu sync.Mutex
	collections   atomic.Pointer[collectionCacheSnapshot]
}

func newAppCaches() *appCaches {
	return &appCaches{}
}

func (c *appCaches) clear() {
	c.collectionsMu.Lock()
	c.collections.Store(nil)
	c.collectionsMu.Unlock()
}

// -------------------------------------------------------------------
// Collection & Field Cache Snapshot
// -------------------------------------------------------------------

type collectionFieldIndex struct {
	fieldsLen          int
	byName             map[string]Field
	byId               map[string]Field
	fieldNames         []string
	getterFields       []GetterFinder
	customSetterFields []SetterFinder
	interceptors       []RecordInterceptor
	fileFields         []*FileField
}

func buildCollectionFieldIndex(fields FieldsList) *collectionFieldIndex {
	idx := &collectionFieldIndex{
		fieldsLen:  len(fields),
		byName:     make(map[string]Field, len(fields)),
		byId:       make(map[string]Field, len(fields)),
		fieldNames: make([]string, len(fields)),
	}

	for i, f := range fields {
		name := f.GetName()
		idx.byName[name] = f
		idx.byId[f.GetId()] = f
		idx.fieldNames[i] = name

		if gf, ok := f.(GetterFinder); ok {
			idx.getterFields = append(idx.getterFields, gf)
		}

		if sf, ok := f.(SetterFinder); ok && !isBuiltinSetterField(f) {
			idx.customSetterFields = append(idx.customSetterFields, sf)
		}

		if ri, ok := f.(RecordInterceptor); ok {
			idx.interceptors = append(idx.interceptors, ri)
		}

		if ff, ok := f.(*FileField); ok {
			idx.fileFields = append(idx.fileFields, ff)
		}
	}

	return idx
}

func isBuiltinSetterField(f Field) bool {
	switch f.(type) {
	case *AutodateField, *FileField, *NumberField, *PasswordField, *RelationField, *SelectField, *TextField:
		return true
	default:
		return false
	}
}

func (m *Collection) getFieldIndex() *collectionFieldIndex {
	if m == nil {
		return nil
	}
	idx := m.fieldIndex
	if idx != nil && idx.fieldsLen == len(m.Fields) {
		return idx
	}
	return nil
}

type collectionCacheSnapshot struct {
	storeResetSeq   uint64
	all             []*Collection
	byId            map[string]*Collection
	byLowerName     map[string]*Collection
	authCollections []*Collection
	referencesById  map[string]map[*Collection][]Field
}

// buildCollectionCacheSnapshot constructs an immutable lookup snapshot from collections.
// Note: it never mutates Collection instances (fieldIndex must be populated before publishing).
func buildCollectionCacheSnapshot(collections []*Collection, storeResetSeq uint64) *collectionCacheSnapshot {
	snap := &collectionCacheSnapshot{
		storeResetSeq:  storeResetSeq,
		all:            collections,
		byId:           make(map[string]*Collection, len(collections)),
		byLowerName:    make(map[string]*Collection, len(collections)),
		referencesById: make(map[string]map[*Collection][]Field, len(collections)),
	}

	for _, c := range collections {
		snap.byId[c.Id] = c
		snap.byLowerName[strings.ToLower(c.Name)] = c
		if c.IsAuth() {
			snap.authCollections = append(snap.authCollections, c)
		}
	}

	for _, c := range collections {
		for _, rawField := range c.Fields {
			rf, ok := rawField.(*RelationField)
			if !ok {
				continue
			}
			refs := snap.referencesById[rf.CollectionId]
			if refs == nil {
				refs = make(map[*Collection][]Field)
				snap.referencesById[rf.CollectionId] = refs
			}
			refs[c] = append(refs[c], rf)
		}
	}

	return snap
}

func sameCollectionSlice(a, b []*Collection) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 {
		return true
	}
	return &a[0] == &b[0]
}

// asciiToLower returns s lowercased without allocation if s is already lowercase ASCII.
func asciiToLower(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 0x80 {
			return strings.ToLower(s)
		}
	}
	return s
}
