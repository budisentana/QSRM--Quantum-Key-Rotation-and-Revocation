package epoch

import "slices"

// Set is a revocation set: one hash map per entry type, id -> not_after.
// It is not safe for concurrent use.
type Set struct {
	m [4]map[string]uint64
}

func NewSet() *Set {
	s := &Set{}
	for i := range s.m {
		s.m[i] = map[string]uint64{}
	}
	return s
}

// Valid reports whether t is a known entry type.
func (t Type) Valid() bool { return t >= TypeToken && t <= TypeKey }

// Add inserts e and reports whether it changed the set. A repeated id keeps
// the later not_after. Entries of unknown type are ignored.
func (s *Set) Add(e Entry) bool {
	if !e.Type.Valid() {
		return false
	}
	old, ok := s.m[e.Type][string(e.ID)]
	if ok && old >= e.NotAfter {
		return false
	}
	s.m[e.Type][string(e.ID)] = e.NotAfter
	return true
}

func (s *Set) Has(t Type, id string) bool {
	_, ok := s.m[t][id]
	return ok
}

func (s *Set) Len() int {
	n := 0
	for _, m := range s.m {
		n += len(m)
	}
	return n
}

// Prune drops expired entries and returns how many.
func (s *Set) Prune(now, skew uint64) int {
	n := 0
	for t, m := range s.m {
		for id, na := range m {
			if Expired(Entry{Type: Type(t), NotAfter: na}, now, skew) {
				delete(m, id)
				n++
			}
		}
	}
	return n
}

// Entries returns the set sorted by (type, id).
func (s *Set) Entries() []Entry {
	out := make([]Entry, 0, s.Len())
	for t, m := range s.m {
		for id, na := range m {
			out = append(out, Entry{Type(t), []byte(id), na})
		}
	}
	slices.SortFunc(out, compare)
	return out
}
