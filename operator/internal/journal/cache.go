package journal

import (
	"crypto/sha256"
	"encoding/binary"
	"maps"
	"slices"
	"sync"
	"time"
)

// The operator chart sets a 256 MiB memory limit. A larger journal
// stays correct, its remaining lines are decoded again.
const maxCachedLineBytes = 32 << 20

// Cache avoids repeating work on journal bytes that were already verified. It is
// never a source of the journal: every read still transfers the whole history
// online, checks each receipt and compares every earlier byte with the verified
// prefix. Replay depends only on the registration and those bytes, so an equal
// prefix has the same result. Any difference discards the entry and replays from
// genesis. The zero value is ready to use and may outlive a Ledger.
type Cache struct {
	mu       sync.Mutex
	prefixes map[string]verifiedPrefix
	lines    map[string][]verifiedLine
	retained map[string]time.Time
}

type verifiedPrefix struct {
	registration Registration
	count        int
	digest       [sha256.Size]byte
	state        CurrentState
}

// verifiedLine is one stream line that passed the strict decoder unchanged.
type verifiedLine struct {
	line [sha256.Size]byte
	hash string
	slot StoredSlot
}

func (c *Cache) prefix(log string) (verifiedPrefix, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.prefixes[log]
	return p, ok
}
func (c *Cache) keep(log string, p verifiedPrefix) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.prefixes == nil {
		c.prefixes = map[string]verifiedPrefix{}
	}
	c.prefixes[log] = p
}
func (c *Cache) forget(log string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.prefixes, log)
	delete(c.lines, log)
}
func (c *Cache) verifiedLines(log string) []verifiedLine {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lines[log]
}
func (c *Cache) keepLines(log string, lines []verifiedLine) {
	total := 0
	for n, line := range lines {
		if total += len(line.slot.Raw); total > maxCachedLineBytes {
			lines = slices.Clone(lines[:n])
			break
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lines == nil {
		c.lines = map[string][]verifiedLine{}
	}
	c.lines[log] = lines
}
func (c *Cache) keepRetention(log string, until time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.retained == nil {
		c.retained = map[string]time.Time{}
	}
	c.retained[log] = until
}

// UseCache shares verified results between short-lived ledgers of one process.
func (l *Ledger) UseCache(cache *Cache) {
	if cache == nil {
		return
	}
	l.cache = cache
	if client, ok := l.Storage.(*APIStorageClient); ok {
		client.cache = cache
	}
}

// RetainedUntil is the earliest retention end seen by the last complete read. The
// journal stops at that moment, because every record must remain protected.
func (c *Cache) RetainedUntil(log string) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.retained[log]
}

// RetentionWarning is how long before that moment the journal starts to warn.
const RetentionWarning = 30 * 24 * time.Hour

func slotsDigest(slots []StoredSlot) [sha256.Size]byte {
	h := sha256.New()
	var size [8]byte
	for _, slot := range slots {
		binary.BigEndian.PutUint64(size[:], uint64(len(slot.Raw)))
		h.Write(size[:])
		h.Write(slot.Raw)
	}
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// replay returns a state shared with the cache. Apply and every exported method
// copy it before a change or a return.
func (l *Ledger) replay(log string, reg Registration, slots []StoredSlot) (CurrentState, error) {
	if l.cache == nil {
		return Replay(reg, slots)
	}
	if p, ok := l.cache.prefix(log); ok && p.registration == reg && p.count > 0 && p.count <= len(slots) && slotsDigest(slots[:p.count]) == p.digest {
		if p.count == len(slots) {
			return p.state, nil
		}
		if state, err := resume(reg, cloneState(p.state), slots, p.count); err == nil {
			l.cache.keep(log, verifiedPrefix{reg, len(slots), slotsDigest(slots), state})
			return state, nil
		}
	}
	state, err := Replay(reg, slots)
	if err != nil {
		l.cache.forget(log)
		if storage, ok := l.Storage.(interface{ Forget(string) }); ok {
			storage.Forget(log)
		}
		return CurrentState{}, err
	}
	l.cache.keep(log, verifiedPrefix{reg, len(slots), slotsDigest(slots), state})
	return state, nil
}

// cloneState copies every map and slice of a state.
func cloneState(s CurrentState) CurrentState {
	s.Authority.PublisherKeys = slices.Clone(s.Authority.PublisherKeys)
	s.Authority.FencerKeys = slices.Clone(s.Authority.FencerKeys)
	s.Enrollments = maps.Clone(s.Enrollments)
	for id, e := range s.Enrollments {
		e.AllowedObjects = slices.Clone(e.AllowedObjects)
		s.Enrollments[id] = e
	}
	s.Grants = maps.Clone(s.Grants)
	for id, g := range s.Grants {
		g.Body.Objects = slices.Clone(g.Body.Objects)
		s.Grants[id] = g
	}
	s.Activations = maps.Clone(s.Activations)
	for id, a := range s.Activations {
		a.Body.Objects = slices.Clone(a.Body.Objects)
		s.Activations[id] = a
	}
	s.History = maps.Clone(s.History)
	s.KeyRoles = maps.Clone(s.KeyRoles)
	return s
}
