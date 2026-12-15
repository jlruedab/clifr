package recorder

import (
	"sync/atomic"

	"clifr/internal/store"
)

// rewriteMark: what the recorder writes only when it changed (process and
// socket samples, snapshots, mounts, cgroups, interfaces, addresses...) is
// written whole again in every UTC hour, or every NetCountersFullMS, so a
// reader finds a base. When the store dropped rows it could not write
// (pqstore.Options.Dropped: a write failure that lasted), those bases may be
// gone, and the next read writes all of it whole at once: every decision
// asks the mark whether its last full write came before the drop. Nil-safe:
// a sampler made without a recorder ignores it.
type rewriteMark struct{ ms atomic.Int64 }

// set marks everything written up to ms (Unix ms) as gone.
func (m *rewriteMark) set(ms int64) { m.ms.Store(ms) }

// before reports whether a full write at last (Unix ms) came before the
// last drop.
func (m *rewriteMark) before(last int64) bool {
	if m == nil {
		return false
	}
	d := m.ms.Load()
	return d > 0 && last <= d
}

// hourly reports whether a value last written whole at last is written
// whole again at now: another UTC hour, or a drop since.
func (m *rewriteMark) hourly(last, now int64) bool {
	return store.OtherHour(last, now) || m.before(last)
}

// fiveMin is hourly for what is written whole every NetCountersFullMS.
func (m *rewriteMark) fiveMin(last, now int64) bool {
	return now-last >= store.NetCountersFullMS || m.before(last)
}
