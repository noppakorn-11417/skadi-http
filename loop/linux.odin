#+build linux
// package skadi_loop is one kernel or the other behind the same words: io_uring or epoll on Linux, kqueue on macOS. A loop belongs to the
// thread that has started it. Only `ring_bell` is for others.
package skadi_loop

import io "../io"
import ready "../ready"
import ring "../ring"

Loop :: struct { by_ready, dense: bool, e: ready.Engine, r: ring.Ring }

// has_ring says whether io_uring is allowed here, and whether it can fill buffers bit by bit.
has_ring :: proc() -> (is_there, dense: bool) {
	r: ring.Ring
	pool: [8 * 64]u8
	if ring.make_ring(&r, pool[:], 64, 64, true) == nil { ring.destroy_ring(&r); return true, true }
	if ring.make_ring(&r, pool[:], 64, 64, false) == nil { ring.destroy_ring(&r); return true, false }
	return false, false
}

start :: proc(l: ^Loop, by_ready, dense: bool, pool: []u8, size, stride: int) -> bool {
	l.by_ready, l.dense = by_ready, dense
	if by_ready { ready.make_engine(&l.e, pool, size, stride); l.e.dense = dense; return ready.make_bell(&l.e) }
	return ring.make_ring(&l.r, pool, size, stride, dense) == nil && ring.make_bell(&l.r)
}
destroy :: proc(l: ^Loop) { if l.by_ready { ready.destroy_engine(&l.e) } else { ring.destroy_ring(&l.r) } }

ask :: #force_inline proc(l: ^Loop, op: io.Op) { if l.by_ready { ready.ask(&l.e, op) } else { ring.ask(&l.r, op) } }

// take gives what has happened, and waits for something to happen, at most so many microseconds. A bell ends the waiting.
take :: proc(l: ^Loop, out: []io.Completion, at_most: i64) -> []io.Completion {
	done: []io.Completion
	if l.by_ready { done, _ = ready.take(&l.e, out, at_most) } else { done, _ = ring.take(&l.r, out, at_most) }
	return done
}

ring_bell :: proc "contextless" (l: ^Loop) { if l.by_ready { ready.ring_bell(&l.e) } else { ring.ring_bell(&l.r) } }
clock :: ring.clock
