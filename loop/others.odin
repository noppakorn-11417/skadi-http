#+build !linux
// package skadi_loop is one kernel or the other behind the same words: io_uring or epoll on Linux, kqueue on macOS. A loop belongs to the
// thread that has started it. Only `ring_bell` is for others.
package skadi_loop

import io "../io"
import ready "../ready"

Loop :: struct { e: ready.Engine }

has_ring :: proc() -> (is_there, dense: bool) { return false, false }

start :: proc(l: ^Loop, _, dense: bool, pool: []u8, size, stride: int) -> bool { ready.make_engine(&l.e, pool, size, stride); l.e.dense = dense; return ready.make_bell(&l.e) }
destroy :: proc(l: ^Loop) { ready.destroy_engine(&l.e) }

ask :: #force_inline proc(l: ^Loop, op: io.Op) { ready.ask(&l.e, op) }

// take gives what has happened, and waits for something to happen, at most so many microseconds. A bell ends the waiting.
take :: proc(l: ^Loop, out: []io.Completion, at_most: i64) -> []io.Completion { done, _ := ready.take(&l.e, out, at_most); return done }

ring_bell :: proc "contextless" (l: ^Loop) { ready.ring_bell(&l.e) }
clock :: ready.clock
