// What an engine promises, and no client of the library can see. The real kernel answers.
package test

import "core:sys/posix"
import "core:testing"
import "../engine"
import "../io"

// Two ask for a piece at the same time, and each for another size.
@(test)
nobody_gets_more_than_he_has_asked_for :: proc(t: ^testing.T) { on_its_own(t, proc(t: ^testing.T) {
	SIZE :: 256
	for by_ready in ([]bool{true, false}) {
		if !by_ready && !engine.best().ring { continue }
		e: engine.Engine
		pool: [4 * SIZE]u8
		if !testing.expect(t, engine.start(&e, by_ready, false, pool[:], SIZE, SIZE), "the engine does not start") { return }
		for i in 0 ..< 4 { engine.ask(&e, {kind = .Give, buffer = u16(i)}) }
		most := [2]int{10, 60}
		pairs: [2][2]posix.FD
		for &p, i in pairs {
			testing.expect(t, posix.socketpair(.UNIX, .STREAM, .IP, &p) == .OK, "there are no sockets")
			posix.fcntl(p[0], .SETFL, transmute(i32)posix.O_Flags{.NONBLOCK})
			text: [100]u8
			testing.expect_value(t, posix.send(p[1], &text[0], len(text), {}), len(text))
			engine.ask(&e, {kind = .Recv, fd = i32(p[0]), user = {kind = .Recv, slot = u32(i)}, most = most[i]})
		}
		got: [2]int
		done: [8]io.Completion
		for left, tries := 2, 0; left > 0 && tries < 10; tries += 1 {
			some, _ := engine.take(&e, done[:], 1_000_000)
			for x in some {
				if x.user.kind != .Recv { continue }
				testing.expectf(t, .More not_in x.flags, "by_ready %v: the receive is still there after its piece", by_ready)
				got[x.user.slot] += int(x.res)
				left -= 1
			}
		}
		testing.expectf(t, got == most, "by_ready %v: they have asked for %v and got %v", by_ready, most, got)
		engine.destroy(&e)
		for p in pairs { for fd in p { posix.close(fd) } }
	}
}) }
