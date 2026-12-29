// What the loop of a thread promises, tried on the kernel of this machine
package test

import "base:runtime"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:strings"
import "core:sync"
import "core:sys/posix"
import "core:testing"
import "core:thread"
import "core:time"
import skadi "../"

// Notes is what those who are called write down.
Notes :: struct { l: ^skadi.Loop, said: [dynamic]string, watch, wait: skadi.Ref, pair: [2]posix.FD, from: [4]int, wrong: int }

@(private = "file")
two_ends :: proc(t: ^testing.T) -> (pair: [2]posix.FD) {
	testing.expect(t, posix.socketpair(.UNIX, .STREAM, .IP, &pair) == .OK, "there are no sockets")
	for fd in pair { posix.fcntl(fd, .SETFL, transmute(i32)posix.O_Flags{.NONBLOCK}) }
	return
}
@(private = "file")
rounds :: proc(l: ^skadi.Loop, n: int) { for _ in 0 ..< n { skadi.tick(l, time.Millisecond) } }
@(private = "file")
so_far :: proc(n: ^Notes) -> string { s := strings.join(n.said[:], " ", context.temp_allocator); clear(&n.said); return s }
// heard goes round until somebody is called, however long the kernel takes for it.
@(private = "file")
heard :: proc(n: ^Notes) -> string { for start := time.tick_now(); len(n.said) == 0 && time.tick_since(start) < 5 * time.Second; { skadi.tick(n.l, time.Millisecond) }; return so_far(n) }

@(test)
who_is_called_and_when :: proc(t: ^testing.T) { on_its_own(t, proc(t: ^testing.T) {
	for by_ready in ([2]bool{false, true}) {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, runtime.heap_allocator())
		defer mem.tracking_allocator_destroy(&track)
		context.allocator = mem.tracking_allocator(&track)
		l, ok := skadi.begin_loop(by_ready)
		testing.expect(t, ok && skadi.here() == l, "there is no loop")
		n := Notes{l = l, pair = two_ends(t)}
		here, there := n.pair[0], n.pair[1]
		byte: [16]u8

		// What is put off comes in its order, and what it puts off itself in the round after that. A time comes when it is up.
		start := time.tick_now()
		skadi.after(l, 20 * time.Millisecond, &n, proc(n: ^Notes) { append(&n.said, "late") })
		skadi.after(l, 10 * time.Millisecond, &n, proc(n: ^Notes) { append(&n.said, "soon") })
		skadi.next(l, &n, proc(n: ^Notes) { append(&n.said, "one"); skadi.next(n.l, n, proc(n: ^Notes) { append(&n.said, "three") }) })
		skadi.next(l, &n, 2, proc(n: ^Notes, x: int) { append(&n.said, "two" if x == 2 else "wrong") })
		gone := skadi.next(l, &n, proc(n: ^Notes) { append(&n.said, "wrong") })
		testing.expect(t, skadi.is_there(l, gone) && skadi.take_back(l, gone) && !skadi.is_there(l, gone) && !skadi.take_back(l, gone), "it is taken back once")
		for len(n.said) < 5 { skadi.tick(l) }
		took := time.tick_since(start)
		testing.expect_value(t, so_far(&n), "one two three soon late")
		testing.expectf(t, took >= 20 * time.Millisecond && took < time.Second, "20 ms took %v", took)

		// To wait for a descriptor: too late, then there is something, and to write is possible at once.
		wait :: proc(n: ^Notes, e: skadi.Event) { append(&n.said, fmt.tprint(e)) }
		n.wait = skadi.wait_for(l, here, .In, &n, wait, limit = 5 * time.Millisecond)
		for skadi.is_there(l, n.wait) { skadi.tick(l) }
		testing.expect_value(t, so_far(&n), "Late")
		n.wait = skadi.wait_for(l, here, .In, &n, wait, limit = time.Minute)
		skadi.wait_for(l, here, .Out, &n, proc(n: ^Notes, e: skadi.Event) { append(&n.said, "room") })
		testing.expect_value(t, heard(&n), "room")
		posix.send(there, &byte[0], 3, {})
		testing.expect_value(t, heard(&n), "Ready")

		// To watch: in every round until somebody has read it, and never again after it was taken back.
		n.watch = skadi.watch(l, here, .In, &n, proc(n: ^Notes, e: skadi.Event) { append(&n.said, "more") })
		testing.expect_value(t, heard(&n), "more")
		testing.expect(t, heard(&n) != "", "whoever has not read is called again")
		posix.recv(here, &byte[0], len(byte), {})
		rounds(l, 2)
		clear(&n.said)
		rounds(l, 2)
		testing.expect_value(t, so_far(&n), "")
		posix.send(there, &byte[0], 1, {})
		skadi.take_back(l, n.watch)
		rounds(l, 3)
		testing.expect_value(t, so_far(&n), "")

		// The end of the other side is something to read, and a descriptor that nobody has is nothing to wait for. One that was closed here could
		// belong to another test by now.
		posix.recv(here, &byte[0], len(byte), {})
		skadi.wait_for(l, here, .In, &n, wait)
		posix.close(there)
		testing.expect_value(t, heard(&n), "Ready")
		posix.close(here)
		skadi.wait_for(l, posix.FD(1 << 20), .In, &n, wait)
		testing.expect_value(t, heard(&n), "Failed")

		// The second one who begins gets the same, and it goes with the last one. Whoever still waits is not called.
		again, _ := skadi.begin_loop(by_ready)
		testing.expect(t, again == l, "one thread has one loop")
		skadi.end_loop()
		testing.expect(t, skadi.here() == l, "somebody still needs it")
		skadi.after(l, time.Millisecond, &n, proc(n: ^Notes) { append(&n.said, "wrong") })
		skadi.end_loop()
		testing.expect(t, skadi.here() == nil && len(n.said) == 0, "the loop is gone")
		delete(n.said)
		for _, x in track.allocation_map { testing.expectf(t, false, "%d bytes are left, from %v", x.size, x.location) }
	}
}) }

// Four threads tell one that sleeps. Each is heard in its order, and nothing is lost.
@(test)
what_others_tell :: proc(t: ^testing.T) { on_its_own(t, proc(t: ^testing.T) {
	EACH :: 20_000
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	for by_ready in ([2]bool{false, true}) {
		l, ok := skadi.begin_loop(by_ready)
		testing.expect(t, ok, "there is no loop")
		n := Notes{l = l}
		threads: [4]^thread.Thread
		for &x, who in threads {
			x = thread.create_and_start_with_poly_data2(&n, who, proc(n: ^Notes, who: int) {
				for i in 0 ..< EACH {
					Word :: struct { who, i: i32 }
					skadi.tell(n.l, n, Word{i32(who), i32(i)}, proc(n: ^Notes, w: Word) { if n.from[w.who] != int(w.i) { n.wrong += 1 }; n.from[w.who] += 1 })
					if i % 1000 == 0 { time.sleep(200 * time.Microsecond) }        // meanwhile the other one goes to sleep
				}
			})
		}
		start := time.tick_now()
		for n.from[0] + n.from[1] + n.from[2] + n.from[3] < 4 * EACH && time.tick_since(start) < 20 * time.Second { skadi.tick(l, 5 * time.Second) }
		testing.expectf(t, n.from == EACH && n.wrong == 0, "%v were heard, and %d of them in the wrong order", n.from, n.wrong)
		testing.expectf(t, time.tick_since(start) < 4 * time.Second, "somebody has slept through what was told: %v", time.tick_since(start))
		for x in threads { thread.join(x); thread.destroy(x) }
		skadi.end_loop()
	}
}) }

// ---- With a server ----

// Database is what each thread has here: a connection to somebody who gives back what he gets, and whoever waits for that.
@(private = "file")
Database :: struct { fd: net.TCP_Socket, watch: skadi.Ref, waiting: [dynamic]skadi.Ticket }
@(thread_local, private = "file") database: Database
@(private = "file") begun, closed, ended, others: int
@(private = "file") echo_at: int

@(private = "file")
ask_database :: proc(q: ^skadi.Request, r: ^skadi.Response) {
	name := skadi.path(q)
	if name == "/hello" { skadi.text(r, "hello"); return }
	net.send_tcp(database.fd, transmute([]u8)name)
	append(&database.waiting, skadi.later(r))
}

@(test)
a_handler_asks_over_the_loop :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	listener, err := net.listen_tcp({net.IP4_Loopback, 0})
	testing.expect(t, err == nil, "nobody can listen")
	defer net.close(listener)
	at, _ := net.bound_endpoint(listener)
	echo_at = at.port
	for engine, turn in skadi.Engine {
		begun, closed, ended, others = 0, 0, 0, 0
		s: skadi.Server
		config := skadi.Config{address = "127.0.0.1", port = -1, threads = 3, handler = ask_database, engine = engine}
		config.begins = proc(l: ^skadi.Loop) {
			sync.atomic_add(&begun, 1)
			database = {fd = net.dial_tcp(net.IP4_Loopback, echo_at) or_else -1}
			net.set_blocking(database.fd, false)
			database.watch = skadi.watch(l, database.fd, .In, proc(e: skadi.Event) {
				buffer: [64]u8
				n, _ := net.recv_tcp(database.fd, buffer[:])
				// All questions here have three bytes.
				for i := 0; i + 3 <= n; i += 3 { r: skadi.Response; skadi.text(&r, string(buffer[i:i + 3])); skadi.answer(pop_front(&database.waiting), r) }
			})
		}
		// Whoever still needs the thread says so, and is waited for.
		config.closes = proc(l: ^skadi.Loop) {
			sync.atomic_add(&closed, 1)
			skadi.hold(l)
			skadi.after(l, 40 * time.Millisecond, l, proc(l: ^skadi.Loop) { sync.atomic_add(&others, 1); skadi.let_go(l) })
		}
		config.ends = proc(l: ^skadi.Loop) {
			sync.atomic_add(&ended, 1)
			skadi.take_back(l, database.watch)
			net.close(database.fd)
			delete(database.waiting)
		}
		// The connections to the database are taken in order, so all of them are here before anybody asks.
		echoes: [3]^thread.Thread
		for &x in echoes {
			x = thread.create_and_start_with_poly_data(listener, proc(listener: net.TCP_Socket) {
				fd, _, err := net.accept_tcp(listener)
				buffer: [64]u8
				for err == nil { n, e := net.recv_tcp(fd, buffer[:]); if n <= 0 || e != nil { break }; time.sleep(time.Millisecond); net.send_tcp(fd, buffer[:n]) }
				net.close(fd)
			})
		}
		if err := skadi.start(&s, config); err != nil {
			testing.expectf(t, err == .No_Ring, "%v: %v", engine, err)
			for _ in echoes { c, _ := net.dial_tcp(net.IP4_Loopback, echo_at); net.close(c) }
			for x in echoes { thread.join(x); thread.destroy(x) }
			continue
		}
		clients: [30]net.TCP_Socket
		for &c in clients { c = connect(t, &s) }
		for round in 0 ..< 5 {
			for c, i in clients { net.send_tcp(c, transmute([]u8)fmt.tprintf("GET /%d%d HTTP/1.1\r\nhost: a\r\n\r\nGET /hello HTTP/1.1\r\nhost: a\r\n\r\n", (i + round) % 10, turn)) }
			for c, i in clients {
				b := make([dynamic]u8, context.temp_allocator)
				buffer: [512]u8
				for !strings.has_suffix(string(b[:]), "hello") { n, err := net.recv_tcp(c, buffer[:]); if n <= 0 || err != nil { break }; append(&b, ..buffer[:n]) }
				testing.expectf(t, strings.contains(string(b[:]), fmt.tprintf("\r\n\r\n/%d%dHTTP/1.1", (i + round) % 10, turn)), "%v: client %d gets %q", engine, i, string(b[:]))
			}
		}
		for c in clients { net.close(c) }
		start := time.tick_now()
		skadi.stop(&s)
		skadi.wait(&s)
		took := time.tick_since(start)
		testing.expectf(t, took >= 40 * time.Millisecond && took < 2 * time.Second, "%v: whoever needs the thread is waited for, and that took %v", engine, took)
		testing.expectf(t, begun == 3 && closed == 3 && others == 3 && ended == 3, "%v: %d %d %d %d", engine, begun, closed, others, ended)
		for x in echoes { thread.join(x); thread.destroy(x) }
	}
}

// Somebody who never lets go of a thread cannot keep the server for ever.
@(test)
who_never_lets_go :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	s: skadi.Server
	err := skadi.start(&s, {address = "127.0.0.1", port = -1, threads = 2, handler = handler, stop = 60 * time.Millisecond, closes = proc(l: ^skadi.Loop) { skadi.hold(l) }})
	testing.expect(t, err == nil, "it does not start")
	start := time.tick_now()
	skadi.stop(&s)
	skadi.wait(&s)
	took := time.tick_since(start)
	testing.expectf(t, took >= 60 * time.Millisecond && took < 2 * time.Second, "it took %v", took)
}
