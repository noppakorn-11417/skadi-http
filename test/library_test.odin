// What the library offers, tried from outside: odin test test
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
_ :: posix // only the test with SKADI_STOPS_SLOWLY needs it

PAGE := #load("library_test.odin")
waiting: [2]int                // so many have asked for /slow, whose answer takes a while. Each test that does so has a number of its own
answering: sync.Wait_Group     // threads that still have a ticket

handler :: proc(q: ^skadi.Request, r: ^skadi.Response) {
	switch skadi.path(q) {
	case "/":       skadi.text(r, "hello")
	case "/param":  v, _ := skadi.param(q, "q"); skadi.text(r, fmt.tprintf("[%s]", v))
	case "/header": v, ok := skadi.header(q, "X-Name"); skadi.text(r, v if ok else "none"); skadi.header(r, "x-more", "yes")
	case "/echo":   skadi.bytes(r, "application/octet-stream", q.body)
	case "/static": skadi.static(r, "text/plain", PAGE)
	case "/empty":  r.status = 204
	case "/evil":
		// What a client says must not become a field of its own.
		v, _ := skadi.param(q, "to")
		r.status = 302 if skadi.header(r, "location", v) else 400
	case "/type":   v, _ := skadi.param(q, "t"); skadi.bytes(r, v, q.body)
	case "/late", "/slow":
		ticket := new_clone(skadi.later(r))
		if skadi.path(q) == "/slow" { who, _ := skadi.param(q, "who"); sync.atomic_add(&waiting[1 if who == "1" else 0], 1) }
		sync.wait_group_add(&answering, 1)
		thread.create_and_start_with_data(ticket, proc(data: rawptr) {
			ticket := (^skadi.Ticket)(data)
			time.sleep(30 * time.Millisecond)
			r: skadi.Response
			skadi.text(&r, "at last")
			skadi.answer(ticket^, r)
			skadi.text(&r, "and once more")       // a ticket is only good once
			skadi.answer(ticket^, r)
			free(ticket)
			sync.wait_group_done(&answering)
		}, self_cleanup = true)
	case:           r.status = 404
	}
}

begin :: proc(t: ^testing.T, s: ^skadi.Server, threads := 2, engine := skadi.Engine.Best) {
	err := skadi.start(s, {address = "127.0.0.1", port = -1, threads = threads, handler = handler, body_max = 1000, engine = engine})
	testing.expectf(t, err == nil, "it does not start: %v", err)
}
finish :: proc(s: ^skadi.Server) { skadi.stop(s); wait(s) }

// wait is for a server that has to stop. A ticket is only good until the server is gone, so whoever still has one is through with it first.
wait :: proc(s: ^skadi.Server) { sync.wait_group_wait(&answering); skadi.wait(s) }

// so_many are in. Whoever has connected may still stand outside of the socket of one of the threads.
so_many :: proc(s: ^skadi.Server) -> (n: int) { for &x in s.crew.members { n += sync.atomic_load(&x.load) }; return }

// on_its_own is for a test that has a ring itself. The kernel tidies up after one when it likes, and interrupts the thread for that. The next test on
// that thread would take it for the end of a connection.
on_its_own :: proc(t: ^testing.T, test: proc(t: ^testing.T)) {
	x := thread.create_and_start_with_poly_data2(t, test, proc(t: ^testing.T, test: proc(t: ^testing.T)) { test(t) }, init_context = context)
	thread.join(x)
	thread.destroy(x)
}

connect :: proc(t: ^testing.T, s: ^skadi.Server) -> net.TCP_Socket {
	c, err := net.dial_tcp(net.IP4_Loopback, s.port)
	testing.expectf(t, err == nil, "nobody listens: %v", err)
	net.set_option(c, .Receive_Timeout, 5 * time.Second)
	return c
}

// ask sends some bytes, says that nothing more comes, and gives everything that comes back.
ask :: proc(t: ^testing.T, s: ^skadi.Server, request: string) -> string {
	c := connect(t, s)
	defer net.close(c)
	net.send_tcp(c, transmute([]u8)request)
	net.shutdown(c, .Send)
	b := make([dynamic]u8, context.temp_allocator)
	buffer: [4096]u8
	for { n, err := net.recv_tcp(c, buffer[:]); if n <= 0 || err != nil { break }; append(&b, ..buffer[:n]) }
	return string(b[:])
}

expect :: proc(t: ^testing.T, answer, status, body: string, more: ..string, loc := #caller_location) {
	testing.expectf(t, strings.has_prefix(answer, fmt.tprintf("HTTP/1.1 %s\r\n", status)), "not %s: %q", status, answer[:min(len(answer), 200)], loc = loc)
	testing.expectf(t, strings.has_suffix(answer, fmt.tprintf("\r\n\r\n%s", body)), "another body: %q", answer[:min(len(answer), 200)], loc = loc)
	for x in more { testing.expectf(t, strings.contains(answer, x), "%q is not in %q", x, answer[:min(len(answer), 300)], loc = loc) }
}

@(test)
answers :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	s: skadi.Server
	begin(t, &s)
	defer finish(&s)
	H :: " HTTP/1.1\r\nHost: a\r\n"
	expect(t, ask(t, &s, "GET /" + H + "\r\n"), "200 OK", "hello", "content-length: 5\r\n", "content-type: text/plain; charset=utf-8\r\n", "date: ")
	expect(t, ask(t, &s, "HEAD /" + H + "\r\n"), "200 OK", "", "content-length: 5\r\n")
	expect(t, ask(t, &s, "GET /param?a=1&q=%E0%B8%AA+x%2" + H + "\r\n"), "200 OK", "[ส x%2]")
	expect(t, ask(t, &s, "GET /param" + H + "\r\n"), "200 OK", "[]")
	expect(t, ask(t, &s, "GET /header" + H + "x-nAME: Fenris\r\n\r\n"), "200 OK", "Fenris", "x-more: yes\r\n")
	expect(t, ask(t, &s, "GET /header" + H + "\r\n"), "200 OK", "none")
	expect(t, ask(t, &s, "POST /echo" + H + "content-length: 3\r\n\r\nabc"), "200 OK", "abc")
	expect(t, ask(t, &s, "POST /echo" + H + "transfer-encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\n\r\n"), "200 OK", "abc")
	expect(t, ask(t, &s, "POST /echo" + H + "content-length: 1001\r\n\r\n"), "413 Content Too Large", "", "connection: close\r\n")
	expect(t, ask(t, &s, "GET /static" + H + "\r\n"), "200 OK", string(PAGE))
	expect(t, ask(t, &s, "HEAD /static" + H + "\r\n"), "200 OK", "", fmt.tprintf("content-length: %d\r\n", len(PAGE)))
	expect(t, ask(t, &s, "GET /nowhere" + H + "\r\n"), "404 Not Found", "", "content-length: 0\r\n")
	expect(t, ask(t, &s, "nonsense\r\n\r\n"), "400 Bad Request", "")
	empty := ask(t, &s, "GET /empty" + H + "\r\n")
	expect(t, empty, "204 No Content", "")
	testing.expect(t, !strings.contains(empty, "content-length"), "204 has no length")
	// Two at once, and both answers in their order.
	two := ask(t, &s, "GET /" + H + "\r\nGET /param?q=2" + H + "\r\n")
	testing.expectf(t, strings.count(two, "HTTP/1.1 200 OK") == 2 && strings.has_suffix(two, "[2]"), "%q", two)
}

@(test)
nobody_writes_fields_of_his_own :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	s: skadi.Server
	begin(t, &s)
	defer finish(&s)
	H :: " HTTP/1.1\r\nHost: a\r\n\r\n"
	expect(t, ask(t, &s, "GET /evil?to=/x" + H), "302 Found", "", "location: /x\r\n")
	for bad in ([?]string{"/x%0d%0aset-cookie:%20a=b", "/x%0aset-cookie:%20a=b", "/x%00"}) {
		answer := ask(t, &s, fmt.tprintf("GET /evil?to=%s%s", bad, H))
		expect(t, answer, "400 Bad Request", "")
		testing.expect(t, !strings.contains(answer, "set-cookie") && !strings.contains(answer, "location"), "a client writes a field")
	}
	answer := ask(t, &s, "GET /type?t=text/html%0d%0aset-cookie:%20a=b" + H)
	testing.expectf(t, !strings.contains(answer, "set-cookie") && !strings.contains(answer, "content-type"), "a client writes a field: %q", answer)
}

@(test)
answers_that_come_later :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	for engine in skadi.Engine {
		s: skadi.Server
		if skadi.start(&s, {address = "127.0.0.1", port = -1, threads = 3, handler = handler, engine = engine}) == .No_Ring { continue }
		// Several at once, and the thread that has them goes on.
		clients: [20]net.TCP_Socket
		for &c in clients { c = connect(t, &s); net.send_tcp(c, transmute([]u8)string("GET /late HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n")) }
		expect(t, ask(t, &s, "GET / HTTP/1.1\r\nHost: a\r\n\r\n"), "200 OK", "hello")
		for c in clients {
			b := make([dynamic]u8, context.temp_allocator)
			buffer: [512]u8
			for !strings.has_suffix(string(b[:]), "hello") { n, err := net.recv_tcp(c, buffer[:]); if n <= 0 || err != nil { break }; append(&b, ..buffer[:n]) }
			got := string(b[:])
			testing.expectf(t, strings.count(got, "HTTP/1.1 200 OK") == 2 && strings.contains(got, "\r\n\r\nat lastHTTP/1.1") && strings.has_suffix(got, "hello"), "%v: %q", engine, got)
			net.close(c)
		}
		finish(&s)
	}
}

// A new connection stays with the thread that has let it in, but when that one has an eighth more than another one, that one gets it.
@(test)
nobody_has_clearly_more_than_the_others :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	s: skadi.Server
	begin(t, &s, threads = 4)
	defer finish(&s)
	clients: [80]net.TCP_Socket
	for &c in clients { c = connect(t, &s); net.send_tcp(c, transmute([]u8)string("GET / HTTP/1.1\r\nHost: a\r\n\r\n")); buffer: [512]u8; net.recv_tcp(c, buffer[:]) }
	least, most := 80, 0
	for &x in s.crew.members { load := sync.atomic_load(&x.load); least, most = min(least, load), max(most, load) }
	testing.expectf(t, most <= least + least / 8 + 1, "one thread has %d of 80, and another one %d", most, least)
	for c in clients { net.close(c) }
	for _ in 0 ..< 200 { if so_many(&s) == 0 { return }; time.sleep(5 * time.Millisecond) }
	testing.fail_now(t, "somebody still counts for a thread after he has gone")
}

answered, before_him: int
held, gate: sync.Sema

// Forty clients have sent thousands of requests, all of them are there before the thread looks, and nobody takes an answer. Then somebody
// comes who asks for one thing. How long that takes depends on the machine, but not how many of the others are answered before him.
@(test)
a_flood_keeps_nobody_out :: proc(t: ^testing.T) {
	ONE, MANY :: "GET / HTTP/1.1\r\nhost: a\r\n\r\n", 3000
	flood := strings.repeat(ONE, MANY, context.temp_allocator)
	for engine in ([]skadi.Engine{.Ready, .Ring}) {
		s: skadi.Server
		answered, before_him = 0, -1
		if skadi.start(&s, {address = "127.0.0.1", port = -1, threads = 1, engine = engine, handler = proc(q: ^skadi.Request, r: ^skadi.Response) {
			switch skadi.path(q) {
			case "/":    answered += 1
			case "/one": before_him = answered
			case "/hold": sync.sema_post(&held); sync.sema_wait(&gate)
			}
			skadi.text(r, "hello")
		}}) == .No_Ring { continue }
		holds := connect(t, &s)
		net.send_tcp(holds, transmute([]u8)string("GET /hold HTTP/1.1\r\nhost: a\r\n\r\n"))
		sync.sema_wait(&held)
		others: [40]net.TCP_Socket
		for &c in others {
			c = connect(t, &s)
			net.set_blocking(c, false)
			for rest := transmute([]u8)flood; len(rest) > 0; {
				n, err := net.send_tcp(c, rest)
				if n <= 0 || err != nil { break }
				rest = rest[n:]
			}
		}
		him := connect(t, &s)
		net.send_tcp(him, transmute([]u8)string("GET /one HTTP/1.1\r\nhost: a\r\n\r\n"))
		sync.sema_post(&gate)
		buffer: [512]u8
		n, _ := net.recv_tcp(him, buffer[:])
		testing.expectf(t, strings.has_prefix(string(buffer[:max(n, 0)]), "HTTP/1.1 200 OK"), "with %v he hears %q", engine, string(buffer[:max(n, 0)]))
		testing.expectf(t, before_him >= 0 && before_him < 20_000, "with %v %d requests of the others are answered before his", engine, before_him)
		for c in others { net.close(c) }
		net.close(him); net.close(holds)
		finish(&s)
	}
}

// When the server ends, everybody gets the answer that he waits for, and nobody new comes in.
@(test)
the_end :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	s: skadi.Server
	begin(t, &s, threads = 2)
	c := connect(t, &s)
	net.send_tcp(c, transmute([]u8)string("GET /slow?who=0 HTTP/1.1\r\nHost: a\r\n\r\n"))
	idle := connect(t, &s)
	for sync.atomic_load(&waiting[0]) == 0 || so_many(&s) < 2 { time.sleep(time.Millisecond) }
	skadi.stop(&s)
	b := make([dynamic]u8, context.temp_allocator)
	buffer: [512]u8
	for { n, err := net.recv_tcp(c, buffer[:]); if n <= 0 || err != nil { break }; append(&b, ..buffer[:n]) }
	expect(t, string(b[:]), "200 OK", "at last", "connection: close\r\n")
	n, _ := net.recv_tcp(idle, buffer[:])
	testing.expect(t, n == 0, "who has nothing to do goes")
	net.close(c); net.close(idle)
	port := s.port
	wait(&s)
	_, err := net.dial_tcp(net.IP4_Loopback, port)
	testing.expect(t, err != nil, "somebody still listens")
}

// Some requests are for somebody else. He gets the socket and every byte from the first one of his request on, and the server has no more to do with
// it: its number goes to the next client, also when that one comes at once.
@(test)
who_goes_elsewhere :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	@(static) went: int
	for engine in skadi.Engine {
		went = 0
		s: skadi.Server
		err := skadi.start(&s, {
			address = "127.0.0.1", port = -1, threads = 2, handler = handler, body_max = 1000, engine = engine,
			takes  = proc(q: ^skadi.Request) -> bool { return !strings.has_prefix(skadi.path(q), "/elsewhere") },
			leaves = proc(l: ^skadi.Loop, socket: net.TCP_Socket, door: int, head, rest: []u8) {
				sync.atomic_add(&went, 1)
				net.set_blocking(socket, true)
				said := strings.concatenate({string(head), string(rest)}, context.temp_allocator)
				b := strings.builder_make(context.temp_allocator)
				strings.write_string(&b, said)
				// This thread waits here for the rest, which nobody may do. But it is a test.
				buffer: [4096]u8
				net.set_option(socket, .Receive_Timeout, 5 * time.Second)
				for { n, bad := net.recv_tcp(socket, buffer[:]); if n <= 0 || bad != nil { break }; strings.write_bytes(&b, buffer[:n]) }
				net.send_tcp(socket, transmute([]u8)fmt.tprintf("here are %d bytes: %s", strings.builder_len(b), strings.to_string(b)))
				net.close(socket)
			},
		})
		if err == .No_Ring { continue }
		testing.expectf(t, err == nil, "%v: %v", engine, err)
		H :: " HTTP/1.1\r\nHost: a\r\n"
		long := strings.repeat("x", 100_000, context.temp_allocator)
		his := fmt.tprintf("POST /elsewhere%scontent-length: %d\r\n\r\n%s", H, len(long), long)       // much more than the server takes
		answer := ask(t, &s, fmt.tprintf("GET /param?q=1%s\r\n%s", H, his))
		testing.expectf(t, strings.contains(answer, "\r\n\r\n[1]here are ") && strings.has_suffix(answer, fmt.tprintf("here are %d bytes: %s", len(his), his)), "%v: %q", engine, answer[:min(len(answer), 300)])
		for i in 0 ..< 200 {
			gone := ask(t, &s, "GET /elsewhere" + H + "\r\n")
			testing.expectf(t, strings.has_prefix(gone, "here are "), "%v, %d: %q", engine, i, gone)
			expect(t, ask(t, &s, fmt.tprintf("GET /param?q=%d%s\r\n", i, H)), "200 OK", fmt.tprintf("[%d]", i))
		}
		testing.expect_value(t, sync.atomic_load(&went), 201)
		finish(&s)
	}
}

// Whoever comes goes to the thread that has the fewest, and there those count too that the program has itself.
@(test)
who_comes_goes_where_the_fewest_are :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	@(static) came, begun: [2]int
	came, begun = {}, {}
	@(thread_local) number: int
	s: skadi.Server
	testing.expect_value(t, skadi.start(&s, {
		address = "127.0.0.1", port = -1, threads = 2,
		handler = proc(q: ^skadi.Request, r: ^skadi.Response) { sync.atomic_add(&came[number], 1); skadi.text(r, "") },
		begins  = proc(l: ^skadi.Loop) {
			number = 0 if sync.atomic_add(&begun[0], 1) == 0 else 1
			if number == 1 { skadi.have_besides(l, 3) }
			sync.atomic_add(&begun[1], 1)
		},
	}), skadi.Error.None)
	for sync.atomic_load(&begun[1]) < 2 { time.sleep(time.Millisecond) }
	c: [7]net.TCP_Socket
	for &x, i in c {
		x = connect(t, &s)
		net.send_tcp(x, transmute([]u8)string("GET / HTTP/1.1\r\nHost: a\r\n\r\n"))
		for _ in 0 ..< 5000 { if sync.atomic_load(&came[0]) + sync.atomic_load(&came[1]) > i { break }; time.sleep(time.Millisecond) }
	}
	// Three go to the one that has nobody. From then on they take turns, and in the end both have five.
	testing.expectf(t, came == {5, 2}, "%v came to the two of them", came)
	for x in c { net.close(x) }
	finish(&s)
}

when #config(SKADI_STOPS_SLOWLY, false) {
	// `stop` wakes one thread after the other, and all of them can have ended before it comes to the last. Then `wait` gives everything back, and
	// the number of a bell is somebody else's: nothing may be written there.
	@(test)
	who_stops_it_rings_nobody_else :: proc(t: ^testing.T) {
		context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
		// Each thread has something to do all the time. So it sees by itself that the server has to stop, and nobody has to wake it.
		again :: proc() { skadi.after(skadi.here(), 100 * time.Microsecond, again) }
		wrong := 0
		for _ in 0 ..< 20 {
			s: skadi.Server
			if !testing.expect_value(t, skadi.start(&s, {address = "127.0.0.1", port = -1, threads = 4, handler = handler, begins = proc(l: ^skadi.Loop) { again() }}), skadi.Error.None) { return }
			stops := thread.create_and_start_with_poly_data(&s, proc(s: ^skadi.Server) { skadi.stop(s) })
			skadi.wait(&s)
			pipes: [40][2]posix.FD
			for &p in pipes { posix.pipe(&p) }
			thread.join(stops)
			thread.destroy(stops)
			for p in pipes {
				waits := posix.pollfd{fd = p[0], events = {.IN}}
				if posix.poll(&waits, 1, 0) > 0 { wrong += 1 }
				posix.close(p[0]); posix.close(p[1])
			}
		}
		testing.expectf(t, wrong == 0, "%d times something was written to a pipe that has nothing to do with it", wrong)
	}
}

// What RFC 3986 does not want in an address, and curl sends as it was typed.
@(test)
a_loose_address :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	for loose in ([]bool{false, true}) {
		s: skadi.Server
		testing.expect_value(t, skadi.start(&s, {address = "127.0.0.1", port = -1, threads = 1, handler = handler, loose = loose}), skadi.Error.None)
		answer := ask(t, &s, `GET /param?q="<\>" HTTP/1.1` + "\r\nHost: a\r\n\r\n")
		if loose { expect(t, answer, "200 OK", `["<\>"]`) } else { expect(t, answer, "400 Bad Request", "") }
		expect(t, ask(t, &s, "GET /param?q=a#b HTTP/1.1\r\nHost: a\r\n\r\n"), "400 Bad Request", "")
		expect(t, ask(t, &s, "GET /param?q=\x7f HTTP/1.1\r\nHost: a\r\n\r\n"), "400 Bad Request", "")
		finish(&s)
	}
}

@(test)
what_does_not_begin :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	s, other: skadi.Server
	testing.expect_value(t, skadi.start(&s, {}), skadi.Error.No_Handler)
	testing.expect_value(t, skadi.start(&s, {handler = handler, address = "nowhere"}), skadi.Error.Bad_Address)
	begin(t, &s)
	defer finish(&s)
	testing.expect_value(t, skadi.start(&other, {handler = handler, address = "127.0.0.1", port = s.port}), skadi.Error.Cannot_Listen)
}

// When a server is killed, the kernel may need some milliseconds until its port is free, and whoever starts it again does so at once.
@(test)
a_port_that_is_almost_free :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	before, err := net.listen_tcp({net.IP4_Loopback, 0})
	testing.expect(t, err == nil)
	at, _ := net.bound_endpoint(before)
	goes := thread.create_and_start_with_poly_data(before, proc(before: net.TCP_Socket) { time.sleep(30 * time.Millisecond); net.close(before) })
	s: skadi.Server
	testing.expect_value(t, skadi.start(&s, {handler = handler, address = "127.0.0.1", port = at.port, threads = 1}), skadi.Error.None)
	expect(t, ask(t, &s, "GET / HTTP/1.1\r\nHost: a\r\n\r\n"), "200 OK", "hello")
	finish(&s)
	thread.join(goes)
	thread.destroy(goes)
}

// A program may start a server and end it as often as it likes.
@(test)
nothing_is_left :: proc(t: ^testing.T) {
	for engine in skadi.Engine {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, runtime.heap_allocator())
		defer mem.tracking_allocator_destroy(&track)
		context.allocator = mem.tracking_allocator(&track)
		s: skadi.Server
		if skadi.start(&s, {address = "127.0.0.1", port = -1, threads = 3, handler = handler, engine = engine}) == .No_Ring { continue }
		H :: " HTTP/1.1\r\nHost: a\r\n"
		expect(t, ask(t, &s, "GET /param?q=1" + H + "\r\n"), "200 OK", "[1]")
		expect(t, ask(t, &s, "GET /static" + H + "\r\n"), "200 OK", string(PAGE))
		expect(t, ask(t, &s, "POST /echo" + H + "transfer-encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n"), "200 OK", "ab")
		// Some are still there when it ends, one with half a request and one that has just come.
		half, new_one := connect(t, &s), connect(t, &s)
		net.send_tcp(half, transmute([]u8)string("POST /echo HTTP/1.1\r\nHost: a\r\ncontent-length: 9\r\n\r\nabc"))
		time.sleep(5 * time.Millisecond)
		skadi.stop(&s)
		net.close(half); net.close(new_one)
		skadi.wait(&s)
		for _, x in track.allocation_map { testing.expectf(t, false, "%v: %d bytes are left, from %v", engine, x.size, x.location) }
		for x in track.bad_free_array { testing.expectf(t, false, "%v: %v gives back what is not its own", engine, x.location) }
	}
}
