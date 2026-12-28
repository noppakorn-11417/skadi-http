// What the library offers, tried from outside: odin test test
package test

import "base:runtime"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import skadi "../"

PAGE := #load("library_test.odin")
waiting: int       // so many have asked for /slow, whose answer takes a while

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
		if skadi.path(q) == "/slow" { sync.atomic_add(&waiting, 1) }
		thread.create_and_start_with_data(ticket, proc(data: rawptr) {
			ticket := (^skadi.Ticket)(data)
			time.sleep(30 * time.Millisecond)
			r: skadi.Response
			skadi.text(&r, "at last")
			skadi.answer(ticket^, r)
			skadi.text(&r, "and once more")       // a ticket is only good once
			skadi.answer(ticket^, r)
			free(ticket)
		}, self_cleanup = true)
	case:           r.status = 404
	}
}

begin :: proc(t: ^testing.T, s: ^skadi.Server, threads := 2, engine := skadi.Engine.Best) {
	err := skadi.start(s, {address = "127.0.0.1", port = -1, threads = threads, handler = handler, body_max = 1000, engine = engine})
	testing.expectf(t, err == nil, "it does not start: %v", err)
}
finish :: proc(s: ^skadi.Server) { skadi.stop(s); skadi.wait(s) }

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

// A new connection goes to the thread that has the fewest.
@(test)
nobody_has_more_than_the_others :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	s: skadi.Server
	begin(t, &s, threads = 4)
	defer finish(&s)
	clients: [80]net.TCP_Socket
	for &c in clients { c = connect(t, &s); net.send_tcp(c, transmute([]u8)string("GET / HTTP/1.1\r\nHost: a\r\n\r\n")); buffer: [512]u8; net.recv_tcp(c, buffer[:]) }
	for &x, i in s.crew.members { load := sync.atomic_load(&x.load); testing.expectf(t, load == 20, "thread %d has %d of 80", i, load) }
	for c in clients { net.close(c) }
	for _ in 0 ..< 200 { left := 0; for &x in s.crew.members { left += sync.atomic_load(&x.load) }; if left == 0 { return }; time.sleep(5 * time.Millisecond) }
	testing.fail_now(t, "somebody still counts for a thread after he has gone")
}

// When the server ends, everybody gets the answer that he waits for, and nobody new comes in.
@(test)
the_end :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	s: skadi.Server
	begin(t, &s, threads = 2)
	c := connect(t, &s)
	net.send_tcp(c, transmute([]u8)string("GET /slow HTTP/1.1\r\nHost: a\r\n\r\n"))
	idle := connect(t, &s)
	expect(t, ask(t, &s, "GET / HTTP/1.1\r\nHost: a\r\n\r\n"), "200 OK", "hello")       // whoever came before is in
	for sync.atomic_load(&waiting) == 0 { time.sleep(time.Millisecond) }
	skadi.stop(&s)
	b := make([dynamic]u8, context.temp_allocator)
	buffer: [512]u8
	for { n, err := net.recv_tcp(c, buffer[:]); if n <= 0 || err != nil { break }; append(&b, ..buffer[:n]) }
	expect(t, string(b[:]), "200 OK", "at last", "connection: close\r\n")
	n, _ := net.recv_tcp(idle, buffer[:])
	testing.expect(t, n == 0, "who has nothing to do goes")
	net.close(c); net.close(idle)
	port := s.port
	skadi.wait(&s)
	_, err := net.dial_tcp(net.IP4_Loopback, port)
	testing.expect(t, err != nil, "somebody still listens")
	time.sleep(40 * time.Millisecond)      // the thread that answers has to be gone before the memory is counted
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
