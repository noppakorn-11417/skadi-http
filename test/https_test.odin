// HTTPS as a program has it: several doors, over real sockets. The clients speak ../tls13, and ../test/tls asks OpenSSL about the same.
package test

import "base:runtime"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"
import skadi "../"
import buf "../buf"
import "../openssl"
import "../tls"
import "../tls13"
import "papers"

LARGE: [1 << 20]u8
@(init) fill_large :: proc "contextless" () { for &x, i in LARGE { x = 'a' + u8(i % 23) }; copy(LARGE[len(LARGE) - 8:], "the end.") }

on_doors :: proc(q: ^skadi.Request, r: ^skadi.Response) {
	switch skadi.path(q) {
	case "/door":  skadi.text(r, fmt.tprintf("%d %v", q.door, q.tls))
	case "/large": skadi.static(r, "text/plain", LARGE[:])
	case:          handler(q, r)
	}
}

// Caller is a client that speaks TLS over a socket.
Caller :: struct {
	socket: net.TCP_Socket,
	config: tls13.Config,
	conn:   tls13.Conn,
	heard:  [dynamic]u8,
	closed: bool,                 // it has heard a goodbye
	gone:   bool,                 // nothing more comes
	buffer: [1 << 16 + tls.SLACK]u8,
}
@(thread_local) shown: struct { bytes: [2 << 10]u8, len: int }       // the certificate that somebody got last
last_shown :: proc() -> string { return strings.clone(string(shown.bytes[:shown.len]), context.temp_allocator) }

call :: proc(t: ^testing.T, port: int, name := "a.test", ticket: ^tls13.Ticket = nil, loc := #caller_location) -> ^Caller {
	c := new(Caller)
	err: net.Network_Error
	c.socket, err = net.dial_tcp(net.IP4_Loopback, port)
	testing.expectf(t, err == nil, "nobody listens: %v", err, loc = loc)
	net.set_option(c.socket, .Receive_Timeout, 5 * time.Second)
	tls13.config_default(&c.config)
	c.config.protocols = {"h2", "http/1.1"}
	c.config.trust = proc(name: string, certificate: []u8) -> bool { shown.len = copy(shown.bytes[:], certificate); return true }
	testing.expect(t, tls13.connect(&c.conn, &c.config, name, context.allocator, time.to_unix_seconds(time.now()), ticket), loc = loc)
	for !c.conn.open && !c.gone { flush(c); listen(c) }
	flush(c)
	testing.expectf(t, c.conn.open, "no handshake: %v", c.conn.alert, loc = loc)
	testing.expect(t, !c.conn.open || c.conn.protocol == "http/1.1", loc = loc)
	return c
}
flush :: proc(c: ^Caller) { net.send_tcp(c.socket, buf.bytes(c.conn.out)); c.conn.out.len = 0 }

// listen takes what is there, or waits until something is.
listen :: proc(c: ^Caller) {
	n, err := net.recv_tcp(c.socket, c.buffer[:1 << 16])
	if n <= 0 || err != nil { c.gone = true; return }
	for rest := c.buffer[:n]; true; {
		used, event, text := tls13.step(&c.conn, rest)
		rest = rest[used:]
		#partial switch event {
		case .More:   return
		case .Data:   append(&c.heard, ..text)
		case .Closed: c.closed = true
		case .Failed: c.gone = true; return
		}
	}
}

// says sends some text, in records of so many bytes. hears waits until so much has come in all.
says :: proc(c: ^Caller, text: string, piece := 1 << 14) {
	for rest := transmute([]u8)text; len(rest) > 0; { n := min(piece, len(rest)); assert(tls13.seal(&c.conn, rest[:n])); rest = rest[n:] }
	flush(c)
}
hears :: proc(c: ^Caller, end: string, count := 1) -> string {
	clear(&c.heard)
	for !c.gone && !c.closed && !(strings.has_suffix(string(c.heard[:]), end) && strings.count(string(c.heard[:]), "HTTP/1.1 ") >= count) { listen(c) }
	return string(c.heard[:])
}
hang_up :: proc(c: ^Caller) { tls13.close(&c.conn); flush(c); net.close(c.socket); tls13.destroy(&c.conn); delete(c.heard); free(c) }

// Whoever of the two is here. Nobody has to have OpenSSL.
Maker :: struct { name: string, make: proc(config: tls.Config) -> (^tls.Side, tls.Error) }
MAKERS := [2]Maker{{"ours", proc(config: tls.Config) -> (^tls.Side, tls.Error) { return tls13.server(config) }}, {"OpenSSL", openssl.server}}

open :: proc(t: ^testing.T, s: ^skadi.Server, engine: skadi.Engine, doors: []skadi.Door) -> bool {
	for &d in doors { d.address, d.port = "127.0.0.1", -1 }
	err := skadi.start(s, {doors = doors, threads = 2, handler = on_doors, body_max = 1000, engine = engine})
	return err != .No_Ring && testing.expectf(t, err == nil, "it does not start: %v", err)
}

// paper is a certificate that is gone when the test is over.
@(private = "file")
paper :: proc(kind: papers.Kind, names: []string) -> tls.Certificate { return papers.make_one(kind, names, context.temp_allocator) }

@(test)
https_on_several_doors :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	one, other, third := paper(.P256, {"a.test"}), paper(.RSA, {"*.b.test"}), paper(.P384, {"c.test"})
	for maker in MAKERS {
		first, err := maker.make({certificates = {one, other}})
		if err == .No_Library { continue }
		testing.expect_value(t, err, tls.Error.None)
		second, _ := maker.make({certificates = {third}})
		defer { first.free(first); second.free(second) }
		for engine in skadi.Engine {
			s: skadi.Server
			if !open(t, &s, engine, {{}, {tls = first}, {tls = second}}) { continue }
			defer finish(&s)
			H :: " HTTP/1.1\r\nHost: a\r\n"
			expect(t, ask(t, &s, "GET /door" + H + "\r\n"), "200 OK", "0 false")
			for port, i in s.ports[1:] {
				c := call(t, port)
				says(c, "GET /door" + H + "\r\n")
				expect(t, hears(c, "true"), "200 OK", fmt.tprintf("%d true", i + 1))
				says(c, "POST /echo" + H + "content-length: 3\r\n\r\nabc", 1)
				expect(t, hears(c, "abc"), "200 OK", "abc")
				says(c, "GET /large" + H + "\r\n")
				expect(t, hears(c, "the end."), "200 OK", string(LARGE[:]))
				// Many at once, and one of them has to wait.
				says(c, "GET /late" + H + "\r\nGET /static" + H + "\r\nGET /" + H + "\r\n", 50)
				all := hears(c, "hello", 3)
				expect(t, all, "200 OK", "hello", "\r\n\r\nat lastHTTP/1.1 200 OK\r\n", fmt.tprintf("%sHTTP/1.1 200 OK\r\n", PAGE))
				// The last answer comes with a goodbye.
				says(c, "GET /" + H + "connection: close\r\n\r\n")
				expect(t, hears(c, "hello"), "200 OK", "hello", "connection: close\r\n")
				for !c.gone { listen(c) }
				testing.expectf(t, c.closed, "%s, %v: no goodbye", maker.name, engine)
				hang_up(c)
			}
			// Everybody gets the certificate for the name that he wants, and at the second door there is only one.
			names := make(map[string]string, context.temp_allocator)
			for x, i in ([5]struct{door: int, name: string}{{1, "a.test"}, {1, "x.b.test"}, {1, "nobody.test"}, {2, "a.test"}, {2, "c.test"}}) {
				hang_up(call(t, s.ports[x.door], x.name))
				names[fmt.tprint(i)] = last_shown()
			}
			testing.expect(t, names["0"] != names["1"] && names["2"] == names["0"] && names["3"] == names["4"] && names["3"] != names["0"], "somebody gets the wrong certificate")
		}
	}
}

@(test)
who_takes_the_wrong_door :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	side, err := tls13.server({certificates = {paper(.P256, {"a.test"})}})
	testing.expect_value(t, err, tls.Error.None)
	defer side.free(side)
	for engine in skadi.Engine {
		s: skadi.Server
		if !open(t, &s, engine, {{tls = side}, {}}) { continue }
		defer finish(&s)
		// `ask` takes the first door, and there everything is TLS.
		expect(t, ask(t, &s, "GET / HTTP/1.1\r\nHost: a\r\n\r\n"), "400 Bad Request", "only https is spoken here\n", "connection: close\r\n")
		testing.expect_value(t, ask(t, &s, ""), "")
		c := new(Caller)
		defer free(c)
		tls13.config_default(&c.config)
		assert(tls13.connect(&c.conn, &c.config, "a.test", context.allocator, 0))
		defer tls13.destroy(&c.conn)
		s.port = s.ports[1]
		expect(t, ask(t, &s, string(buf.bytes(c.conn.out))), "400 Bad Request", "")
	}
}

@(test)
new_certificates_while_it_runs :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	old, new_, half := paper(.P256, {"a.test"}), paper(.Ed25519, {"a.test"}), paper(.P256, {"a.test"})
	half.key = old.key
	for maker in MAKERS {
		side, err := maker.make({certificates = {old}})
		if err == .No_Library { continue }
		s: skadi.Server
		assert(open(t, &s, .Best, {{tls = side}}))
		get :: proc(t: ^testing.T, c: ^Caller) { says(c, "GET / HTTP/1.1\r\nHost: a\r\n\r\n"); expect(t, hears(c, "hello"), "200 OK", "hello") }
		before := call(t, s.port)
		get(t, before)
		was := last_shown()
		testing.expect_value(t, skadi.renew(side, {half}), tls.Error.Key_Does_Not_Fit)
		hang_up(call(t, s.port))
		testing.expect(t, last_shown() == was, "one that is no good was taken")
		testing.expect_value(t, skadi.renew(side, {new_}), tls.Error.None)
		// Every thread has the new one from the next client on, and whoever is in goes on.
		for _ in 0 ..< 6 { c := call(t, s.port); get(t, c); testing.expect(t, last_shown() != was, "the old one is still shown"); hang_up(c) }
		get(t, before)
		hang_up(before)
		finish(&s)
		side.free(side)
	}
}

// Whoever comes again shows his ticket, on whatever thread that is, and the next server with the same seed takes it too.
@(test)
who_comes_again :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	one := paper(.P256, {"a.test"})
	for maker in MAKERS {
		ticket: tls13.Ticket
		again := 0
		for _ in 0 ..< 2 {
			side, err := maker.make({certificates = {one}, seed = {3 = 7}})
			if err == .No_Library { break }
			s: skadi.Server
			assert(open(t, &s, .Best, {{tls = side}}))
			for _ in 0 ..< 4 {
				c := call(t, s.port, ticket = &ticket)
				if c.conn.resumed { again += 1 }
				says(c, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
				expect(t, hears(c, "hello"), "200 OK", "hello")
				hang_up(c)
			}
			finish(&s)
			side.free(side)
			testing.expectf(t, again == 3 || again == 7, "%s: %d came again", maker.name, again)
		}
	}
}

@(test)
https_at_the_end :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	for maker in MAKERS {
		side, err := maker.make({certificates = {paper(.P256, {"a.test"})}})
		if err == .No_Library { continue }
		s: skadi.Server
		assert(open(t, &s, .Best, {{tls = side}}))
		waits, idle, silent := call(t, s.port), call(t, s.port), connect(t, &s)
		says(idle, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		expect(t, hears(idle, "hello"), "200 OK", "hello")
		before := sync.atomic_load(&waiting)
		says(waits, "GET /slow HTTP/1.1\r\nHost: a\r\n\r\n")
		for sync.atomic_load(&waiting) == before { time.sleep(time.Millisecond) }
		skadi.stop(&s)
		for c in ([2]^Caller{idle, waits}) {
			answer := hears(c, "nobody says this")
			testing.expect(t, c.closed, "no goodbye")
			if c == waits { expect(t, answer, "200 OK", "at last", "connection: close\r\n") } else { testing.expect_value(t, answer, "") }
			hang_up(c)
		}
		b: [8]u8
		n, _ := net.recv_tcp(silent, b[:])
		testing.expect(t, n == 0, "who has said nothing goes without a word")
		net.close(silent)
		skadi.wait(&s)
		side.free(side)
	}
	time.sleep(40 * time.Millisecond)      // the thread that answers has to be gone before the memory is counted
}

@(test)
nothing_of_tls_is_left :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	for maker in MAKERS { for engine in skadi.Engine {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, runtime.heap_allocator())
		defer mem.tracking_allocator_destroy(&track)
		papers_, more := paper(.P256, {"a.test"}), paper(.RSA, {"a.test"})
		{
			context.allocator = mem.tracking_allocator(&track)
			side, err := maker.make({certificates = {papers_}})
			if err == .No_Library { continue }
			s: skadi.Server
			if !open(t, &s, engine, {{tls = side}}) { side.free(side); continue }
			{
				context.allocator = runtime.heap_allocator()
				one, other := call(t, s.port), call(t, s.port)
				says(one, "GET /static HTTP/1.1\r\nHost: a\r\n\r\n")
				expect(t, hears(one, string(PAGE[len(PAGE) - 50:])), "200 OK", string(PAGE))
				testing.expect_value(t, skadi.renew(side, {more}), tls.Error.None)
				// When it ends, one is there with half a request, one with half a record, and one with half a hello.
				says(one, "POST /echo HTTP/1.1\r\nHost: a\r\ncontent-length: 9\r\n\r\nabc")
				net.send_tcp(other.socket, {23, 3, 3, 0, 100, 1, 2, 3})
				new_one := connect(t, &s)
				net.send_tcp(new_one, {22, 3, 1, 1, 0, 1, 0, 0, 252, 3, 3})
				time.sleep(5 * time.Millisecond)
				skadi.stop(&s)
				hang_up(one); hang_up(other); net.close(new_one)
			}
			skadi.wait(&s)
			side.free(side)
		}
		for _, x in track.allocation_map { testing.expectf(t, false, "%s, %v: %d bytes are left, from %v", maker.name, engine, x.size, x.location) }
		for x in track.bad_free_array { testing.expectf(t, false, "%s, %v: %v gives back what is not its own", maker.name, engine, x.location) }
	} }
}

// systemd and others open the port themselves and give the socket to the program.
@(test)
a_socket_that_listens_already :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	for engine in skadi.Engine {
		socket, err := net.listen_tcp({net.IP4_Loopback, 0})
		testing.expect(t, err == nil)
		s: skadi.Server
		if skadi.start(&s, {doors = {{socket = int(socket)}}, threads = 2, handler = on_doors, engine = engine}) == .No_Ring { net.close(socket); continue }
		at, _ := net.bound_endpoint(socket)
		testing.expect_value(t, s.port, at.port)
		expect(t, ask(t, &s, "GET / HTTP/1.1\r\nHost: a\r\n\r\n"), "200 OK", "hello")
		finish(&s)
	}
}
