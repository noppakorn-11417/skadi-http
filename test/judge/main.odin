// The app that the judges ask. It only uses what the library offers to everybody.
//
//	judge <port> [ready|ring] [threads <how many>] [idle <seconds>] [tls <folder> [openssl]]
//
// With `tls` there is a second door at the next port. Its certificates come into that folder, for whoever wants to trust them: 0.pem is for localhost,
// 1.pem, which is an old one with RSA, for c.test, and both.pem is both.
//
//	GET  /now/<id>             now <id>
//	GET  /wait/<us>/<id>       wait <id>, so many microseconds later: from another thread, from the loop of this one, or over a connection
//	                           to somebody who thinks for so long, as a database does. The id says which
//	GET  /big/<size>/<id>      a long body
//	POST /echo                 the body, as it came
//	GET  /baseline11?a=1&b=2   the sum. With POST the body is a third number
//	     /spec                 hello, and with POST the body
//	     /spec/headers         the fields of the request, one on each line, without those that are secret
package judge

import "core:container/priority_queue"
import "core:fmt"
import "core:net"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"
import skadi "../.."
import "../../openssl"
import "../../tls13"
import "../papers"

main :: proc() {
	config := skadi.Config{port = 8080, handler = handler}
	folder, library := "", false
	if len(os.args) > 1 { config.port, _ = strconv.parse_int(os.args[1]) }
	for a, i in os.args {
		switch a {
		case "ready":   config.engine = .Ready
		case "ring":    config.engine = .Ring
		case "threads": config.threads, _ = strconv.parse_int(os.args[i + 1])
		case "idle":    n, _ := strconv.parse_int(os.args[i + 1]); config.idle = time.Duration(n) * time.Second
		case "tls":     folder = os.args[i + 1]
		case "openssl": library = true
		}
	}
	side: ^skadi.Side
	if folder != "" {
		mine := [2]skadi.Certificate{papers.make_one(.P256, {"localhost"}), papers.make_one(.RSA, {"c.test"})}
		for x, i in mine { assert(os.write_entire_file(fmt.tprintf("%s/%d.pem", folder, i), x.chain) == nil, "the folder is not there") }
		assert(os.write_entire_file(fmt.tprintf("%s/both.pem", folder), strings.concatenate({string(mine[0].chain), string(mine[1].chain)}, context.temp_allocator)) == nil)
		bad: skadi.TLS_Error
		if library { side, bad = openssl.server({certificates = mine[:]}) } else { side, bad = tls13.server({certificates = mine[:]}) }
		if bad != nil { fmt.eprintln("no TLS:", bad); os.exit(1) }
		for x in mine { skadi.delete_certificate(x) }
	}
	doors := [2]skadi.Door{{port = config.port}, {port = config.port + 1, tls = side}}
	config.doors = doors[:2 if side != nil else 1]
	if config.threads == 0 { config.threads = os.get_processor_core_count() }
	config.begins, config.ends = begins, ends
	listener, _ := net.listen_tcp({net.IP4_Loopback, 0})
	bound, _ := net.bound_endpoint(listener)
	database = bound
	others := thread.create_and_start_with_poly_data2(listener, config.threads, answer_the_lines)
	priority_queue.init(&clock.queue, proc(a, b: Late) -> bool { return a.at._nsec < b.at._nsec }, priority_queue.default_swap_proc(Late))
	t := thread.create_and_start(answer_later)
	err := skadi.serve(config)
	sync.atomic_store(&clock.over, true)
	sync.cond_signal(&clock.rings)
	thread.join(t)
	thread.destroy(t)
	if err != nil { fmt.eprintln("skadi:", err); os.exit(1) }
	thread.join(others)
	thread.destroy(others)
	net.close(listener)
	if side != nil { side.free(side) }
}

handler :: proc(q: ^skadi.Request, r: ^skadi.Response) {
	word :: proc(rest: ^string) -> string {
		if len(rest) == 0 || rest[0] != '/' { return "" }
		s := rest[1:]
		i := strings.index_byte(s, '/')
		if i < 0 { i = len(s) }
		rest^ = s[i:]
		return s[:i]
	}
	number :: proc(s: string) -> int { x, ok := strconv.parse_int(s, 10); return x if ok else -1 }
	no :: proc(r: ^skadi.Response, status: int, allow := "") { r.status = status; if allow != "" { skadi.header(r, "allow", allow) } }

	method, rest := skadi.method(q), skadi.path(q)
	reads := method == "GET" || method == "HEAD"
	if rest == "*" { no(r, 204); return }
	switch word(&rest) {
	case "now":
		if !reads { no(r, 405, "GET, HEAD"); return }
		skadi.text(r, fmt.tprintf("now %d", number(word(&rest))))
	case "wait":
		if !reads { no(r, 405, "GET, HEAD"); return }
		wait, id := number(word(&rest)), number(word(&rest))
		x := Late{skadi.later(r), time.time_add(time.now(), time.Duration(wait) * time.Microsecond), id}
		switch id % 3 {
		case 0:
			sync.guard(&clock.lock)
			priority_queue.push(&clock.queue, x)
			sync.cond_signal(&clock.rings)
		case 1: skadi.after(skadi.here(), time.Duration(wait) * time.Microsecond, new_clone(x), proc(x: ^Late) { answer(x^); free(x) })
		case:
			append(&line.waiting, x.ticket)
			question := Question{x.at, id}
			net.send_tcp(line.fd, ([^]u8)(&question)[:size_of(question)])
		}
	case "big":
		if !reads { no(r, 405, "GET, HEAD"); return }
		size, id := number(word(&rest)), number(word(&rest))
		r.type, r.size, r.from = "text/plain", size, rawptr(uintptr(id))
		r.fill = proc(from: rawptr, at: int, to: []u8) { for &b, i in to { b = u8(33 + (u32(at + i) * 7 + u32(at + i) >> 5 + u32(uintptr(from)) * 31) % 90) } }
	case "echo":
		if method != "POST" { no(r, 405, "POST"); return }
		skadi.bytes(r, "application/octet-stream", q.body)
	case "baseline11":
		if !reads && method != "POST" { no(r, 405, "GET, HEAD, POST"); return }
		a, ok1 := skadi.param(q, "a")
		b, ok2 := skadi.param(q, "b")
		x, ok3 := strconv.parse_int(a, 10)
		y, ok4 := strconv.parse_int(b, 10)
		z, ok5 := 0, true
		if method == "POST" { z, ok5 = strconv.parse_int(string(q.body), 10) }
		if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 { no(r, 400); return }
		skadi.text(r, fmt.tprint(x + y + z))
	case "spec":
		if !reads && method != "POST" { no(r, 405, "GET, HEAD, POST"); return }
		if rest == "/headers" {
			b := strings.builder_make(context.temp_allocator)
			for i in 0 ..< int(q.count) {
				name, value := skadi.field(q, i)
				if strings.equal_fold(name, "cookie") || strings.equal_fold(name, "authorization") || strings.equal_fold(name, "proxy-authorization") { continue }
				fmt.sbprintf(&b, "%s: %s\n", name, value)
			}
			skadi.text(r, strings.to_string(b))
		} else if rest == "" { if method == "POST" { skadi.bytes(r, "text/plain", q.body) } else { skadi.text(r, "hello") } } else { no(r, 404) }
	case: no(r, 404)
	}
}

Late :: struct { ticket: skadi.Ticket, at: time.Time, id: int }

answer :: proc(x: Late) {
	text: [32]u8
	r: skadi.Response
	skadi.text(&r, fmt.bprintf(text[:], "wait %d", x.id))
	skadi.answer(x.ticket, r)
}

clock: struct { lock: sync.Mutex, rings: sync.Cond, queue: priority_queue.Priority_Queue(Late), over: bool }

// answer_later is another thread.
answer_later :: proc() {
	sync.lock(&clock.lock)
	defer sync.unlock(&clock.lock)
	for !sync.atomic_load(&clock.over) {
		if priority_queue.len(clock.queue) == 0 { sync.cond_wait_with_timeout(&clock.rings, &clock.lock, 100 * time.Millisecond); continue }
		next := priority_queue.peek(clock.queue)
		if left := time.diff(time.now(), next.at); left > 0 { sync.cond_wait_with_timeout(&clock.rings, &clock.lock, left); continue }
		priority_queue.pop(&clock.queue)
		sync.unlock(&clock.lock)
		answer(next)
		sync.lock(&clock.lock)
	}
}

// Line is the connection that each thread has to the database. The answers come in the order of the questions.
Line     :: struct { fd: net.TCP_Socket, watch: skadi.Ref, waiting: [dynamic]skadi.Ticket, half: [size_of(Question)]u8, have: int }
Question :: struct { at: time.Time, id: int }
@(thread_local) line: Line
database: net.Endpoint

begins :: proc(l: ^skadi.Loop) {
	fd, err := net.dial_tcp(database)
	if err != nil { fmt.eprintln("the database is not there:", err); os.exit(1) }
	net.set_blocking(fd, false)
	line.fd = fd
	line.watch = skadi.watch(l, fd, .In, proc(e: skadi.Event) {
		for {
			n, err := net.recv_tcp(line.fd, line.half[line.have:])
			if err != nil || n <= 0 { return }
			line.have += n
			if line.have < len(line.half) { continue }
			line.have = 0
			answer({ticket = pop_front(&line.waiting), id = (^Question)(&line.half)^.id})
		}
	})
}

ends :: proc(l: ^skadi.Loop) {
	skadi.take_back(l, line.watch)
	net.close(line.fd)
	delete(line.waiting)
}

// answer_the_lines is the database. It has a thread for each connection, and gives back every question when its time has come.
answer_the_lines :: proc(listener: net.TCP_Socket, connections: int) {
	threads := make([]^thread.Thread, connections)
	defer delete(threads)
	for &x in threads {
		fd, _, err := net.accept_tcp(listener)
		if err != nil { return }
		x = thread.create_and_start_with_poly_data(fd, proc(fd: net.TCP_Socket) {
			defer net.close(fd)
			questions: [64]Question
			bytes, have := ([^]u8)(&questions)[:size_of(questions)], 0
			for {
				n, err := net.recv_tcp(fd, bytes[have:])
				if err != nil || n <= 0 { return }
				have += n
				whole := have / size_of(Question)
				for &q in questions[:whole] {
					if left := time.diff(time.now(), q.at); left > 0 { time.sleep(left) }
					net.send_tcp(fd, ([^]u8)(&q)[:size_of(q)])
				}
				copy(bytes, bytes[whole * size_of(Question):have])
				have -= whole * size_of(Question)
			}
		})
	}
	for x in threads { thread.join(x); thread.destroy(x) }
}
