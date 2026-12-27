// The app that the judges ask. It only uses what the library offers to everybody.
//
//	judge <port> [ready|ring] [threads <how many>] [idle <seconds>]
//
//	GET  /now/<id>             now <id>
//	GET  /wait/<us>/<id>       wait <id>, so many microseconds later and from another thread
//	GET  /big/<size>/<id>      a long body
//	POST /echo                 the body, as it came
//	GET  /baseline11?a=1&b=2   the sum. With POST the body is a third number
//	     /spec                 hello, and with POST the body
//	     /spec/headers         the fields of the request, one on each line, without those that are secret
package judge

import "core:container/priority_queue"
import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"
import skadi "../.."

main :: proc() {
	config := skadi.Config{port = 8080, handler = handler}
	if len(os.args) > 1 { config.port, _ = strconv.parse_int(os.args[1]) }
	for a, i in os.args {
		switch a {
		case "ready":   config.engine = .Ready
		case "ring":    config.engine = .Ring
		case "threads": config.threads, _ = strconv.parse_int(os.args[i + 1])
		case "idle":    n, _ := strconv.parse_int(os.args[i + 1]); config.idle = time.Duration(n) * time.Second
		}
	}
	priority_queue.init(&clock.queue, proc(a, b: Late) -> bool { return a.at._nsec < b.at._nsec }, priority_queue.default_swap_proc(Late))
	t := thread.create_and_start(answer_later)
	err := skadi.serve(config)
	sync.atomic_store(&clock.over, true)
	sync.cond_signal(&clock.rings)
	thread.join(t)
	thread.destroy(t)
	if err != nil { fmt.eprintln("skadi:", err); os.exit(1) }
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
		sync.guard(&clock.lock)
		priority_queue.push(&clock.queue, Late{skadi.later(r), time.time_add(time.now(), time.Duration(wait) * time.Microsecond), id})
		sync.cond_signal(&clock.rings)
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
clock: struct { lock: sync.Mutex, rings: sync.Cond, queue: priority_queue.Priority_Queue(Late), over: bool }

// answer_later is the thread that stands for a database.
answer_later :: proc() {
	sync.lock(&clock.lock)
	defer sync.unlock(&clock.lock)
	for !sync.atomic_load(&clock.over) {
		if priority_queue.len(clock.queue) == 0 { sync.cond_wait_with_timeout(&clock.rings, &clock.lock, 100 * time.Millisecond); continue }
		next := priority_queue.peek(clock.queue)
		if left := time.diff(time.now(), next.at); left > 0 { sync.cond_wait_with_timeout(&clock.rings, &clock.lock, left); continue }
		priority_queue.pop(&clock.queue)
		sync.unlock(&clock.lock)
		text: [32]u8
		r: skadi.Response
		skadi.text(&r, fmt.bprintf(text[:], "wait %d", next.id))
		skadi.answer(next.ticket, r)
		sync.lock(&clock.lock)
	}
}
