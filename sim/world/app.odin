package world

import "core:fmt"
import "core:strconv"
import "core:strings"
import "core:time"
import core "../../core"
import crew "../../crew"
import h1 "../../h1"

// The app of these worlds. Every answer has something in it that only this request can get, so a client sees when it gets the answer of
// somebody else.
//
//	GET  /now/<id>           an answer at once: now <id>
//	GET  /wait/<us>/<id>     an answer that somebody gives so many microseconds later: wait <id>
//	GET  /ask/<us>/<id>      the database of this thread knows the answer, and takes so long: ask <id>
//	GET  /big/<size>/<id>    a body of this size, made while it is sent. With an even id it lies in memory and stays there
//	POST /echo               the body, as it came
//	     /elsewhere/<id>     not for this server: whoever gets the connection answers elsewhere <id>, whatever the body is

Asked  :: struct { ticket: core.Ticket, id: u32, wait: i64 }
Letter :: struct { ticket: core.Ticket, id: u32, at: i64, given: bool }

app :: proc(q: ^core.Request, r: ^core.Response) {
	word :: proc(rest: ^string) -> string {
		if len(rest) == 0 || rest[0] != '/' { return "" }
		s := rest[1:]
		i := strings.index_byte(s, '/')
		if i < 0 { i = len(s) }
		rest^ = s[i:]
		return s[:i]
	}
	number :: proc(s: string) -> int { x, ok := strconv.parse_int(s, 10); return x if ok else -1 }
	w := here
	rest := h1.path(q)
	if at := strings.last_index_byte(rest, '/'); at > 0 {
		// The number of a request says whose it is.
		if id := number(rest[at + 1:]); id >= 0 && id / 16 < len(w.clients) {
			if c := &w.clients[id / 16]; q.door != c.door || q.tls != (c.tls != nil) { fail(w, "the handler is told that client %d came to door %d, with TLS: %v", id / 16, q.door, q.tls) }
			has_its_turn(w, id / 16)
		}
	}
	// Whoever is called may answer somebody else, too. That is one of this server, or of another thread.
	if len(w.parked) > 0 { answer_the_parked(w) }
	switch word(&rest) {
	case "now":  r.body = transmute([]u8)fmt.tprintf("now %d", number(word(&rest)))      // this memory is gone after the answer
	case "echo": r.body = q.body
	case "wait":
		wait, id := i64(number(word(&rest))), u32(number(word(&rest)))
		append(&w.asked, Asked{core.later(r), id, wait})
	case "ask":
		takes, id := i64(number(word(&rest))), u32(number(word(&rest)))
		ask_database(w, core.later(r), id, takes)
	case "big":
		r.size = number(word(&rest))
		r.from = rawptr(uintptr(number(word(&rest))))
		r.fill = proc(from: rawptr, at: int, to: []u8) { for &b, i in to { b = big_byte(u32(uintptr(from)), at + i) } }
		if id := int(uintptr(r.from)); id % 2 == 0 && id < len(stills) && r.size <= len(stills[id]) {
			r.from, r.still = &stills[id], true
			r.fill = proc(from: rawptr, at: int, to: []u8) { copy(to, ([^]u8)(from)[at:][:len(to)]) }
		}
	case: r.status = 404
	}
}

// has_its_turn: a request is answered, and all the others whose requests are there wait for longer.
@(private)
has_its_turn :: proc(w: ^World, who: int) {
	w.clients[who].called += 1
	w.clients[who].passed = 0
	for &c, i in w.clients {
		if c.fair == 0 || i == who || c.state != .Talking || c.called == len(c.wants) || w.socks[c.sock].arrived < c.wants[c.called].end { continue }
		c.passed += 1
		if c.passed > c.fair { fail(w, "the request of client %d is there, and %d others are answered before it", i, c.passed); return }
	}
}

// takes hears of each request when its head is there.
takes :: proc(q: ^core.Request) -> bool { return !strings.has_prefix(h1.path(q), "/elsewhere/") }

// PATIENT is how long somebody else keeps a connection for a client that does not go.
@(private)
PATIENT :: 5000

// somebody_else goes on with a connection that the server has given away. He has to get everything from the beginning of his request on, and nothing
// of the server may be left at this descriptor. He gives this one answer, says that it is the last one, and listens until the client goes.
somebody_else :: proc(fd: i32, door: int, head, rest: []u8) {
	w := here
	context = w.normal
	if w.failure != "" { return }
	if fd < 0 || w.fds[fd] == NOBODY || w.fds[fd] >= LINES { fail(w, "descriptor %d is given away, and is no client's", fd); return }
	sock := w.fds[fd]
	s := &w.socks[sock]
	c := &w.clients[s.client]
	if w.telling { tell(w, "server  gives client %d away, with %d and %d bytes", s.client, len(head), len(rest)) }
	// Only the program waits, for a descriptor of its own that had this number before.
	for f in w.flights { if f.used && f.op.kind != .Wait && (f.sock == sock || !f.began && has_descriptor(f.op) && f.op.fd == fd) { fail(w, "client %d is given away, and the kernel still has %v for it", s.client, f.op.kind); return } }
	if w.f.by_ready {
		if f := w.engine.fds[fd]; f.reads || f.sends || f.watched || f.readable || f.hup { fail(w, "client %d is given away, and the server still thinks of its descriptor", s.client); return }
		if w.watches[fd].on { fail(w, "client %d is given away, and the kernel still tells the server of it", s.client); return }
	}
	mine: ^Want
	for &k in c.wants { if k.kind == .Elsewhere || k.kind == .Elsewhere_With_A_Body { mine = &k; break } }
	if mine == nil || c.tls != nil || door != c.door { fail(w, "client %d is given away at door %d, and nobody has asked for that", s.client, door); return }
	sent := c.wire[mine.begin:s.read]
	if len(head) + len(rest) != len(sent) || string(sent[:len(head)]) != string(head) || string(sent[len(head):]) != string(rest) {
		fail(w, "client %d is given away with %q and %q, and has said %q", s.client, string(head), string(rest), string(sent))
		return
	}
	s.elsewhere = true
	plan(w, w.now + PATIENT, .Elsewhere, sock)
	if s.reset || s.shut { return }
	text: [32]u8
	body := fmt.bprintf(text[:], "elsewhere %d", mine.id)
	if s.delivered == len(s.stream) { c.moved_at = w.now }
	append(&s.stream, fmt.tprintf("HTTP/1.1 200 OK\r\ncontent-length: %d\r\nconnection: close\r\n\r\n%s", len(body), body))
	s.shut = true
	deliver(w, sock)
}

// he_goes: somebody else closes the connection. The server does not hear of it, so a door that waits for a descriptor finds out when its pause is over.
he_goes :: proc(w: ^World, sock: int) {
	s := &w.socks[sock]
	if s.gone { return }
	if free_fd(w) < 0 { w.room_at = w.now + 50_000 + w.f.tolerance }
	w.fds[s.fd] = NOBODY
	let_go(w, sock)
}

// What the bodies that stay are made of: the first bytes of the answer of each even id.
@(private)
stills: [128][4096]u8

@(private)
@(init)
make_stills :: proc "contextless" () { for &s, id in stills { for &b, at in s { b = big_byte(u32(id), at) } } }

// stays says whether all of these bytes are of a body that stays. That memory is never given back.
stays :: proc(p: []u8) -> bool {
	base, at := uintptr(&stills), uintptr(raw_data(p))
	return at >= base && at + uintptr(len(p)) <= base + size_of(stills)
}

// big_byte is the byte at one place of a large answer.
big_byte :: #force_inline proc "contextless" (id: u32, at: int) -> u8 { return u8(33 + (u32(at) * 7 + u32(at) >> 5 + id * 31) % 90) }

microseconds :: #force_inline proc "contextless" (us: i64) -> time.Duration { return time.Duration(us * 1000) }

// send_letters: whoever has said that his answer comes later gets it when its time has come.
send_letters :: proc(w: ^World) {
	for a in w.asked { plan(w, w.now + a.wait + lag(w), .Answer, len(w.tickets)); append(&w.tickets, Letter{a.ticket, a.id, w.now + a.wait, false}) }
	clear(&w.asked)
}

// answer_it: the time of an answer has come. Mostly another thread gives it, which has no loop of its own. But sometimes the handler of
// another request does it, or somebody who is called by a loop, whoever comes first. When nobody comes, it is the other thread after all.
answer_it :: proc(w: ^World, i: int) {
	x := &w.tickets[i]
	if x.given { return }
	if late := w.now - x.at; late < 0 { fail(w, "an answer is given %d us before its time", -late); return }
	for p, k in w.parked {
		if p != i { continue }
		ordered_remove(&w.parked, k)
		x.given = true
		give_answer(w, x.ticket, x.id, "wait")
		return
	}
	if pick(&w.c, 3) == 1 {
		append(&w.parked, i)
		plan(w, w.now + (300 if w.c.small else i64(pick(&w.c, 2000))), .Answer, i)
		return
	}
	x.given = true
	give_answer(w, x.ticket, x.id, "wait")
}

answer_the_parked :: proc(w: ^World) {
	for len(w.parked) > 0 { x := &w.tickets[pop(&w.parked)]; x.given = true; give_answer(w, x.ticket, x.id, "wait") }
}

// give_answer is called from anywhere: on the thread of the client, on another one, or on one that has no loop. The answer has to arrive soon.
give_answer :: proc(w: ^World, ticket: core.Ticket, id: u32, word: string, status := 200) {
	text: [32]u8
	r := core.Response{status = status, type = "text/plain"}
	if status == 200 { r.body = transmute([]u8)fmt.bprintf(text[:], "%s %d", word, id) }
	if w.telling { tell(w, "program answers %d: %d", id, status) }
	append(&w.letters, Letter{ticket, id, w.now, true})
	crew.answer(ticket, r, allocator_of(&w.papers))
	// Whoever answers twice does nothing the second time.
	if chance(&w.c, 12) { crew.answer(ticket, r, allocator_of(&w.papers)) }
	// Nobody may look at this any more.
	text = 'x'
}

// letters_arrived looks whether the clients of this thread have got what was given to them.
letters_arrived :: proc(w: ^World) {
	n := 0
	for x in w.letters {
		if x.ticket.server != w.server { w.letters[n] = x; n += 1; continue }
		c := &w.server.conns[x.ticket.user.slot]
		if c.gen & 0xffffff == x.ticket.user.gen && c.turn == x.ticket.turn && c.waiting {
			if late := w.now - x.at; late > w.f.tolerance && !w.stalled { fail(w, "the answer %d was given %d us ago, and its client still waits for it", x.id, late); return }
			w.letters[n] = x
			n += 1
		} else if k := socket_of(w, x.ticket.user.slot); k != nil && c.gen & 0xffffff == x.ticket.user.gen { k.last_ask = max(k.last_ask, w.now) }
	}
	resize(&w.letters, n)
}
