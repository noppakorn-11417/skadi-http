package world

import "core:fmt"
import "core:strconv"
import "core:strings"
import core "../../core"
import h1 "../../h1"
import io "../../io"

// The app of these worlds. Every answer has something in it that only this request can get, so a client sees when it gets the answer of
// somebody else.
//
//	GET  /now/<id>           an answer at once: now <id>
//	GET  /wait/<us>/<id>     an answer that comes so many microseconds later: wait <id>
//	GET  /big/<size>/<id>    a body of this size, made while it is sent. With an even id it lies in memory and stays there
//	POST /echo               the body, as it came

Asked  :: struct { ticket: core.Ticket, id: u32, wait: i64 }
Letter :: struct { ticket: core.Ticket, id: u32, at: i64 }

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
	rest := h1.path(q)
	switch word(&rest) {
	case "now":  r.body = transmute([]u8)fmt.tprintf("now %d", number(word(&rest)))      // this memory is gone after the answer
	case "echo": r.body = q.body
	case "wait":
		wait, id := i64(number(word(&rest))), u32(number(word(&rest)))
		append(&here.asked, Asked{core.later(r), id, wait})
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

// asked: whoever said that his answer comes later gets it when its time has come.
send_letters :: proc(w: ^World) {
	for a in w.asked { plan(w, w.now + a.wait + lag(w), .Answer, len(w.tickets)); append(&w.tickets, Letter{a.ticket, a.id, w.now + a.wait}) }
	clear(&w.asked)
}

// read_letters gives them to the server, before anything else.
read_letters :: proc(w: ^World) {
	for x in w.letters {
		if k := socket_of(w, x.ticket.user.slot); k != nil { k.last_ask = w.now }
		if late := w.now - x.at; late < 0 || late > w.f.tolerance && !w.stalled { fail(w, "an answer comes %d us after its time", late) }
		text: [32]u8
		r := core.Response{status = 200, body = transmute([]u8)fmt.bprintf(text[:], "wait %d", x.id)}
		core.answer(&w.server, w.now, x.ticket, &r)
		// Whoever answers twice does nothing the second time.
		if chance(&w.c, 12) { core.answer(&w.server, w.now, x.ticket, &r) }
	}
	clear(&w.letters)
}

@(private) _ :: io.NOT_FOUND
