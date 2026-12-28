package world

import core "../../core"
import loop "../../loop"

// Line is a descriptor that is not a client's, such as the connection to a database. Whoever has it reads and writes it himself, and only asks
// the loop when that is worth a try. Its number comes from the same table as those of the clients, so the next client can have it.
Line :: struct {
	fd:      i32,                  // -1: it is closed
	side:    int,                  // the thread that has it
	busy:    bool,                 // it belongs to the one in busybody.odin
	refs:    int,                  // so many waits have begun with it, and have not ended
	can:     [loop.Way]bool,       // whether something can be read, or written, at this moment
	since:   [loop.Way]i64,        // and since when that is so
	was:     [loop.Way]i64,        // until when it was so the last time
	reset:   bool,                 // nothing will ever go either way
	file:    bool,                 // it is a file, which always can. epoll does not take those
	refused: bool,                 // the kernel had no memory for somebody who wanted to wait for it
	answers: int,                  // of the database, so many are there to be read
	ends:    bool,                 // and behind them there is the end
	last:    i64,                  // when the last of them is to come
}

open_line :: proc(w: ^World, file := false) -> int {
	pass(w)
	fd := free_fd(w, true)
	// They may not move: somebody could look at one while another is opened.
	if fd < 0 || len(w.lines) == cap(w.lines) { return -1 }
	append(&w.lines, Line{fd = i32(fd), side = w.t.number, can = {.In = file, .Out = true}, since = {.In = w.now, .Out = w.now}, was = {.In = -1, .Out = -1}, file = file})
	w.fds[fd] = LINES + len(w.lines) - 1
	if w.telling { tell(w, "program opens line %d%s", fd, ", which is a file" if file else "") }
	return len(w.lines) - 1
}

// close_line is a call to the kernel. Whoever still waits for it has made a mistake, and the program here makes none.
close_line :: proc(w: ^World, i: int) {
	pass(w)
	x := &w.lines[i]
	if x.fd < 0 { fail(w, "line %d is closed a second time", i); return }
	if w.telling { tell(w, "program closes line %d", x.fd) }
	w.fds[x.fd] = NOBODY
	for &t in w.sides[:w.f.threads] { t.listens[x.fd] = {} }
	x.fd = -1
}

// set_line changes whether something can be read or written, and the kernel says so to whoever waits.
set_line :: proc(w: ^World, i: int, way: loop.Way, can: bool) {
	x := &w.lines[i]
	if x.file || x.can[way] == can { return }
	x.can[way] = can
	if can { x.since[way] = w.now } else { x.was[way] = w.now }
	if can { line_changed(w, i) }
}

@(private)
line_changed :: proc(w: ^World, i: int) {
	fd := w.lines[i].fd
	for &f, k in w.flights { if f.used && !f.planned && f.op.kind == .Wait && f.sock == LINES + i { go_again(w, k) } }
	if fd < 0 { return }
	for &t in w.sides[:w.f.threads] {
		if in_, out, hup := can_say(w, int(fd), &t.listens[fd]); (in_ || out || hup) && !t.running { wake(w, &t, w.now + lag(w)) }
	}
}

// ---- A database ----
//
// Every thread has a connection of its own, as a program has them. The question of a client goes there, its answer comes back through the
// loop of the same thread, and answers come in the order of the questions. Now and then the connection ends, or an answer takes too long.
// Then everybody who waits hears that, and the next question goes over a new connection.

Database :: struct {
	line:    int,                 // -1: there is no connection
	stays:   bool,                // it watches the line, and does not ask anew each time
	limit:   i64,                 // so long it waits for an answer, when it asks anew each time
	reads:   loop.Ref,
	writes:  loop.Ref,
	waiting: [dynamic]Question,
}
Question :: struct { ticket: core.Ticket, id: u32, takes: i64, sent: bool }

@(private)
ask_database :: proc(w: ^World, ticket: core.Ticket, id: u32, takes: i64) {
	d := &w.db
	l := &w.t.m.loop
	if d.line < 0 {
		d.line = open_line(w)
		if d.line < 0 { fail(w, "there is no number for a line"); return }
		d.stays = pick(&w.c, 2) == 1
		limits := [3]i64{0, 30_000, 4000}
		d.limit = limits[pick(&w.c, 3)]
		d.reads = {}
		if d.stays { d.reads = loop.watch(l, w.lines[d.line].fd, .In, w.t.number, database_says) }
		// It takes a moment until the first question can be written.
		if chance(&w.c, w.f.breaks) { set_line(w, d.line, .Out, false); plan(w, w.now + travel(w), .Line, d.line, ROOM) }
	}
	append(&d.waiting, Question{ticket, id, takes, false})
	write_questions(w)
	if !d.stays && !loop.is_there(l, d.reads) { wait_for_database(w) }
}

@(private) ROOM, END, RESET :: 0, -1, -2

@(private)
wait_for_database :: proc(w: ^World) {
	w.db.reads = loop.wait_for(&w.t.m.loop, w.lines[w.db.line].fd, .In, w.t.number, database_says, limit = microseconds(w.db.limit))
}

// write_questions sends what has not been sent. When the line takes nothing, it waits for that.
@(private)
write_questions :: proc(w: ^World) {
	d := &w.db
	x := &w.lines[d.line]
	for &q in d.waiting {
		if q.sent { continue }
		if !x.can[.Out] {
			if !loop.is_there(&w.t.m.loop, d.writes) {
				d.writes = loop.wait_for(&w.t.m.loop, x.fd, .Out, w.t.number, proc(who: int, e: loop.Event) {
					w := here
					if who != w.t.number { fail(w, "the database of thread %d is written to by another one", who); return }
					if e == .Failed && w.db.line >= 0 && w.lines[w.db.line].refused { hang_up(w); return }
					// Another question may have used the room before this was called. Then it waits once more.
					if e != .Ready { fail(w, "nobody can wait until the database takes something: %v", e); return }
					write_questions(w)
				})
			}
			return
		}
		q.sent = true
		if x.ends || x.reset { continue }      // whoever writes there does not see that yet
		x.last = max(x.last, w.now + travel(w) + q.takes)
		if chance(&w.c, w.f.breaks) { plan(w, x.last, .Line, d.line, END if pick(&w.c, 2) == 0 else RESET); return }
		plan(w, x.last, .Line, d.line, 1)
		if chance(&w.c, w.f.breaks) { set_line(w, d.line, .Out, false); plan(w, w.now + travel(w), .Line, d.line, ROOM) }
	}
}

// line_goes_on: something comes from the other side.
line_goes_on :: proc(w: ^World, i, what: int) {
	x := &w.lines[i]
	if x.fd < 0 { return }
	if w.telling { tell(w, "line %d  %s", x.fd, "has room" if what == ROOM else "ends" if what == END else "is reset" if what == RESET else "gets an answer") }
	switch what {
	case ROOM:  set_line(w, i, .Out, true)
	case END:   x.ends = true; set_line(w, i, .In, true)
	case RESET: x.reset, x.ends = true, true; set_line(w, i, .In, true); set_line(w, i, .Out, true)
	case:       x.answers += what; set_line(w, i, .In, true)
	}
}

@(private)
database_says :: proc(who: int, e: loop.Event) {
	w := here
	d := &w.db
	if who != w.t.number { fail(w, "the database of thread %d answers on another one", who); return }
	if d.line < 0 { fail(w, "the connection to the database is closed, and somebody is called for it"); return }
	x := &w.lines[d.line]
	switch e {
	case .Failed:
		if !x.refused { fail(w, "nobody can wait for the database"); return }
		hang_up(w)
	case .Late:
		if d.stays || d.limit == 0 { fail(w, "the database is too late, and nobody has said when that is") }
		// Something may still come while the wait is ended. But there has to be a look first.
		if x.can[.In] && x.since[.In] < w.looked { fail(w, "the database is too late, and its answer is there") }
		hang_up(w)
	case .Ready:
		pass(w)
		n := x.answers
		x.answers = 0
		if !x.ends { set_line(w, d.line, .In, false) }
		for _ in 0 ..< n {
			if len(d.waiting) == 0 { fail(w, "the database answers, and nobody has asked"); return }
			q := d.waiting[0]
			ordered_remove(&d.waiting, 0)
			give_answer(w, q.ticket, q.id, "ask")
		}
		if x.ends { hang_up(w); return }
		// An answer makes room for the next request of the same client, and that one may have asked already.
		if !d.stays && len(d.waiting) > 0 && !loop.is_there(&w.t.m.loop, d.reads) { wait_for_database(w) }
	}
}

// hang_up closes the connection. Whoever has asked something hears that there will be no answer.
@(private)
hang_up :: proc(w: ^World) {
	d := &w.db
	if d.line < 0 { return }
	loop.take_back(&w.t.m.loop, d.reads)
	loop.take_back(&w.t.m.loop, d.writes)
	close_line(w, d.line)
	d.line, d.reads, d.writes = -1, {}, {}
	// The next request of the same client may ask something at once, over a new connection. That comes behind them.
	for &q in d.waiting { q.sent = true }
	// Odin looks at the end of a range each time.
	n := len(d.waiting)
	for _ in 0 ..< n {
		q := d.waiting[0]
		ordered_remove(&d.waiting, 0)
		w.gone_asks[q.id] = true
		give_answer(w, q.ticket, q.id, "", 503)
	}
}

// the_database_is_heard: what has come from it does not lie there for long.
the_database_is_heard :: proc(w: ^World) {
	d := &w.db
	if d.line < 0 || w.stalled { return }
	x := &w.lines[d.line]
	if late := w.now - x.since[.In]; x.can[.In] && late > w.f.tolerance && loop.is_there(&w.t.m.loop, d.reads) { fail(w, "the database has said something %d us ago, and nobody is called", late) }
}

