package world

import "core:time"
import engine "../../engine"
import loop "../../loop"

// Somebody who does anything with the words of a loop that one can do, on every thread and at any time. Whatever a loop promises is written
// down here when it is asked for, and looked at when it is kept:
//
//	next      once, after this round and before the thread sleeps
//	after     once, never too early and not much too late
//	wait_for  once. Ready: it was so at some time since then. Late: it is not so now, and the limit is up
//	watch     again and again, for as long as it is so
//	tell      once, in the order in which the same one has told it, when `tell` has said yes. Never, when it has said no
//	take_back says yes when somebody would have been called, and then nobody is
//
// At the end every place in the loop is free again, but for those that the kernel still has.

Promise :: struct {
	kind:   enum u8 { Next, After, Wait, Watch, Letter },
	state:  enum u8 { Open, Kept, Taken_Back, Gone },     // Gone: the loop has come to its end before that
	side:   int,           // on which thread
	ref:    loop.Ref,
	made:   i64,
	phase:  int,           // of that thread, see World.phase
	due:    i64,           // not earlier than that, or for a wait not later. 0: there is no limit
	line:   int,
	way:    loop.Way,
	number: int,           // of a letter: which one of those that came from the same one
	from:   int,           // and who that was: the number of the thread, or MOST_THREADS
	heard:  i64,           // when somebody was called for it last
	frees:  bool,          // the thread is not needed any more after it
}

// tell_somebody is one deed: somebody has something for one of the threads. He may be on another one, or on none.
tell_somebody :: proc(w: ^World, _: int) {
	from := MOST_THREADS
	if pick(&w.c, 3) == 1 {
		// Another thread does it, if it has nothing else to do at this moment.
		from = pick(&w.c, w.f.threads)
		if t := &w.sides[from]; t.running || t.over || w.now < t.sleeps { from = MOST_THREADS }
	}
	to := pick(&w.c, w.f.threads)
	was := enter(w, from if from < MOST_THREADS else -1)
	defer enter(w, was)
	write_to(w, from, to)
	if from < MOST_THREADS && pick(&w.c, 2) == 1 { write_to(w, from, to) }
}

@(private)
write_to :: proc(w: ^World, from, to: int) {
	if len(w.promises) == cap(w.promises) { return }
	other := &w.members[to].loop
	id := len(w.promises)
	append(&w.promises, Promise{kind = .Letter, side = to, made = w.now, from = from, number = w.told[from][to], line = -1})
	over, closing := w.sides[to].over, w.sides[to].closing
	if loop.tell(other, id, proc(id: int) { keep(id, .Ready) }) {
		w.told[from][to] += 1
		if over { fail(w, "thread %d has come to its end, and still takes a letter", to) }
	} else {
		w.promises[id].state = .Gone
		if !closing { fail(w, "thread %d does not take a letter, and it is there", to) }
	}
	if w.telling { tell(w, "somebody tells thread %d something (%d)%s", to, id, ", but that one is gone" if w.promises[id].state == .Gone else "") }
}

// keep is what every one of them calls.
@(private)
keep :: proc(id: int, e: loop.Event) {
	w := here
	context = w.normal
	if w.failure != "" { return }
	p := &w.promises[id]
	t := w.t
	l := &t.m.loop
	late := w.now - max(p.made, p.due)
	if w.telling { tell(w, "called  for %v (%d): %v", p.kind, id, e) }
	switch {
	case p.side != t.number: fail(w, "somebody is called on thread %d, and wanted that on thread %d", t.number, p.side)
	case loop.here() != l:   fail(w, "somebody is called, and does not know on which thread")
	case p.state == .Taken_Back: fail(w, "%v (%d) was taken back, and somebody is called for it", p.kind, id)
	case p.state != .Open:   fail(w, "somebody is called for %v (%d) a second time", p.kind, id)
	case p.kind != .Watch && p.kind != .Letter && loop.is_there(l, p.ref): fail(w, "somebody is called for %v (%d), and it is still there", p.kind, id)
	}
	if w.failure != "" { return }
	if p.kind != .Watch { p.state = .Kept }
	switch p.kind {
	case .Next:
		// What is put off while a round goes on comes at its end. What is put off then comes at the end of the next one.
		if want := p.phase + (1 if p.phase % 2 == 0 else 2); t.phase != want && !t.closing { fail(w, "what was put off (%d) comes in part %d of a round and not in part %d", id, t.phase, want) }
	case .After:
		if late < 0 { fail(w, "after (%d) comes %d us too early", id, -late) }
		if late > w.f.tolerance && !w.stalled { fail(w, "after (%d) comes %d us too late", id, late) }
	case .Letter:
		if p.number != w.heard[p.from][p.side] { fail(w, "a letter (%d) comes before one that was told earlier", id) }
		w.heard[p.from][p.side] += 1
		if late > w.f.tolerance && !w.stalled { fail(w, "a letter (%d) is read %d us after it was told", id, late) }
	case .Wait, .Watch:
		x := &w.lines[p.line]
		can := x.can[p.way] || x.reset
		switch e {
		case .Ready:
			// When the limit is up there is a look, and that says of a closed line that a try is worth it.
			if x.fd < 0 { if p.due == 0 || late < 0 { fail(w, "%v (%d): the line is closed, and somebody is called for it", p.kind, id) }; break }
			if !can && x.was[p.way] < max(p.made, p.heard) { fail(w, "%v (%d): somebody is called, and nothing can be done since then", p.kind, id) }
			if wait := w.now - max(p.made, p.heard, x.since[p.way]); can && wait > w.f.tolerance && !w.stalled { fail(w, "%v (%d): somebody is called %d us after it was possible", p.kind, id, wait) }
		case .Late:
			if p.kind == .Watch || p.due == 0 { fail(w, "%v (%d): it is too late, and there is no limit", p.kind, id) }
			if late < 0 { fail(w, "%v (%d): it is said to be too late, %d us before that", p.kind, id, -late) }
			if late > w.f.tolerance && !w.stalled { fail(w, "%v (%d): the limit is up since %d us", p.kind, id, late) }
			// While the wait is ended something may still come. But there has to be a look first.
			if can && x.since[p.way] < t.looked { fail(w, "%v (%d): it is said to be too late, and it is possible", p.kind, id) }
		case .Failed:
			if x.fd >= 0 && !x.refused { fail(w, "%v (%d): nobody can wait for this line, and it is open", p.kind, id) }
			p.state = .Kept
		}
		p.heard = w.now
	}
	if w.failure != "" { return }
	if p.frees { loop.let_go(l); t.held -= 1 }
	if (p.kind == .Wait || p.kind == .Watch) && p.state != .Taken_Back && w.lines[p.line].fd >= 0 && e == .Ready { use_line(w, id) }
	if len(w.parked) > 0 && pick(&w.c, 2) == 1 { answer_the_parked(w) }
	do_anything(w)
}

// use_line reads what is there, or writes until nothing goes any more. Sometimes it leaves that to the next time.
@(private)
use_line :: proc(w: ^World, id: int) {
	p := &w.promises[id]
	// A file always can. Whoever watches one is called in every round.
	if w.lines[p.line].file { if p.kind == .Watch { take_back(w, id) }; return }
	if pick(&w.c, 4) == 1 { return }
	set_line(w, p.line, p.way, false)
	// Something comes again later, but not for ever.
	if w.deeds > 0 { w.deeds -= 1; plan(w, w.now + i64(pick(&w.c, 3000) if !w.c.small else 100), .Line, p.line, 1 if p.way == .In else ROOM) }
}

// These numbers nobody ever has: so many clients and lines there are not.
@(private) NOBODYS :: i32(LISTENER - MOST_SOCKETS)

// do_anything is on a thread, from inside of a call.
do_anything :: proc(w: ^World) {
	t := w.t
	l := &t.m.loop
	for w.deeds > 0 && w.failure == "" && (pick(&w.c, 3) != 0 if !w.c.small else pick(&w.c, 2) == 0) {
		w.deeds -= 1
		if at := w.f.busybody - w.deeds - 1; at < len(w.f.deeds) && w.f.deeds[at] == '.' { return }
		if len(w.promises) == cap(w.promises) { return }
		p := Promise{side = t.number, line = -1}
		// Whatever takes time comes first: others may promise something meanwhile.
		what := pick(&w.c, 10)
		if at := w.f.busybody - w.deeds - 1; at < len(w.f.deeds) { what = (what + int(w.f.deeds[at] - '0')) % 10 }
		if what >= 4 && what <= 6 {
			p.kind = .Wait if what < 6 else .Watch
			p.way = .In if pick(&w.c, 2) == 0 else .Out
			p.line = some_line(w, p.way)
			if p.line < 0 { continue }
		}
		id := len(w.promises)
		p.made, p.phase = w.now, t.phase
		switch what {
		case 0, 1:
			p.kind = .Next
			append(&w.promises, p)
			w.promises[id].ref = loop.next(l, id, proc(id: int) { keep(id, .Ready) })
		case 2, 3:
			p.kind = .After
			d := time.Duration(pick(&w.c, 5) * pick(&w.c, 1000)) * 1111 if !w.c.small else time.Duration(pick(&w.c, 2)) * 300 * time.Microsecond
			p.due = w.now + (i64(d) + 999) / 1000
			append(&w.promises, p)
			w.promises[id].ref = loop.after(l, d, id, proc(id: int) { keep(id, .Ready) })
		case 4, 5, 6:
			limit := i64(0)
			if p.kind == .Wait && pick(&w.c, 2) == 1 { limit = 1 + i64(pick(&w.c, 4000) if !w.c.small else 300); p.due = w.now + limit }
			append(&w.promises, p)
			call :: proc(id: int, e: loop.Event) { keep(id, e) }
			fd := w.lines[p.line].fd
			if fd < 0 { fd = NOBODYS - i32(id % 8); for int(fd) < len(l.waits) && l.waits[fd][p.way] != 0 { fd -= 1 } }
			w.promises[id].ref = loop.wait_for(l, fd, p.way, id, call, limit = microseconds(limit)) if p.kind == .Wait else loop.watch(l, fd, p.way, id, call)
		case 7, 8:
			take_something_back(w)
			continue
		case 9:
			// The kernel says whether it can be read. The one who has asked is on his own thread.
			if len(w.lines) == 0 { continue }
			i := pick(&w.c, len(w.lines))
			if x := &w.lines[i]; x.fd >= 0 && x.side == t.number && x.busy { now, before := engine.is_ready(x.fd, false), x.can[.In] || x.reset; if x.fd >= 0 && now != (x.can[.In] || x.reset) && now != before { fail(w, "line %d can be read: %v, and the loop says %v", i, x.can[.In], now) } }
			continue
		}
		made := &w.promises[id]
		if (made.ref == {}) != l.over { fail(w, "%v (%d) is%s taken, and the loop is%s at its end", made.kind, id, " not" if made.ref == {} else "", "" if l.over else " not") }
		if made.ref == {} { made.state = .Gone }
		if w.telling { tell(w, "program asks for %v (%d)%s", made.kind, id, "" if made.line < 0 else " to read" if made.way == .In else " to write") }
	}
}

// some_line is one for which nobody waits in this direction, a new one, or a number that belongs to nobody. -1: this time none.
@(private)
some_line :: proc(w: ^World, way: loop.Way) -> int {
	t := w.t
	if what := pick(&w.c, 8); what != 1 && what != 2 {
		for &x, i in w.lines {
			if x.fd < 0 || x.side != t.number || !x.busy { continue }
			taken := false
			for &p in w.promises { taken |= p.line == i && p.way == way && p.state == .Open }
			if !taken && pick(&w.c, 2) == 0 { return i }
		}
	} else if what == 2 {
		if len(w.lines) == cap(w.lines) { return -1 }
		append(&w.lines, Line{fd = -1, side = t.number})
		return len(w.lines) - 1
	}
	open := 0
	for &x in w.lines { if x.fd >= 0 { open += 1 } }
	if open >= 12 { return -1 }
	i := open_line(w, pick(&w.c, 10) == 1)
	if i < 0 { return -1 }
	x := &w.lines[i]
	x.side, x.busy = t.number, true
	if !x.file && pick(&w.c, 2) == 1 { set_line(w, i, way, true) } else if !x.file { set_line(w, i, .Out, way == .In); plan(w, w.now + i64(pick(&w.c, 3000) if !w.c.small else 200), .Line, i, 1 if way == .In else ROOM) }
	return i
}

// take_something_back is for one of those that are there, or for one that was. Whoever closes a line takes back what waits for it before.
@(private)
take_something_back :: proc(w: ^World) {
	t := w.t
	if len(w.promises) == 0 { return }
	// The last ones are the most interesting: the last one that is open, or one before it.
	n := len(w.promises)
	for n > 1 && w.promises[n - 1].state != .Open { n -= 1 }
	id := n - 1 - pick(&w.c, min(n, 8))
	p := &w.promises[id]
	if p.side != t.number || p.kind == .Letter || p.frees { return }
	take_back(w, id)
	if p.line < 0 || w.lines[p.line].fd < 0 || pick(&w.c, 2) == 0 { return }
	for &other, i in w.promises { if other.line == p.line && other.state == .Open { take_back(w, i) } }
	close_line(w, p.line)
}

@(private)
take_back :: proc(w: ^World, id: int) {
	p := &w.promises[id]
	l := &w.t.m.loop
	is_there := loop.is_there(l, p.ref)
	yes := loop.take_back(l, p.ref)
	if w.telling { tell(w, "program takes back %v (%d): %v", p.kind, id, yes) }
	if yes != (p.state == .Open) || yes != is_there { fail(w, "%v (%d) is %v, and it is taken back: %v", p.kind, id, p.state, yes) }
	if yes { p.state = .Taken_Back }
}

// promises_in_time: nobody waits for long after his time has come.
promises_in_time :: proc(w: ^World) {
	if w.stalled { return }
	for &p, id in w.promises {
		if p.state != .Open || p.side != w.t.number { continue }
		switch p.kind {
		case .Next:
		case .After, .Letter: if late := w.now - max(p.made, p.due); late > w.f.tolerance { fail(w, "%v (%d) should have come %d us ago", p.kind, id, late); return }
		case .Wait, .Watch:
			if late := w.now - p.due; p.due > 0 && late > w.f.tolerance { fail(w, "the limit of a wait (%d) was up %d us ago", id, late); return }
			x := &w.lines[p.line]
			if late := w.now - max(p.made, p.heard, x.since[p.way]); x.fd >= 0 && x.can[p.way] && late > w.f.tolerance { fail(w, "%v (%d): it is possible since %d us, and nobody is called", p.kind, id, late); return }
		}
	}
}

// waits_that_stay: whatever was taken back, the kernel lets go of soon. As long as it does not, the descriptor is not really closed.
waits_that_stay :: proc(w: ^World) {
	if w.stalled { return }
	for &f in w.flights {
		if late := w.now - f.ends_at; f.used && f.op.kind == .Wait && f.side == w.t.number && f.ends_at > 0 && late > 2 * w.f.tolerance { fail(w, "the kernel still waits for descriptor %d, and that was taken back %d us ago", f.op.fd, late); return }
	}
}

// put_off_and_not_called looks at what was put off while the round went on. -1: nothing is left of it.
put_off_and_not_called :: proc(w: ^World) -> int {
	for &p, id in w.promises { if p.kind == .Next && p.state == .Open && p.side == w.t.number && p.phase < w.phase { return id } }
	return -1
}

// promises_at_the_end: nothing happens any more. Whatever is still open will never be kept.
promises_at_the_end :: proc(w: ^World) -> bool {
	for &p, id in w.promises {
		if p.state != .Open { continue }
		over := w.sides[p.side].over
		if p.kind == .Next || p.kind == .Letter { fail(w, "%v (%d) never comes", p.kind, id); return false }
		if over { continue }
		if p.kind == .After || p.due > 0 { fail(w, "nothing happens any more, and %v (%d) has not come", p.kind, id); return false }
		if x := &w.lines[p.line]; x.fd < 0 || x.can[p.way] { fail(w, "nothing happens any more, and nobody was called for %v (%d)", p.kind, id); return false }
	}
	return true
}

// judge_the_end_of a thread: whoever asked its loop for something hears nothing more, and every place in it is free, but for those that the
// kernel still has.
judge_the_end_of :: proc(w: ^World, who: int) {
	l := &w.sides[who].m.loop
	for &p in w.promises { if p.side == who && p.state == .Open && p.kind != .Next && p.kind != .Letter { p.state = .Gone } }
	open := 0
	for &p in w.promises { if p.side == who && p.state == .Gone && p.kind != .Letter && p.ref != {} { open += 1 } }
	taken, ending := 0, 0
	for &s in l.slots { if s.state == .Ending { ending += 1 } else if s.state != .Free { taken += 1 } }
	if taken != open { fail(w, "%d places of a loop are taken at its end, and %d were asked for", taken, open); return }
	flying := 0
	for &f in w.flights {
		if !f.used || f.side != who || f.op.kind != .Wait { continue }
		flying += 1
		if s := l.slots[f.op.user.slot]; s.state == .Free { fail(w, "the kernel still waits for descriptor %d, and the loop does not know that", f.op.fd); return }
	}
	if w.f.by_ready {
		// The last word for these lies there, and nobody goes round any more to hear it.
		for x in w.engine.done[w.engine.at:] { if x.user.kind == .Wait { flying += 1 } }
		if ending > flying { fail(w, "%d places of a loop are not free at its end, and only %d of them will be", ending, flying) }
	} else if ending > flying + len(w.queue) { fail(w, "%d places of a loop wait for the kernel, and it has only %d", ending, flying) }
}

// ---- What the program does at the beginning and at the end of a thread ----

begins :: proc(l: ^loop.Loop) {
	w := here
	context = w.normal
	t := w.t
	if chance(&w.c, w.f.holds) { loop.hold(l); t.held += 1 }
	do_anything(w)
}

// closes: the server has to stop. Whoever still needs the thread is done after a while. A program that is in order takes back what it has
// asked for, and others leave that to the loop.
closes :: proc(l: ^loop.Loop) {
	w := here
	context = w.normal
	t := w.t
	if w.telling { tell(w, "program hears that the server has to stop") }
	if t.held > 0 && len(w.promises) < cap(w.promises) {
		id := len(w.promises)
		d := i64(pick(&w.c, 40_000) if !w.c.small else 1000)
		append(&w.promises, Promise{kind = .After, side = t.number, made = w.now, due = w.now + d, line = -1, frees = true})
		w.promises[id].ref = loop.after(l, microseconds(d), id, proc(id: int) { keep(id, .Ready) })
	}
	if pick(&w.c, 2) == 1 { for &p, i in w.promises { if p.side == t.number && p.state == .Open && p.kind != .Letter && !p.frees { take_back(w, i) } } }
	do_anything(w)
}

ends :: proc(_: ^loop.Loop) {
	w := here
	context = w.normal
	t := w.t
	hang_up(w)
	for i in 0 ..< len(w.lines) {
		if w.lines[i].side != t.number || w.lines[i].fd < 0 { continue }
		for &p, k in w.promises { if p.line == i && p.state == .Open { take_back(w, k) } }
		close_line(w, i)
	}
}
