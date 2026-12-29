package world

import core "../../core"
import engine "../../engine"
import io "../../io"
import ready "../../ready"

// The other pretended kernel. It does nothing by itself and only says when something can be read or written, as epoll and
// kqueue do. Between the server and it stands ../../ready, the same that runs on the real ones.
//
// There the thread calls the kernel many times, and the world does not stand still meanwhile. So here it goes on inside of each
// call: what happens between a read that finds nothing and the word that somebody waits is what makes such a loop hard.

// Watch is what the kernel knows of a descriptor of a client. It says everything once: `news` that there is something to read or an end,
// `room` that there is room again for whoever had none.
Watch :: struct { on, writes, news, room: bool, since: u32 }

// Listen is what it knows of a line. With epoll both ways are one thing: whoever is told once has to ask again for both. With kqueue
// they are two.
Listen :: struct { on: bool, mode: [2]ready.Mode, since: u32 }

// ---- What an engine is here ----

engine_start :: proc(e: ^engine.Engine, pool: []u8, size, stride: int) -> bool {
	w := here
	t := w.t
	e.thread = t.number
	if !e.by_ready { return true }
	ready.make_engine(&t.engine, pool, size, stride)
	if w.f.share > 0 { t.engine.share = w.f.share }
	t.engine.dense, t.engine.apart, t.engine.bug = w.f.dense, w.f.mac, w.bug.ready
	return true
}
engine_destroy :: proc(_: ^engine.Engine) {}        // the next run takes the same one

engine_ask :: proc(e: ^engine.Engine, op: io.Op) {
	w := here
	context = w.normal
	if e.thread != w.t.number { fail(w, "thread %d asks the kernel of thread %d for something", w.t.number, e.thread) }
	if w.failure != "" { return }
	if e.by_ready { ask_ready(w, op) } else { submit(w, op) }
}

// engine_take is only for what a thread does at its very end. Everything else goes through `round`.
engine_take :: proc(e: ^engine.Engine, out: []io.Completion, _: i64) -> (done: []io.Completion, more: bool) { return out[:0], false }

engine_ring :: proc "contextless" (e: ^engine.Engine) {
	w := here
	context = w.normal
	t := &w.sides[e.thread]
	if t.over && t.m == nil { fail(w, "somebody rings the bell of thread %d, which is gone", e.thread); return }
	if w.telling { tell(w, "bell    of thread %d", e.thread) }
	t.rung = true
	wake(w, t, w.now + lag(w))
}

engine_is_ready :: proc(fd: i32, out: bool) -> bool {
	w := here
	pass(w)
	if w.fds[fd] == NOBODY { return true }
	in_, room, hup := state(w, w.fds[fd])
	w.looked = w.now
	return hup || (room if out else in_)
}

// ---- The kernel ----

ask_ready :: proc(w: ^World, op: io.Op) {
	if !judge_the_request(w, op) { return }
	if op.kind == .Accept || op.kind == .Recv || op.kind == .Send {
		if int(op.fd) < len(w.engine.fds) { if f := w.engine.fds[op.fd]; f.what != .Other && (f.sends if op.kind == .Send else f.reads) { fail(w, "the server asks for %v on descriptor %d a second time, and the first is on the way", op.kind, op.fd); return } }
	}
	if w.telling && op.kind != .Give { tell_request(w, op) }
	ready.ask(&w.engine, op)
}

// take_ready is one call of the engine, in which nobody may get so much that the others wait for long.
take_ready :: proc(w: ^World, most: int, at_most: i64) -> (done: []io.Completion, more: bool) {
	for &s in w.socks { if s.side == w.t.number { s.reads = 0 } }
	w.accepts = {}
	return ready.take(&w.engine, w.got[:most], at_most)
}

// pass lets a little time go by, as every call to the kernel does. The other threads run meanwhile. Sometimes it is no time at all, and what
// would happen at this moment has not happened yet.
pass :: proc(w: ^World) {
	context = w.normal
	w.events += 1
	if goes_round(w) { return }
	if d := lag(w); d > 0 { until(w, w.now + d) }
}

until :: proc(w: ^World, at: i64) {
	for w.failure == "" && len(w.heap) > 0 && w.heap[0].at <= at { e, _ := next_event(w); happen(w, e) }
	w.now = max(w.now, at)
}

// state is what the kernel sees at a socket or a line when it is asked. `hup` says that nothing will ever go either way, and that is said to
// everybody, whatever he waits for.
state :: proc(w: ^World, what: int) -> (in_, out, hup: bool) {
	if what >= LINES { x := &w.lines[what - LINES]; return x.can[.In], x.can[.Out], x.reset }
	s := &w.socks[what]
	return s.arrived > s.read || s.ended || s.reset || s.stopped, has_room(w, s) || s.reset || s.shut, s.reset || (s.ended || s.stopped) && s.shut
}

// state_of_a_client is the same for the descriptor of a client or of a door. There the end of what comes is asked for as well.
@(private)
state_of_a_client :: proc(w: ^World, fd: int) -> (in_, out, hup: bool) {
	if fd > LISTENER - MOST_SOCKETS { return len(w.backlogs[LISTENER - fd]) > 0, false, false }
	s := &w.socks[w.fds[fd]]
	in_, out, _ = state(w, w.fds[fd])
	return in_, out, s.ended || s.reset || s.stopped
}

// news: something has changed at a socket. Whoever could not write hears of room only once.
news :: proc(w: ^World, sock: int, kind: io.Kind) {
	s := &w.socks[sock]
	if s.fd < 0 || w.fds[s.fd] != sock { return }
	if kind == .Recv { s.empty = false; has_news(w, int(s.fd)) } else if s.full && has_room(w, s) || s.reset || s.stopped { s.full = false; has_news(w, int(s.fd), true) }
}

// Who has news first is told of first.
has_news :: proc(w: ^World, fd: int, room := false) {
	for &t in w.sides[:w.f.threads] {
		x := &t.watches[fd]
		if !x.on { continue }
		if !x.news && !x.room { x.since = w.order; w.order += 1 }
		if room { x.room = true } else { x.news = true }
		if !t.running { wake(w, &t, w.now + lag(w)) }
	}
}

ready_watch :: proc(fd: i32) {
	w := here
	pass(w)
	if w.failure != "" { return }
	x := &w.watches[fd]
	if fd <= LISTENER - MOST_SOCKETS && w.fds[fd] == NOBODY { fail(w, "the kernel is to watch descriptor %d, which is closed", fd); return }
	if x.on { fail(w, "the kernel is to watch descriptor %d a second time", fd); return }
	x.on = true
	has_news(w, int(fd))
}

ready_watch_writes :: proc(fd: i32, watched: bool) {
	w := here
	pass(w)
	if w.failure != "" { return }
	x := &w.watches[fd]
	if w.fds[fd] == NOBODY { fail(w, "the kernel is to watch descriptor %d, which is closed", fd); return }
	if x.writes { fail(w, "the kernel hears a second time that somebody wants to write to descriptor %d", fd); return }
	if x.on != watched { fail(w, "the kernel watches descriptor %d: %v, and the caller does not know that", fd, x.on); return }
	x.on, x.writes = true, true
	has_news(w, int(fd)); has_news(w, int(fd), true)
}

ready_unwatch :: proc(fd: i32, writes: bool) {
	w := here
	pass(w)
	if w.failure != "" { return }
	x := &w.watches[fd]
	if !x.on || x.writes != writes { fail(w, "the kernel is to forget descriptor %d, and knows something else of it", fd); return }
	x^ = {}
}

ready_listen :: proc(fd: i32, has, want: [2]ready.Mode, known: bool) -> int {
	w := here
	pass(w)
	if w.failure != "" { return 0 }
	if w.fds[fd] == NOBODY { return io.BAD }
	x := &w.listens[fd]
	if w.fds[fd] >= LINES && w.lines[w.fds[fd] - LINES].file { return ready.NEVER_WAITS }
	if !w.f.mac {
		if known != x.on { return io.NOT_FOUND if known else ready.EXISTS }
		if refuses(w, w.fds[fd]) { return io.NO_MEMORY }
	}
	x.on = true
	for i in 0 ..< 2 {
		if w.f.mac && want[i] == has[i] { continue }
		if w.f.mac && want[i] != .No && refuses(w, w.fds[fd]) { return io.NO_MEMORY }
		x.mode[i] = want[i]
	}
	x.since = w.order
	w.order += 1
	return 0
}

// refuses: the kernel has no memory for one who wants to wait.
@(private)
refuses :: proc(w: ^World, what: int) -> bool {
	if what < LINES || !chance(&w.c, w.f.no_waits) { return false }
	if w.telling { tell(w, "kernel  has no memory for a wait on %d", w.lines[what - LINES].fd) }
	w.lines[what - LINES].refused = true
	return true
}

ready_forget :: proc(fd: i32, has: [2]ready.Mode) {
	w := here
	pass(w)
	if w.failure != "" || w.fds[fd] == NOBODY { return }
	if !w.f.mac { w.listens[fd] = {}; return }
	for i in 0 ..< 2 { if has[i] != .No { w.listens[fd].mode[i] = .No } }
}

// can_say is what epoll or kqueue would say of a line now.
@(private)
can_say :: proc(w: ^World, fd: int, x: ^Listen) -> (in_, out, hup: bool) {
	if !x.on || x.mode == {} || w.fds[fd] == NOBODY { return }
	in_, out, hup = state(w, w.fds[fd])
	if w.f.mac { return (in_ || hup) && x.mode[0] != .No, (out || hup) && x.mode[1] != .No, false }
	return in_ && x.mode[0] != .No, out && x.mode[1] != .No, hup
}

ready_wait :: proc(e: ^ready.Engine, at_most: i64) {
	w := here
	t := w.t
	if len(e.turn) > 0 { fail(w, "a list of %d descriptors is gone through, and stays", len(e.turn)); return }
	pass(w)
	if w.failure != "" { return }
	// Whoever has rung ends the sleep, whether there is something else or not.
	was_rung := t.rung
	if was_rung { t.rung, e.rung = false, true }
	apart := pick(&w.c, 2) == 1        // kqueue says each thing by itself, and epoll everything that is true at that moment
	told, began := 0, w.order
	for w.f.per_call == 0 || told < w.f.per_call {
		fd, line := -1, false
		first: u32
		for &x, i in t.watches { if x.on && (x.news || x.room) && (fd < 0 || i32(x.since - first) < 0) { fd, first = i, x.since } }
		for &x, i in t.listens {
			// Who hears it each time hears it once in each call.
			if !x.on || fd >= 0 && i32(x.since - first) > 0 || i32(x.since - began) >= 0 { continue }
			if in_, out, hup := can_say(w, i, &x); in_ || out || hup { fd, first, line = i, x.since, true }
		}
		if fd < 0 { break }
		if line {
			x := &t.listens[fd]
			in_, out, hup := can_say(w, fd, x)
			if w.f.mac {
				if in_ && x.mode[0] == .Once { x.mode[0] = .No }
				if out && x.mode[1] == .Once { x.mode[1] = .No }
			} else if x.mode[0] != .Stays && x.mode[1] != .Stays { x.mode = {} }
			x.since = w.order
			w.order += 1
			told += 1
			if w.telling { tell(w, "kernel  line %d:%s%s%s", fd, " something to read" if in_ else "", " room to write" if out else "", " the end" if hup else "") }
			if w.f.mac && in_ && out { ready.happened(e, i32(fd), true, false, false); if w.failure != "" { return }; in_ = false }
			ready.happened(e, i32(fd), in_, out, hup)
			if w.failure != "" { return }
			continue
		}
		x := &t.watches[fd]
		in_, out, hup := state_of_a_client(w, fd)
		out &&= x.writes
		if apart { in_ &&= x.news; out &&= x.room; hup &&= x.news || x.writes }
		x.news, x.room = false, false
		if !(in_ || out || hup) { if !chance(&w.c, w.f.idle_talk) { continue }; in_ = true; if fd <= LISTENER - MOST_SOCKETS { w.socks[w.fds[fd]].empty = false } }
		told += 1
		if w.telling { tell(w, "kernel  descriptor %d:%s%s%s", fd, " something to read" if in_ else "", " room to write" if out else "", " the end" if hup else "") }
		ready.happened(e, i32(fd), in_, out, hup)
		if w.failure != "" { return }
	}
	t.nap = at_most if told == 0 && !was_rung else 0
}

ready_accept :: proc(fd: i32) -> int {
	w := here
	if !w.engine.fds[fd].reads { fail(w, "somebody is let in, and nobody has asked for that"); return ready.AGAIN }
	door := LISTENER - int(fd)
	w.accepts[door] += 1
	if w.accepts[door] > 8 * w.engine.share { fail(w, "so many come in that the others do not get their turn"); return ready.AGAIN }
	pass(w)
	if w.failure != "" { return ready.AGAIN }
	res, nobody := let_in(w, door)
	if nobody { return ready.AGAIN }
	if w.telling { tell(w, "kernel  somebody comes in: %s", name_of(res)) }
	return res
}

ready_recv :: proc(fd: i32, b: []u8, only_a_look: bool) -> int {
	w := here
	pass(w)
	if w.failure != "" { return ready.AGAIN }
	if w.fds[fd] == NOBODY || w.fds[fd] >= LINES { fail(w, "somebody reads from descriptor %d, which is closed", fd); return ready.AGAIN }
	s := &w.socks[w.fds[fd]]
	if !w.engine.fds[fd].reads { fail(w, "somebody reads from descriptor %d, and nobody has asked for that", fd); return ready.AGAIN }
	s.reads += 1
	// The list is gone through once before the thread asks for news and once after it, and a look without a buffer is a read too.
	if s.reads > 2 * w.engine.share + 1 { fail(w, "descriptor %d gets so much that the others do not get their turn", fd); return ready.AGAIN }
	if s.empty && s.arrived == s.read && !s.ended && !s.reset && !s.stopped { fail(w, "somebody reads from descriptor %d, and could know that nothing is there", fd); return ready.AGAIN }
	s.empty = s.arrived - s.read < len(b) && !only_a_look
	if s.arrived > s.read {
		// A stream gives everything that is there, as far as it fits. That is why less than that says that it is empty.
		n := min(len(b), s.arrived - s.read)
		copy(b, w.clients[s.client].wire[s.read:][:n])
		if only_a_look { return n }
		s.read += n
		if w.telling { tell(w, "kernel  gives %d bytes from %d", n, fd) }
		look(w, s.client)
		return n
	}
	if s.reset && !s.told { s.told, s.told_at = true, w.now; if w.telling { tell(w, "kernel  %d: reset by the client", fd) }; return io.RESET }
	if s.reset || s.ended || s.stopped { if w.telling { tell(w, "kernel  %d: the end", fd) }; return 0 }
	return ready.AGAIN
}

// client_at is the socket behind a descriptor that the server uses, or -1 when that is a mistake.
@(private)
client_at :: proc(w: ^World, fd: i32, what: string) -> int {
	pass(w)
	if w.failure != "" { return -1 }
	if w.fds[fd] == NOBODY || w.fds[fd] >= LINES { fail(w, "somebody %s descriptor %d, which is %s", what, fd, "closed" if w.fds[fd] == NOBODY else "no client's"); return -1 }
	return w.fds[fd]
}

ready_unread :: proc(fd: i32) -> int {
	w := here
	sock := client_at(w, fd, "asks how much is unread at")
	return unread(w, sock) if sock >= 0 else io.BAD
}

ready_untaken :: proc(fd: i32) -> int {
	w := here
	sock := client_at(w, fd, "asks what is not taken from")
	return untaken(&w.socks[sock]) if sock >= 0 else io.BAD
}

ready_send :: proc(fd: i32, b: []u8) -> int {
	w := here
	sock := client_at(w, fd, "writes to")
	if sock < 0 { return ready.AGAIN }
	n, full := put_out(w, sock, b)
	if full { w.socks[sock].full = true; return ready.AGAIN }
	if w.telling { tell(w, "kernel  takes %s of %d bytes for %d", name_of(n), len(b), fd) }
	return n
}

ready_shutdown :: proc(fd: i32, both: bool) -> int {
	w := here
	sock := client_at(w, fd, "shuts down")
	return shut_down(w, sock, both) if sock >= 0 else io.BAD
}

ready_close :: proc(fd: i32) -> int {
	w := here
	sock := client_at(w, fd, "closes")
	if sock < 0 { return io.BAD }
	if free_fd(w) < 0 { w.room_at = w.now }
	w.fds[fd] = NOBODY
	for &t in w.sides[:w.f.threads] { t.watches[fd] = {} }
	let_go(w, sock)
	return 0
}

@(private) _ :: core.NEVER
