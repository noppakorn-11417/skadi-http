package world

import core "../../core"
import io "../../io"
import ready "../../ready"

// The other pretended kernel. It does nothing by itself and only says when something can be read or written, as epoll and
// kqueue do. Between the server and it stands ../../ready, the same that runs on the real ones.
//
// There the thread calls the kernel many times, and the world does not stand still meanwhile. So here it goes on inside of each
// call: what happens between a read that finds nothing and the word that somebody waits is what makes such a loop hard.

// Watch is what the kernel knows of a descriptor. It says everything once: `news` that there is something to read or an end,
// `room` that there is room again for whoever had none.
Watch :: struct { on, writes, news, room: bool, since: u32 }

Ready_World :: struct {
	engine:    ready.Engine,
	watches:   [64]Watch,
	got:       [64]io.Completion,
	signal:    bool,              // the server has to stop
	interrupt: bool,              // the call that waits has to end, for that or because somebody rings
	endless:   bool,              // nobody has a deadline
	accepts:   int,               // so many accepts since the thread has asked for news
	asleep:    bool,              // and nothing will happen any more
}

@(thread_local) here: ^World

begin_ready :: proc(w: ^World, bug: core.Bug) {
	here = w
	ready.kernel = {ready_watch, ready_watch_writes, ready_wait, ready_accept, ready_recv, ready_unread, ready_untaken, ready_send, ready_shutdown, ready_close, proc() -> i64 { return here.now }}
	ready.make_engine(&w.engine, w.server.pool, w.config.buffer_size, w.config.buffer_size + core.SLACK)
	if w.f.share > 0 { w.engine.share = w.f.share }
	w.engine.dense = w.f.dense
	if bug >= .Short_Read_Hides_The_End && bug <= .Full_Is_Free { w.engine.bug = ready.Bug(int(bug) - int(core.Bug.Short_Read_Hides_The_End) + 1) }
}

// run_by_ready is the loop around the server, as ../../serve.odin has it.
run_by_ready :: proc(w: ^World) {
	here, w.asleep = w, false
	for w.failure == "" && !w.asleep {
		// Whoever goes round here without ever calling the kernel is caught too.
		w.events += 1
		if w.events > most_events(w) { fail(w, "it goes round and round"); return }
		for op in w.server.ops { ask_ready(w, op); if w.failure != "" { return } }
		clear(&w.server.ops)
		if w.memory.broken != "" { fail(w, "%s", w.memory.broken); return }
		if core.is_over(&w.server) { break }
		next := core.next_time(&w.server)
		w.endless = next == core.NEVER && len(w.letters) == 0
		n := len(w.got)
		if chance(&w.c, w.f.part) { n = 1 + pick(&w.c, 8) }
		got, more := ready.take(&w.engine, w.got[:n], clamp(next - w.now, 1, 1_000_000) if len(w.letters) == 0 else 0)
		if w.failure != "" { return }
		if w.signal && !w.server.stopping { core.stop(&w.server) }
		step(w, got, !more)
	}
	// What is left happens to the clients alone.
	for w.failure == "" && !w.asleep { e, ok := next_event(w); if !ok { return }; happen(w, e) }
}

ask_ready :: proc(w: ^World, op: io.Op) {
	if !judge_the_request(w, op) { return }
	if op.kind == .Accept || op.kind == .Recv || op.kind == .Send {
		if int(op.fd) < len(w.engine.fds) { if f := w.engine.fds[op.fd]; f.sends if op.kind == .Send else f.reads { fail(w, "the server asks for %v on descriptor %d a second time, and the first is on the way", op.kind, op.fd); return } }
	}
	if w.telling && op.kind != .Give { tell_request(w, op) }
	ready.ask(&w.engine, op)
}

// pass lets a little time go by between two calls.
pass :: proc(w: ^World) {
	w.events += 1
	if w.events > most_events(w) { fail(w, "it goes round and round") }
	if d := lag(w); d > 0 { until(w, w.now + d) }
}

until :: proc(w: ^World, at: i64) {
	for w.failure == "" && len(w.heap) > 0 && w.heap[0].at <= at { e, _ := next_event(w); happen(w, e) }
	w.now = max(w.now, at)
}

// state is what the kernel sees at a descriptor when it is asked.
state :: proc(w: ^World, fd: int) -> (in_, out, hup: bool) {
	if fd == LISTENER { return len(w.backlog) > 0, false, false }
	s := &w.socks[w.fds[fd]]
	return s.arrived > s.read || s.ended || s.reset || s.stopped, has_room(w, s) || s.reset || s.shut, s.ended || s.reset || s.stopped
}

// news: something has changed at a socket. Whoever could not write hears of room only once.
news :: proc(w: ^World, sock: int, kind: io.Kind) {
	s := &w.socks[sock]
	if s.fd < 0 || w.fds[s.fd] != sock { return }
	if kind == .Recv { s.empty = false; has_news(w, int(s.fd)) } else if s.full && has_room(w, s) || s.reset || s.stopped { s.full = false; has_news(w, int(s.fd), true) }
}

// Who has news first is told of first.
has_news :: proc(w: ^World, fd: int, room := false) {
	x := &w.watches[fd]
	if !x.news && !x.room { x.since = w.order; w.order += 1 }
	if room { x.room = true } else { x.news = true }
}

ready_watch :: proc(fd: i32) {
	w := here
	pass(w)
	x := &w.watches[fd]
	if fd != LISTENER && w.fds[fd] == NOBODY { fail(w, "the kernel is to watch descriptor %d, which is closed", fd); return }
	if x.on { fail(w, "the kernel is to watch descriptor %d a second time", fd); return }
	x.on = true
	has_news(w, int(fd))
}

ready_watch_writes :: proc(fd: i32, watched: bool) {
	w := here
	pass(w)
	x := &w.watches[fd]
	if w.fds[fd] == NOBODY { fail(w, "the kernel is to watch descriptor %d, which is closed", fd); return }
	if x.writes { fail(w, "the kernel hears a second time that somebody wants to write to descriptor %d", fd); return }
	if x.on != watched { fail(w, "the kernel watches descriptor %d: %v, and the caller does not know that", fd, x.on); return }
	x.on, x.writes = true, true
	has_news(w, int(fd)); has_news(w, int(fd), true)
}

ready_wait :: proc(e: ^ready.Engine, at_most: i64) -> (went_on: bool) {
	w := here
	end := w.now + at_most
	if len(e.turn) > 0 { fail(w, "a list of %d descriptors is gone through, and stays", len(e.turn)); return false }
	for &s in w.socks { s.reads = 0 }
	w.accepts = 0
	pass(w)
	for {
		if w.failure != "" { return false }
		if w.interrupt { w.interrupt = false; return false }
		if anything_new(w) { break }
		if at_most == 0 { return true }
		// Now it goes to sleep. The kernel has said everything that it knows, so nothing that somebody waits for may be possible.
		for f, fd in w.engine.fds {
			if !f.reads && !f.sends { continue }
			in_, out, _ := state(w, fd)
			if f.reads && in_ { fail(w, "the thread goes to sleep, and descriptor %d has something to read", fd); return false }
			if f.sends && out { fail(w, "the thread goes to sleep, and descriptor %d has room for what has to be sent", fd); return false }
		}
		if len(w.heap) == 0 && w.endless { w.asleep = true; return false }
		if len(w.heap) == 0 || w.heap[0].at > end { w.now = max(w.now, end); return true }
		x, _ := next_event(w)
		happen(w, x)
	}
	// It has something to say, but the thread does not run at once.
	pass(w)
	if at_most > 0 && chance(&w.c, w.f.stall) {
		if w.telling { tell(w, "server  does not run for a while") }
		w.stalled = true
		until(w, w.now + (17_000 if w.c.small else 1 + i64(pick(&w.c, 40_000))))
	}
	apart := pick(&w.c, 2) == 1        // kqueue says each thing by itself, and epoll everything that is true at that moment
	for told := 0; w.f.per_call == 0 || told < w.f.per_call; {
		fd := -1
		for &x, i in w.watches { if x.on && (x.news || x.room) && (fd < 0 || x.since < w.watches[fd].since) { fd = i } }
		if fd < 0 { break }
		x := &w.watches[fd]
		in_, out, hup := state(w, fd)
		out &&= x.writes
		if apart { in_ &&= x.news; out &&= x.room; hup &&= x.news || x.writes }
		x.news, x.room = false, false
		if !(in_ || out || hup) { if !chance(&w.c, w.f.idle_talk) { continue }; in_ = true; if fd != LISTENER { w.socks[w.fds[fd]].empty = false } }
		told += 1
		if w.telling { tell(w, "kernel  descriptor %d:%s%s%s", fd, " something to read" if in_ else "", " room to write" if out else "", " the end" if hup else "") }
		ready.happened(e, i32(fd), in_, out, hup)
		if w.failure != "" { return false }
	}
	return true
}

anything_new :: proc(w: ^World) -> bool {
	for &x, fd in w.watches {
		if !x.on || !(x.news || x.room) { continue }
		in_, out, hup := state(w, fd)
		if in_ || out && x.writes || hup || w.f.idle_talk > 0 { return true }
		x.news, x.room = false, false
	}
	return false
}

ready_accept :: proc(fd: i32) -> int {
	w := here
	if !w.engine.fds[fd].reads { fail(w, "somebody is let in, and nobody has asked for that"); return ready.AGAIN }
	w.accepts += 1
	if w.accepts > 8 * w.engine.share { fail(w, "so many come in that the others do not get their turn"); return ready.AGAIN }
	pass(w)
	if w.failure != "" { return ready.AGAIN }
	res, nobody := let_in(w)
	if nobody { return ready.AGAIN }
	if res >= 0 { w.watches[res] = {} }
	if w.telling { tell(w, "kernel  somebody comes in: %s", name_of(res)) }
	return res
}

ready_recv :: proc(fd: i32, b: []u8, only_a_look: bool) -> int {
	w := here
	pass(w)
	if w.failure != "" { return ready.AGAIN }
	if w.fds[fd] == NOBODY { fail(w, "somebody reads from descriptor %d, which is closed", fd); return ready.AGAIN }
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

ready_unread :: proc(fd: i32) -> int {
	w := here
	pass(w)
	if w.fds[fd] == NOBODY { fail(w, "somebody asks how much is unread at descriptor %d, which is closed", fd); return io.BAD }
	return unread(w, w.fds[fd])
}

ready_untaken :: proc(fd: i32) -> int {
	w := here
	pass(w)
	if w.fds[fd] == NOBODY { fail(w, "somebody asks what is not taken from descriptor %d, which is closed", fd); return io.BAD }
	return len(w.socks[w.fds[fd]].stream) - w.socks[w.fds[fd]].delivered
}

ready_send :: proc(fd: i32, b: []u8) -> int {
	w := here
	pass(w)
	if w.failure != "" { return ready.AGAIN }
	if w.fds[fd] == NOBODY { fail(w, "somebody writes to descriptor %d, which is closed", fd); return ready.AGAIN }
	slot := -1
	for &c, i in w.server.conns { if c.state != .Free && c.fd == fd { slot = i } }
	n, full := put_out(w, w.fds[fd], slot, b)
	if full { w.socks[w.fds[fd]].full = true; return ready.AGAIN }
	if w.telling { tell(w, "kernel  takes %s of %d bytes for %d", name_of(n), len(b), fd) }
	return n
}

ready_shutdown :: proc(fd: i32, both: bool) -> int {
	w := here
	pass(w)
	if w.fds[fd] == NOBODY { fail(w, "somebody shuts descriptor %d down, which is closed", fd); return io.BAD }
	return shut_down(w, w.fds[fd], both)
}

ready_close :: proc(fd: i32) -> int {
	w := here
	pass(w)
	if w.fds[fd] == NOBODY { fail(w, "descriptor %d is closed a second time", fd); return io.BAD }
	if free_fd(w) < 0 { w.room_at = w.now }
	sock := w.fds[fd]
	w.fds[fd], w.watches[fd] = NOBODY, {}
	let_go(w, sock)
	return 0
}
