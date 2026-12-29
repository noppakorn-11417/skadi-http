// package world is a kernel, a network and clients that only pretend, with a clock of their own, and a judge.
//
// The kernel promises as much as the manual of io_uring does, and no more: requests that were made together may happen in
// any order, a receive that stays armed may end at any time, a send may take less than it got, and what was canceled may
// have happened already. Whose descriptor it is, is looked up when a request is done, and not when it is asked for.
// ../litmus asks the real one whether it does anything that this one never does.
package world

import "core:fmt"
import core "../../core"
import io "../../io"

Event_Kind :: enum u8 { Run, Wake, Connect, To_Server, End_To_Server, Reset_To_Server, To_Client, Reset_To_Client, Client, Answer, Line, Tell, Stop, Renew, Elsewhere }
Event :: struct { at: i64, order: u32, kind: Event_Kind, who: i32, n: i32 }

FDS      :: 64
LISTENER :: FDS - 1             // the first socket of the first door. The others are below it
FIRST_FD :: 0                   // a descriptor like any other
NOBODY   :: -1
LINES    :: 1 << 20             // what is this large in `fds` is a line, and not a client: see lines.odin

Flight :: struct {
	op:      io.Op,
	side:    int,        // the thread whose ring it is in
	sock:    int,        // whose it is, as soon as it has begun
	began:   bool,
	stamp:   i32,        // so that an event for the one before in this place is not for this one
	used:    bool,
	planned: bool,       // there is an event for it
	ends_at: i64,        // since when somebody wants it to end
}

Work :: struct { who: int, stamp: i32 }

// Socket is one connection, seen from both sides. What the client sends is a part of its script, so offsets are enough.
Socket :: struct {
	client:    int,
	refs:      int,      // the descriptor, and each request that has begun
	fd:        i32,
	side:      int,      // the thread that has it, and its place there. -1: nobody yet
	slot:      int,
	// from the client
	arrived:   int,
	arrived_at: i64,
	first_at:  i64,      // when the first byte was there
	read:      int,
	ended:     bool,     // the client sends nothing more
	ended_at:  i64,
	reset:     bool,
	reset_at:  i64,
	told:      bool,     // the reset has been reported once
	told_at:   i64,      // when the server heard that the client is gone
	deaf:      bool,     // the receive that is armed does not hear of the end (Linux before 6.12.115, 6.18.60 and 7.4, when data came just before)
	// to the client
	stream:    [dynamic]u8,
	delivered: int,
	shut:      bool,
	stopped:   bool,     // the server receives nothing more either, and since when
	stopped_at: i64,
	coming:    bool,     // there is an event that delivers
	carries:   int,      // up to here. What is sent after that comes after that, and so does the end
	carries_end: bool,
	later_at:  i64,      // since when there is something that this event does not carry. 0: nothing
	full:      bool,     // somebody could not write, and wants to know when there is room
	empty:     bool,     // with epoll: the last read has shown that nothing is left, and nothing has come since then
	reads:     int,      // so many reads since the thread has asked for news
	gone:      bool,     // nobody has it any more
	refused:   bool,
	elsewhere: bool,     // the server has given it to somebody else
	known:     int,      // so much of it the server knows by now
	knows_at:  i64,      // and since then what its client has done
	said_all:  bool,     // the server has said goodbye, or ends the connection
	heard:     int,      // so much it knew by then
	decided:   bool,     // it ends the connection
	behind:    bool,     // and not all of what it wanted to say had arrived by then, as far as it knew
	untaken:   int,      // the last answer to how much that is
	all_taken: i64,      // when the kernel said last that this is nothing
	rest:      int,      // so much of what the server has said last the kernel has not taken yet
	shut_at:   i64,      // when it said that nothing more comes, and when it let go
	gone_at:   i64,
	came_at:   i64,
	accepted:  i64,
	taken_at:  i64,      // when the kernel took the last bytes of an answer. A goodbye is none
	sent_at:   i64,      // or of anything
	last_ask:  i64,      // when a question for it was answered
}

Owner :: enum u8 { Server, Ring, Queue }

// lag is how late the kernel is. It may be late often, but not always: over a long time it is late for a twentieth of it,
// and at most twice `lag` more than that. Otherwise a client could not be blamed for anything.
lag :: proc(w: ^World) -> i64 {
	if w.c.small { return i64(pick(&w.c, 2)) * 10 }
	if !chance(&w.c, w.f.slow) { return 0 }
	w.late = min(w.late + (w.now - w.late_at) / 20, 2 * w.f.lag)
	w.late_at = w.now
	d := min(i64(pick(&w.c, int(w.f.lag) + 1)), w.late)
	w.late -= d
	return d
}

plan :: proc(w: ^World, at: i64, kind: Event_Kind, who: int, n := 0) {
	e := Event{at, w.order, kind, i32(who), i32(n)}
	w.order += 1
	append(&w.heap, e)
	i := len(w.heap) - 1
	for i > 0 {
		up := (i - 1) / 2
		if !before(e, w.heap[up]) { break }
		w.heap[i] = w.heap[up]
		i = up
	}
	w.heap[i] = e
}
before :: #force_inline proc(a, b: Event) -> bool { return a.at < b.at || a.at == b.at && a.order < b.order }

next_event :: proc(w: ^World) -> (first: Event, ok: bool) {
	if len(w.heap) == 0 { return }
	first = w.heap[0]
	last := pop(&w.heap)
	if n := len(w.heap); n > 0 {
		i := 0
		for {
			k := 2 * i + 1
			if k >= n { break }
			if k + 1 < n && before(w.heap[k + 1], w.heap[k]) { k += 1 }
			if !before(w.heap[k], last) { break }
			w.heap[i] = w.heap[k]
			i = k
		}
		w.heap[i] = last
	}
	return first, true
}

post :: proc(w: ^World, user: io.User, res: int, flags := io.Flags{}, buffer: u16 = 0, at: u32 = 0) {
	append(&w.queue, io.Completion{user = user, res = i32(res), flags = flags, buffer = buffer, at = at})
	if res == io.RESET || res == io.PIPE || res == io.NOT_CONNECTED {
		if k := socket_of(w, user.slot); k != nil && k.reset && k.told_at == 0 { k.told_at = w.now }
	}
	if w.telling { tell(w, "kernel  %v %s of slot %d: %s%s", user.kind, "gave" if res >= 0 else "failed", user.slot, name_of(res), "" if .More in flags || (user.kind != .Recv && user.kind != .Accept) else ", and has ended") }
	wake(w, w.t, w.now + lag(w))
}

// socket_of is the connection for which the server of this thread has this slot.
socket_of :: proc(w: ^World, slot: u32) -> ^Socket {
	if int(slot) >= len(w.server.conns) { return nil }
	c := &w.server.conns[slot]
	return &w.socks[w.fds[c.fd]] if c.state != .Free && w.fds[c.fd] != NOBODY && w.fds[c.fd] < LINES else nil
}

wake :: proc(w: ^World, t: ^Side, at: i64) {
	soonest := max(at, t.sleeps)          // whatever comes while it does not run, it hears later
	if w.f.behind == t.number && t.number > 0 { soonest += 10 }
	if soonest >= t.wake_at || t.over { return }
	t.wake_at = soonest
	plan(w, soonest, .Wake, t.number)
}

name_of :: proc(res: int) -> string {
	switch res {
	case io.NOT_FOUND: return "not found"
	case io.INTERRUPTED: return "interrupted"
	case io.NO_MEMORY: return "no memory"
	case io.NO_FILES: return "no files in the whole system"
	case io.ABORTED: return "aborted"
	case io.TOO_MANY: return "too many descriptors"
	case io.RESET: return "reset by the client"
	case io.PIPE: return "broken pipe"
	case io.NO_BUFFERS: return "no buffer"
	case io.ALREADY: return "already running"
	case io.CANCELED: return "canceled"
	case io.BAD: return "bad descriptor"
	case io.AGAIN: return "not now"
	case io.NOT_CONNECTED: return "not connected"
	}
	return fmt.tprint(res)
}

// judge_the_request says whether the server may ask for this now.
judge_the_request :: proc(w: ^World, op: io.Op) -> bool {
	if op.kind == .Give {
		id := int(op.buffer)
		fresh := w.f.dense && w.given < w.config.buffers
		if id >= w.config.buffers || (w.shares[id] == 0 && !fresh if w.f.dense else w.owner[id] != .Server) { fail(w, "the server gives back buffer %d, and does not have it", id); return false }
		w.given += 1
		if w.f.dense {
			// Somebody else may still read another piece of it, or one may be on its way to the server.
			if !fresh { w.shares[id] -= 1 }
			if !fresh && (w.shares[id] > 0 || w.engine.pieces[id].out > 1 || !w.engine.pieces[id].full if w.f.by_ready else w.pieces[id].out > 1 || !w.pieces[id].full) { return true }
		}
		w.owner[id] = .Ring
		// The kernel may write into it from now on.
		b := core.buffer_of(w.server, op.buffer)
		for &c in b { c = 0xcc }
		return true
	}
	if op.kind == .Wait {
		// Who waits for a descriptor that is closed hears that. But he may not wait for one that is a client's.
		if op.fd < 0 || int(op.fd) >= len(w.fds) || w.fds[op.fd] >= 0 && w.fds[op.fd] < LINES && w.t.m != nil { fail(w, "somebody waits for descriptor %d, which is a client's", op.fd); return false }
	} else if has_descriptor(op) {
		if op.fd < 0 || int(op.fd) >= len(w.fds) || w.fds[op.fd] == NOBODY { fail(w, "the server asks for %v on descriptor %d, which is closed", op.kind, op.fd); return false }
		if w.fds[op.fd] >= LINES { fail(w, "the server asks for %v on descriptor %d, which is no client's", op.kind, op.fd); return false }
		if op.kind == .Close && op.user.kind == .Stray && w.bug.core != .Slot_Free_Too_Early { return judge_who_is_sent_away(w, w.fds[op.fd]) }
		if op.kind == .Close { somebody_follows(w) }
	}
	return w.failure == ""
}

// What happens at the same moment is where the mistakes are. So some come just when somebody leaves.
@(private)
somebody_follows :: proc(w: ^World) {
	for &c, i in w.clients {
		if c.follows == 0 || c.state != .Coming { continue }
		c.follows -= 1
		if c.follows == 0 { plan(w, w.now + (0 if w.c.small else i64(pick(&w.c, 3))), .Connect, i) }
	}
}

@(private)
judge_who_is_sent_away :: proc(w: ^World, sock: int) -> bool {
	w.socks[sock].refused = true
	if w.stopped_at > 0 { return true }
	if w.server.live < w.config.slots { fail(w, "a client is sent away, and there is room"); return false }
	for &t in w.sides[:w.f.threads] {
		if late := w.now - t.room_since; w.members[t.number].load < w.config.slots && t.room_since < w.now && late > w.f.tolerance && !w.stalled { fail(w, "a client is sent away, and thread %d has had room for %d us", t.number, late); return false }
	}
	for &k in w.socks {
		// Whoever is gone may not keep somebody else out for long, whether the kernel has said so or not.
		if k.reset && k.accepted > 0 && k.side == w.t.number && !k.gone && !w.stalled && k.last_ask <= k.reset_at {
			if late := w.now - max(k.reset_at, k.accepted, w.scarce_at); late > w.config.knock_us + 2 * w.f.tolerance && !is_paused(w, k.fd) { fail(w, "a client is sent away, and client %d, who has been gone for %d us, has a place", k.client, late); return false }
		}
	}
	return true
}

tell_request :: proc(w: ^World, op: io.Op) {
	tell(w, "server  asks for %v%s", op.kind, fmt.tprintf(" of %d bytes on %d", len(op.data), op.fd) if op.kind == .Send else fmt.tprintf(" on %d", op.fd))
}

// submit takes what the server wants. Only a buffer goes back at once, everything else happens later.
submit :: proc(w: ^World, op: io.Op) {
	if !judge_the_request(w, op) { return }
	if op.kind == .Give {
		// This is what ../../ring does. The first time each of them comes, it is new.
		if w.f.dense && w.given > w.config.buffers && !io.came_back(&w.pieces[op.buffer]) { return }
		append(&w.ring, op.buffer)
		return
	}
	i := -1
	for &f, k in w.flights {
		if !f.used { if i < 0 { i = k }; continue }
		// A completion says only this name, so nobody could tell the two apart.
		if f.op.user == op.user && op.user.kind != .Stray && f.side == w.t.number { fail(w, "the server asks for %v on slot %d a second time, and the first is on the way", op.user.kind, op.user.slot); return }
	}
	if i < 0 { append(&w.flights, Flight{}); i = len(w.flights) - 1 }
	f := &w.flights[i]
	f^ = {op = op, side = w.t.number, sock = NOBODY, stamp = f.stamp + 1, used = true, planned = true}
	if w.telling { tell_request(w, op) }
	#partial switch op.kind {
	case .Send:     says_the_last(w, &w.socks[w.fds[op.fd]])
	case .Shutdown: decides(w, &w.socks[w.fds[op.fd]])
	}
	if op.kind == .Unwait { for &x in w.flights { if x.used && x.side == f.side && x.op.user == op.target && x.ends_at == 0 { x.ends_at = w.now } } }
	plan(w, w.now + lag(w), .Run, i, int(f.stamp))
}

// decides: the server says that a connection ends, and here is what it knew by then.
@(private)
decides :: proc(w: ^World, s: ^Socket) {
	if s.decided { return }
	if w.clients[s.client].shaken_at == 0 { judge_the_handshake(w, s) }
	s.decided = true
	if !s.said_all { s.said_all, s.heard = true, s.known }
	s.behind = s.untaken > 0 || s.delivered < len(s.stream)
	// Whoever has taken all that there is does not have to go because our own kernel is slow to take the rest.
	if s.rest > 0 && !s.behind && !s.reset && !refused_since(&w.memory, s.accepted) && !out_of_time(w) { fail(w, "client %d has taken everything, and has to go before the kernel takes the last %d bytes", s.client, s.rest) }
}

// says_the_last: after a goodbye the server reads nothing that counts.
@(private)
says_the_last :: proc(w: ^World, s: ^Socket) {
	if s.said_all || s.side < 0 { return }
	if x := w.sides[s.side].server.conns[s.slot].tls; x != nil && x.silent { s.said_all, s.heard = true, s.known }
}

// judge_the_handshake: it has its time, however somebody makes it longer. Only when the client has taken all that there is, and the kernel takes the rest a
// few bytes at a time, it is not the client that takes so long.
@(private)
judge_the_handshake :: proc(w: ^World, s: ^Socket) {
	if w.tls.sides[w.clients[s.client].door] == nil || s.accepted == 0 || s.decided || w.stalled { return }
	if late := w.now - max(s.accepted + w.config.shake_us, s.all_taken); late > w.f.tolerance + 2 * core.AGAIN { fail(w, "the time for the handshake of client %d is up since %d us", s.client, late) }
}

// has_descriptor: a cancel with a target finds it by its name, also when the descriptor is closed already.
has_descriptor :: proc(op: io.Op) -> bool { return op.fd <= LISTENER - MOST_SOCKETS && !((op.kind == .Cancel || op.kind == .Unwait) && op.target != {}) }

// is_paused: more of this client is there than anybody wants now, and as long as it is not read the kernel does not say what comes behind it.
is_paused :: proc(w: ^World, fd: i32) -> bool {
	for &c in w.server.conns { if c.state != .Free && c.fd == fd { return c.paused } }
	return false
}

// poke lets the requests of a socket look again, because something has changed there.
poke :: proc(w: ^World, sock: int, kind: io.Kind) {
	if w.f.by_ready { news(w, sock, kind); return }
	for &f, i in w.flights {
		if f.used && !f.planned && f.sock == sock && (f.op.kind == kind || f.op.kind == .Wait && f.op.out == (kind == .Send)) { go_again(w, i) }
	}
}

// go_again: a request that has waited can go on. The kernel does that by itself, or (Linux 6.13 and newer, when only one thread
// has the ring) not before the thread calls, and then not more than so much for one call: 20, and only one right after it has
// waited. It does not say that there is more.
go_again :: proc(w: ^World, i: int) {
	f := &w.flights[i]
	f.planned = true
	if w.f.per_call == 0 { plan(w, w.now + lag(w), .Run, i, int(f.stamp)); return }
	t := &w.sides[f.side]
	append(&t.works, Work{i, f.stamp})
	wake(w, t, w.now + lag(w))
}

retire :: proc(w: ^World, f: ^Flight) {
	f.used, f.planned = false, false
	if f.sock != NOBODY { let_go(w, f.sock) }
}

let_go :: proc(w: ^World, sock: int) {
	if sock >= LINES { w.lines[sock - LINES].refs -= 1; return }
	s := &w.socks[sock]
	s.refs -= 1
	if s.refs > 0 || s.gone { return }
	// Nobody has it any more. With unread data the client gets a reset, and loses what is still on the way.
	s.gone, s.gone_at = true, w.now
	if s.elsewhere { if s.reset { return }; if s.arrived > s.read { throw_away(w, sock) } else { s.shut = true; deliver(w, sock) }; return }
	// Nobody waits for a client when the kernel has said that it is gone.
	if s.told_at > 0 && !w.stalled { if late := w.now - s.told_at; late > w.f.tolerance { fail(w, "client %d is gone and the server knows it, and keeps its connection for %d us", s.client, late) } }
	if s.reset {
		// When the server ends, nobody waits long for one who is gone, also when the kernel has kept that for itself.
		if w.stopped_at > 0 && !w.stalled { if late := w.now - max(s.reset_at, w.stopped_at); late > 2 * w.config.knock_us + w.f.tolerance { fail(w, "client %d is gone for %d us, and the server has to end and waits for it", s.client, late) } }
		return
	}
	if out_of_time(w) { if s.arrived > s.read { throw_away(w, sock) } else { s.shut = true; deliver(w, sock) }; return }
	no_longer_than(w, s, s.shut_at, w.config.linger_us)
	// Who has said everything and has got everything is let go at once. When we have said goodbye first, the keys are gone, and a goodbye of the client
	// cannot be read any more: then it takes until we have listened for long enough.
	client := &w.clients[s.client]
	if (s.ended || client.only_a_word && s.ended_at > 0) && s.arrived == s.read && s.delivered == len(s.stream) && !w.stalled && !refused_since(&w.memory, s.accepted) && client.worst < w.config.write_us - w.f.tolerance {
		if late := w.now - max(s.ended_at, s.taken_at, s.accepted, s.last_ask, client.moved_at, s.sent_at if !s.ended else 0); late > w.f.tolerance + (w.config.linger_us if !s.ended else 0) { fail(w, "client %d has everything, and the server keeps its connection for %d us", s.client, late) }
	}
	if s.arrived > s.read { throw_away(w, sock) } else { s.shut = true; deliver(w, sock) }
}

// out_of_time: the server had to stop, and what is still there now goes, whatever it waits for. That it was not too late is another rule.
out_of_time :: proc(w: ^World) -> bool { return w.config.stop_us > 0 && w.stopped_at > 0 && w.now >= w.stopped_at + w.config.stop_us }

// no_longer_than: with somebody who has broken the rules nobody talks any longer than it takes to say so.
@(private)
no_longer_than :: proc(w: ^World, s: ^Socket, since, more: i64) {
	c := &w.clients[s.client]
	if s.knows_at == 0 || TOLD[c.attack] == .Close_Notify || w.stalled || refused_since(&w.memory, s.accepted) { return }
	if late := w.now - max(s.knows_at, s.sent_at, since); late > w.f.tolerance + more { fail(w, "client %d has done %v, and the server keeps its connection for %d us", s.client, c.attack, late) }
}

throw_away :: proc(w: ^World, sock: int) {
	s := &w.socks[sock]
	if c := &w.clients[s.client]; s.delivered < len(s.stream) {
		c.worst = max(c.worst, w.now - c.moved_at)
		// The server said goodbye and waited for its time, and the client neither read nor stopped to send.
		over := s.gone_at if s.gone else s.stopped_at
		if (s.gone || s.stopped) && s.shut_at > 0 && over - s.shut_at >= w.config.linger_us - w.f.tolerance { c.lost = true }
	}
	resize(&s.stream, s.delivered)
	if w.telling { tell(w, "kernel  resets client %d", s.client) }
	plan(w, w.now + travel(w), .Reset_To_Client, s.client)
}

deliver :: proc(w: ^World, sock: int) {
	s := &w.socks[sock]
	if s.reset { return }
	if s.coming { if s.later_at == 0 && (len(s.stream) > s.carries || s.shut && !s.carries_end) { s.later_at = w.now }; return }
	set_off(w, sock, w.now)
}

@(private)
set_off :: proc(w: ^World, sock: int, at: i64) {
	s := &w.socks[sock]
	s.coming, s.carries, s.carries_end, s.later_at = true, len(s.stream), s.shut, 0
	plan(w, max(at + travel(w), w.now + 1), .To_Client, sock)
}

travel :: proc(w: ^World) -> i64 {
	if w.c.small { return i64(w.f.net) }
	return i64(w.f.net + pick(&w.c, w.f.net_more + 1))
}

// some is all of n, or now and then fewer.
some :: proc(w: ^World, n, percent: int) -> int {
	if n <= 1 || !chance(&w.c, percent) { return n }
	if w.c.small { return 1 }
	return 1 + pick(&w.c, n - 1)
}

// free_fd is the lowest number that nobody has, as Linux gives it. Only so many clients can have one. A line always gets one, so that nobody
// has to say who has kept a client out.
free_fd :: proc(w: ^World, for_a_line := false) -> int {
	first, clients := -1, 0
	for x, n in w.fds[:LISTENER - MOST_SOCKETS + 1] {
		if x == NOBODY { if first < 0 { first = n } } else if x < LINES { clients += 1 }
	}
	return first if for_a_line || clients < w.f.descriptors else -1
}

// run_flight lets one request go as far as it can now.
run_flight :: proc(w: ^World, i: int) {
	was := enter(w, w.flights[i].side)
	defer enter(w, was)
	f := &w.flights[i]
	f.planned = false
	op := f.op
	fresh := !f.began
	if fresh {
		f.began = true
		if has_descriptor(op) {
			// The number may belong to somebody else by now. io_uring gives every shutdown to another thread, and there this
			// is what happens.
			if w.fds[op.fd] == NOBODY { post(w, op.user, io.BAD); retire(w, f); return }
			f.sock = w.fds[op.fd]
			(&w.lines[f.sock - LINES].refs if f.sock >= LINES else &w.socks[f.sock].refs)^ += 1
			// A receive that is armed anew looks at the socket. Only one that was armed before can be deaf.
			if op.kind == .Recv { w.socks[f.sock].deaf = false }
		}
	}
	switch op.kind {
	case .None, .Give, .Stray, .Bell:
	case .Leave:
		post(w, op.user, 0)
		retire(w, f)
	case .Wait:
		// It says one thing, and then it is over. Whoever wants to hear more asks again.
		in_, out, hup := state(w, f.sock)
		if (out if op.out else in_) || hup { post(w, op.user, 1); retire(w, f) } else if refuses(w, f.sock) { post(w, op.user, io.NO_MEMORY); retire(w, f) }
	case .Unwait:
		// What has ended well says so by the last word of the other one, and not with one of its own.
		res := io.NOT_FOUND
		for &x in w.flights {
			if !x.used || !x.began || x.side != f.side || x.op.user != op.target { continue }
			if res = io.ALREADY; x.planned && chance(&w.c, w.f.busy) { x.ends_at = w.now; break }
			post(w, x.op.user, io.CANCELED)
			retire(w, &x)
			res = 0
			break
		}
		if res < 0 { post(w, op.user, res) }
		retire(w, f)
	case .Accept:
		fd, nobody := let_in(w, LISTENER - int(op.fd))
		if nobody { return }
		if fd < 0 || chance(&w.c, w.f.end_accept) { post(w, op.user, fd); retire(w, f); return }
		post(w, op.user, fd, {.More})
		go_again(w, i)
	case .Recv:
		s := &w.socks[f.sock]
		// It looks for a buffer before it looks whether anything is there.
		if fresh && len(w.ring) == 0 { post(w, op.user, io.NO_BUFFERS); retire(w, f); return }
		if s.arrived > s.read {
			if len(w.ring) == 0 { post(w, op.user, io.NO_BUFFERS); retire(w, f); return }
			id := w.ring[0]
			from := int(w.pieces[id].at) if w.f.dense else 0
			n := some(w, min(s.arrived - s.read, w.config.buffer_size - from, op.most if op.most > 0 else max(int)), w.f.cut)
			// With dense buffers it stays the first one until it is full.
			full := !w.f.dense || from + n == w.config.buffer_size
			if full { ordered_remove(&w.ring, 0) }
			// Where it lies is said by the same count that the real ring uses.
			said := io.filled(&w.pieces[id], n, full) if w.f.dense else 0
			w.owner[id] = .Queue
			copy(core.buffer_of(w.server, id)[from:], w.clients[s.client].wire[s.read:][:n])
			s.read += n
			// There is room again for what the client wants to send.
			look(w, s.client)
			// For the kernel the end is something that is there, too.
			rest := io.Flags{.Rest} if s.arrived > s.read || s.ended else {}
			if op.most > 0 || chance(&w.c, w.f.end_recv) { post(w, op.user, n, {.Buffer} + rest, id, said); retire(w, f); return }
			post(w, op.user, n, {.Buffer, .More} + rest, id, said)
			// What happened together with the data can be lost: when that was all of it, nobody looks again. The real one does so with a
			// reset, and with a shutdown behind a reset.
			if s.arrived == s.read && (s.reset || s.stopped) && !s.ended && chance(&w.c, w.f.deaf) { s.deaf = true }
			if s.arrived > s.read || s.ended || (s.reset || s.stopped) && !s.deaf { go_again(w, i) }
		} else if (s.reset || s.stopped) && !s.deaf || s.ended && !s.reset {
			res := 0 if !s.reset || s.told else io.RESET
			if s.reset { s.told = true }
			// The flag says whether there is a buffer, and not the result. Linux gives none here, and does not promise it.
			rest := io.Flags{.Rest} if s.ended && !s.reset else {}
			if len(w.ring) > 0 && !w.f.dense && chance(&w.c, w.f.empty) {
				id := w.ring[0]
				ordered_remove(&w.ring, 0)
				w.owner[id] = .Queue
				post(w, op.user, res, {.Buffer} + rest, id)
			} else { post(w, op.user, res, rest) }
			retire(w, f)
		}
	case .Send:
		n, full := put_out(w, f.sock, op.data, fresh)
		if full && !op.now { return }
		post(w, op.user, n if !full else io.AGAIN)
		retire(w, f)
	case .Unread:
		post(w, op.user, unread(w, f.sock))
		retire(w, f)
	case .Untaken:
		post(w, op.user, untaken(&w.socks[f.sock]))
		retire(w, f)
	case .Shutdown:
		post(w, op.user, shut_down(w, f.sock, op.both))
		retire(w, f)
	case .Close:
		if free_fd(w) < 0 { w.room_at = w.now }
		w.fds[op.fd] = NOBODY
		sock := f.sock
		post(w, op.user, 0)
		retire(w, f)
		let_go(w, sock)
	case .Cancel:
		first := pick(&w.c, 2) == 1       // whose completion comes first
		found, busy := 0, 0
		hits: [16]int
		for &x, k in w.flights {
			if !x.used || !x.began || k == i || found == len(hits) || x.side != f.side { continue }
			if op.target != {} ? x.op.user != op.target : x.sock != f.sock || x.op.kind == .Close { continue }
			// What is about to happen may be past stopping. The manual: it will end "either successfully, or interrupted".
			if x.planned && chance(&w.c, w.f.busy) {
				busy += 1
				if pick(&w.c, 2) == 1 { post(w, x.op.user, io.INTERRUPTED); retire(w, &x) }
				continue
			}
			hits[found] = k
			found += 1
		}
		res := 0 if found > 0 else io.ALREADY if busy > 0 else io.NOT_FOUND
		if first { post(w, op.user, res) }
		for k in hits[:found] { post(w, w.flights[k].op.user, io.CANCELED); retire(w, &w.flights[k]) }
		if !first { post(w, op.user, res) }
		retire(w, f)
	}
}

// let_in is an accept. When `nobody` is there it has to wait.
let_in :: proc(w: ^World, door: int) -> (res: int, nobody: bool) {
	backlog := &w.backlogs[door]
	// Without a descriptor or memory it fails before it looks whether anybody is there.
	if w.now >= w.f.short_from && w.now < w.f.short_to { return w.f.short_of, false }
	fd := free_fd(w)
	if fd < 0 && !(w.f.mac && len(backlog) == 0) { return io.TOO_MANY, false }
	if len(backlog) == 0 { return 0, true }
	sock := backlog[0]
	ordered_remove(backlog, 0)
	s := &w.socks[sock]
	if s.reset && chance(&w.c, w.f.aborted) { s.gone, s.gone_at = true, w.now; return io.ABORTED, false }
	// Whoever waits outside comes in as soon as there is a descriptor.
	if late := w.now - max(s.came_at, w.room_at); late > w.f.tolerance && !w.stalled && w.f.short_to == 0 && w.f.aborted == 0 { fail(w, "client %d waits outside for %d us, and there is a descriptor", s.client, late) }
	s.refs, s.fd, s.accepted, s.taken_at = 1, i32(fd), w.now, w.now
	w.fds[fd] = sock
	return fd, false
}

// has_asked_for_the_end: a request that has no answer yet says that it is the last one. Its answer still counts, and nobody looks at what comes behind it.
@(private)
has_asked_for_the_end :: proc(c: ^Client) -> bool {
	for k in c.wants[min(c.answered, c.attack_want):c.attack_want] { if k.close { return true } }
	return false
}

// has_room: the kernel does not say so for every byte that the client takes. A third of its buffer has to be free.
has_room :: proc(w: ^World, s: ^Socket) -> bool {
	used := len(s.stream) - s.delivered
	return 2 * (w.f.send_buffer - used) >= used
}

// untaken is how much of what the server has sent the client has not got yet.
untaken :: proc(s: ^Socket) -> int {
	s.untaken = len(s.stream) - s.delivered
	if s.untaken == 0 { s.all_taken = here.now }
	return s.untaken
}

// put_out is a send: how many bytes the kernel has taken, or why not. When its buffer is `full` it has to wait. A `fresh` one takes
// whatever room there is.
put_out :: proc(w: ^World, sock: int, data: []u8, fresh := true) -> (res: int, full: bool) {
	s := &w.socks[sock]
	says_the_last(w, s)
	if s.reset { res = io.PIPE if s.told || w.f.mac else io.RESET; s.told = true; if w.f.by_ready && s.told_at == 0 { s.told_at = w.now }; return res, false }
	if s.shut { return io.PIPE, false }
	s.rest = len(data)
	room := w.f.send_buffer - (len(s.stream) - s.delivered)
	if room <= 0 || !fresh && !has_room(w, s) { return 0, true }
	if !is_live(&w.memory, data) && !stays(data) { fail(w, "the kernel sends from memory that was given back"); return 0, true }
	n := some(w, min(room, len(data)), w.f.short)
	if s.delivered == len(s.stream) { w.clients[s.client].moved_at = w.now }
	append(&s.stream, ..data[:n])
	s.rest -= n
	s.sent_at = w.now
	if s.side < 0 || w.server.conns[s.slot].tls == nil || !w.server.conns[s.slot].tls.silent { s.taken_at = w.now }
	deliver(w, sock)
	return n, false
}

// unread is how much has come that nobody has taken, or that the client is gone. That is said once, by whoever asks first.
unread :: proc(w: ^World, sock: int) -> int {
	s := &w.socks[sock]
	// What lies there does not hide that nobody is behind it any more: whoever asks looks for an error too. The kernel forgets that with the
	// question, and only that of macOS says it again when nothing is left.
	if !s.reset || s.told && (s.arrived > s.read || !w.f.mac) { return s.arrived - s.read }
	s.told = true
	if w.f.by_ready && s.told_at == 0 { s.told_at = w.now }
	return io.RESET
}

shut_down :: proc(w: ^World, sock: int, both: bool) -> int {
	s := &w.socks[sock]
	decides(w, s)
	if both {
		// Whoever waits for this socket hears of it, also when the client has been gone for long and nobody has heard of that.
		if !s.stopped { s.stopped_at = w.now }
		s.stopped, s.deaf = true, false
		if w.f.mac { s.read = s.arrived }        // there what is unread is gone at once
	}
	defer if both { poke(w, sock, .Recv); poke(w, sock, .Send) }
	if s.shut && w.f.mac { return io.NOT_CONNECTED }
	if s.reset {
		// macOS only says so when it has said before that the client is gone.
		if w.f.mac && !s.told && pick(&w.c, 2) == 1 { return 0 }
		if w.f.by_ready && s.told_at == 0 { s.told_at = w.now }
		return io.NOT_CONNECTED
	}
	s.shut = true
	first := s.shut_at == 0
	if first { s.shut_at = w.now }
	deliver(w, sock)
	client := &w.clients[s.client]
	switch {
	case !first || out_of_time(w) && has_asked_for_the_end(client):
	// Whoever does not take what is wrong with him has the time of a slow reader. The server looks four times in it.
	case s.rest > 0 || s.delivered < len(s.stream): no_longer_than(w, s, client.moved_at, w.config.write_us + w.config.write_us / 4)
	case: no_longer_than(w, s, 0, 0)
	}
	return 0
}
