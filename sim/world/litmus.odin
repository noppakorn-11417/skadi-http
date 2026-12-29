package world

import "core:mem"
import "core:strings"
import core "../../core"
import io "../../io"
import ready "../../ready"
import "../script"

// answer asks one of the two pretended kernels a small question, with the choices that are set. There is no server here and no
// client that does anything by itself.
answer :: proc(w: ^World, s: script.Script, by_ready := false) -> string {
	context = w.normal
	clean(w)
	w.f = {slow = 1, lag = 10, tolerance = 2000, net = 0, cut = 1, short = 1, end_recv = 1, busy = 1, deaf = 1, descriptors = 32, send_buffer = 2048 if s.small else 1 << 20, receive_buffer = 4096, threads = 1, doors = 1}
	w.config = {slots = 1, buffers = 4, buffer_size = 64}
	w.bug = {}
	if by_ready { w.f.by_ready, w.f.deaf, w.f.idle_talk, w.f.share, w.f.mac = true, 0, 1, 1, pick(&w.c, 2) == 1 }
	core.make_server(&w.bare, w.config, allocator_of(&w.memory), &w.names, w.tables)
	defer core.destroy_server(&w.bare)
	clear(&w.bare.ops)
	w.sides[0].server = &w.bare
	enter(w, 0)
	defer enter(w, -1)
	if by_ready {
		ready.make_engine(&w.engine, w.server.pool, w.config.buffer_size, w.config.buffer_size + core.SLACK)
		w.engine.share, w.engine.apart = w.f.share, w.f.mac
	}
	data, _ := make([]u8, 8192, allocator_of(&w.memory))
	mem.set(raw_data(data), 'x', len(data))
	somebody :: proc(w: ^World, refs: int, fd: i32) {
		append(&w.clients, Client{breaks_at = -1, stuck_at = -1, window = 4096 if w.f.send_buffer == 2048 else 1 << 20, sock = len(w.socks)})
		for _ in 0 ..< 512 { append(&w.clients[len(w.clients) - 1].wire, 'x') }
		append(&w.socks, Socket{client = len(w.clients) - 1, refs = refs, fd = fd, accepted = w.now})
	}
	reserve(&w.clients, 4); reserve(&w.socks, 4)
	last: i32 = FIRST_FD          // who came in last
	switch {
	case s.door:
	case s.file: append(&w.lines, Line{fd = FIRST_FD, can = {.In = true, .Out = true}, file = true}); w.fds[FIRST_FD] = LINES
	case: somebody(w, 1, FIRST_FD); w.fds[FIRST_FD] = 0
	}

	line := strings.builder_make(context.temp_allocator)
	given, filled := 0, false
	heard :: proc(w: ^World, line: ^strings.Builder, last: ^i32, done: []io.Completion) {
		for x in done {
			script.write_down(line, x)
			if x.user.kind == .Accept && x.res >= 0 { last^ = x.res }
		}
	}
	// quiet is until nothing happens any more. What is said each time that somebody looks is no news after some time.
	quiet :: proc(w: ^World, line: ^strings.Builder, last: ^i32) {
		if !w.f.by_ready {
			go_on(w)
			heard(w, line, last, w.queue[:])
			clear(&w.queue)
			return
		}
		for same := 0; same < 8 && w.failure == ""; {
			got, more := take_ready(w, len(w.got), 0)
			heard(w, line, last, got)
			all := len(got) > 0
			for x in got { all &= x.user.kind == .Wait && .More in x.flags }
			same = same + 1 if all else 0
			if len(got) > 0 && !all || more { continue }
			e, ok := next_event(w)
			if !ok { if len(got) == 0 { return }; continue }
			happen(w, e)
		}
	}
	ask :: proc(w: ^World, op: io.Op) { if w.f.by_ready { ask_ready(w, op) } else { submit(w, op) } }
	// With everything that a client sends his machine says how much it has taken by now, and that can be enough to make room.
	makes_room :: proc(w: ^World, who: int) { if pick(&w.c, 2) == 1 { w.clients[who].window = 1 << 20; deliver(w, who) } }
	for step in s.steps {
		who := len(w.clients) - 1
		c := &w.clients[max(who, 0)] if who >= 0 else nil
		k := &w.socks[max(who, 0)] if who >= 0 else nil
		switch v in step {
		case script.Ask:
			op := io.Op{kind = v.kind, fd = last, user = {kind = v.kind, slot = v.name}, data = data[:min(v.size, len(data))], most = v.most, now = v.now, both = v.both, out = v.out, stays = v.stays}
			if v.kind == .Accept || v.target == .Accept { op.fd = LISTENER }
			if v.target != .None { op.target = {kind = v.target, slot = v.of} }
			ask(w, op)
		case script.Come:
			somebody(w, 0, -1)
			append(&w.backlogs[0], who + 1)
			for &f, i in w.flights { if f.used && !f.planned && f.op.kind == .Accept { f.planned = true; plan(w, w.now + lag(w), .Run, i, int(f.stamp)) } }
			has_news(w, LISTENER)
		case script.Room:
			w.f.descriptors = v.count
			for fd in w.fds { if fd != NOBODY { w.f.descriptors += 1 } }
		case script.Write:
			c.written += v.size
			c.arrive_at = max(c.arrive_at, w.now + travel(w))
			plan(w, c.arrive_at, .To_Server, who, c.written)
			if filled { makes_room(w, who) }
		case script.End:
			c.arrive_at = max(c.arrive_at, w.now + travel(w))
			plan(w, c.arrive_at, .End_To_Server, who)
			if filled { makes_room(w, who) }
		case script.Break: c.arrive_at = max(c.arrive_at, w.now + travel(w)); plan(w, c.arrive_at, .Reset_To_Server, who)
		case script.Read:
			quiet(w, &line, &last)
			end: script.End_Kind = .Reset if c.saw_reset && (w.f.mac || !c.saw_end) else .End if c.saw_end else .Open
			strings.write_string(&line, script.read_name(k.delivered - c.eaten, end, filled))
			c.eaten = k.delivered
			deliver(w, who)
		case script.Fill:
			filled = true
			for n := w.f.send_buffer - (len(k.stream) - k.delivered); n > 0; n -= 1 { append(&k.stream, 'x') }
			// The other machine may take a few bytes more, and then there is room, but too little for the kernel to say so.
			if pick(&w.c, 2) == 1 { c.window = k.delivered - c.eaten + 8; k.coming, k.carries, k.carries_end = true, max(int), true; plan(w, w.now + 500, .To_Client, c.sock) }
		case script.Quiet: quiet(w, &line, &last)
		case script.Now:
		case script.Buffers:
			for i in given ..< given + v.count { ask(w, io.Op{kind = .Give, buffer = u16(i % 4)}) }
			given += v.count
		case script.Take:
			strings.write_string(&line, "; [taken]")
			k.read = k.arrived
		case script.Gone:
			sock := w.fds[last]
			w.fds[last] = NOBODY
			for &t in w.sides { t.listens[last], t.watches[last] = {}, {} }
			let_go(w, sock)
		}
		if w.failure != "" { break }
	}
	quiet(w, &line, &last)
	return strings.to_string(line) if w.failure == "" else w.failure
}
