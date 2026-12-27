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
	delete(w.failure); w.failure = ""
	w.sleeps, w.now, w.order, w.wake_at, w.stopped_at, w.events, w.hash, w.late, w.late_at, w.over_at, w.calm = 0, 1000, 0, max(i64), 0, 0, 0, 0, 1000, 0, false
	clear(&w.c.taken); clear(&w.c.among)
	clear(&w.heap); clear(&w.queue); clear(&w.ring); clear(&w.backlog)
	clear(&w.flights)
	w.fds, w.owner = NOBODY, .Server
	for &k in w.socks { delete(k.stream) }
	for &c in w.clients { delete(c.script); delete(c.wants); delete(c.wire) }
	clear(&w.socks); clear(&w.clients)
	strings.builder_reset(&w.story)
	memory_reset(&w.memory)

	w.f = {slow = 1, lag = 10, tolerance = 2000, net = 0, cut = 1, short = 1, end_recv = 1, busy = 1, deaf = 1, descriptors = 32, send_buffer = 2048 if s.small else 1 << 20, receive_buffer = 4096}
	w.config = {slots = 1, buffers = 4, buffer_size = 64}
	if by_ready { w.f.by_ready, w.f.deaf, w.f.idle_talk, w.f.share, w.f.mac = true, 0, 1, 1, pick(&w.c, 2) == 1 }
	core.make_server(&w.server, w.config, LISTENER, allocator_of(&w.memory), &w.names, w.tables)
	defer core.destroy_server(&w.server)
	w.other = {engine = w.engine}
	if by_ready { begin_ready(w, .None) }
	clear(&w.server.ops)
	data, _ := make([]u8, 8192, allocator_of(&w.memory))
	mem.set(raw_data(data), 'x', len(data))
	somebody :: proc(w: ^World, refs: int, fd: i32) {
		append(&w.clients, Client{breaks_at = -1, stuck_at = -1, window = 4096 if w.f.send_buffer == 2048 else 1 << 20, sock = len(w.socks)})
		for _ in 0 ..< 512 { append(&w.clients[len(w.clients) - 1].wire, 'x') }
		append(&w.socks, Socket{client = len(w.clients) - 1, refs = refs, fd = fd, accepted = w.now})
	}
	reserve(&w.clients, 4); reserve(&w.socks, 4)
	if !s.door { somebody(w, 1, FIRST_FD); w.fds[FIRST_FD] = 0 }

	line := strings.builder_make(context.temp_allocator)
	given := 0
	last: i32 = FIRST_FD          // who came in last
	quiet :: proc(w: ^World, line: ^strings.Builder, last: ^i32) {
		for w.asleep = false; w.f.by_ready && !w.asleep && w.failure == ""; {
			w.endless = true
			got, _ := ready.take(&w.engine, w.got[:], 1_000_000)
			for x in got {
				script.write_down(line, x)
				if x.user.kind == .Accept && x.res >= 0 { last^ = x.res }
			}
		}
		if w.f.by_ready { return }
		go_on(w)
		for x in w.queue {
			script.write_down(line, x)
			if x.user.kind == .Accept && x.res >= 0 { last^ = x.res }
		}
		clear(&w.queue)
	}
	for step in s.steps {
		who := len(w.clients) - 1
		c := &w.clients[max(who, 0)] if who >= 0 else nil
		k := &w.socks[max(who, 0)] if who >= 0 else nil
		switch v in step {
		case script.Ask:
			op := io.Op{kind = v.kind, fd = last, user = {kind = v.kind, slot = v.name}, data = data[:min(v.size, len(data))], now = v.now, both = v.both}
			if v.kind == .Accept || v.target == .Accept { op.fd = LISTENER }
			if v.target != .None { op.target = {kind = v.target, slot = v.of} }
			if by_ready { ask_ready(w, op) } else { submit(w, op) }
		case script.Come:
			somebody(w, 0, -1)
			append(&w.backlog, who + 1)
			for &f, i in w.flights { if f.used && !f.planned && f.op.kind == .Accept { f.planned = true; plan(w, w.now + lag(w), .Run, i, int(f.stamp)) } }
			has_news(w, LISTENER)
		case script.Room:
			w.f.descriptors = v.count
			for fd in w.fds { if fd != NOBODY { w.f.descriptors += 1 } }
		case script.Write:
			c.written += v.size
			c.arrive_at = max(c.arrive_at, w.now + travel(w))
			plan(w, c.arrive_at, .To_Server, who, c.written)
		case script.End:   c.arrive_at = max(c.arrive_at, w.now + travel(w)); plan(w, c.arrive_at, .End_To_Server, who)
		case script.Break: c.arrive_at = max(c.arrive_at, w.now + travel(w)); plan(w, c.arrive_at, .Reset_To_Server, who)
		case script.Read:
			quiet(w, &line, &last)
			end: script.End_Kind = .Reset if c.saw_reset && (w.f.mac || !c.saw_end) else .End if c.saw_end else .Open
			strings.write_string(&line, script.read_name(k.delivered - c.eaten, end))
			c.eaten = k.delivered
		case script.Fill:
			for n := w.f.send_buffer - (len(k.stream) - k.delivered); n > 0; n -= 1 { append(&k.stream, 'x') }
			// The other machine may take a few bytes more, and then there is room, but too little for the kernel to say so.
			if pick(&w.c, 2) == 1 { c.window = k.delivered - c.eaten + 8; k.coming, k.carries, k.carries_end = true, max(int), true; plan(w, w.now + 500, .To_Client, c.sock) }
		case script.Quiet: quiet(w, &line, &last)
		case script.Now:
		case script.Buffers:
			for i in given ..< given + v.count { op := io.Op{kind = .Give, buffer = u16(i % 4)}; if by_ready { ask_ready(w, op) } else { submit(w, op) } }
			given += v.count
		}
		if w.failure != "" { break }
	}
	quiet(w, &line, &last)
	return strings.to_string(line) if w.failure == "" else w.failure
}
