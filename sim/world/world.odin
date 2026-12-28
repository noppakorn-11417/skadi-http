package world

import "base:runtime"
import "base:sanitizer"
import "core:fmt"
import "core:mem/virtual"
import "core:simd"
import "core:strings"
import core "../../core"
import head "../../head"
import io "../../io"

// Faults says what this world is like. Each run has some of them, and not all: a world in which everything goes wrong
// hides the mistakes that need something to go right.
Faults :: struct {
	slow:           int,   // percent of the steps of the kernel that take their time
	lag:            i64,   // how long at most
	tolerance:      i64,   // so much the kernel may be late altogether
	net, net_more:  int,   // microseconds from one machine to the other
	cut, short:     int,   // percent of receives and sends that take fewer bytes
	end_recv:       int,   // percent of receives after which the request has ended
	end_accept:     int,
	busy:           int,   // percent of cancels that come too late
	deaf:           int,   // percent of resets that an armed receive does not hear of
	empty:          int,   // percent of the receives that end without data, and still have a buffer
	aborted:        int,   // percent of the clients that are gone before they come in, and the accept fails for that
	short_from:     i64,   // from here to there the system has no files or no memory, and no accept can succeed
	short_to:       i64,
	short_of:       int,
	part:           int,   // percent of the times that the server sees only some of the completions
	stall:          int,   // percent of the times that the thread does not run for long
	refuse:         int,   // percent of the memory that is refused
	descriptors:    int,
	send_buffer:    int,
	receive_buffer: int,
	big:            int,
	asks_to_close:  int,
	stop_at:        i64,
	settle:         bool,
	per_call:       int,   // so much the kernel does or says for one call, and it does not say that there is more. 0: all of it
	by_ready:       bool,  // the kernel only says that something can be read or written: ready.odin
	mac:            bool,  // and it does so as macOS does
	dense:          bool,  // what comes is put behind what came before, in the same buffer
	share:          int,   // so many buffers one connection may fill there before the others have their turn. 0: as it is
	idle_talk:      int,   // percent of the times that it tells of something that is not there
}

World :: struct {
	c:          Choices,
	f:          Faults,
	config:     core.Config,
	server:     core.Server,
	memory:     Memory,
	now:        i64,
	order:      u32,
	heap:       [dynamic]Event,
	wake_at:    i64,
	sleeps:     i64,          // until then it does not run
	late:       i64,          // how late the kernel may still be
	late_at:    i64,
	stopped_at: i64,
	over_at:    i64,
	room_at:    i64,          // since when there is a free descriptor again
	scarce_at:  i64,          // since when three of four places are taken
	calm:       bool,         // nobody wanted anything when the server had to stop
	stalled:    bool,         // the thread has not run for a while, and from then on nobody can say what was late
	flights:    [dynamic]Flight,
	works:      [dynamic]Work,      // requests that could go on, and wait until the server calls
	queue:      [dynamic]io.Completion,
	ring:       [dynamic]u16,
	owner:      [64]Owner,
	shares:     [64]int,          // with dense buffers, so many pieces of each the server has
	pieces:     [64]io.Pieces,
	given:      int,
	fds:        [64]int,
	backlog:    [dynamic]int,
	socks:      [dynamic]Socket,
	clients:    [dynamic]Client,
	asked:      [dynamic]Asked,     // whose answer comes later, since the server was called
	tickets:    [dynamic]Letter,
	letters:    [dynamic]Letter,    // those that are there, and nobody has told the server
	paper:      [64 << 10]u8,
	names:      head.Names,
	tables:     head.Tables,
	failure:    string,
	telling:    bool,
	story:      strings.Builder,
	events:     int,
	hash:       u64,
	using other: Ready_World,
}

make_world :: proc() -> ^World {
	w := new(World)
	low, high := head.tables()
	w.tables = {transmute(simd.u8x16)low, transmute(simd.u8x16)high}
	w.names = head.names_make()
	room, err := virtual.reserve_and_commit(4 << 20)
	assert(err == nil)
	w.memory.room = room
	sanitizer.address_poison(room)
	w.memory.blocks = make([dynamic]Block, 0, 1024)
	w.c.taken, w.c.among = make([dynamic]u32, 0, 4096), make([dynamic]u32, 0, 4096)
	w.memory.c = &w.c
	w.asked.allocator = context.allocator
	return w
}

fail :: proc(w: ^World, format: string, args: ..any) {
	if w.failure != "" { return }
	w.failure = fmt.aprintf(format, ..args)
	if w.f.by_ready { was := w.failure; w.failure = fmt.aprintf("with epoll: %s", was); delete(was) }
	if w.telling { tell(w, "!!!     %s", w.failure) }
}

tell :: proc(w: ^World, format: string, args: ..any) {
	fmt.sbprintf(&w.story, "%8.3f ms  ", f64(w.now) / 1000)
	fmt.sbprintf(&w.story, format, ..args)
	strings.write_byte(&w.story, '\n')
}

LIMIT :: 50_000
most_events :: proc(_: ^World) -> int { return LIMIT }

// run lives through one world, and says what went wrong. The choices have to be set before.
run :: proc(w: ^World, bug: core.Bug, scene: proc(w: ^World)) -> string {
	context.temp_allocator = context.temp_allocator
	delete(w.failure)
	w.failure = ""
	w.sleeps, w.now, w.order, w.wake_at, w.stopped_at, w.events, w.hash, w.late, w.late_at, w.over_at, w.room_at, w.scarce_at, w.calm, w.stalled = 0, 1000, 0, max(i64), 0, 0, 0, 0, 1000, 0, 0, max(i64), false, false
	clear(&w.c.taken); clear(&w.c.among)
	clear(&w.heap); clear(&w.queue); clear(&w.ring); clear(&w.backlog)
	clear(&w.flights); clear(&w.works)
	w.fds = NOBODY
	w.owner, w.shares, w.pieces, w.given = .Server, 0, {}, 0
	w.other = {engine = w.engine}
	clear(&w.asked); clear(&w.tickets); clear(&w.letters)
	here = w
	for &s in w.socks { delete(s.stream) }
	for &c in w.clients { delete(c.script); delete(c.wants); delete(c.wire) }
	clear(&w.socks); clear(&w.clients)
	strings.builder_reset(&w.story)
	memory_reset(&w.memory)

	scene(w)
	w.config.bug, w.config.handler = bug, app
	refuse := w.f.refuse
	{
		context.allocator = context.allocator
		core.make_server(&w.server, w.config, LISTENER, allocator_of(&w.memory), &w.names, w.tables)
	}
	defer core.destroy_server(&w.server)
	w.memory.refuse = refuse
	if w.f.by_ready { begin_ready(w, bug); step(w, nil, true) } else { hear_some(w, false) }
	if w.f.stop_at > 0 { plan(w, w.f.stop_at, .Stop, 0) }

	go_on(w)
	if w.failure != "" { return w.failure }
	for &c, i in w.clients {
		if c.stuck_at >= 0 && c.eaten >= c.stuck_at && c.state == .Talking && w.socks[c.sock].accepted > 0 {
			// It never reads again. The server has to let go of it all the same.
			if !w.socks[c.sock].gone { fail(w, "the server holds client %d, which does not read any more", i); return w.failure }
			continue
		}
		if c.state != .Done && !(w.stopped_at > 0 && (c.state == .Coming || w.socks[c.sock].accepted == 0)) {
			fail(w, "nothing happens any more, and client %d still waits, with %d of %d answers", i, c.answered, len(c.wants))
			return w.failure
		}
	}
	if w.stopped_at == 0 {
		plan(w, w.now + 1, .Stop, 0)
		go_on(w)
	}
	switch {
	case w.failure != "":
	case !core.is_over(&w.server): fail(w, "the server does not come to its end, with %d connections", w.server.live)
	case w.memory.live != 0: fail(w, "%d pieces of memory are left", w.memory.live)
	case w.memory.broken != "": fail(w, "%s", w.memory.broken)
	}
	if w.failure == "" {
		for f in w.flights { if f.used { fail(w, "a request for %v is still on the way", f.op.kind); break } }
		if w.f.by_ready { for f, fd in w.engine.fds { if f.reads || f.sends { fail(w, "somebody still waits for descriptor %d", fd); break } } }
		for o, i in w.owner[:w.config.buffers] { if w.shares[i] > 0 || w.f.dense && (w.engine.pieces[i].out if w.f.by_ready else w.pieces[i].out) > 0 || !w.f.dense && o != .Ring { fail(w, "buffer %d is lost", i); break } }
		for fd in w.fds { if fd != NOBODY { fail(w, "a descriptor is left open"); break } }
	}
	return w.failure
}

go_on :: proc(w: ^World) {
	if w.f.by_ready { run_by_ready(w); return }
	for w.failure == "" {
		e, ok := next_event(w)
		if !ok { return }
		happen(w, e)
	}
}

happen :: proc(w: ^World, e: Event) {
	w.now = max(w.now, e.at)
	w.events += 1
	w.hash = (w.hash ~ u64(e.at) << 20 ~ u64(e.kind) << 12 ~ u64(u32(e.who)) << 4 ~ u64(u32(e.n))) * 0x9e3779b97f4a7c15
	w.hash ~= w.hash >> 29
	if w.events > most_events(w) { fail(w, "it goes round and round"); return }
	switch e.kind {
	case .Run: if f := &w.flights[e.who]; f.used && f.stamp == e.n { run_flight(w, int(e.who)) }
	case .Wake:
		if e.at != w.wake_at || w.config.idle_us == 0 { return }      // no server is there to be woken in litmus.odin
		w.wake_at = max(i64)
		if chance(&w.c, w.f.stall) {
			if w.telling { tell(w, "server  does not run for a while") }
			w.stalled = true
			w.sleeps = w.now + (17_000 if w.c.small else 1 + i64(pick(&w.c, 40_000)))
			wake(w, w.sleeps)
			return
		}
		for n := w.f.per_call; n > 0 && len(w.works) > 0; n -= 1 {
			x := w.works[0]
			ordered_remove(&w.works, 0)
			if f := &w.flights[x.who]; f.used && f.stamp == x.stamp { run_flight(w, x.who) }
		}
		hear_some(w, false)
		if len(w.works) > 0 { wake(w, w.now + 1) }
	case .Connect:
		append(&w.socks, Socket{client = int(e.who), refs = 0, fd = -1, came_at = w.now})
		c := &w.clients[e.who]
		c.sock = len(w.socks) - 1
		c.state = .Talking
		c.at = max(i64)
		append(&w.backlog, c.sock)
		if w.telling { tell(w, "client %d connects", e.who) }
		for &f, i in w.flights { if f.used && !f.planned && f.op.kind == .Accept { go_again(w, i) } }
		has_news(w, LISTENER)
		look(w, int(e.who))
	case .To_Server:
		s := &w.socks[e.who]
		c := &w.clients[s.client]
		if s.gone { if !c.saw_reset && !s.reset { throw_away(w, int(e.who)) }; return }
		if s.stopped && int(e.n) > s.arrived {
			// Nobody receives any more. Linux resets whoever still sends, and macOS throws it away.
			if w.f.mac { s.arrived = max(s.arrived, int(e.n)); s.read = s.arrived } else if !s.reset {
				s.reset, s.reset_at, s.deaf = true, w.now, false
				if !c.saw_reset { throw_away(w, int(e.who)) }
				poke(w, int(e.who), .Recv); poke(w, int(e.who), .Send)
			}
			return
		}
		for &k in c.wants {
			if k.first == 0 && int(e.n) > k.begin { k.first = w.now }
			if k.last == 0 && int(e.n) >= k.end { k.last = w.now }
		}
		s.arrived, s.arrived_at = max(s.arrived, int(e.n)), w.now
		w.calm = false
		poke(w, int(e.who), .Recv)
	case .End_To_Server:
		w.socks[e.who].ended, w.socks[e.who].ended_at = true, w.now
		poke(w, int(e.who), .Recv)
	case .Reset_To_Server:
		s := &w.socks[e.who]
		s.reset, s.reset_at = true, w.now
		s.deaf = chance(&w.c, w.f.deaf)
		resize(&s.stream, s.delivered)
		if !s.deaf { poke(w, int(e.who), .Recv) }
		poke(w, int(e.who), .Send)
	case .To_Client:
		s := &w.socks[e.who]
		s.coming = false
		if s.reset { return }
		c := &w.clients[s.client]
		carries, later := min(s.carries, len(s.stream)), s.later_at
		s.later_at = 0
		left := carries - s.delivered
		room := c.window - (s.delivered - c.eaten)
		if c.state == .Done { room = left }
		n := some(w, min(room, left), w.f.cut)
		if n > 0 {
			c.worst = max(c.worst, w.now - c.moved_at)
			c.moved_at = w.now
			s.delivered += n
			poke(w, int(e.who), .Send)
			look(w, s.client)
		}
		switch {
		case s.delivered < carries: if room > n { deliver(w, int(e.who)) }
		case s.delivered == len(s.stream) && s.shut && s.carries_end: if !c.saw_end { c.saw_end = true; look(w, s.client) }
		case later > 0 && (room > n || s.delivered == len(s.stream)): set_off(w, int(e.who), later)
		}
	case .Reset_To_Client:
		c := &w.clients[e.who]
		c.saw_reset = true
		// Some systems also throw away what has come and was not read.
		if d := w.socks[c.sock].delivered; c.eaten < d && pick(&w.c, 2) == 1 { c.eaten = d; c.lost = true }
		look(w, int(e.who))
	case .Client: if w.clients[e.who].at == e.at { act(w, int(e.who)) }
	case .Answer:
		append(&w.letters, w.tickets[e.who])
		if w.f.by_ready { w.interrupt = true } else { wake(w, w.now) }
	case .Stop:
		if w.stopped_at > 0 { return }
		w.stopped_at = w.now
		// Does anybody want anything at this moment?
		w.calm = !w.stalled && w.memory.refused == 0
		for &c in w.clients {
			if c.state == .Coming { continue }
			k := w.socks[c.sock]
			if k.gone { continue }
			if c.broke || c.written != k.read || c.eaten != len(k.stream) || c.answered < len(c.wants) && c.wants[c.answered].begun { w.calm = false }
		}
		if w.telling { tell(w, "server  has to stop") }
		if w.f.by_ready { w.signal, w.interrupt = true, true; return }
		core.stop(&w.server)
		hear_some(w, true)
	}
}

// hear_some shows the server what the pretended io_uring has for it, or a part of that, and takes what it wants next.
hear_some :: proc(w: ^World, quietly: bool) {
	n := len(w.queue)
	if n > 1 && chance(&w.c, w.f.part) { n = 1 + pick(&w.c, n - 1) }
	if quietly { n = 0 }
	step(w, w.queue[:n], n == len(w.queue))
	remove_range(&w.queue, 0, n)
	if w.failure != "" { return }
	for op in w.server.ops { submit(w, op); if w.failure != "" { return } }
	clear(&w.server.ops)
	if w.memory.broken != "" { fail(w, "%s", w.memory.broken); return }
	if len(w.queue) > 0 { wake(w, w.now + lag(w)) }
	if t := core.next_time(&w.server); t != core.NEVER { wake(w, max(t, w.now + 1)) }
}

// step is one step of the server, and looks at it afterwards.
step :: proc(w: ^World, done: []io.Completion, all: bool) {
	for c in done {
		if .Buffer in c.flags { w.owner[c.buffer] = .Server; if w.f.dense { w.shares[c.buffer] += 1 } }
		if c.user.kind == .Accept && c.res >= 0 { w.socks[w.fds[c.res]].accepted = w.now }
	}
	{
		// Whatever a connection needs has to come from the memory that can refuse, and that is counted.
		context.allocator = runtime.panic_allocator()
		read_letters(w)
		core.step(&w.server, w.now, done)
	}
	send_letters(w)
	for &c in w.server.conns {
		if c.state != .Free && c.state != .Open && int(c.input.len) + int(c.next.len) > 0 { fail(w, "a connection that has come to its end holds %d bytes", int(c.input.len) + int(c.next.len)); return }
	}
	if i := core.nobody_looks(&w.server); i >= 0 { fail(w, "nobody looks at connection %d when its time is up", i); return }
	w.scarce_at = min(w.scarce_at, w.now) if 4 * w.server.live >= 3 * w.server.slots else max(i64)
	for &c in w.server.conns {
		// Of a request that is not whole, no more is kept than a request may have.
		if p := c.reader.part; p != nil && (len(p.text) > w.config.head_max || len(p.body) > w.config.body_max) { fail(w, "%d and %d bytes are kept of one request", len(p.text), len(p.body)); return }
		if c.state != .Open || w.f.slow > 0 || w.stalled || w.f.part > 0 || w.f.busy > 0 { continue }
		// A kernel that is never late ends a receive at once. Then only what was on its way can come on top of what may wait.
		limit := w.config.in_max + w.config.buffers * w.config.buffer_size + w.f.receive_buffer
		if int(c.input.len) > limit { fail(w, "%d bytes wait for one connection, and %d are allowed", int(c.input.len), limit); return }
	}
	if n := len(w.server.ops); w.f.settle && all && !core.nothing_left(&w.server) { fail(w, "the server had not done everything: %v is still to do", w.server.ops[n].kind); return }
	if w.stopped_at > 0 && w.over_at == 0 {
		took, over := w.now - w.stopped_at, core.is_over(&w.server)
		if over { w.over_at = w.now }
		switch {
		case w.stalled:
		case over && w.calm && took > w.config.linger_us + w.f.tolerance: fail(w, "nobody wants anything, and the server takes %d us to end", took)
		case w.config.stop_us > 0 && took > w.config.stop_us + 2 * w.f.tolerance: fail(w, "the server has to be over %d us after the stop, and %d are still there after %d", w.config.stop_us, w.server.live, took)
		}
	}
}

// chaos is a world that comes out of the choices, with some of the faults.
chaos :: proc(w: ^World) {
	c := &w.c
	often :: proc(c: ^Choices, values: ..int) -> int { return values[pick(c, len(values))] }
	percent :: proc(c: ^Choices) -> int { return often(c, 0, 0, 0, 5, 20, 60) }
	w.f = {
		slow = often(c, 0, 20, 100), lag = i64(often(c, 20, 200, 1000)),
		net = often(c, 20, 200), net_more = often(c, 0, 100, 2000),
		cut = percent(c), short = percent(c), end_recv = percent(c), end_accept = percent(c), busy = percent(c),
		deaf = often(c, 0, 0, 100), part = percent(c), stall = often(c, 0, 0, 0, 2, 10), refuse = often(c, 0, 0, 0, 0, 0, 0, 3),
		descriptors = often(c, 32, 32, 32, 1, 2, 3),
		send_buffer = often(c, 4096, 512, 64), receive_buffer = often(c, 4096, 512, 64),
		big = often(c, 300, 3000), asks_to_close = often(c, 0, 10, 50),
		settle = pick(c, 8) == 1,
	}
	w.f.tolerance = 3 * w.f.lag + 1000
	w.config = {
		slots = often(c, 8, 4, 2, 1), buffers = often(c, 8, 4, 2, 1), buffer_size = often(c, 512, 128, 32, 7),
		head_max = 160, body_max = 200, extra_max = 100, memo = often(c, 2, 0, 4), in_max = often(c, 1024, 256, 64), out_max = often(c, 1024, 256, 64),
		idle_us = 20_000, request_us = 15_000, write_us = 12_000, linger_us = 6_000, knock_us = 5_000, tick = uint(often(c, 9, 7, 0)),
	}
	w.config.stop_us = i64(often(c, 0, 0, 30_000, 8_000))
	w.config.direct_min = often(c, 1, 1, 100, 1 << 30)      // whether a body that stays is copied all the same
	w.f.tolerance += 2 << w.config.tick        // whatever the server does by the clock is up to one tick late, and sometimes twice
	if pick(c, 6) == 1 { w.f.stop_at = 1000 + i64(pick(c, 60_000)) }
	w.f.aborted, w.f.empty = percent(c), percent(c)
	if pick(c, 8) == 1 {
		w.f.short_from = 1000 + i64(pick(c, 20_000))
		w.f.short_to = w.f.short_from + i64(often(c, 100, 5_000, 120_000))
		w.f.short_of = often(c, io.NO_FILES, io.NO_BUFFERS, io.NO_MEMORY)
	}
	count := 1 + pick(c, 6)
	for i in 0 ..< count {
		append(&w.clients, Client{breaks_at = -1, stuck_at = -1})
		write_script(w, i, 1 + pick(c, 5))
		k := &w.clients[i]
		k.ahead = often(c, 1, 1, 2, 5)
		k.pace = often(c, 1 << 20, 1 << 20, 50, 9, 1)
		k.gap = i64(often(c, 0, 10, 300, 4000))
		k.think = i64(often(c, 0, 0, 1000, 25_000))
		k.eats = often(c, 1 << 20, 1 << 20, 100, 10)
		k.chews = i64(often(c, 0, 0, 100, 3000, 20_000))
		k.window = often(c, 4096, 4096, 256, 32)
		k.half = pick(c, 5) == 1
		k.stays = i64(often(c, 0, 1000, 5000, -1))
		if pick(c, 6) == 1 { k.breaks_at = pick(c, len(k.script) + 1) }
		if pick(c, 12) == 1 { k.stuck_at = pick(c, 200) }
		at := w.now + i64(pick(c, often(c, 1, 2000, 60_000)))
		plan(w, at, .Connect, i)
		// What happens at the same moment is where the mistakes are, so sometimes the server has to stop when somebody comes.
		if w.f.stop_at > 0 && pick(c, 4) == 1 { w.f.stop_at = max(at - i64(pick(c, 3)), 1001) }
	}
	w.f.per_call, w.f.dense = often(c, 0, 0, 1, 2, 4), pick(c, 2) == 1
	if pick(c, 3) == 1 { w.f.by_ready, w.f.deaf, w.f.idle_talk, w.f.share, w.f.mac = true, 0, percent(c), often(c, 0, 1, 2, 4), pick(c, 2) == 1 }
}

// kind is the world of a usual test: a good network, a kernel that does everything at once, and clients that say one
// thing after the other and read at once. What such a test finds is what the other world has to be measured against.
kind :: proc(w: ^World) {
	c := &w.c
	w.f = {lag = 20, tolerance = 2000, net = 20, descriptors = 32, send_buffer = 4096, receive_buffer = 4096, big = 3000, asks_to_close = 20}
	w.config = {
		slots = 8, buffers = 8, buffer_size = 512, head_max = 160, body_max = 200, extra_max = 100, memo = 2, in_max = 1024, out_max = 1024,
		idle_us = 20_000, request_us = 15_000, write_us = 12_000, linger_us = 6_000, knock_us = 5_000, tick = 9,
	}
	for i in 0 ..< 1 + pick(c, 6) {
		append(&w.clients, Client{breaks_at = -1, stuck_at = -1, ahead = 1 + pick(c, 3), pace = 1 << 20, eats = 1 << 20, window = 4096})
		write_script(w, i, 1 + pick(c, 5))
		plan(w, w.now + i64(pick(c, 2000)), .Connect, i)
	}
}
