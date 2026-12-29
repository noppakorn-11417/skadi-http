package world

import "base:runtime"
import "base:sanitizer"
import "core:fmt"
import "core:mem/virtual"
import "core:reflect"
import "core:simd"
import "core:strings"
import core "../../core"
import crew "../../crew"
import engine "../../engine"
import head "../../head"
import io "../../io"
import loop "../../loop"
import ready "../../ready"
import tls "../../tls"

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
	takes:          i64,   // so long a round takes, because there is so much to do in it
	per_call:       int,   // so much the kernel does or says for one call, and it does not say that there is more. 0: all of it
	by_ready:       bool,  // the kernel only says that something can be read or written: ready.odin
	mac:            bool,  // and it does so as macOS does
	dense:          bool,  // what comes is put behind what came before, in the same buffer
	share:          int,   // so many buffers one connection may fill there before the others have their turn. 0: as it is
	idle_talk:      int,   // percent of the times that it tells of something that is not there
	threads:        int,
	behind:         int,   // this thread hears everything a little later. 0: nobody, and the first one never does
	doors:          int,
	sockets:        int,            // for each door, each on another thread
	database:       bool,  // each thread has a connection to one, and some of the answers come from there
	breaks:         int,   // percent of the answers of the database after which its connection is gone
	no_waits:       int,   // percent of the waits that the kernel refuses
	busybody:       int,   // so many things somebody does with the loops: busybody.odin
	deeds:          string,// and what these are, unless chance wants something else. One digit for each, and a point: the rest comes when he is called
	holds:          int,   // percent of the threads that are still needed when the server has to stop
	new_keys:       int,   // percent of the records of a client before which it takes new keys
	wall:           i64,   // so late the time of day may be that a thread knows
	minutes:        int,   // so often a thread sleeps for as long as it ever does, and wakes up. Usually the world ends when nobody has anything to do
}

MOST_THREADS :: 3
MOST_DOORS   :: 2
MOST_SOCKETS :: 3 * MOST_DOORS      // of all doors together

// Side is one thread of the server, and what the kernel has for this one alone.
Side :: struct {
	number:    int,
	m:         ^crew.Member,
	server:    ^core.Server,
	wake_at:   i64,
	sleeps:    i64,             // until then it does not run
	running:   bool,            // it is in the middle of a round. The world can go on meanwhile, whenever it calls the kernel
	asleep:    bool,
	rung:      bool,            // somebody has rung its bell, and it has not heard that yet
	nap:       i64,             // so long it wants to sleep
	over:      bool,
	scarce_at: i64,             // since when three of four places are taken
	room_since: i64,            // since when it has room for one more
	held:      int,             // so many need it
	phase:     int,             // the part of a round that goes on. Those with an odd number are before it sleeps, and the others after that
	closing:   bool,            // it is at its end
	looked:    i64,             // when it asked last whether something is possible at a descriptor
	db:        Database,
	// its ring
	works:     [dynamic]Work,      // requests that could go on, and wait until the thread calls
	queue:     [dynamic]io.Completion,
	ring:      [dynamic]u16,
	owner:     [64]Owner,
	shares:    [64]int,          // with dense buffers, so many pieces of each the server has
	pieces:    [64]io.Pieces,
	given:     int,
	// or its epoll
	engine:    ready.Engine,
	watches:   [FDS]Watch,
	listens:   [FDS]Listen,
	accepts:   [MOST_SOCKETS]int, // so many since it has asked for news
	got:       [64]io.Completion,
	pending:   []io.Completion, // what the last call has given
}

World :: struct {
	using t:    ^Side,            // the thread that runs at this moment. nil: something else happens
	sides:      [MOST_THREADS]Side,
	c:          Choices,
	f:          Faults,
	config:     core.Config,
	bug:        Mistake,
	all:        crew.Crew,       // the threads together
	members:    []crew.Member,
	bare:       core.Server,     // for litmus.odin, where nobody serves anybody
	memory:     Memory,          // for the connections. It may refuse
	papers:     Memory,          // for the letters from one thread to the other
	drawer:     Memory,          // for the certificates
	tls:        Tls_World,
	now:        i64,
	order:      u32,
	heap:       [dynamic]Event,
	late:       i64,          // how late the kernel may still be
	late_at:    i64,
	stopped_at: i64,
	over_at:    i64,
	room_at:    i64,          // since when there is a free descriptor again
	calm:       bool,         // nobody wanted anything when the server had to stop
	stalled:    bool,         // a thread has not run for a while, and from then on nobody can say what was late
	flights:    [dynamic]Flight,
	fds:        [FDS]int,
	backlogs:   [MOST_SOCKETS][dynamic]int,
	socks:      [dynamic]Socket,
	clients:    [dynamic]Client,
	lines:      [dynamic]Line,
	promises:   [dynamic]Promise,
	deeds:      int,                // so much will still be asked of a loop
	told:       [MOST_THREADS + 1][MOST_THREADS]int,    // so many letters from one to the other,
	heard:      [MOST_THREADS + 1][MOST_THREADS]int,    // and so many of them were read
	asked:      [dynamic]Asked,     // whose answer comes later, since the thread was called
	tickets:    [dynamic]Letter,
	parked:     [dynamic]int,       // those of the tickets that any handler may answer
	letters:    [dynamic]Letter,    // answers that were given, and nobody has looked whether they have arrived
	gone_asks:  [128]bool,          // questions for the database that got no answer
	paper:      [64 << 10]u8,
	names:      head.Names,
	tables:     head.Tables,
	failure:    string,
	telling:    bool,
	story:      strings.Builder,
	events:     int,
	events_before: int,             // so many before `moment`
	moment:     i64,
	hash:       u64,
	normal:     runtime.Context,    // what the world itself runs with, also when it is called from inside of the server
}

@(thread_local) here: ^World

make_world :: proc() -> ^World {
	w := new(World)
	w.normal = context
	low, high := head.tables()
	w.tables = {transmute(simd.u8x16)low, transmute(simd.u8x16)high}
	w.names = head.names_make()
	for m, i in ([3]^Memory{&w.memory, &w.papers, &w.drawer}) {
		room, err := virtual.reserve_and_commit(4 << 20 if i != 1 else 1 << 20)
		assert(err == nil)
		m.room = room
		sanitizer.address_poison(room)
		m.blocks = make([dynamic]Block, 0, 1024)
		m.c = &w.c
	}
	w.memory.data, w.memory.look = w, has_a_secret
	w.tls.seals, w.tls.records, w.tls.secrets = make(map[[2]u64]bool), make(map[u64]int), make(map[u64]bool)
	w.c.taken, w.c.among = make([dynamic]u32, 0, 4096), make([dynamic]u32, 0, 4096)
	// Whatever grows here may do so while the server runs, and that one has another allocator.
	keep_its_memory(w^)
	for &t in w.sides { keep_its_memory(t); keep_its_memory(t.db) }
	// These are looked at while the next one comes, so they may not move.
	reserve(&w.lines, 256); reserve(&w.promises, 1024); reserve(&w.tickets, 256)
	engine.kernel = {engine_start, engine_destroy, engine_ask, engine_take, engine_ring, engine_is_ready, proc() -> i64 { return here.now }}
	ready.kernel = {ready_watch, ready_watch_writes, ready_unwatch, ready_listen, ready_forget, engine_is_ready, ready_wait, ready_accept, ready_recv, ready_unread, ready_untaken, ready_send, ready_shutdown, ready_close, proc() -> i64 { return here.now }}
	return w
}

@(private)
keep_its_memory :: proc(x: any) {
	base := reflect.type_info_base(type_info_of(x.id))
	s := base.variant.(^runtime.Type_Info_Struct)
	for i in 0 ..< s.field_count {
		if _, ok := reflect.type_info_base(s.types[i]).variant.(^runtime.Type_Info_Dynamic_Array); ok { (^runtime.Raw_Dynamic_Array)(uintptr(x.data) + s.offsets[i]).allocator = context.allocator }
	}
}

fail :: proc(w: ^World, format: string, args: ..any) {
	if w.failure != "" { return }
	context.allocator = w.normal.allocator
	w.failure = fmt.aprintf(format, ..args)
	if w.f.by_ready { was := w.failure; w.failure = fmt.aprintf("with epoll: %s", was); delete(was) }
	if w.telling { tell(w, "!!!     %s", w.failure) }
}

tell :: proc(w: ^World, format: string, args: ..any) {
	context.allocator = w.normal.allocator
	fmt.sbprintf(&w.story, "%8.3f ms  ", f64(w.now) / 1000)
	if w.f.threads > 1 && w.t != nil { fmt.sbprintf(&w.story, "[%d] ", w.t.number) }
	fmt.sbprintf(&w.story, format, ..args)
	strings.write_byte(&w.story, '\n')
}

// enter lets the world go on on one of the threads, or with -1 on none of them.
enter :: proc(w: ^World, who: int) -> (was: int) {
	was = w.t.number if w.t != nil else -1
	w.t = &w.sides[who] if who >= 0 else nil
	loop.stand_in(&w.t.m.loop if who >= 0 && w.t.m != nil && w.t.m.is_up && !w.t.over else nil)
	with_mistakes(w, who >= 0)
	return
}

// Both sides of TLS are the same package, and only the server has the mistake that was put in.
with_mistakes :: proc(w: ^World, on: bool) { when tls.PLANTED { tls.bug, tls.at_once = w.bug.tls if on else .None, w.tls.at_once && on } }

// A world has an end, and in 2 ms only so much can happen.
LIMIT   :: 200_000
AT_ONCE :: 50_000         // a client can send a whole hello with ML-KEM byte by byte, and each byte is a few events
goes_round :: proc(w: ^World) -> bool {
	if w.now >= w.moment + 2000 { w.moment, w.events_before = w.now, w.events }
	if w.events <= LIMIT && w.events - w.events_before <= AT_ONCE { return false }
	fail(w, "it goes round and round")
	return true
}

@(private)
clean :: proc(w: ^World) {
	delete(w.failure)
	w.failure = ""
	w.now, w.order, w.stopped_at, w.events, w.hash, w.late, w.late_at, w.over_at, w.room_at, w.calm, w.stalled = 1000, 0, 0, 0, 0, 0, 1000, 0, 0, false, false
	w.events_before, w.moment = 0, 0
	clear(&w.c.taken); clear(&w.c.among)
	clear(&w.heap); clear(&w.flights); clear(&w.promises); clear(&w.asked); clear(&w.tickets); clear(&w.parked); clear(&w.letters); clear(&w.lines)
	for &b in w.backlogs { clear(&b) }
	w.deeds, w.told, w.heard = 0, 0, 0
	for &t, i in w.sides {
		t.number, t.m, t.server, t.wake_at, t.sleeps, t.running, t.asleep, t.rung, t.over, t.scarce_at, t.held, t.given, t.accepts, t.pending, t.nap = i, nil, nil, max(i64), 0, false, false, false, false, max(i64), 0, 0, {}, nil, 0
		t.room_since, t.phase, t.closing, t.looked, t.db.line, t.db.reads, t.db.writes = 0, 0, false, 0, -1, {}, {}
		clear(&t.works); clear(&t.queue); clear(&t.ring); clear(&t.db.waiting)
		t.owner, t.shares, t.pieces, t.watches, t.listens = .Server, 0, {}, {}, {}
	}
	w.gone_asks = {}
	w.fds = NOBODY
	for &s in w.socks { delete(s.stream) }
	for &c in w.clients { delete(c.script); delete(c.wants); delete(c.wire) }
	clear(&w.socks); clear(&w.clients)
	strings.builder_reset(&w.story)
	memory_reset(&w.memory); memory_reset(&w.papers); memory_reset(&w.drawer)
	here, w.t = w, nil
	loop.stand_in(nil)
}

// run lives through one world, and says what went wrong. The choices have to be set before.
run :: proc(w: ^World, bug: Mistake, scene: proc(w: ^World)) -> string {
	context = w.normal
	clean(w)
	w.f.threads, w.f.doors, w.f.sockets = 1, 1, 1
	scene(w)
	live(w, bug)
	if w.tls.on { end_tls(w) }
	return w.failure
}

@(private)
live :: proc(w: ^World, bug: Mistake) {
	w.f.threads, w.f.doors = max(w.f.threads, 1), max(w.f.doors, 1)
	w.f.sockets = clamp(w.f.sockets, 1, w.f.threads)
	if w.tls.on { w.config.sides = w.tls.sides[:w.f.doors] }
	w.config.bug, w.config.h1_bug, w.config.handler, w.config.takes, w.config.leaves, w.bug = bug.core, bug.h1, app, takes, somebody_else, bug
	refuse := w.f.refuse
	w.deeds = w.f.busybody
	if w.f.stop_at > 0 { plan(w, w.f.stop_at, .Stop, 0) }
	w.members = make([]crew.Member, w.f.threads)
	defer delete(w.members)
	doors: [MOST_SOCKETS]i32
	defer w.all = {}
	for &d, i in doors { d = i32(LISTENER - i) }
	w.all = {
		core = w.config, ring = !w.f.by_ready, dense = w.f.dense, doors = doors[:w.f.doors * w.f.sockets], sockets = w.f.sockets, begins = begins, closes = closes, ends = ends,
		bug = bug.crew, loop_bug = bug.loop, door_bug = bug.door, members = w.members, names = &w.names, tables = w.tables,
		wall = wall if w.tls.on else nil, wall_us = w.f.wall,
	}
	for &m, i in w.members {
		t := &w.sides[i]
		m.crew, m.number = &w.all, i
		t.m, t.server = &m, &m.core
		// Nobody goes round before all of them are there.
		w.t, t.running = t, true
		with_mistakes(w, true)
		if !crew.begin(&m, allocator_of(&w.memory)) { fail(w, "a thread does not begin"); return }
		enter(w, -1)
	}
	for &t in w.sides[:w.f.threads] { t.running = false }
	for i in 0 ..< (w.f.busybody + 2) / 3 { plan(w, w.now + i64(pick(&w.c, 60_000) if !w.c.small else 200 * pick(&w.c, 2)), .Tell, i) }
	defer {
		with_mistakes(w, true)
		for &m, i in w.members { w.t = &w.sides[i]; crew.destroy(&m); w.t.m, w.t.server = nil, nil }
		w.t = nil
		loop.stand_in(nil)
		with_mistakes(w, false)
	}
	w.memory.refuse, w.papers.refuse, w.drawer.refuse = refuse, refuse, refuse
	for &t in w.sides[:w.f.threads] { wake(w, &t, w.now) }

	go_on(w)
	if w.failure != "" { return }
	for &c, i in w.clients {
		if c.stuck_at >= 0 && c.eaten >= c.stuck_at && c.state == .Talking && w.socks[c.sock].accepted > 0 {
			// It never reads again. The server has to let go of it all the same.
			if !w.socks[c.sock].gone { fail(w, "the server holds client %d, which does not read any more", i); return }
			continue
		}
		if c.state != .Done && !(w.stopped_at > 0 && (c.state == .Coming || w.socks[c.sock].accepted == 0)) {
			fail(w, "nothing happens any more, and client %d still waits, with %d of %d answers", i, c.answered, len(c.wants))
			return
		}
	}
	if !promises_at_the_end(w) { return }
	if w.stopped_at == 0 {
		plan(w, w.now + 1, .Stop, 0)
		go_on(w)
	}
	for &t, i in w.sides[:w.f.threads] { if w.failure == "" && !t.over { fail(w, "thread %d does not come to its end, with %d connections", i, t.server.live) } }
	switch {
	case w.failure != "" || !promises_at_the_end(w):
	case w.memory.live != 0: fail(w, "%d pieces of memory are left", w.memory.live)
	case w.papers.live != 0: fail(w, "%d letters are left", w.papers.live)
	case w.memory.broken != "": fail(w, "%s", w.memory.broken)
	case w.papers.broken != "": fail(w, "%s", w.papers.broken)
	}
	if w.failure == "" {
		for f in w.flights { if f.used { fail(w, "a request for %v is still on the way", f.op.kind); break } }
		for &t, n in w.sides[:w.f.threads] {
			if w.members[n].load != 0 { fail(w, "thread %d still counts %d connections", n, w.members[n].load) }
			if w.f.by_ready { for f, fd in t.engine.fds { if f.reads || f.sends { fail(w, "somebody still waits for descriptor %d", fd); break } } }
			for o, i in t.owner[:w.config.buffers] { if t.shares[i] > 0 || w.f.dense && (t.engine.pieces[i].out if w.f.by_ready else t.pieces[i].out) > 0 || !w.f.dense && o != .Ring { fail(w, "buffer %d is lost", i); break } }
		}
		for fd in w.fds { if fd != NOBODY { fail(w, "a descriptor is left open"); break } }
	}
}

go_on :: proc(w: ^World) {
	for w.failure == "" {
		e, ok := next_event(w)
		if !ok { return }
		happen(w, e)
	}
}

happen :: proc(w: ^World, e: Event) {
	was := enter(w, -1)
	defer enter(w, was)
	w.now = max(w.now, e.at)
	w.events += 1
	if goes_round(w) { return }
	w.hash = (w.hash ~ u64(e.at) << 20 ~ u64(e.kind) << 12 ~ u64(u32(e.who)) << 4 ~ u64(u32(e.n))) * 0x9e3779b97f4a7c15
	w.hash ~= w.hash >> 29
	switch e.kind {
	case .Run: if f := &w.flights[e.who]; f.used && f.stamp == e.n { run_flight(w, int(e.who)) }
	case .Wake:
		t := &w.sides[e.who]
		if e.at != t.wake_at || t.over || t.m == nil { return }        // no server is there to be woken in litmus.odin
		t.wake_at = max(i64)
		if t.running { return }                                        // it looks again before it sleeps
		if chance(&w.c, w.f.stall) {
			enter(w, int(e.who))
			if w.telling { tell(w, "server  does not run for a while") }
			w.stalled = true
			t.sleeps = w.now + (17_000 if w.c.small else 1 + i64(pick(&w.c, 40_000)))
			wake(w, t, t.sleeps)
			return
		}
		round(w, int(e.who))
	case .Connect:
		if w.clients[e.who].state != .Coming { return }          // it has followed somebody
		append(&w.socks, Socket{client = int(e.who), refs = 0, fd = -1, side = -1, came_at = w.now})
		c := &w.clients[e.who]
		c.sock = len(w.socks) - 1
		c.state = .Talking
		c.at = max(i64)
		listener := c.door * w.f.sockets + (pick(&w.c, w.f.sockets) if w.f.sockets > 1 else 0)
		append(&w.backlogs[listener], c.sock)
		if w.telling { tell(w, "client %d connects", e.who) }
		if c.secure { tls_begin(w, int(e.who)) }
		for &f, i in w.flights { if f.used && !f.planned && f.op.kind == .Accept && int(f.op.fd) == LISTENER - listener { go_again(w, i) } }
		has_news(w, LISTENER - listener)
		look(w, int(e.who))
	case .To_Server:
		s := &w.socks[e.who]
		c := &w.clients[s.client]
		if s.gone { if !c.saw_reset && !s.reset { throw_away(w, int(e.who)) }; return }
		if s.elsewhere { s.arrived, s.read = max(s.arrived, int(e.n)), max(s.arrived, int(e.n)); look(w, s.client); return }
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
			if k.first > 0 && k.last == 0 && has_its_pace(w, &k) && dawdles(w, s, &k) { k.dawdled = true }
			if k.first == 0 && k.begun && int(e.n) > k.from { k.first = w.now }
			if k.last == 0 && k.to > 0 && int(e.n) >= k.to { k.last = w.now }
			if k.keys.to == k.keys.from { continue }
			if k.keys.first == 0 && int(e.n) > k.keys.from { k.keys.first = w.now }
			if k.keys.last == 0 && int(e.n) >= k.keys.to { k.keys.last = w.now }
		}
		if c.greeted_at == 0 && int(e.n) >= c.greeting { c.greeted_at = w.now }
		if c.shook && c.shaken_at == 0 && int(e.n) >= c.shaken { c.shaken_at = w.now; judge_the_handshake(w, s) }
		if c.attacked && !c.struck && int(e.n) >= c.strikes { c.struck, c.struck_at = true, w.now }
		if c.only_a_word && int(e.n) >= len(c.wire) { s.ended_at = w.now }
		if s.first_at == 0 { s.first_at = w.now }
		s.arrived, s.arrived_at = max(s.arrived, int(e.n)), w.now
		w.calm = false
		poke(w, int(e.who), .Recv)
	case .End_To_Server:
		w.socks[e.who].ended, w.socks[e.who].ended_at = true, w.now
		if w.socks[e.who].elsewhere { he_goes(w, int(e.who)); return }
		poke(w, int(e.who), .Recv)
	case .Reset_To_Server:
		s := &w.socks[e.who]
		s.reset, s.reset_at = true, w.now
		s.deaf = chance(&w.c, w.f.deaf)
		resize(&s.stream, s.delivered)
		if s.elsewhere { he_goes(w, int(e.who)); return }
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
	case .Answer: answer_it(w, int(e.who))
	case .Elsewhere: he_goes(w, int(e.who))
	case .Line: line_goes_on(w, int(e.who), int(e.n))
	case .Tell: tell_somebody(w, int(e.who))
	case .Renew: renew(w, int(e.who), int(e.n))
	case .Stop:
		if w.stopped_at > 0 { return }
		w.stopped_at = w.now
		// Does anybody want anything at this moment?
		w.calm = !w.stalled && w.memory.refused == 0 && w.f.holds == 0
		for &c in w.clients {
			if c.state == .Coming { continue }
			k := w.socks[c.sock]
			if k.gone { continue }
			if c.broke || c.attacked || c.tls != nil && c.shaken_at == 0 || c.written != k.read || c.eaten != len(k.stream) || c.answered < len(c.wants) && c.wants[c.answered].begun { w.calm = false }
		}
		if w.telling { tell(w, "server  has to stop") }
		crew.stop(&w.all)
	}
}

// round is what a thread does from the moment when it wakes up until it sleeps again: the loop in ../../serve.odin, but it begins in the
// middle, where the thread has slept.
round :: proc(w: ^World, who: int) {
	was := enter(w, who)
	defer enter(w, was)
	t := w.t
	t.running, t.asleep = true, false
	defer t.running = false
	if t.phase > 0 {
		hear_the_kernel(w)
		if w.failure == "" { send_letters(w); judge_the_round(w) }
		if w.failure != "" { return }
	}
	if crew.is_over(t.m) { it_is_over(w); return }
	at_most: i64
	{
		// Whatever a connection needs has to come from the memory that can refuse, and that is counted. Nothing may come from the
		// context of whoever happens to call.
		context.allocator = runtime.panic_allocator()
		t.phase += 1
		at_most = loop.prepare(&t.m.loop)
	}
	// Whoever is called can have nothing to say. Then nothing happens, and nobody calls the next one.
	if n := core.hungry_ones(t.server); at_most > 0 && n > 0 { fail(w, "thread %d sleeps, and %d stand in the line for a buffer", t.number, n); return }
	send_letters(w)
	if w.failure == "" { letters_arrived(w) }
	if w.failure != "" { return }
	if w.memory.broken != "" { fail(w, "%s", w.memory.broken); return }
	if p := put_off_and_not_called(w); p >= 0 { fail(w, "the round is over, and what was put off (%d) has not happened", p); return }
	// From here on whoever has something for this thread rings.
	t.nap = at_most
	if w.f.by_ready {
		t.nap = 0
		t.pending, _ = take_ready(w, how_many(w, len(t.got)), at_most)
		if w.failure != "" { return }
	} else { pass(w) }
	if w.failure != "" { return }
	if w.f.takes > 0 { t.sleeps = w.now + w.f.takes }
	if len(t.pending) > 0 || len(t.queue) > 0 || len(t.works) > 0 || t.nap == 0 || t.rung { wake(w, t, w.now + lag(w)); return }
	t.asleep = true
	if t.nap < loop.LONGEST || w.f.minutes > 0 {
		if t.nap >= loop.LONGEST { w.f.minutes -= 1 }
		wake(w, t, w.now + t.nap)
	}
	may_it_sleep(w)
}

// how_many completions the thread sees at once.
@(private)
how_many :: proc(w: ^World, there: int) -> int { return min(1 + pick(&w.c, 8 if w.f.by_ready else max(there, 1)), there) if chance(&w.c, w.f.part) else there }

@(private)
hear_the_kernel :: proc(w: ^World) {
	t := w.t
	for n := w.f.per_call; n > 0 && len(t.works) > 0; n -= 1 {
		x := t.works[0]
		ordered_remove(&t.works, 0)
		if f := &w.flights[x.who]; f.used && f.stamp == x.stamp { run_flight(w, x.who) }
	}
	done: []io.Completion
	if !w.f.by_ready {
		done = t.got[:how_many(w, min(len(t.got), len(t.queue)))]
		copy(done, t.queue[:len(done)])
		remove_range(&t.queue, 0, len(done))
		t.rung = false
	} else {
		if len(t.pending) == 0 { t.pending, _ = take_ready(w, how_many(w, len(t.got)), 0) }
		done = t.pending
		t.pending = nil
	}
	if w.failure != "" { return }
	for c in done {
		if .Buffer in c.flags { t.owner[c.buffer] = .Server; if w.f.dense { t.shares[c.buffer] += 1 } }
		if c.user.kind == .Recv && c.res > 0 { if k := socket_of(w, c.user.slot); k != nil {
			k.known += int(c.res)
			if x := &w.clients[k.client]; x.attacked && k.knows_at == 0 && k.known >= x.strikes { k.knows_at = w.now }
		} }
	}
	context.allocator = runtime.panic_allocator()
	t.phase += 1
	loop.hear(&t.m.loop, done)
}

@(private)
it_is_over :: proc(w: ^World) {
	t := w.t
	if t.held > 0 && !(w.config.stop_us > 0 && w.now >= w.stopped_at + w.config.stop_us) { fail(w, "thread %d ends, and somebody still needs it", t.number); return }
	t.closing = true
	{
		context.allocator = runtime.panic_allocator()
		crew.finish(t.m)
	}
	send_letters(w)
	if w.failure != "" { return }
	t.over = true
	loop.stand_in(nil)
	if w.telling { tell(w, "server  thread %d is over", t.number) }
	judge_the_end_of(w, t.number)
	for &other in w.sides[:w.f.threads] { if !other.over { return } }
	// All of them are over, and now the rings go. A wait that the kernel had not begun when it was to end goes with them. By then its
	// descriptor may be somebody else's, who is let go only now.
	for &f in w.flights { if f.used && f.op.kind == .Wait { retire(w, &f) } }
}

// may_it_sleep: the kernel has said everything that it knows, so nothing that somebody waits for may be possible, and nothing may be left.
@(private)
may_it_sleep :: proc(w: ^World) {
	t := w.t
	l := &t.m.loop
	if len(l.later) > 0 { fail(w, "the thread goes to sleep, and something was put off until now"); return }
	if n := l.mail.count; n > 0 { fail(w, "the thread goes to sleep, and %d letters lie there", n); return }
	if !w.f.by_ready { return }
	for f, fd in t.engine.fds {
		if !f.reads && !f.sends || f.what == .Other && w.fds[fd] == NOBODY { continue }
		in_, out, hup: bool
		if f.what == .Other { in_, out, hup = state(w, w.fds[fd]) } else { in_, out, hup = state_of_a_client(w, fd) }
		if f.reads && (in_ || hup) { fail(w, "the thread goes to sleep, and descriptor %d has something to read", fd); return }
		if f.sends && (out || hup && f.what == .Other) { fail(w, "the thread goes to sleep, and descriptor %d has room for what has to be sent", fd); return }
	}
}

// judge_the_round looks at the server of this thread after it has heard everything.
@(private)
judge_the_round :: proc(w: ^World) {
	t := w.t
	for &c, slot in t.server.conns {
		// One that is being closed has given its number away, and somebody else may have it by now.
		if c.state != .Free && c.state != .Closing && w.fds[c.fd] >= 0 && w.fds[c.fd] < LINES {
			if s := &w.socks[w.fds[c.fd]]; s.side < 0 {
				if late := w.now - s.accepted; late > w.f.tolerance && !w.stalled { fail(w, "client %d has come in, and no thread has it for %d us", s.client, late); return }
				s.side, s.slot, s.accepted = t.number, slot, w.now
			}
		}
		if c.state != .Free && c.state != .Open && c.state != .Leaving && int(c.input.len) + int(c.next.len) > 0 { fail(w, "a connection that has come to its end holds %d bytes", int(c.input.len) + int(c.next.len)); return }
		if c.tls != nil { judge_a_session(w, &c) }
		// Whoever waits for its client holds no memory, but for a request or a record that is not whole.
		left := int(c.out.len - c.sent) + int(c.next.len) + int(c.input.len) + c.big.left + (int(c.tls.out.len) if c.tls != nil else 0)
		if c.state == .Open && !c.dead && !c.waiting && !c.going && .Send not_in c.flying && left == 0 {
			if n := c.out.cap + c.next.cap + c.input.cap + (c.tls.out.cap if c.tls != nil else 0); n > 0 { fail(w, "a connection that has nothing to do holds %d bytes", n) }
		}
		if w.failure != "" { return }
	}
	if w.tls.on { judge_the_certificates(w); judge_what_is_old(w) }
	if i := core.nobody_looks(t.server); i >= 0 { fail(w, "nobody looks at connection %d when its time is up", i); return }
	t.scarce_at = min(t.scarce_at, w.now) if 4 * t.server.live >= 3 * t.server.slots else max(i64)
	for &c in t.server.conns {
		// Of a request that is not whole, no more is kept than a request may have.
		if p := c.reader.part; p != nil && (len(p.text) > w.config.head_max || len(p.body) > w.config.body_max) { fail(w, "%d and %d bytes are kept of one request", len(p.text), len(p.body)); return }
		if c.state != .Open || w.stalled || (w.f.slow > 0 || w.f.part > 0 || w.f.busy > 0) && !w.c.small { continue }
		// A kernel that is never late ends a receive at once. Then only what was on its way can come on top of what may wait. With TLS a whole
		// record is opened at once, and no script is longer than this.
		limit := w.config.in_max + w.config.buffers * w.config.buffer_size + w.f.receive_buffer + (6000 if c.tls != nil else 0)
		if int(c.input.len) > limit { fail(w, "%d bytes wait for one connection, and %d are allowed", int(c.input.len), limit); return }
		// What TLS says by itself is never more than what it hears. In a small story the kernel may be late twice, and then so much more can come.
		if c.tls == nil || !c.tls.open { continue }
		limit = w.config.out_max + w.config.buffers * w.config.buffer_size + w.f.receive_buffer + (600 if w.c.small else 0)
		if int(c.tls.out.len) > limit { fail(w, "%d bytes of TLS wait for a client that does not take them, and %d are allowed", int(c.tls.out.len), limit); return }
	}
	if n := len(t.server.ops); w.f.settle && len(t.queue) == 0 && len(t.m.loop.later) == 0 && !core.nothing_left(t.server) { fail(w, "the server had not done everything: %v is still to do", t.server.ops[n].kind); return }
	t.room_since = min(t.room_since, w.now) if w.members[t.number].load < w.config.slots else max(i64)
	letters_arrived(w)
	promises_in_time(w)
	waits_that_stay(w)
	the_database_is_heard(w)
	if w.stopped_at > 0 && w.over_at == 0 { judge_the_stop(w) }
}

@(private)
judge_the_stop :: proc(w: ^World) {
	over := true
	live, held := 0, 0
	for &t in w.sides[:w.f.threads] { if !t.over { over &= crew.is_over(t.m); live += t.server.live; held += t.held } }
	took := w.now - w.stopped_at
	if over { w.over_at = w.now }
	switch {
	case w.stalled:
	case over && w.calm && held == 0 && took > w.config.linger_us + w.f.tolerance: fail(w, "nobody wants anything, and the server takes %d us to end", took)
	case w.config.stop_us > 0 && took > w.config.stop_us + 2 * w.f.tolerance: fail(w, "the server has to be over %d us after the stop, and %d are still there after %d", w.config.stop_us, live, took)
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
		threads = often(c, 1, 1, 2, 3), doors = often(c, 1, 1, 2), database = pick(c, 3) == 1, breaks = often(c, 0, 0, 10, 40),
		busybody = often(c, 0, 0, 10, 40), holds = often(c, 0, 0, 0, 50),
		sockets = often(c, 1, 1, 3),
	}
	w.f.tolerance = 3 * w.f.lag + 1000
	w.config = {
		slots = often(c, 8, 4, 2, 1), buffers = often(c, 8, 4, 2, 1), buffer_size = often(c, 512, 128, 32, 7),
		head_max = 160, body_max = 200, extra_max = 100, memo = often(c, 2, 0, 4), in_max = often(c, 1024, 256, 64), out_max = often(c, 1024, 256, 64),
		idle_us = 20_000, request_us = 15_000, write_us = 12_000, linger_us = 6_000, shake_us = 10_000, knock_us = 5_000, tick = uint(often(c, 9, 7, 0)),
	}
	w.config.stop_us, w.config.pace = i64(often(c, 0, 0, 30_000, 8_000)), i64(often(c, 0, 0, 5_000, 20_000))
	w.config.direct_min = often(c, 1, 1, 100, 1 << 30)      // whether a body that stays is copied all the same
	w.config.calls, w.config.piece, w.config.in_a_turn, w.config.rounds, w.config.late_us = often(c, 0, 1), often(c, 0, 7, 40), often(c, 0, 1, 2), often(c, 0, 1), i64(often(c, 0, 1))
	w.f.tolerance += 2 << w.config.tick        // whatever the server does by the clock is up to one tick late, and sometimes twice
	if pick(c, 6) == 1 { w.f.stop_at = 1000 + i64(pick(c, 60_000)) }
	w.f.aborted, w.f.empty, w.f.no_waits = percent(c), percent(c), often(c, 0, 0, 0, 2, 20)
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
		k.door = pick(c, w.f.doors)
		if i > 0 && pick(c, 4) == 1 { k.follows = 1 + pick(c, i) }
		if pick(c, 6) == 1 { k.breaks_at = pick(c, len(k.script) + 1) }
		if pick(c, 12) == 1 { k.stuck_at = pick(c, 200) }
		at := w.now + i64(pick(c, often(c, 1, 2000, 60_000)))
		plan(w, at, .Connect, i)
		// What happens at the same moment is where the mistakes are, so sometimes the server has to stop when somebody comes.
		if w.f.stop_at > 0 && pick(c, 4) == 1 { w.f.stop_at = max(at - i64(pick(c, 3)), 1001) }
	}
	w.f.per_call, w.f.dense = often(c, 0, 0, 1, 2, 4), pick(c, 2) == 1
	if pick(c, 3) == 1 { w.f.by_ready, w.f.deaf, w.f.idle_talk, w.f.share, w.f.mac = true, 0, percent(c), often(c, 0, 1, 2, 4), pick(c, 2) == 1 }
	if pick(c, 2) == 0 { return }

	// Some doors have TLS, and somebody brings new certificates now and then.
	sets := [MOST_DOORS]int{often(c, 0, 0, 0, 0, 1, 1, 1, 2), often(c, -1, 0, 0, 1)}
	if w.f.doors > 1 && pick(c, 4) == 1 { sets = {-1, max(sets[1], 0)} }
	begin_tls(w, pick(c, 1 << 30), sets, Keys(pick(c, len(Keys))), i64(often(c, 1000, 20, 3)), i64(often(c, 0, 0, 40, 12)), often(c, 0, 4, 1))
	w.f.wall, w.f.new_keys, w.tls.at_once, w.f.minutes = i64(often(c, 1, 1000, 5000)), percent(c), pick(c, 4) == 1, often(c, 0, 0, 0, 0, 0, 0, 3)
	for i in 0 ..< count {
		k := &w.clients[i]
		if w.tls.sides[k.door] == nil { if pick(c, 8) == 1 { takes_the_wrong_door(w, i) }; continue }
		if pick(c, 12) == 1 { takes_the_wrong_door(w, i); continue }
		if pick(c, 5) == 1 {
			k.attack = Attack(1 + pick(c, len(Attack) - 1))
			if k.attack >= .Flip { k.attack_want = pick(c, len(k.wants)) }
		}
		// It says so much that a long script would never end, or byte by byte.
		if w.tls.at_once && len(k.script) < 1000 && pick(c, 4) == 1 { k.keen, k.pace = 4, max(k.pace, 50) }
		k.name = NAMES[often(c, 0, 0, 0, 1, 1, 2, 3, 0, 1, 4)]
		speak_as(w, i, pick(c, 4), often(c, 1, 1, 2, 0) if k.attack != .Other_Hello else 0, pick(c, 3), pick(c, 3))
		if k.breaks_at >= 0 { k.breaks_at = pick(c, len(k.script) + 400) }
	}
	if pick(c, 3) == 1 { for _ in 0 ..< 1 + pick(c, 4) { plan(w, w.now + i64(pick(c, 60_000)), .Renew, pick(c, w.f.doors)) } }
}

// kind is the world of a usual test: a good network, a kernel that does everything at once, and clients that say one
// thing after the other and read at once. What such a test finds is what the other world has to be measured against.
kind :: proc(w: ^World) {
	c := &w.c
	w.f = {lag = 20, tolerance = 2000, net = 20, descriptors = 32, send_buffer = 4096, receive_buffer = 4096, big = 3000, asks_to_close = 20, threads = 1 + pick(c, 2), database = true, busybody = 10}
	w.config = {
		slots = 8, buffers = 8, buffer_size = 512, head_max = 160, body_max = 200, extra_max = 100, memo = 2, in_max = 1024, out_max = 1024,
		idle_us = 20_000, request_us = 15_000, write_us = 12_000, linger_us = 6_000, shake_us = 10_000, knock_us = 5_000, tick = 9,
	}
	if pick(c, 2) == 1 { begin_tls(w, pick(c, 1 << 30), {0, -1}, .Each, 1000, 0, 0); w.f.wall = 100 }
	for i in 0 ..< 1 + pick(c, 6) {
		append(&w.clients, Client{breaks_at = -1, stuck_at = -1, ahead = 1 + pick(c, 3), pace = 1 << 20, eats = 1 << 20, window = 4096, name = "a.test"})
		write_script(w, i, 1 + pick(c, 5))
		if w.tls.on { speak_as(w, i, 0, 1, 0, 0) }
		plan(w, w.now + i64(pick(c, 2000)), .Connect, i)
	}
}
