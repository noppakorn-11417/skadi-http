package skadi

import "base:intrinsics"
import "base:runtime"
import "core:net"
import "core:os"
import "core:simd"
import "core:sync"
import "core:thread"
import "core:time"
import blocks "blocks"
import core "core"
import h1 "h1"
import head "head"
import io "io"
import loop "loop"

// Config says how the server runs. Everything but the handler can be left out.
Config :: struct {
	handler:     Handler,
	address:     string,            // "127.0.0.1" only hears this machine. Without one it hears everybody
	port:        int,               // 8080. With -1 the system chooses, and `port` of the server says what
	threads:     int,               // one for each processor
	connections: int,               // so many at once, in all: 4,096 for each thread
	head_max:    int,               // the first line and the fields of a request, 16 KB. That is also the most there can be
	body_max:    int,               // 1 MB
	idle:        time.Duration,     // so long a connection may be silent between two requests: a minute
	request:     time.Duration,     // so long a request may take to come, from its first byte to its last: 30 seconds
	write:       time.Duration,     // so long a client may take nothing of its answer: 30 seconds
	stop:        time.Duration,     // after `stop` whoever still waits for an answer has so much time: 10 seconds
	engine:      Engine,
}

Engine :: enum {
	Best,      // io_uring on Linux 6.12 and newer where it is allowed. Docker forbids it by default. Otherwise epoll, and kqueue on macOS
	Ready,     // epoll, or kqueue
	Ring,      // io_uring, or an error
}

Error :: enum {
	None,
	Bad_Address,          // that is no address
	Cannot_Listen,        // the port is taken, or not allowed
	No_Ring,              // io_uring was wanted, and it is not there
	No_Handler,
	No_Memory,            // or no thread
}

// Server is one that was begun with `start`. It may not move.
Server :: struct {
	config:   Config,
	threads:  []Thread,
	listener: net.TCP_Socket,
	port:     int,                  // the one that it has, also when the system chose it
	stopping: bool,
	names:    head.Names,
	tables:   head.Tables,
	allocator: runtime.Allocator,
	user:     runtime.Context,
	last:     int,                  // the thread that got the last connection
	up:       sync.Wait_Group,      // until every thread has begun
}

@(private)
Thread :: struct {
	using _:  struct #align (64) { load: int },   // connections that it has, or will get. Others look at it
	core:     core.Server,
	cache:    blocks.Cache,      // the blocks that its connections give back, for the next ones
	loop:     loop.Loop,
	server:   ^Server,
	number:   int,
	handle:   ^thread.Thread,
	ring, dense: bool,
	is_up:    bool,
	door:     io.User,              // the accept of the server, when it is armed. Only the first thread has a real one
	armed:    bool,
	soon:     [dynamic]io.Completion,
	// What other threads have for this one.
	asleep:   bool,
	mail:     int,                  // so many notes nobody has read. It can be looked at without the lock
	lock:     sync.Mutex,
	closed:   bool,                 // it reads nothing any more
	inbox:    [dynamic]Note,
	reading:  [dynamic]Note,
}

// Note is what one thread tells another: here is a connection, or here is an answer.
@(private)
Note :: struct { fd: i32, letter: ^Letter }

@(private)
Letter :: struct { ticket: Ticket, r: Response, memory: runtime.Allocator }

// serve runs until somebody calls `stop`, or until the program gets SIGINT or SIGTERM. Then nobody new comes in, and everybody gets the
// answers that he waits for. A second signal ends the program at once.
serve :: proc(config: Config) -> Error {
	s := new(Server)
	defer free(s)
	start(s, config) or_return
	hear_signals(s)
	defer hear_no_signals()
	wait(s)
	return nil
}

// start begins, and comes back when the server listens.
//
// The server takes its memory from the context.allocator that is there now, and does so on several threads. So it has to be one that
// stands that, as the usual one of a program does. The logger and the user_ptr of this context are those of the handler as well.
start :: proc(s: ^Server, config: Config) -> Error {
	s^ = {config = config, allocator = context.allocator, user = context}
	c := &s.config
	if c.handler == nil { return .No_Handler }
	usual :: proc(x: ^$T, other: T) { if x^ <= 0 { x^ = other } }
	any_port := c.port < 0
	usual(&c.port, 8080)
	usual(&c.threads, max(os.get_processor_core_count(), 1))
	usual(&c.connections, 4096 * c.threads)
	usual(&c.head_max, 16 << 10)
	usual(&c.body_max, 1 << 20)
	usual(&c.idle, time.Minute)
	usual(&c.request, 30 * time.Second)
	usual(&c.write, 30 * time.Second)
	usual(&c.stop, 10 * time.Second)
	c.head_max = min(c.head_max, 16 << 10)

	address: net.Address = net.IP6_Any
	if c.address != "" {
		address = net.parse_address(c.address)
		if address == nil { return .Bad_Address }
	}
	ring, dense := has_ring()
	switch c.engine {
	case .Best:  ring &&= dense          // it is younger than what it needs besides, and older kernels were not tried
	case .Ready: ring = false
	case .Ring:  if !ring { return .No_Ring }
	}
	if !ring { dense = true }            // with epoll and kqueue the program does it itself

	at := net.Endpoint{address, 0 if any_port else c.port}
	err: net.Network_Error
	for _ in 0 ..< 20 {
		s.listener, err = net.listen_tcp(at, 1024)
		if err != nil && !taken(err) && c.address == "" {
			// A system without IPv6.
			at.address = net.IP4_Any
			s.listener, err = net.listen_tcp(at, 1024)
		}
		if !taken(err) { break }
		// The port of a server that was killed stays taken for some milliseconds, because the kernel takes its ring down later.
		time.sleep(10 * time.Millisecond)
	}
	if err != nil { return .Cannot_Listen }
	if bound, e := net.bound_endpoint(s.listener); e == nil { s.port = bound.port }
	net.set_option(s.listener, .TCP_Nodelay, true)       // those who come in get it from the listener
	net.set_blocking(s.listener, ring)                   // io_uring waits by itself, and only for a socket that would

	low, high := head.tables()
	s.tables = {transmute(simd.u8x16)low, transmute(simd.u8x16)high}
	s.names = head.names_make()
	s.threads = make([]Thread, c.threads)
	sync.wait_group_add(&s.up, len(s.threads))
	for &t, i in s.threads {
		t.server, t.number, t.ring, t.dense = s, i, ring, dense
		t.handle = thread.create_and_start_with_data(&t, run, init_context = context)
		if t.handle == nil { sync.wait_group_done(&s.up) }
	}
	sync.wait_group_wait(&s.up)
	good := true
	for &t in s.threads { good &= t.is_up }
	if !good { stop(s); wait(s); return .No_Memory }
	return nil
}

@(private)
taken :: proc(err: net.Network_Error) -> bool { return err == net.Bind_Error.Address_In_Use || err == net.Listen_Error.Address_In_Use }

// has_ring tries io_uring on a thread that is gone afterwards. A thread that has had a ring gets work from the kernel even after the ring
// is closed, and that interrupts whatever it waits for next. The one that calls `start` belongs to somebody else.
@(private)
has_ring :: proc() -> (is_there, dense: bool) {
	Found :: struct { is_there, dense: bool }
	found: Found
	t := thread.create_and_start_with_poly_data(&found, proc(f: ^Found) { f.is_there, f.dense = loop.has_ring() })
	if t == nil { return }
	thread.join(t)
	thread.destroy(t)
	return found.is_there, found.dense
}

// stop ends a server in order. It may be called from any thread, also from a handler and from a signal.
stop :: proc "contextless" (s: ^Server) {
	intrinsics.atomic_store_explicit(&s.stopping, true, .Seq_Cst)
	for &t in s.threads { if intrinsics.atomic_load_explicit(&t.is_up, .Seq_Cst) { loop.ring_bell(&t.loop) } }
}

// wait comes back when the server has come to its end after a `stop`, and gives back what it had.
wait :: proc(s: ^Server) {
	context.allocator = s.allocator
	for &t in s.threads { if t.handle != nil { thread.join(t.handle) } }
	// A signal may still call `stop`, so first nobody finds them any more.
	threads := s.threads
	s.threads = nil
	for &t in threads {
		if t.handle == nil { continue }
		// The kernel lets go of the buffers before their memory goes.
		if t.is_up { loop.destroy(&t.loop) }
		core.destroy_server(&t.core)
		blocks.destroy_cache(&t.cache)
		thread.destroy(t.handle)
	}
	net.close(s.listener)
	delete(threads)
}

// answer is for a ticket that a handler took with `later`. It is for any thread, and copies everything. When the client has gone
// meanwhile, or when the ticket was used already, nothing happens. A ticket is good until `wait` or `serve` has come back.
answer :: proc(ticket: Ticket, r: Response) {
	t := (^Thread)(uintptr(ticket.server) - offset_of(Thread, core))
	memory := t.server.allocator
	x := new(Letter, memory)
	if x == nil { return }
	x^ = {ticket = ticket, r = r, memory = memory}
	x.r.body = copied(r.body, memory)
	x.r.type = string(copied(transmute([]u8)r.type, memory))
	x.r.extra = {}
	x.r.extra.allocator = memory
	append(&x.r.extra, ..r.extra[:])
	tell(t, {fd = -1, letter = x})
}

@(private)
copied :: proc(b: []u8, memory: runtime.Allocator) -> []u8 { if len(b) == 0 { return nil }; x := make([]u8, len(b), memory); copy(x, b); return x }
@(private)
throw_away :: proc(x: ^Letter) { delete(x.r.body, x.memory); delete(x.r.type, x.memory); delete(x.r.extra); free(x, x.memory) }

// ---- One thread ----

// tell puts something into the box of another thread, and rings when that one sleeps. Both sides write first and then look, with a
// fence between, so one of them always sees the other: ../sim/bell goes through every order.
@(private)
tell :: proc(t: ^Thread, note: Note) {
	{
		sync.lock(&t.lock)
		defer sync.unlock(&t.lock)
		if t.closed { drop(note); return }
		append(&t.inbox, note)
		intrinsics.atomic_add_explicit(&t.mail, 1, .Relaxed)
	}
	intrinsics.atomic_thread_fence(.Seq_Cst)
	if intrinsics.atomic_load_explicit(&t.asleep, .Acquire) { loop.ring_bell(&t.loop) }
}

@(private)
drop :: proc(note: Note) { if note.letter != nil { throw_away(note.letter) } else { net.close(net.TCP_Socket(note.fd)) } }

@(private)
run :: proc(data: rawptr) {
	t := (^Thread)(data)
	s := t.server
	c := &s.config
	us :: proc(d: time.Duration) -> i64 { return i64(d) / 1000 }
	t.soon.allocator, t.inbox.allocator, t.reading.allocator = s.allocator, s.allocator, s.allocator
	config := core.Config {
		handler = c.handler, slots = max((c.connections + c.threads - 1) / c.threads, 1),
		buffers = 8 if t.dense else 1024, buffer_size = 32 << 10 if t.dense else 4096,
		head_max = c.head_max, body_max = c.body_max, memo = 32, extra_max = 16 << 10, in_max = 64 << 10, out_max = 64 << 10,
		idle_us = us(c.idle), request_us = us(c.request), write_us = us(c.write), linger_us = 1_000_000, knock_us = 100_000, stop_us = us(c.stop),
		tick = 16,
	}
	k := &t.core
	blocks.make_cache(&t.cache, s.allocator)
	core.make_server(k, config, i32(s.listener) if t.number == 0 else -1, blocks.allocator(&t.cache), &s.names, s.tables)
	good := loop.start(&t.loop, !t.ring, t.dense, k.pool, k.buffer_size, k.buffer_size + core.SLACK)
	intrinsics.atomic_store_explicit(&t.is_up, good, .Seq_Cst)
	sync.wait_group_done(&s.up)
	if !good { return }
	// The loop and the server stay until `wait`: somebody may still ring the bell, and by then its number could belong to somebody else.
	defer { delete(t.soon); delete(t.inbox); delete(t.reading) }
	defer k.date = ""

	done: [512]io.Completion
	date: [h1.DATE]u8
	dated: i64
	now := loop.clock()
	core.step(k, now, nil)
	for !core.is_over(k) {
		for op in k.ops { ask(t, op) }
		clear(&k.ops)
		// Whoever has something for this thread from here on rings, or it is seen now.
		intrinsics.atomic_store_explicit(&t.asleep, true, .Release)        // and what the bell is, everybody can know by now
		intrinsics.atomic_thread_fence(.Seq_Cst)
		at_most := clamp(core.next_time(k) - now, 1, 1_000_000)
		if len(t.soon) > 0 || intrinsics.atomic_load_explicit(&t.mail, .Relaxed) > 0 || !k.stopping && intrinsics.atomic_load_explicit(&s.stopping, .Seq_Cst) { at_most = 0 }
		got := loop.take(&t.loop, done[:len(done) / 2], at_most)
		intrinsics.atomic_store_explicit(&t.asleep, false, .Relaxed)
		now = loop.clock()
		if now - dated >= 100_000 { dated = now; h1.date(date[:], time.to_unix_seconds(time.now())); k.date = string(date[:]) }
		if t.number == 0 && len(s.threads) > 1 { got = place(t, got) }
		n := len(got)
		if len(t.soon) > 0 { n += copy(done[n:], t.soon[:]); clear(&t.soon) }
		if intrinsics.atomic_load_explicit(&t.mail, .Relaxed) > 0 { n += read_mail(t, now, done[n:]) }
		if !k.stopping && intrinsics.atomic_load_explicit(&s.stopping, .Seq_Cst) { core.stop(k) }
		core.step(k, now, done[:n])
	}
	// What it has asked for last, such as to close the connection of somebody who came too late, still has to happen.
	for op in k.ops { ask(t, op) }
	clear(&k.ops)
	loop.take(&t.loop, done[:], 0)
	// Whatever has come since then is for nobody, and nobody can bring anything more.
	sync.guard(&t.lock)
	t.closed = true
	for note in t.reading { drop(note) }
	for note in t.inbox { drop(note) }
}

// ask hands a request to the kernel. Only the first thread has the door. When another one wants to accept, it gets what the first one
// gives it.
@(private)
ask :: proc(t: ^Thread, op: io.Op) {
	#partial switch op.kind {
	case .Close: intrinsics.atomic_sub_explicit(&t.load, 1, .Relaxed)
	case .Accept:
		t.door, t.armed = op.user, true
		if t.number > 0 { return }
	case .Cancel:
		if op.target.kind != .Accept { break }
		if t.number > 0 {
			append(&t.soon, io.Completion{user = op.user}, io.Completion{user = t.door, res = io.CANCELED})
			t.armed = false
			return
		}
	}
	loop.ask(&t.loop, op)
}

// place gives each new connection to the thread that has the fewest. The choice of the kernel leaves some of them without any.
@(private)
place :: proc(t: ^Thread, done: []io.Completion) -> []io.Completion {
	s := t.server
	n := 0
	for c in done {
		c := c
		if c.user.kind == .Accept {
			ended := .More not_in c.flags
			if c.res >= 0 {
				best, least := 0, max(int)
				for i in 1 ..= len(s.threads) {
					which := (s.last + i) % len(s.threads)
					if load := intrinsics.atomic_load_explicit(&s.threads[which].load, .Relaxed); load < least { best, least = which, load }
				}
				s.last = best
				intrinsics.atomic_add_explicit(&s.threads[best].load, 1, .Relaxed)
				if best != 0 {
					tell(&s.threads[best], {fd = c.res})
					if !ended { continue }
					// The server of this thread does not hear of it, so somebody else has to see to the next one. When it wants to end, it is told that it has.
					if !t.core.stopping { loop.ask(&t.loop, io.Op{kind = .Accept, fd = i32(s.listener), user = t.door}); continue }
					c = {user = t.door, res = io.CANCELED}
				}
			}
			if ended { t.armed = false }
		}
		done[n] = c
		n += 1
	}
	return done[:n]
}

// read_mail takes what others have for this thread: connections become completions of its accept, and answers go to whom they belong.
@(private)
read_mail :: proc(t: ^Thread, now: i64, out: []io.Completion) -> (n: int) {
	if len(t.reading) == 0 {
		sync.guard(&t.lock)
		t.inbox, t.reading = t.reading, t.inbox
	}
	read := 0
	for note in t.reading {
		if note.letter != nil {
			core.answer(&t.core, now, note.letter.ticket, &note.letter.r)
			throw_away(note.letter)
		} else {
			if n == len(out) { break }
			out[n] = {user = t.door, res = note.fd, flags = {.More}}
			n += 1
		}
		read += 1
	}
	remove_range(&t.reading, 0, read)
	intrinsics.atomic_sub_explicit(&t.mail, read, .Relaxed)
	return
}
