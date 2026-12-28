package skadi

import "base:runtime"
import "core:net"
import "core:os"
import "core:simd"
import "core:sync"
import "core:thread"
import "core:time"
import blocks "blocks"
import core "core"
import crew "crew"
import engine "engine"
import head "head"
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
	// What the program does on each of the threads. A database that this thread talks to is opened in `begins` and closed in `ends`, and its
	// answers come through the loop: see rounds.odin.
	begins:      proc(l: ^Loop),    // before anybody comes in
	closes:      proc(l: ^Loop),    // the server has to stop. Whoever still has something to do on this thread says `hold`
	ends:        proc(l: ^Loop),    // the last thing. Everybody is gone, and nobody is called any more after it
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
	config:    Config,
	crew:      crew.Crew,
	threads:   []Thread,
	listener:  net.TCP_Socket,
	port:      int,                  // the one that it has, also when the system chose it
	names:     head.Names,
	allocator: runtime.Allocator,
	up:        sync.Wait_Group,      // until every thread has begun
	go:        sync.One_Shot_Event,  // and then nobody comes in before all of them have
	good:      bool,
}

@(private)
Thread :: struct {
	server:  ^Server,
	member:  ^crew.Member,
	handle:  ^thread.Thread,
	cache:   blocks.Cache,          // the blocks that its connections give back, for the next ones
	scratch: core.Scratch,          // the temp_allocator of whoever is called by the loop
}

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
	s^ = {config = config, allocator = context.allocator}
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
	best := engine.best()
	ring, dense := best.ring, best.dense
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

	listeners := make([]i32, 1)
	listeners[0] = i32(s.listener)
	us :: proc(d: time.Duration) -> i64 { return i64(d) / 1000 }
	low, high := head.tables()
	s.names = head.names_make()
	s.crew = {
		core = {
			handler = c.handler, slots = max((c.connections + c.threads - 1) / c.threads, 1),
			buffers = 8 if dense else 1024, buffer_size = 32 << 10 if dense else 4096,
			head_max = c.head_max, body_max = c.body_max, memo = 32, extra_max = 16 << 10, in_max = 64 << 10, out_max = 64 << 10,
			idle_us = us(c.idle), request_us = us(c.request), write_us = us(c.write), linger_us = 1_000_000, knock_us = 100_000, stop_us = us(c.stop),
			tick = 16,
		},
		ring = ring, dense = dense, doors = listeners, wall = proc() -> i64 { return time.to_unix_seconds(time.now()) },
		begins = c.begins, closes = c.closes, ends = c.ends,
		names = &s.names, tables = {transmute(simd.u8x16)low, transmute(simd.u8x16)high},
		members = make([]crew.Member, c.threads),
	}
	s.threads = make([]Thread, c.threads)
	sync.wait_group_add(&s.up, len(s.threads))
	for &t, i in s.threads {
		m := &s.crew.members[i]
		m.crew, m.number = &s.crew, i
		t.server, t.member = s, m
		t.handle = thread.create_and_start_with_data(&t, run, init_context = context)
		if t.handle == nil { sync.wait_group_done(&s.up) }
	}
	sync.wait_group_wait(&s.up)
	s.good = true
	for &m in s.crew.members { s.good &= m.is_up }
	sync.one_shot_event_signal(&s.go)
	if !s.good { wait(s); return .No_Memory }
	return nil
}

@(private)
taken :: proc(err: net.Network_Error) -> bool { return err == net.Bind_Error.Address_In_Use || err == net.Listen_Error.Address_In_Use }

// stop ends a server in order. It may be called from any thread, also from a handler and from a signal.
stop :: proc "contextless" (s: ^Server) { crew.stop(&s.crew) }

// wait comes back when the server has come to its end after a `stop`, and gives back what it had.
wait :: proc(s: ^Server) {
	context.allocator = s.allocator
	for &t in s.threads { if t.handle != nil { thread.join(t.handle) } }
	// A signal may still call `stop`, so first nobody finds them any more.
	members := s.crew.members
	s.crew.members = nil
	for &t in s.threads {
		if t.handle == nil { continue }
		crew.destroy(t.member)
		blocks.destroy_cache(&t.cache)
		core.destroy_scratch(&t.scratch)
		thread.destroy(t.handle)
	}
	net.close(s.listener)
	delete(members)
	delete(s.threads)
	delete(s.crew.doors)
}

// answer is for a ticket that a handler took with `later`. It is for any thread, and nothing of the answer is needed afterwards. When the
// client has gone meanwhile, or when the ticket was used already, nothing happens. A ticket is good until `wait` or `serve` has come back.
answer :: proc(ticket: Ticket, r: Response) {
	m := (^crew.Member)(uintptr(ticket.server) - offset_of(crew.Member, core))
	crew.answer(ticket, r, (^Server)(uintptr(m.crew) - offset_of(Server, crew)).allocator)
}

@(private)
run :: proc(data: rawptr) {
	t := (^Thread)(data)
	s, m := t.server, t.member
	blocks.make_cache(&t.cache, s.allocator)
	// What a call takes from here is gone after the round.
	core.make_scratch(&t.scratch, 64 << 10, s.allocator)
	context.temp_allocator = core.scratch_allocator(&t.scratch)
	is_up := crew.begin(m, blocks.allocator(&t.cache))
	sync.wait_group_done(&s.up)
	sync.one_shot_event_wait(&s.go)
	if !is_up { return }
	for s.good && !crew.is_over(m) { loop.tick(&m.loop); free_all(context.temp_allocator) }
	crew.finish(m)
}
