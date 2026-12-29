// Small questions to the real kernel, each asked many times. What comes back is written down as a line of text, and
// ../run asks the pretended kernel the same (`sim litmus <file>`): it has to know every answer that the real one gives.
//
//	litmus <how many times> [ready|uring] [patience] [part of]
//
//	ready      epoll answers and not io_uring. On macOS it is always kqueue
//	patience   so many times longer nothing has to happen (1)
//	part of    such as `0 4`: only every fourth question. Most of the time goes by with waiting, so four can ask at once
package litmus

import "core:c"
import "core:fmt"
import "core:net"
import "core:os"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:sys/posix"
import "core:time"
import io "../../io"
import engine "../../engine"
import "../script"

BUFFERS, SIZE, STRIDE :: 4, 64, 64
LONG, SHORT: i64 = 1500, 400

e: engine.Engine
by_ready: bool
fewer := 1
pool: [BUFFERS * STRIDE]u8
listener: i32
port:     u16       // of the listener

came_in: [dynamic]i32     // who was accepted
left_over: [64]io.Completion
data: [1 << 20]u8         // what is sent. It does not matter what it is

ask  :: proc(op: io.Op) { engine.ask(&e, op) }
take :: proc(done: []io.Completion, us: i64) -> []io.Completion { got, _ := engine.take(&e, done, us); return got }

// The kernel chooses the port. One that we choose could belong to a client by then: Linux takes theirs from 32768 to 60999.
listen :: proc() -> (fd: i32, port: u16) {
	s, err := net.listen_tcp({net.IP4_Loopback, 0})
	fmt.assertf(err == nil, "nobody can listen: %v", err)
	net.set_blocking(s, !by_ready)
	at, _ := net.bound_endpoint(s)
	return i32(s), u16(at.port)
}

// quiet waits until nothing has come for a while, and writes down what came.
quiet :: proc(line: ^strings.Builder, us: i64) {
	done: [64]io.Completion
	since := time.tick_now()
	for {
		got := take(done[:], us)
		if len(got) == 0 { return }
		again := true
		for x in got {
			script.write_down(line, x)
			if x.user.kind == .Accept && x.res >= 0 { append(&came_in, x.res) }
			again &= x.user.kind == .Wait && .More in x.flags
		}
		// What can be done is said again each time that somebody looks. That is no news.
		if !again { since = time.tick_now(); continue }
		if time.tick_since(since) > time.Duration(us) * time.Microsecond { return }
		time.sleep(50 * time.Microsecond)
	}
}

client_make :: proc(small: bool) -> posix.FD {
	fd := posix.socket(.INET, .STREAM, .TCP)
	size: i32 = 4096
	if small { posix.setsockopt(fd, posix.SOL_SOCKET, .RCVBUF, &size, size_of(size)) }
	return fd
}
connect :: proc(fd: posix.FD, port: u16) {
	a := posix.sockaddr_in{sin_family = .INET, sin_port = u16be(port)}
	a.sin_addr.s_addr = u32be(0x7f000001)
	e := posix.connect(fd, (^posix.sockaddr)(&a), size_of(a))
	fmt.assertf(e == .OK, "connect: %v", posix.errno())
}
send :: proc(fd: posix.FD, n: int) { posix.send(fd, &data[0], c.size_t(n), {.NOSIGNAL}) }
// gone closes it so that the other side gets a reset.
gone :: proc(fd: posix.FD) {
	now := posix.linger{l_onoff = 1}
	posix.setsockopt(fd, posix.SOL_SOCKET, .LINGER, &now, size_of(now))
	posix.close(fd)
}

// at_the_door is for the questions about who comes in. The clients have their descriptors before, so that a limit is for the
// server alone. The kernel reads the limit when the accept is armed.
at_the_door :: proc(s: script.Script) -> string {
	line := strings.builder_make()
	limit: posix.rlimit
	posix.getrlimit(.NOFILE, &limit)
	door, at := listen()
	clients: [2]posix.FD
	for &x in clients { x = client_make(false) }
	came, given := 0, 0
	clear(&came_in)
	for step in s.steps {
		#partial switch v in step {
		case script.Fill: panic("not at the door")
		case script.Ask:
			op := io.Op{kind = v.kind, fd = door, user = {kind = v.kind, slot = v.name}, out = v.out, stays = v.stays}
			if v.kind != .Accept && v.target != .Accept { op.fd = came_in[len(came_in) - 1] }
			if v.target != .None { op.target = {kind = v.target, slot = v.of} }
			ask(op)
		case script.Come:  connect(clients[came], at); came += 1
		case script.Write: send(clients[came - 1], v.size)
		case script.Break: gone(clients[came - 1]); clients[came - 1] = -1
		case script.Gone:  posix.close(posix.FD(pop(&came_in)))
		case script.Room:
			lowest := posix.dup(0)
			posix.close(lowest)
			fewer := posix.rlimit{posix.rlim_t(int(lowest) + v.count), limit.rlim_max}
			e := posix.setrlimit(.NOFILE, &fewer)
			fmt.assertf(e == .OK, "limit: %v", posix.errno())
		case script.Quiet:   quiet(&line, SHORT if s.times > 0 else LONG)
		case script.Buffers: for i in given ..< given + v.count { ask({kind = .Give, buffer = u16(i % BUFFERS)}) }; given += v.count
		}
	}
	quiet(&line, LONG)
	posix.setrlimit(.NOFILE, &limit)
	for fd in came_in { ask({kind = .Cancel, fd = fd, user = {kind = .Stray}}) }
	ask({kind = .Cancel, fd = door, user = {kind = .Stray}})
	for fd in came_in { ask({kind = .Close, fd = fd, user = {kind = .Stray}}) }
	ask({kind = .Close, fd = door, user = {kind = .Stray}})
	rest()
	for x in clients { if x >= 0 { posix.close(x) } }
	return strings.to_string(line)
}

rest :: proc() { done: [64]io.Completion; for len(take(done[:], 300)) > 0 {} }

one :: proc(s: script.Script) -> string {
	if s.door { return at_the_door(s) }
	line := strings.builder_make()
	client := posix.FD(-1)
	server: i32
	if s.file {
		path := [?]u8{'/', 't', 'm', 'p', '/', 'l', 'i', 't', 'm', 'u', 's', '-', 'X', 'X', 'X', 'X', 'X', 'X', 0}
		server = i32(posix.mkstemp(cstring(&path[0])))
		assert(server >= 0, "there is no file")
		posix.unlink(cstring(&path[0]))
	} else {
		client = client_make(s.small)
		connect(client, port)
		for {
			server = i32(posix.accept(posix.FD(listener), nil, nil))
			if server >= 0 { break }
			posix.poll(&posix.pollfd{fd = posix.FD(listener), events = {.IN}}, 1, 1000)
		}
	}
	when ODIN_OS == .Darwin { posix.fcntl(posix.FD(server), .SETFL, transmute(i32)posix.O_Flags{.NONBLOCK}) } else {
		// io_uring waits by itself, whatever the descriptor says. The engine for epoll has them all without waiting.
		if by_ready { posix.fcntl(posix.FD(server), .SETFL, transmute(i32)posix.O_Flags{.NONBLOCK}) }
	}
	small: i32 = 4096
	if s.small { posix.setsockopt(posix.FD(server), posix.SOL_SOCKET, .SNDBUF, &small, size_of(small)) }
	given := 0
	left, closed, filled := s.file, false, false
	for step in s.steps {
		switch v in step {
		case script.Ask:
			op := io.Op{kind = v.kind, fd = server, user = {kind = v.kind, slot = v.name}, data = data[:v.size], most = v.most, now = v.now, both = v.both, out = v.out, stays = v.stays}
			closed |= v.kind == .Close
			if v.target != .None { op.target = {kind = v.target, slot = v.of} }
			ask(op)
		case script.Write:   send(client, v.size)
		case script.End:     posix.shutdown(client, .WR)
		case script.Break:   gone(client); left = true
		case script.Read:    n, end := read_all(client); strings.write_string(&line, script.read_name(n, end, filled))
		case script.Quiet:   quiet(&line, SHORT if s.times > 0 else LONG)
		case script.Now:     quiet(&line, 0)
		case script.Fill:
			filled = true
			for full := false; !full; {
				ask({kind = .Send, fd = server, user = {kind = .Stray}, data = data[:1 << 14], now = true})
				for { got := take(left_over[:], LONG); if len(got) == 0 { break }; for x in got { if x.res == io.AGAIN { full = true } } }
			}
		case script.Come, script.Room: panic("only at the door")
		case script.Take:
			b: [4096]u8
			for posix.poll(&posix.pollfd{fd = posix.FD(server), events = {.IN}}, 1, 0) > 0 { if posix.recv(posix.FD(server), &b[0], len(b), {}) <= 0 { break } }
			strings.write_string(&line, "; [taken]")
		case script.Gone: posix.close(posix.FD(server)); closed = true
		case script.Buffers: for i in given ..< given + v.count { ask({kind = .Give, buffer = u16(i % BUFFERS)}) }; given += v.count
		}
	}
	quiet(&line, LONG)
	// Everything goes, whatever it is still doing.
	if !left { posix.close(client) }
	if !closed {
		ask({kind = .Cancel, fd = server, user = {kind = .Stray}})
		rest()
		ask({kind = .Close, fd = server, user = {kind = .Stray}})
	}
	rest()
	return strings.to_string(line)
}

// What the client can read now: how much, and whether the end or a reset comes after it.
read_all :: proc(fd: posix.FD) -> (n: int, end: script.End_Kind) {
	b := make([]u8, 1 << 16); defer delete(b)
	time.sleep(2 * time.Millisecond)
	posix.fcntl(fd, .SETFL, transmute(i32)posix.O_Flags{.NONBLOCK})
	for {
		k := posix.recv(fd, raw_data(b), len(b), {})
		if k < 0 { return n, .Open if posix.errno() == .EAGAIN else .Reset }
		if k == 0 { return n, .End }
		n += int(k)
	}
}

main :: proc() {
	times := 60
	if len(os.args) > 1 { times, _ = strconv.parse_int(os.args[1]) }
	by_ready = ODIN_OS != .Linux || len(os.args) > 2 && os.args[2] == "ready"
	if len(os.args) > 3 { n, _ := strconv.parse_int(os.args[3]); LONG *= i64(n); SHORT *= i64(n); fewer = n }
	part, of := 0, 1
	if len(os.args) > 5 { part, _ = strconv.parse_int(os.args[4]); of, _ = strconv.parse_int(os.args[5]) }
	listener, port = listen()
	assert(engine.start(&e, by_ready, false, pool[:], SIZE, STRIDE), "this kernel cannot do that")
	for s, i in script.ALL {
		if i % of != part { continue }
		seen: map[string]int
		n := s.times / fewer if s.times > 0 else times
		for _ in 0 ..< n {
			// Every time a ring of buffers with nothing in it: what is left from before goes first.
			drain()
			seen[one(s)] += 1
		}
		keys, _ := slice.map_keys(seen)
		slice.sort_by(keys, proc(a, b: string) -> bool { return a < b })
		for k in keys { fmt.printfln("%s\t%d\t%s", s.name, seen[k], k) }
	}
}

// drain takes all buffers away with a socket pair of its own.
drain :: proc() {
	pair: [2]posix.FD
	posix.socketpair(.UNIX, .STREAM, .IP, &pair)
	for fd in pair { posix.fcntl(fd, .SETFL, transmute(i32)posix.O_Flags{.NONBLOCK}) }
	for {
		posix.send(pair[1], &data[0], SIZE, {.NOSIGNAL})
		ask({kind = .Recv, fd = i32(pair[0]), user = {kind = .Stray}})
		done: [16]io.Completion
		empty := false
		for {
			got := take(done[:], 200)
			if len(got) == 0 { break }
			for x in got { if x.res == io.NO_BUFFERS { empty = true } }
		}
		if empty { break }
		ask({kind = .Cancel, fd = i32(pair[0]), user = {kind = .Stray}})
		for len(take(done[:], 100)) > 0 {}
	}
	ask({kind = .Close, fd = i32(pair[0]), user = {kind = .Stray}})
	rest()
	posix.close(pair[1])
}
