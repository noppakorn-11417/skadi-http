// What a request costs outside of the kernel: `core.step` is driven by a kernel that only hands out the completions, so no
// system call is in the number. Compare two versions by building each and letting them take turns.
//
//	cost <hello|now|header|page|static|static1k> <connections> <requests in one receive> <millions> [count]
//
// With `count` it also says how often memory is taken for each request.
package cost

import "base:runtime"
import "core:fmt"
import "core:math/rand"
import "core:os"
import "core:simd"
import "core:strconv"
import "core:strings"
import "core:time"
import skadi "../.."
import core "../../core"
import head "../../head"
import blocks "../../blocks"
import io "../../io"

Counting :: struct { backing: runtime.Allocator, on: bool, allocs, frees, resizes: int }

counting_proc :: proc(data: rawptr, mode: runtime.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]byte, runtime.Allocator_Error) {
	c := (^Counting)(data)
	if c.on {
		#partial switch mode {
		case .Alloc, .Alloc_Non_Zeroed: c.allocs += 1
		case .Free: if old != nil { c.frees += 1 }
		case .Resize, .Resize_Non_Zeroed: c.resizes += 1
		}
	}
	return c.backing.procedure(c.backing.data, mode, size, alignment, old, old_size, loc)
}

BLOB: [64 << 10]u8
FIXED_DATE := "Mon, 28 Dec 2026 00:00:00 GMT"

hello :: proc(q: ^skadi.Request, r: ^skadi.Response) {
	switch skadi.path(q) {
	case "/":   skadi.text(r, "hello")
	case:       skadi.text(r, "no such page", 404)
	}
}
now_handler :: proc(q: ^skadi.Request, r: ^skadi.Response) {
	path := skadi.path(q)
	id, _ := strconv.parse_int(path[len("/now/"):], 10)
	skadi.text(r, fmt.tprintf("now %d", id))
}
header_handler :: proc(q: ^skadi.Request, r: ^skadi.Response) {
	agent, _ := skadi.header(q, "user-agent")
	skadi.text(r, agent)
}
static_handler :: proc(q: ^skadi.Request, r: ^skadi.Response) { skadi.static(r, "application/octet-stream", BLOB[:]) }
small_static_handler :: proc(q: ^skadi.Request, r: ^skadi.Response) { skadi.static(r, "application/octet-stream", BLOB[:1024]) }
page_handler :: proc(q: ^skadi.Request, r: ^skadi.Response) { skadi.text(r, string(BLOB[:1024])) }

Kernel :: struct {
	free: [dynamic]u16,
	recv: []io.User,            // of each descriptor
	sends: [dynamic]io.Completion,
	accept: io.User,
}

main :: proc() {
	name := os.args[1]
	conns, _ := strconv.parse_int(os.args[2])
	pipeline, _ := strconv.parse_int(os.args[3])
	millions, _ := strconv.parse_int(os.args[4])
	count := len(os.args) > 5

	counting: Counting = {backing = context.allocator}
	memory := runtime.Allocator{counting_proc, &counting}

	low, high := head.tables()
	names := head.names_make()
	handler: skadi.Handler
	request: string
	switch name {
	case "hello":  handler, request = hello, "GET / HTTP/1.1\r\nHost: localhost:8080\r\n\r\n"
	case "now":    handler, request = now_handler, "GET /now/7 HTTP/1.1\r\nhost: localhost\r\naccept: */*\r\nuser-agent: load\r\n\r\n"
	case "header": handler, request = header_handler, "GET / HTTP/1.1\r\nhost: localhost\r\naccept: */*\r\naccept-encoding: gzip\r\nconnection: keep-alive\r\ncache-control: no-cache\r\nuser-agent: load\r\n\r\n"
	case "static": handler, request = static_handler, "GET / HTTP/1.1\r\nHost: localhost:8080\r\n\r\n"
	case "static1k": handler, request = small_static_handler, "GET / HTTP/1.1\r\nHost: localhost:8080\r\n\r\n"
	case "page":   handler, request = page_handler, "GET / HTTP/1.1\r\nhost: localhost\r\naccept: */*\r\nuser-agent: load\r\n\r\n"
	case: panic("no such handler")
	}

	s: core.Server
	config := core.Config {
		handler = handler, slots = 2 * conns + 8,
		buffers = 1024, buffer_size = 32 << 10, head_max = 16 << 10, body_max = 1 << 20, memo = 32, extra_max = 16 << 10,
		in_max = 64 << 10, out_max = 64 << 10,
		idle_us = 60_000_000, request_us = 30_000_000, write_us = 30_000_000, linger_us = 1_000_000, knock_us = 100_000, stop_us = 10_000_000,
		tick = 16,
	}
	cache: blocks.Cache                          // as serve.odin does it
	blocks.make_cache(&cache, memory)
	core.make_server(&s, config, 1000, blocks.allocator(&cache), &names, {transmute(simd.u8x16)low, transmute(simd.u8x16)high})
	s.date = FIXED_DATE

	k: Kernel
	k.recv = make([]io.User, conns + 16)
	all := strings.repeat(request, pipeline)
	for i in 0 ..< config.buffers { copy(core.buffer_of(&s, u16(i)), transmute([]u8)all) }
	len_in := len(all)
	assert(len_in <= config.buffer_size, "does not fit into a buffer")

	done: [dynamic]io.Completion
	now := i64(1)
	drain :: proc(s: ^core.Server, k: ^Kernel) {
		for op in s.ops {
			#partial switch op.kind {
			case .Give:   append(&k.free, op.buffer)
			case .Accept: k.accept = op.user
			case .Recv:   k.recv[op.fd] = op.user
			case .Send:   append(&k.sends, io.Completion{user = op.user, res = i32(len(op.data))})
			case .Shutdown, .Close, .Cancel, .Unread, .Untaken: fmt.panicf("unexpected %v on %d", op.kind, op.fd)
			}
		}
		clear(&s.ops)
	}
	core.step(&s, now, nil); drain(&s, &k)
	for i in 1 ..= conns {
		core.step(&s, now, {{user = k.accept, res = i32(i), flags = {.More}}}); drain(&s, &k)
	}

	order := make([]i32, conns)
	for i in 0 ..< conns { order[i] = i32(i + 1) }
	rand.shuffle(order)

	total := millions * 1_000_000
	batch := min(64, conns)
	served, at := 0, 0
	counting.on = count
	start := time.tick_now()
	for served < total {
		clear(&done)
		for _ in 0 ..< batch {
			fd := order[at]
			at += 1
			if at == len(order) { at = 0 }
			id := pop(&k.free)
			append(&done, io.Completion{user = k.recv[fd], res = i32(len_in), flags = {.Buffer, .More}, buffer = id})
		}
		now += 1
		core.step(&s, now, done[:]); drain(&s, &k)
		served += batch * pipeline
		// Everything that was asked to be sent, is sent, and what comes behind it as well.
		for len(k.sends) > 0 {
			clear(&done)
			append(&done, ..k.sends[:])
			clear(&k.sends)
			now += 1
			core.step(&s, now, done[:]); drain(&s, &k)
		}
	}
	ns := time.duration_nanoseconds(time.tick_since(start))
	counting.on = false
	fmt.printf("%s conns=%d pipeline=%d: %.1f ns/request", name, conns, pipeline, f64(ns) / f64(served))
	if count {
		fmt.printf(" | per request: %.3f allocs, %.3f frees, %.3f resizes", f64(counting.allocs) / f64(served), f64(counting.frees) / f64(served), f64(counting.resizes) / f64(served))
	}
	fmt.println()
	fmt.println("a connection takes", size_of(core.Conn), "bytes")
}
