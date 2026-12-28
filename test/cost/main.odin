// What TLS costs a server, without the network and without the kernel: our own next to OpenSSL, behind the same words. Both have the same client in this
// process, whose time does not count, and they take turns, so whatever slows down the machine slows down both.
//
//	odin run test/cost -o:speed -microarch:native
package cost

import "core:fmt"
import "core:slice"
import "core:time"
import "../../buf"
import "../../crypt"
import "../../openssl"
import "../../tls"
import "../../tls13"
import "../papers"

when ODIN_OS == .Darwin {
	foreign import libc "system:System"
	// So that it does not run on one of the slow processors.
	@(default_calling_convention = "c")
	foreign libc { pthread_set_qos_class_self_np :: proc(class: u32, relative: i32) -> i32 --- }
	be_important :: proc() { pthread_set_qos_class_self_np(0x21, 0) }
} else { be_important :: proc() {} }

NOW :: 1_800_000_000
data: [100_000]u8

One :: struct { side: ^tls.Side, here: rawptr, wallet: tls13.Ticket, s: ^tls.Session, c: ^tls13.Conn }

// hear gives a side of the server what the client has said, and only this takes time that counts.
hear :: proc(o: ^One, took: ^time.Duration) -> (text: []u8) {
	n := int(o.c.out.len)
	copy(data[:], buf.bytes(o.c.out)); o.c.out.len = 0
	t := time.tick_now()
	for at := 0; true; { used, event, got := o.side.step(o.s, data[at:n]); at += used; if event == .Data { text = got; if at == n { break } }; if event == .More { break } }
	took^ += time.tick_since(t)
	return
}
// tell gives the client what the server has said.
tell :: proc(o: ^One) -> (size: int, good := true) {
	n := int(o.s.out.len)
	copy(data[:], buf.bytes(o.s.out)); o.s.out.len = 0
	for at := 0; true; { used, event, got := tls13.step(o.c, data[at:n]); at += used; size += len(got); if event == .More { break }; if event == .Failed { return size, false } }
	return
}

// handshake makes a connection, and leaves it open in `o`.
handshake :: proc(o: ^One, client: ^tls13.Config, ticket: bool) -> (took: time.Duration, ok: bool) {
	o.c = new(tls13.Conn)
	assert(tls13.connect(o.c, client, "localhost", context.allocator, NOW, &o.wallet if ticket else nil))
	t := time.tick_now()
	o.s = o.side.accept(o.side, o.here, context.allocator, NOW)
	took = time.tick_since(t)
	hear(o, &took)
	if _, good := tell(o); !good { return took, false }
	hear(o, &took)
	tell(o)                     // tickets
	return took, o.s.open && o.c.open
}
over :: proc(o: ^One) { o.side.destroy(o.s); tls13.destroy(o.c); free(o.c); o.s, o.c = nil, nil }

// quick is the time that a tenth of them do not reach. What takes longer has been disturbed by something else.
quick :: proc(list: []f64) -> f64 { slice.sort(list); return list[len(list) / 10] }

main :: proc() {
	be_important()
	paper := papers.make_one(.P256, {"localhost"})
	both: [2]One
	many := 1
	err: tls.Error
	both[0].side, err = tls13.server({certificates = {paper}})
	assert(err == .None)
	if both[1].side, err = openssl.server({certificates = {paper}}); err == .None { many = 2 } else { fmt.println("OpenSSL:", err) }
	for &o in both[:many] { ok: bool; o.here, ok = o.side.begin(o.side, {"http/1.1"}, context.allocator); assert(ok) }
	line :: proc(what: string, x: [2]f64, unit: string) {
		if x[1] > 0 { fmt.printfln("%-44s %8.1f %8.1f %s %8.2f", what, x[0], x[1], unit, x[0] / x[1]) } else { fmt.printfln("%-44s %8.1f        - %s", what, x[0], unit) }
	}
	fmt.printfln("%-44s %8s %8s %5s", "the server's part of a handshake", "ours", "OpenSSL", "ratio")
	client: tls13.Config
	tls13.config_default(&client)
	client.trust, client.protocols = proc(name: string, certificate: []u8) -> bool { return true }, {"http/1.1"}
	for ticket in ([]bool{false, true}) { for group in ([]crypt.Group{.X25519, .P256, .X25519MLKEM768}) {
		client.groups = {group}
		N :: 1000
		took: [2][N]f64
		x: [2]f64
		there := [2]bool{true, many == 2}
		for i in 0 ..< N + 20 { for &o, k in both { if !there[k] { continue }
			d, ok := handshake(&o, &client, ticket)
			there[k] = ok
			if i >= 20 { took[k][i - 20] = time.duration_microseconds(d) }
			over(&o)
		} }
		for &t, k in took { if there[k] { x[k] = quick(t[:]) } }
		line(fmt.tprintf("%v%s", group, ", with a ticket" if ticket else ""), x, "us")
		for &o in both { o.wallet = {} }
	} }

	fmt.printfln("\n%-44s %8s %8s %5s", "a request of 120 bytes, and its answer", "ours", "OpenSSL", "ratio")
	answer: [64 << 10]u8
	request: [120]u8 = 'x'
	for suite in ([]crypt.Suite{.AES_128, .CHACHA20}) { for size in ([]int{150, 4 << 10, 16 << 10, 64 << 10}) {
		client.groups, client.suites = {.X25519}, {suite}
		N :: 5000
		took: [2][N]f64
		x: [2]f64
		for &o in both[:many] { _, ok := handshake(&o, &client, false); assert(ok) }
		for i in 0 ..< N { for &o, k in both[:many] {
			assert(tls13.seal(o.c, request[:]))
			d: time.Duration
			text := hear(&o, &d)
			assert(len(text) == 120 && text[7] == 'x')
			t := time.tick_now()
			ok := o.side.seal(o.s, answer[:size])
			took[k][i] = time.duration_microseconds(d + time.tick_since(t))
			assert(ok)
			n, good := tell(&o)
			assert(good && n == size)
		} }
		for &o in both[:many] { over(&o) }
		for &t, k in took[:many] { x[k] = quick(t[:]) }
		line(fmt.tprintf("%d bytes, %v", size, suite), x, "us")
	} }
}
