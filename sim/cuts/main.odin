// Does it matter how a stream of requests is cut? It must not: the same bytes, whole and in pieces of any size, have to give the same
// requests, the same bodies and the same mistake. And the plain parser of ../scalar has to agree about whatever it knows.
//
//	cuts [seed] [seconds]            build it with -define:COUNT=true, and it also looks at how much is read twice
package cuts

import "core:fmt"
import "core:math/rand"
import "core:mem"
import "core:os"
import "core:simd"
import "core:strconv"
import "core:strings"
import "core:time"
import h1 "../../h1"
import head "../../head"
import "../scalar"

c: h1.Common
room: [1 << 20]u8

// tell goes through a stream and writes down what the reader says.
tell :: proc(b: ^strings.Builder, stream: []u8, whole: bool, most := max(int)) -> (calls: int) {
	r: h1.Reader
	when h1.COUNT { h1.looked = 0; defer fmt.assertf(whole || h1.looked <= 4 * len(stream) + 200 * strings.count(string(stream), "HTTP/1") + 200, "%d bytes of heads were read in a stream of %d", h1.looked, len(stream)) }
	q: h1.Request = ---
	defer h1.done(&r)
	from := 0
	for from < len(stream) {
		n := len(stream) - from
		if !whole {
			switch rand.int_max(4) if most == max(int) else 9 {
			case 9: n = min(n, most)
			case 0: n = min(n, 1)
			case 1: n = min(n, 1 + rand.int_max(8))
			case 2: n = min(n, 1 + rand.int_max(200))
			}
		}
		// The bytes lie in a buffer of their own, with rubbish behind them.
		piece := room[:n]
		copy(piece, stream[from:][:n])
		for &x in room[n:][:head.SLACK] { x = u8(rand.uint32()) }
		from += n
		for len(piece) > 0 {
			used, event := h1.step(&c, &r, &q, piece, context.allocator)
			calls += 1
			fmt.assertf(used <= len(piece), "used %d of %d", used, len(piece))
			piece = piece[used:]
			#partial switch event {
			case .More, .Continue: fmt.assertf(len(piece) == 0, "something is left with %v", event)
			case .Request:
				// Whole and in one piece means that nothing was copied.
				if whole { fmt.assertf(r.part == nil, "a request that was there was copied") }
				sum := u32(2166136261)
				for x in q.body { sum = (sum ~ u32(x)) * 16777619 }
				fmt.sbprintf(b, "%s %s ?%s for %q, %d fields, close %v, body %d %x\n", h1.method(&q), h1.path(&q), h1.query(&q), h1.host(&q), q.count, q.close, len(q.body), sum)
				if len(q.trailers) > 0 { fmt.sbprintf(b, "  behind it: %q\n", string(q.trailers)) }
				for i in 0 ..< int(q.count) { name, content := head.header(&q.h, q.text, i); fmt.sbprintf(b, "  %s=%s\n", name, content) }
				h1.done(&r)
			case .Failed: fmt.sbprintf(b, "failed: %d\n", q.status); return
			}
		}
	}
	if h1.begun(&r) {
		if status := h1.stopped(&c, &r, &q); status != 0 { fmt.sbprintf(b, "failed: %d\n", status) } else { strings.write_string(b, "something is missing\n") }
	}
	return
}

// plain does the same with the scalar parser, which reads everything again each time.
plain :: proc(b: ^strings.Builder, stream: []u8) {
	rest := make([]u8, len(stream) + 64, context.temp_allocator)
	copy(rest, stream)
	rest = rest[:len(stream)]
	for len(rest) > 0 {
		r: scalar.Request
		size, status := scalar.parse(&r, rest)
		if status != 0 { fmt.sbprintf(b, "failed: %d\n", status); return }
		if size == 0 { strings.write_string(b, "something is missing\n"); return }
		sum := u32(2166136261)
		for x in r.body { sum = (sum ~ u32(x)) * 16777619 }
		host := ""
		for h in r.headers[:r.count] { if scalar.is(h.name, "host") { host = h.value } }
		fmt.sbprintf(b, "%s %s ?%s for %q, %d fields, close %v, body %d %x\n", r.method, r.path, r.query, host, r.count, r.close, len(r.body), sum)
		for h in r.headers[:r.count] { fmt.sbprintf(b, "  %s=%s\n", h.name, h.value) }
		rest = rest[size:]
	}
}

request :: proc(b: ^strings.Builder) {
	pick :: proc(words: ..string) -> string { return words[rand.int_max(len(words))] }
	if rand.int_max(20) == 0 { strings.write_string(b, "\r\n") }
	fmt.sbprintf(b, "%s %s HTTP/1.%d\r\n", pick("GET", "GET", "POST", "PUT", "OPTIONS", "x-Y"), pick("/", "/a/b?c=d", "/baseline11?a=1&b=2", "/%C3%A9", "/a?b|c[]", "/very/long/" + "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz"), 0 if rand.int_max(12) == 0 else 1)
	fields := rand.int_max(6)
	host := rand.int_max(fields + 1)
	for i in 0 ..= fields {
		if i == host { fmt.sbprintf(b, "%s:%s%s\r\n", pick("Host", "host", "HOST"), pick(" ", "", " \t"), pick("a", "a.b:80", "[::1]:8080", "example.com")) }
		fmt.sbprintf(b, "%s: %s\r\n", pick("Accept", "X-Y", "Cookie", "User-Agent", "accept-encoding", "a"), pick("*/*", "", "gzip, br", "text/html;q=0.9 and a long line that goes over sixty four bytes, so that a block ends inside", "\xc3\xa9"))
	}
	if rand.int_max(15) == 0 { fmt.sbprintf(b, "Expect: 100-continue\r\n") }
	if rand.int_max(10) == 0 { fmt.sbprintf(b, "Connection: %s\r\n", pick("close", "keep-alive", "x, Close")) }
	switch rand.int_max(4) {
	case 0:
		n := rand.int_max(300)
		fmt.sbprintf(b, "Content-Length: %d\r\n\r\n", n)
		for _ in 0 ..< n { strings.write_byte(b, u8(rand.uint32())) }
	case 1:
		strings.write_string(b, "Transfer-Encoding: chunked\r\n\r\n")
		for _ in 0 ..< rand.int_max(6) {
			n := 1 + rand.int_max(60)
			fmt.sbprintf(b, "%s%x%s\r\n", pick("", "", "0", "000"), n, pick("", "", ";a", ";a=\"b c\""))
			for _ in 0 ..< n { strings.write_byte(b, u8(rand.uint32())) }
			strings.write_string(b, "\r\n")
		}
		fmt.sbprintf(b, "0%s\r\n%s\r\n", pick("", ";x=y"), pick("", "", "X-T: 1\r\n", "A:\r\nB: c\r\n"))
	case: strings.write_string(b, "\r\n")
	}
}

// known are streams of which somebody knows what has to come out. Whole and byte by byte.
known :: proc() -> bool {
	G :: "GET / HTTP/1.1\r\nHost: a\r\n"
	P :: "POST / HTTP/1.1\r\nHost: a\r\n"
	cases := [?]struct { stream: string, status: int, events: []h1.Event } {
		{G + "\r\n", 0, {.Request}},
		{"GET / H\r\n\r\n", 400, {.Failed}},
		{"GET / HTTP/1.1\r\n\r\n", 400, {.Failed}},
		{"\r\n\r\n", 400, {.Failed}},
		{"GET / HTTP/2.0\r\n\r\n", 505, {.Failed}},
		{"CONNECT a:1 HTTP/1.1\r\nHost: a\r\n\r\n", 501, {.Failed}},
		{"OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n", 0, {.Request}},
		{"GET * HTTP/1.1\r\nHost: a\r\n\r\n", 400, {.Failed}},
		{"GET http://a:1/x HTTP/1.1\r\nHost: b\r\n\r\n", 0, {.Request}},
		{"GET http:///x HTTP/1.1\r\nHost: b\r\n\r\n", 400, {.Failed}},
		{"GET /a#b HTTP/1.1\r\nHost: b\r\n\r\n", 400, {.Failed}},
		{"GET /a?b\\c HTTP/1.1\r\nHost: b\r\n\r\n", 0, {.Request}},
		{"GET /a\\b HTTP/1.1\r\nHost: b\r\n\r\n", 400, {.Failed}},
		{"GET / HTTP/1.1\r\nHost: a:65535\r\n\r\n", 0, {.Request}},
		{"GET / HTTP/1.1\r\nHost: a:65536\r\n\r\n", 400, {.Failed}},
		{"GET / HTTP/1.1\r\nHost: [::1]\r\n\r\n", 0, {.Request}},
		{P + "Expect: 100-Continue\r\nContent-Length: 2\r\n\r\nab", 0, {.Continue, .Request}},
		{P + "Expect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 0, {.Continue, .Request}},
		{P + "Expect: 100-continue\r\nContent-Length: 0\r\n\r\n", 0, {.Request}},
		{P + "Expect: 200-ok\r\nContent-Length: 2\r\n\r\nab", 417, {.Failed}},
		{"POST / HTTP/1.0\r\nExpect: x\r\nContent-Length: 2\r\n\r\nab", 0, {.Request}},
		{P + "Content-Length: 1048577\r\n\r\n", 413, {.Failed}},
		{P + "Transfer-Encoding: chunked\r\n\r\n100001\r\n", 413, {.Failed}},
		{P + "Transfer-Encoding: chunked\r\n\r\n10000000000000000\r\n", 400, {.Failed}},
		{P + "Transfer-Encoding: chunked\r\n\r\n0000000000000000000000\r\n\r\n", 0, {.Request}},
	}
	for x in cases {
		for whole in ([2]bool{true, false}) {
			r: h1.Reader
			q: h1.Request = ---
			defer h1.done(&r)
			seen: [dynamic]h1.Event
			defer delete(seen)
			for i := 0; i < len(x.stream); {
				n := len(x.stream) - i if whole else 1
				piece := room[:n]
				copy(piece, x.stream[i:][:n])
				i += n
				used, event := h1.step(&c, &r, &q, piece, context.allocator)
				if event != .More && !(whole && event == .Continue) { append(&seen, event) }
				if event == .Failed { break }
				assert(used == n)
			}
			// Whole, nobody waits for a word.
			want := x.events[len(x.events) - 1:] if whole else x.events
			if fmt.tprint(seen[:]) != fmt.tprint(want) || x.status != 0 && q.status != x.status { fmt.printfln("%q, whole: %v, gives %v, %d", x.stream, whole, seen[:], q.status); return false }
		}
	}
	return true
}

// secrets: fields with a cookie are only ever found by the connection that has sent them. Others could otherwise learn by the time that
// an answer takes whether somebody has sent just these.
secrets :: proc(bug: h1.Bug) -> bool {
	c.bug = bug
	defer c.bug = .None
	for &m in c.memo { m = {} }
	says :: proc(r: ^h1.Reader, cookie: string) -> bool {
		text := fmt.tprintf("GET / HTTP/1.1\r\nHost: a\r\n%s: session=1234567890\r\n\r\n", cookie)
		n := copy(room[:], text)
		q: h1.Request = ---
		_, event := h1.step(&c, r, &q, room[:n], context.allocator)
		assert(event == .Request)
		for &m in c.memo { if q.fields == &m.fields { return true } }        // it was found, and not read
		return false
	}
	for name in ([?]string{"Cookie", "AUTHORIZATION", "Accept"}) {
		a, b: h1.Reader
		first, second, third := says(&a, name), says(&a, name), says(&a, name)
		others := says(&b, name) || says(&b, name)
		if first || second || !third || others != (name == "Accept") { return false }
	}
	return true
}

main :: proc() {
	seed, seconds := 1, 10
	if len(os.args) > 1 { seed, _ = strconv.parse_int(os.args[1]) }
	if len(os.args) > 2 { seconds, _ = strconv.parse_int(os.args[2]) }
	rand.reset(u64(seed))
	low, high := head.tables()
	names := head.names_make()
	memo: [4]h1.Memo
	h1.make_common(&c, &names, {transmute(simd.u8x16)low, transmute(simd.u8x16)high}, memo[:], head.MAX_HEAD, 1 << 20, 16 << 10)
	if !known() { os.exit(1) }
	if !secrets(.None) || secrets(.Somebody_Elses_Cookie) { fmt.println("somebody finds what another one has sent, or the test does not notice it"); os.exit(1) }
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	context.allocator = mem.tracking_allocator(&track)
	streams, damaged, failed, calls, same := 0, 0, 0, 0, 0
	a, b, p, s := strings.builder_make(), strings.builder_make(), strings.builder_make(), strings.builder_make()
	for start := time.tick_now(); time.tick_since(start) < time.Duration(seconds) * time.Second; {
		strings.builder_reset(&s)
		for _ in 0 ..= rand.int_max(3) { request(&s) }
		if rand.int_max(3) > 0 {
			damaged += 1
			for _ in 0 ..= rand.int_max(3) {
				if len(s.buf) == 0 { break }
				i := rand.int_max(len(s.buf))
				odd := [?]u8{'\r', '\n', ' ', ':', 0, '\t', ';', ',', '#', 'h', '/', '0', 0x7f, 0xff}
				switch rand.int_max(5) {
				case 0: s.buf[i] = odd[rand.int_max(len(odd))]
				case 1: inject_at(&s.buf, i, odd[rand.int_max(len(odd))])
				case 2: ordered_remove(&s.buf, i)
				case 3: resize(&s.buf, i)
				case 4:
					// A piece comes twice.
					n := min(len(s.buf) - i, 1 + rand.int_max(40))
					again := make([]u8, n, context.temp_allocator)
					copy(again, s.buf[i:])
					inject_at(&s.buf, i, ..again)
				}
			}
		}
		// Often the limits are so low that something goes over them.
		usual := rand.int_max(2) == 0
		c.head_max, c.body_max, c.extra_max = head.MAX_HEAD, 1 << 20, 16 << 10
		if !usual { c.head_max, c.body_max, c.extra_max = 40 + rand.int_max(400), rand.int_max(300), rand.int_max(60) }
		strings.builder_reset(&a)
		tell(&a, s.buf[:], true)
		for _ in 0 ..< 3 {
			strings.builder_reset(&b)
			calls += tell(&b, s.buf[:], false, 1 if streams % 7 == 0 else max(int))
			if strings.to_string(a) != strings.to_string(b) { fmt.printfln("the same bytes, cut otherwise, give something else:\n%q\nwhole:\n%s\nin pieces:\n%s", string(s.buf[:]), strings.to_string(a), strings.to_string(b)); os.exit(1) }
		}
		if strings.contains(strings.to_string(a), "failed") { failed += 1 }
		streams += 1
		if !usual { free_all(context.temp_allocator); continue }
		// What the plain one takes may be refused here, because it does not look at addresses and ports. Never the other way round.
		strings.builder_reset(&p)
		plain(&p, s.buf[:])
		// It does not say what is behind a body.
		strings.builder_reset(&b)
		for all := strings.to_string(a); len(all) > 0; {
			end := strings.index_byte(all, '\n') + 1
			if !strings.has_prefix(all, "  behind it: ") { strings.write_string(&b, all[:end]) }
			all = all[end:]
		}
		if strings.to_string(p) == strings.to_string(b) { same += 1 } else {
			x, y := strings.to_string(b), strings.to_string(p)
			at := 0
			for at < len(x) && at < len(y) && x[at] == y[at] { at += 1 }
			from := strings.last_index_byte(x[:at], '\n') + 1
			// Whole addresses and odd ones are its own business. And a head without its end may be wrong already: the plain one looks
			// at the value of a field as soon as it is there, this one at the end of the head.
			unfinished := strings.has_prefix(x[from:], "something is missing") && strings.has_prefix(y[from:], "failed: 4")
			if !strings.has_prefix(x[from:], "failed: 4") && !strings.has_prefix(x[from:], "failed: 501") && !unfinished { fmt.printfln("the plain parser says something else:\n%q\nthis one:\n%s\nthe plain one:\n%s", string(s.buf[:]), x, y); os.exit(1) }
		}
		free_all(context.temp_allocator)
	}
	delete(a.buf); delete(b.buf); delete(p.buf); delete(s.buf)
	fmt.printfln("%d streams, %d of them damaged, %d with a mistake: the same whole and in pieces, %d calls. The plain parser says the same about %d", streams, damaged, failed, calls, same)
	if len(track.allocation_map) > 0 { fmt.printfln("%d pieces of memory are left", len(track.allocation_map)); os.exit(1) }
}
