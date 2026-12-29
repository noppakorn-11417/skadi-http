// What a TLS 1.3 server has to refuse, and what it has to take although it looks strange: a line for each rule of RFC 9846 (the numbers of the
// sections are those of RFC 8446, where they are the same). Our client does everything right, except for the one thing that the line is about.
// Then the server has to say exactly the alert that is written here. Every line is tried with all bytes at once, byte by byte, and cut anywhere.
//
//	odin run test/rules -define:SKADI_PRETENDED=true
package main

import "core:fmt"
import "core:os"
import "core:slice"
import "../../buf"
import "../../crypt"
import tls "../../tls13"
import shared "../../tls"

seed: u64
fill :: proc(data: rawptr, b: []u8) { for &x in b { seed = seed * 6364136223846793005 + 1442695040888963407; x = u8(seed >> 33) } }

Pair :: struct {
	server, client:   ^tls.Conn,
	wire:             [dynamic]u8,      // what the client has written and the server has not seen
	heard:            [dynamic]u8,      // the data that has come to the application of the server
	answers:          [dynamic]u8,
	cfg, mine:        tls.Config,
	ratchet:          shared.Ratchet,
	wallet:           tls.Ticket,
	failed:           bool,
	alert:            tls.Alert,
	now:              i64,
	name:             string,           // whom the client wants
	came_back:        bool,             // the last connection of `first` was a short one
	done:             bool,             // the line has looked at everything itself
	cut:              Cut,
}

Cut :: enum { None, Bytes, Anywhere }      // how what the client says is cut on its way

said  :: proc(c: ^tls.Conn) -> []u8 { return buf.bytes(c.out) }
empty :: proc(c: ^tls.Conn) { c.out.len = 0 }

certificates: [6]tls.Certificate
ONLY_P256, BOTH := []tls.Group{.P256}, []tls.Group{.X25519, .P256}
H2, H3 := []string{"h2"}, []string{"h3"}
// The first letter says which certificate it is, and an R that it is for RSA.
NAMES := [6][]string{{"a.test"}, {"long.test"}, {"*.star.test"}, {"two.test", "three.test"}, {"two.test"}, {"one.star.test"}}
FIRST := "ALSTRO"
seen: u8          // the first letter of the certificate that the client got

// by is a text that stays when the procedure is over.
by :: proc(x: ..u8) -> []u8 { return slice.clone(x) }

seeded :: proc(r: ^shared.Ratchet, now: i64, bytes: ..u8) { seed: [32]u8; copy(seed[:], bytes); shared.ratchet_start(r, &seed, now, 3600, tls.out_of) }

pair_make :: proc() -> ^Pair {
	p := new(Pair)
	tls.config_default(&p.cfg); tls.config_default(&p.mine)
	p.cfg.random.fill, p.mine.random.fill = fill, fill
	p.cfg.certificates = certificates[:]
	p.cfg.groups, p.mine.groups = BOTH, BOTH
	p.mine.trust = proc(name: string, certificate: []u8) -> bool { seen = certificate[0]; return name != "bad.test" }
	seeded(&p.ratchet, 1_000_000, 1, 2, 3)
	p.cfg.ratchet = &p.ratchet
	p.now, p.name = 1_000_000, "a.test"
	return p
}

// begin makes both sides, and leaves the hello of the client in its `out`.
begin :: proc(p: ^Pair, name := "") {
	p.server, p.client = new(tls.Conn), new(tls.Conn)
	assert(tls.accept(p.server, &p.cfg, context.allocator, p.now) && tls.connect(p.client, &p.mine, name if name != "" else p.name, context.allocator, p.now, &p.wallet))
}

to_server :: proc(p: ^Pair, b: []u8) { append(&p.wire, ..b) }
send_out :: proc(p: ^Pair) { append(&p.wire, ..said(p.client)); empty(p.client) }

// server_reads lets the server look at everything that is there.
server_reads :: proc(p: ^Pair) {
	at := 0
	for !p.failed && at < len(p.wire) {
		n := len(p.wire) - at
		switch p.cut {
		case .None:
		case .Bytes:    n = 1
		case .Anywhere: x: [2]u8; fill(nil, x[:]); n = min(n, 1 + int(x[0]) * (40 if x[1] & 3 == 0 else 1))
		}
		piece := p.wire[at:][:n]
		at += n
		for {
			used, event, text := tls.step(p.server, piece)
			assert(used <= len(piece))
			if event == .Data { append(&p.heard, ..text) }
			if event == .Failed { p.failed, p.alert = true, p.server.alert }
			piece = piece[used:]
			assert(event != .More || len(piece) == 0, "it takes everything")
			if event == .More { break }
		}
	}
	remove_range(&p.wire, 0, at)
}

client_reads :: proc(p: ^Pair) {
	have: [dynamic]u8; defer delete(have)
	append(&have, ..said(p.server)); empty(p.server)
	for {
		used, event, text := tls.step(p.client, have[:])
		if event == .Data { append(&p.answers, ..text) }
		remove_range(&have, 0, used)
		if event == .More { break }
	}
}

// go_on passes everything around until both sides have nothing more to say.
go_on :: proc(p: ^Pair) { for _ in 0 ..< 4 { send_out(p); server_reads(p); client_reads(p) } }

// opened is a pair whose handshake is through.
opened :: proc(p: ^Pair) { begin(p); go_on(p); assert(p.server.state == .Open && p.client.state == .Open, "it should be open") }

// works says whether a request and an answer still go through.
works :: proc(p: ^Pair) -> bool {
	if p.done { return !p.failed }
	go_on(p)
	if p.failed || p.server.state != .Open { return false }
	clear(&p.heard); clear(&p.answers)
	_ = tls.seal(p.client, {'q'}); _ = tls.seal(p.server, {'a'})
	go_on(p)
	return string(p.heard[:]) == "q" && string(p.answers[:]) == "a"
}

record :: proc(kind: u8, body: []u8) -> []u8 {
	b := make([dynamic]u8)
	append(&b, kind, 3, 3, u8(len(body) >> 8), u8(len(body)))
	append(&b, ..body)
	return b[:]
}

// --- the hello, taken apart

Extension :: struct { id: int, body: []u8 }
Parts :: struct { version: [2]u8, random, session, suites, packing: []u8, extensions: [dynamic]Extension, more: []u8 }

apart :: proc(msg: []u8) -> (h: Parts) {
	b := msg[4:]
	take :: proc(b: ^[]u8, n: int) -> []u8 { x := b[:n]; b^ = b[n:]; return x }
	list :: proc(b: ^[]u8, n: int) -> []u8 { l := 0; for x in take(b, n) { l = l << 8 | int(x) }; return take(b, l) }
	copy(h.version[:], take(&b, 2))
	h.random, h.session, h.suites, h.packing = take(&b, 32), list(&b, 1), list(&b, 2), list(&b, 1)
	exts := list(&b, 2)
	for len(exts) > 0 { id := take(&exts, 2); append(&h.extensions, Extension{int(id[0]) << 8 | int(id[1]), list(&exts, 2)}) }
	return
}

together :: proc(h: Parts) -> []u8 {
	b := make([dynamic]u8)
	put :: proc(b: ^[dynamic]u8, n: int, x: []u8) { for i := n - 1; i >= 0; i -= 1 { append(b, u8(len(x) >> uint(8 * i))) }; append(b, ..x) }
	append(&b, 1, 0, 0, 0, h.version[0], h.version[1])
	append(&b, ..h.random)
	put(&b, 1, h.session); put(&b, 2, h.suites); put(&b, 1, h.packing)
	e := make([dynamic]u8)
	for x in h.extensions { append(&e, u8(x.id >> 8), u8(x.id)); put(&e, 2, x.body) }
	if len(h.extensions) > 0 { put(&b, 2, e[:]) }
	append(&b, ..h.more)
	n := len(b) - 4
	b[1], b[2], b[3] = u8(n >> 16), u8(n >> 8), u8(n)
	return b[:]
}

find :: proc(h: ^Parts, id: int) -> ^Extension { for &e in h.extensions { if e.id == id { return &e } }; panic("no such extension") }
drop :: proc(h: ^Parts, id: int) { for e, i in h.extensions { if e.id == id { ordered_remove(&h.extensions, i); return } }; panic("no such extension") }

// change lets somebody change the hello of the client. The client knows of it, so both still have the same script.
change :: proc(p: ^Pair, how: proc(h: ^Parts)) {
	m := p.client.hand.mine
	h := apart(slice.clone(m.hello[:]))
	how(&h)
	msg := together(h)
	clear(&m.hello); append(&m.hello, ..msg)
	empty(p.client)
	for rest := msg; len(rest) > 0; { n := min(len(rest), 1 << 14); put(p.client, record(22, rest[:n])); rest = rest[n:] }
}

Rule :: struct {
	section: string,
	text:    string,
	want:    tls.Alert,      // None: it has to be taken, and the connection works
	resumed: bool,           // and it came back with a ticket
	act:     proc(p: ^Pair),
}

// put lets the client say what nobody has made for it.
put :: proc(c: ^tls.Conn, b: []u8) { assert(buf.room(&c.out, len(b), c.memory)); buf.append(&c.out, b) }

hello :: proc(p: ^Pair, how: proc(h: ^Parts)) { begin(p); change(p, how); send_out(p) }
after :: proc(p: ^Pair, kind: u8, text: []u8) { opened(p); tls.say_anything(p.client, kind, text); send_out(p) }

RULES := []Rule {
	// The records
	{"5", "a first record of no kind that there is", .Decode_Error, false, proc(p: ^Pair) { begin(p); to_server(p, record(24, {1})) }},
	{"5", "a first record of kind 19", .Decode_Error, false, proc(p: ^Pair) { begin(p); to_server(p, record(19, {1})) }},
	{"5", "a first record of version 2", .Decode_Error, false, proc(p: ^Pair) { begin(p); b := record(22, {1, 0, 0, 0}); b[1] = 2; to_server(p, b) }},
	{"5", "a record of no kind that there is, when the connection is open", .Unexpected_Message, false, proc(p: ^Pair) { opened(p); to_server(p, record(24, {1})) }},
	{"5", "the same, sealed", .Unexpected_Message, false, proc(p: ^Pair) { after(p, 24, {1}) }},
	{"5", "the word that means nothing, before the hello", .Unexpected_Message, false, proc(p: ^Pair) { begin(p); to_server(p, record(20, {1})) }},
	{"5", "the same with another byte", .Unexpected_Message, false, proc(p: ^Pair) { begin(p); send_out(p); server_reads(p); to_server(p, record(20, {2})) }},
	{"5", "the same with two bytes", .Unexpected_Message, false, proc(p: ^Pair) { begin(p); send_out(p); server_reads(p); to_server(p, record(20, {1, 1})) }},
	{"5", "the same, sealed", .Unexpected_Message, false, proc(p: ^Pair) { after(p, 20, {1}) }},
	{"5", "the same, when the connection is open", .Unexpected_Message, false, proc(p: ^Pair) { opened(p); to_server(p, record(20, {1})) }},
	{"5", "the same twice after the hello, which is allowed", .None, false, proc(p: ^Pair) { begin(p); send_out(p); server_reads(p); to_server(p, record(20, {1})); to_server(p, record(20, {1})) }},
	{"5.1", "a plain record with 16,385 bytes", .Record_Overflow, false, proc(p: ^Pair) { begin(p); to_server(p, {22, 3, 3, 0x40, 0x01}) }},
	{"5.1", "a hello in pieces of one byte", .None, false, proc(p: ^Pair) { begin(p); empty(p.client); for b in p.client.hand.mine.hello { to_server(p, record(22, {b})) } }},
	{"5.1", "a piece of a message that has no bytes", .Unexpected_Message, false, proc(p: ^Pair) { begin(p); to_server(p, record(22, nil)) }},
	{"5.1", "the same, sealed", .Unexpected_Message, false, proc(p: ^Pair) { after(p, 22, nil) }},
	{"5.1", "half a message, and then data", .Unexpected_Message, false, proc(p: ^Pair) { opened(p); tls.say_anything(p.client, 22, {24, 0}); tls.say_anything(p.client, 23, {'q'}); send_out(p) }},
	{"5.1", "half a message, then a word that counts for nothing, and the other half", .Unexpected_Message, false, proc(p: ^Pair) { opened(p); tls.say_anything(p.client, 22, {24, 0}); tls.say_anything(p.client, 21, {1, 90}); tls.say_anything(p.client, 22, {0, 1, 0}); send_out(p) }},
	{"5.1", "half a hello, then the word that means nothing, and the other half", .Unexpected_Message, false, proc(p: ^Pair) { begin(p); empty(p.client); b := p.client.hand.mine.hello[:]; to_server(p, record(22, b[:90])); to_server(p, record(20, {1})); to_server(p, record(22, b[90:])) }},
	{"5.1", "the same with the second hello", .Unexpected_Message, false, proc(p: ^Pair) { in_between(p, record(20, {1})) }},
	{"5.1", "half of the second hello, and then data that comes too early", .Unexpected_Message, false, proc(p: ^Pair) { x: [40]u8; in_between(p, record(23, x[:])) }},
	{"5.1", "a message for new keys in two pieces", .None, false, proc(p: ^Pair) { opened(p); tls.say_anything(p.client, 22, {24, 0}); tls.say_anything(p.client, 22, {0, 1, 0}); tls.next_keys(p.client); send_out(p) }},
	{"5.1", "something behind the hello in the same record", .Unexpected_Message, false, proc(p: ^Pair) { begin(p); b := slice.clone_to_dynamic(p.client.hand.mine.hello[:]); append(&b, 20, 0); empty(p.client); to_server(p, record(22, b[:])) }},
	{"5.1", "something behind new keys in the same record", .Unexpected_Message, false, proc(p: ^Pair) { after(p, 22, {24, 0, 0, 1, 0, 24}) }},
	{"5.1", "a second hello behind the first one", .Unexpected_Message, false, proc(p: ^Pair) { begin(p); send_out(p); to_server(p, record(22, p.client.hand.mine.hello[:])) }},
	{"5.1", "data without keys, instead of a hello", .Unexpected_Message, false, proc(p: ^Pair) { begin(p); x: [40]u8; to_server(p, record(23, x[:])) }},
	{"5.1", "a plain message when the connection is open", .Unexpected_Message, false, proc(p: ^Pair) { opened(p); to_server(p, record(22, {24, 0, 0, 1, 0})) }},
	{"5.2", "a sealed record with 16,641 bytes", .Record_Overflow, false, proc(p: ^Pair) { opened(p); to_server(p, {23, 3, 3, 0x41, 0x01}) }},
	{"5.2", "a sealed record that is all seal", .Bad_Record_Mac, false, proc(p: ^Pair) { opened(p); x: [16]u8; to_server(p, record(23, x[:])) }},
	{"5.2", "a sealed record with 16,384 bytes of data", .None, false, proc(p: ^Pair) { opened(p); x := make([]u8, 1 << 14); tls.say_anything(p.client, 23, x); send_out(p) }},
	{"5.1", "a hello of 16,384 bytes in one record", .None, false, proc(p: ^Pair) { long_hello(p, 16384) }},
	{"5.1", "a hello of 16,385 bytes", .Illegal_Parameter, false, proc(p: ^Pair) { long_hello(p, 16385) }},
	{"5.2", "the longest sealed record that there is, most of it data", .None, false, proc(p: ^Pair) { opened(p); x := make([]u8, 1 << 14); tls.padded(p.client, 23, x, 239); assert(len(said(p.client)) == 5 + 1 << 14 + 256); send_out(p) }},
	{"5.2", "a sealed record with 16,385 bytes of data", .Record_Overflow, false, proc(p: ^Pair) { opened(p); x := make([]u8, 1 << 14 + 1); x[1 << 14] = 1; tls.one_record(p.client, 23, x); send_out(p) }},
	{"5.2", "a record whose head somebody has changed", .Bad_Record_Mac, false, proc(p: ^Pair) { opened(p); tls.say_anything(p.client, 23, {'q'}); said(p.client)[2] = 1; send_out(p) }},
	{"5.2", "a record that comes twice", .Bad_Record_Mac, false, proc(p: ^Pair) { opened(p); tls.say_anything(p.client, 23, {'q'}); b := slice.clone(said(p.client)); send_out(p); to_server(p, b) }},
	{"5.2", "two records in the wrong order", .Bad_Record_Mac, false, proc(p: ^Pair) { opened(p); tls.say_anything(p.client, 23, {'q'}); n := len(said(p.client)); tls.say_anything(p.client, 23, {'q'}); b := slice.clone(said(p.client)); empty(p.client); to_server(p, b[n:]); to_server(p, b[:n]) }},
	{"5.4", "a record with zeros behind its text", .None, false, proc(p: ^Pair) { opened(p); tls.padded(p.client, 23, {'q'}, 300); send_out(p) }},
	{"5.4", "a record with nothing but zeros", .Unexpected_Message, false, proc(p: ^Pair) { opened(p); tls.padded(p.client, 0, {0, 0}, 20); send_out(p) }},
	{"5.4", "data without any text, a few times", .None, false, proc(p: ^Pair) { opened(p); for _ in 0 ..< 30 { tls.say_anything(p.client, 23, nil) }; send_out(p) }},
	{"5.4", "data without any text, for ever", .Unexpected_Message, false, proc(p: ^Pair) { opened(p); for _ in 0 ..< 40 { tls.say_anything(p.client, 23, nil) }; send_out(p) }},

	// The first message
	{"4", "a Finished instead of a hello", .Unexpected_Message, false, proc(p: ^Pair) { begin(p); to_server(p, record(22, {20, 0, 0, 0})) }},
	{"4", "a hello that says that it has 16 MB", .Illegal_Parameter, false, proc(p: ^Pair) { begin(p); to_server(p, record(22, {1, 0xff, 0xff, 0xff})) }},
	{"4", "a hello with a byte too many", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { h.more = by(0) }) }},
	{"4", "a hello that ends too early", .Decode_Error, false, proc(p: ^Pair) { begin(p); to_server(p, record(22, {1, 0, 0, 3, 3, 3, 0})) }},
	{"4.1.2", "a session of 33 bytes", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { h.session = make([]u8, 33) }) }},
	{"4.1.2", "no session at all", .None, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { h.session = nil }) ; p.client.hand.mine.no_session = true }},
	{"4.1.2", "no suites", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { h.suites = nil }) }},
	{"4.1.2", "half a suite", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { h.suites = by(0x13, 0x01, 0x13) }) }},
	{"4.1.2", "no suite in common", .Handshake_Failure, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { h.suites = by(0xc0, 0x2f, 0x13, 0x05) }) }},
	{"4.1.2", "a way to pack", .Illegal_Parameter, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { h.packing = by(1, 0) }) }},
	{"4.1.2", "no packing first, and a way to pack behind it", .Illegal_Parameter, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { h.packing = by(0, 1) }) }},
	{"4.1.2", "no way to pack, not even none", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { h.packing = nil }) }},
	{"4.1.2", "another version in the old place", .Illegal_Parameter, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { h.version = {3, 1} }) }},
	{"4.1.3", "no extensions, as before TLS 1.3", .Protocol_Version, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { clear(&h.extensions) }) }},
	{"4.2", "something behind the list of an extension", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { find(h, 10).body = by(0, 2, 0, 29, 9) }) }},
	{"4.2", "an extension twice", .Illegal_Parameter, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { append(&h.extensions, find(h, 10)^) }) }},
	{"4.2", "one that nobody knows, twice", .Illegal_Parameter, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { append(&h.extensions, Extension{0xffff, nil}, Extension{0xffff, by(1)}) }) }},
	{"4.2", "3,000 extensions", .None, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { for i in 0 ..< 3000 { append(&h.extensions, Extension{1000 + i, nil}) } }) }},
	{"4.2", "3,000 extensions, and the first of them once more", .Illegal_Parameter, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { for i in 0 ..< 3000 { append(&h.extensions, Extension{1000 + i, nil}) }; append(&h.extensions, Extension{1000, nil}) }) }},
	{"4.2", "names that nobody knows, everywhere", .None, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) {
		inject_at(&h.extensions, 0, Extension{0x2a2a, by()}); append(&h.extensions, Extension{0x9a9a, by(0)})
		find(h, 43).body = by(6, 0x3a, 0x3a, 3, 4, 3, 3)
		b := slice.concatenate([][]u8{{0x4a, 0x4a}, h.suites}); h.suites = b
		g := find(h, 10); g.body = by(0, 6, 0x5a, 0x5a, 0, 29, 0, 23)
		s := find(h, 51); all := s.body[2:]; n := len(all) + 5; s.body = slice.concatenate([][]u8{{u8(n >> 8), u8(n), 0x5a, 0x5a, 0, 1, 0}, all})
	}) }},
	{"4.2.1", "TLS 1.2 and nothing newer", .Protocol_Version, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { find(h, 43).body = by(2, 3, 3) }) }},
	{"4.2.1", "no list of versions", .Protocol_Version, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { drop(h, 43) }) }},
	{"4.2.1", "half a version", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { find(h, 43).body = by(3, 3, 4, 3) }) }},
	{"4.2.3", "no kind of signature that we have", .Handshake_Failure, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { find(h, 13).body = by(0, 2, 8, 7) }) }},
	{"4.2.3", "an empty list of signatures", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { find(h, 13).body = by(0, 0) }) }},
	{"4.2.7", "no group in common", .Handshake_Failure, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { find(h, 10).body = by(0, 2, 0, 30) }) }},
	{"4.2.7", "half a group", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { find(h, 10).body = by(0, 3, 0, 29, 0) }) }},
	{"4.2.8", "a key of X25519 with 31 bytes", .Illegal_Parameter, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { b := make([]u8, 37); b[1], b[3], b[5] = 35, 29, 31; find(h, 51).body = b }) }},
	{"4.2.8", "a key of X25519 that gives zeros", .Illegal_Parameter, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { b := make([]u8, 38); b[1], b[3], b[5] = 36, 29, 32; find(h, 51).body = b }) }},
	{"4.2.8", "a point that is not on P-256", .Illegal_Parameter, false, proc(p: ^Pair) { p.cfg.groups = ONLY_P256; hello(p, proc(h: ^Parts) { b := make([]u8, 71); b[1], b[3], b[5], b[6], b[9] = 69, 23, 65, 4, 1; find(h, 51).body = b }) }},
	{"4.2.8", "a key with no bytes", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { find(h, 51).body = by(0, 4, 0, 29, 0, 0) }) }},
	{"4.2.8", "a list of keys that is cut", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { find(h, 51).body = by(0, 5, 0, 29, 0, 32, 1) }) }},
	{"4.2.8", "a key that is cut, behind the one that we take", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { behind_the_key(h, {0, 23, 0, 65, 4}) }) }},
	{"4.2.8", "a key with no bytes, behind the one that we take", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { behind_the_key(h, {0, 23, 0, 0}) }) }},
	{"4.2.8", "a key for a group that nobody knows, behind the one that we take", .None, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { behind_the_key(h, {0x5a, 0x5a, 0, 1, 0}) }) }},
	{"4.2.8", "a list of keys that is empty, so we ask", .None, false, proc(p: ^Pair) { p.mine.shares = 0; begin(p) }},
	{"4.2.8", "a key for another group, so we ask", .None, false, proc(p: ^Pair) { p.cfg.groups = ONLY_P256; begin(p) }},
	{"9.2", "no groups", .Missing_Extension, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { drop(h, 10) }) }},
	{"9.2", "no keys", .Missing_Extension, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { drop(h, 51) }) }},
	{"9.2", "no kinds of signatures", .Missing_Extension, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { drop(h, 13) }) }},
	{"RFC 6066", "a name with no letters", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { find(h, 0).body = by(0, 3, 0, 0, 0) }) }},
	{"RFC 6066", "a name that is cut", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { find(h, 0).body = by(0, 4, 0, 0, 5, 'a') }) }},
	{"RFC 6066", "no name", .None, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { drop(h, 0) }) }},
	{"RFC 6066", "two names", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { find(h, 0).body = by(0, 8, 0, 0, 1, 'a', 0, 0, 1, 'b') }) }},
	{"RFC 6066", "a byte behind the name", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { find(h, 0).body = by(0, 5, 0, 0, 1, 'a', 0) }) }},
	{"RFC 6066", "a name of a kind that there is not", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { find(h, 0).body = by(0, 4, 1, 0, 1, 'a') }) }},
	{"RFC 7301", "no protocol in common", .No_Application_Protocol, false, proc(p: ^Pair) { p.cfg.protocols, p.mine.protocols = H2, H3; begin(p) }},
	{"RFC 7301", "a protocol without a name", .Decode_Error, false, proc(p: ^Pair) { p.cfg.protocols, p.mine.protocols = H2, H2; hello(p, proc(h: ^Parts) { find(h, 16).body = by(0, 4, 0, 2, 'h', '2') }) }},
	{"RFC 7301", "a protocol without a name, and a server that has none", .Decode_Error, false, proc(p: ^Pair) { p.mine.protocols = H2; hello(p, proc(h: ^Parts) { find(h, 16).body = by(0, 4, 0, 2, 'h', '2') }) }},
	{"RFC 7301", "a server without protocols", .None, false, proc(p: ^Pair) { p.mine.protocols = H2; begin(p) }},

	// What the server says, record by record
	{"D.4", "the word that means nothing comes once, behind the first message", .None, false, proc(p: ^Pair) { begin(p); send_out(p); server_reads(p); kinds(p, by(22, 20, 23)) }},
	{"D.4", "and not at all when the client has no session", .None, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { h.session = nil }); p.client.hand.mine.no_session = true; server_reads(p); kinds(p, by(22, 23)) }},
	{"D.4", "when we ask again it comes then, and not later", .None, false, proc(p: ^Pair) { p.cfg.groups = ONLY_P256; begin(p); send_out(p); server_reads(p); kinds(p, by(22, 20)); client_reads(p); send_out(p); server_reads(p); kinds(p, by(22, 23)) }},
	{"4.1.3", "nothing random comes twice", .None, false, proc(p: ^Pair) {
		opened(p); _ = works(p)
		a: [4][]u8
		for &x, i in a { p.wallet.size = 0; begin(p); send_out(p); server_reads(p); x = slice.clone(said(p.server)); if i == 0 { continue }
			// The random of the hello, and our key at its end.
			b := a[i - 1]
			assert(string(x[11:43]) != string(b[11:43]) && string(x[11:19]) != string(b[11:19]) && x[4] == b[4], "another random")
			n := 5 + int(x[4]); assert(string(x[n - 32:n]) != string(b[n - 32:n]), "another key")
			zero := true; for y in x[11:43] { zero &&= y == 0 }; assert(!zero, "a random")
			clear(&p.wire)
		}
		p.done = true
	}},

	// Asked again
	{"4.1.4", "the same hello once more", .Illegal_Parameter, false, proc(p: ^Pair) { p.cfg.groups = ONLY_P256; begin(p); b := slice.clone(said(p.client)); send_out(p); server_reads(p); to_server(p, b) }},
	{"4.1.4", "another suite the second time", .Illegal_Parameter, false, proc(p: ^Pair) { again(p, proc(h: ^Parts) { h.suites = by(0x13, 0x02) }) }},
	{"4.1.4", "two keys the second time", .Illegal_Parameter, false, proc(p: ^Pair) { again(p, proc(h: ^Parts) { e := find(h, 51); all := e.body[2:]; n := len(all) + 5; e.body = slice.concatenate([][]u8{{u8(n >> 8), u8(n)}, all, {0, 29, 0, 1, 0}}) }) }},
	{"4.1.4", "it wants to send data early the second time", .Illegal_Parameter, false, proc(p: ^Pair) { again(p, proc(h: ^Parts) { append(&h.extensions, Extension{42, by()}) }) }},
	{"4.1.2", "another random the second time", .Illegal_Parameter, false, proc(p: ^Pair) { again(p, proc(h: ^Parts) { h.random[31] ~= 1 }) }},
	{"4.1.2", "another session the second time", .Illegal_Parameter, false, proc(p: ^Pair) { again(p, proc(h: ^Parts) { h.session[0] ~= 1 }) }},
	{"4.1.2", "no session the second time", .Illegal_Parameter, false, proc(p: ^Pair) { again(p, proc(h: ^Parts) { h.session = nil }) }},
	{"4.1.2", "one suite more the second time", .Illegal_Parameter, false, proc(p: ^Pair) { again(p, proc(h: ^Parts) { h.suites = slice.concatenate([][]u8{h.suites, {0x13, 0x04}}) }) }},
	{"4.1.2", "another name the second time", .Illegal_Parameter, false, proc(p: ^Pair) { again(p, proc(h: ^Parts) { find(h, 0).body[5] ~= 1 }) }},
	{"4.1.2", "no name the second time", .Illegal_Parameter, false, proc(p: ^Pair) { again(p, proc(h: ^Parts) { drop(h, 0) }) }},
	{"4.1.2", "one group more the second time", .Illegal_Parameter, false, proc(p: ^Pair) { again(p, proc(h: ^Parts) { find(h, 10).body = by(0, 6, 0, 29, 0, 23, 0, 24) }) }},
	{"4.1.2", "other signatures the second time", .Illegal_Parameter, false, proc(p: ^Pair) { again(p, proc(h: ^Parts) { find(h, 13).body = by(0, 2, 4, 3) }) }},
	{"4.1.2", "other versions the second time", .Illegal_Parameter, false, proc(p: ^Pair) { again(p, proc(h: ^Parts) { find(h, 43).body = by(4, 3, 4, 3, 3) }) }},
	{"4.1.2", "another way to come back the second time", .Illegal_Parameter, false, proc(p: ^Pair) { again(p, proc(h: ^Parts) { find(h, 45).body = by(2, 1, 0) }) }},
	{"4.1.2", "another protocol the second time", .Illegal_Parameter, false, proc(p: ^Pair) { p.cfg.protocols, p.mine.protocols = H2, H2; again(p, proc(h: ^Parts) { find(h, 16).body = by(0, 3, 2, 'h', '3') }) }},
	{"4.1.2", "no protocol the second time", .Illegal_Parameter, false, proc(p: ^Pair) { p.cfg.protocols, p.mine.protocols = H2, H2; again(p, proc(h: ^Parts) { drop(h, 16) }) }},
	{"4.1.2", "it is longer the second time, which is allowed", .None, false, proc(p: ^Pair) { again(p, proc(h: ^Parts) { append(&h.extensions, Extension{21, make([]u8, 100)}) }, true) }},
	{"4.1.4", "records with nothing in them instead of the second hello", .Unexpected_Message, false, proc(p: ^Pair) { p.cfg.groups = ONLY_P256; hello(p, proc(h: ^Parts) { append(&h.extensions, Extension{42, nil}) }); server_reads(p); to_server(p, record(23, nil)) }},
	{"4.1.4", "records that are too short to be sealed", .Unexpected_Message, false, proc(p: ^Pair) { p.cfg.groups = ONLY_P256; hello(p, proc(h: ^Parts) { append(&h.extensions, Extension{42, nil}) }); server_reads(p); x: [16]u8; to_server(p, record(23, x[:])) }},
	{"4.1.4", "data instead of the second hello", .Unexpected_Message, false, proc(p: ^Pair) { p.cfg.groups = ONLY_P256; begin(p); send_out(p); server_reads(p); x: [40]u8; to_server(p, record(23, x[:])) }},

	// What we say goes out sealed, or not at all
	{"4.4.3", "our key cannot sign", .Internal_Error, false, proc(p: ^Pair) {
		@(static) lame: [1]tls.Certificate
		lame[0] = certificates[0]; lame[0].key.key = 0
		p.cfg.certificates = lame[:]
		begin(p); send_out(p); server_reads(p); kinds(p, by(22, 20, 23)); assert(len(said(p.server)) < 200, "no more than an alert")
	}},

	// The end of the handshake
	{"4.4.4", "a Finished that proves nothing", .Decrypt_Error, false, proc(p: ^Pair) { begin(p); p.client.hand.mine.lies = true }},
	{"4.4.4", "a Finished that is too short", .Decode_Error, false, proc(p: ^Pair) { begin(p); send_out(p); server_reads(p); tls.with_its_keys(p.client, p.server); tls.say_anything(p.client, 22, {20, 0, 0, 4, 1, 2, 3, 4}); send_out(p) }},
	{"4.4.2", "a certificate that nobody has asked for", .Unexpected_Message, false, proc(p: ^Pair) { begin(p); send_out(p); server_reads(p); tls.with_its_keys(p.client, p.server); tls.say_anything(p.client, 22, {11, 0, 0, 4, 0, 0, 0, 0}); send_out(p) }},
	{"4.4.4", "data before the Finished", .Unexpected_Message, false, proc(p: ^Pair) { begin(p); send_out(p); server_reads(p); tls.with_its_keys(p.client, p.server); tls.say_anything(p.client, 23, {'q'}); send_out(p) }},
	{"4.4.4", "a plain Finished", .Unexpected_Message, false, proc(p: ^Pair) { begin(p); send_out(p); server_reads(p); x: [36]u8; x[0], x[3] = 20, 32; to_server(p, record(22, x[:])) }},
	{"5.1", "something behind the Finished in the same record", .Unexpected_Message, false, proc(p: ^Pair) {
		begin(p); send_out(p); server_reads(p); tls.with_its_keys(p.client, p.server)
		b := slice.concatenate([][]u8{{20, 0, 0, 32}, p.server.hand.proof[:32], {24}})
		tls.say_anything(p.client, 22, b); send_out(p)
	}},
	{"4.4.4", "the same without it, to see that this is how it is done", .Unexpected_Message, false, proc(p: ^Pair) {
		begin(p); send_out(p); server_reads(p); tls.with_its_keys(p.client, p.server)
		b := slice.concatenate([][]u8{{20, 0, 0, 32}, p.server.hand.proof[:32]})
		tls.say_anything(p.client, 22, b); send_out(p); server_reads(p); assert(p.server.state == .Open)
		to_server(p, record(22, {1}))
	}},
	{"4.4.4", "data right behind the Finished", .None, false, proc(p: ^Pair) { begin(p); send_out(p); server_reads(p); client_reads(p); _ = tls.seal(p.client, {'e'}); send_out(p) }},

	// Later
	{"4.1.2", "a hello when the connection is open", .Unexpected_Message, false, proc(p: ^Pair) { after(p, 22, {1, 0, 0, 2, 3, 3}) }},
	{"4.6.2", "a certificate when the connection is open", .Unexpected_Message, false, proc(p: ^Pair) { after(p, 22, {11, 0, 0, 4, 0, 0, 0, 0}) }},
	{"4.6.3", "new keys", .None, false, proc(p: ^Pair) { opened(p); _ = tls.update(p.client, false); send_out(p) }},
	{"4.6.3", "new keys, and it wants ours to be new too", .None, false, proc(p: ^Pair) { opened(p); _ = tls.update(p.client, true); send_out(p) }},
	{"4.6.3", "our new keys come with the next data, once, however often it asks", .None, false, proc(p: ^Pair) {
		opened(p)
		for _ in 0 ..< 5 { _ = tls.seal(p.server, {'a'}) }
		for _ in 0 ..< 3 { _ = tls.update(p.client, true) }
		send_out(p); server_reads(p)
		was := p.server.tx.secret
		assert(p.server.tx.seq == 6, "nothing is said before there is data")
		_ = tls.seal(p.server, {'a'}); _ = tls.seal(p.server, {'a'})
		assert(p.server.tx.seq == 2 && p.server.tx.secret != was, "one new key for three wishes")
		client_reads(p)
	}},
	{"4.6.3", "new keys that nobody has asked us to answer", .None, false, proc(p: ^Pair) { opened(p); _ = tls.update(p.client, false); send_out(p); server_reads(p); was := p.server.tx.secret; _ = tls.seal(p.server, {'a'}); assert(p.server.tx.secret == was, "no new key"); client_reads(p) }},
	{"4.6.3", "new keys with a wish that nobody knows", .Illegal_Parameter, false, proc(p: ^Pair) { after(p, 22, {24, 0, 0, 1, 2}) }},
	{"4.6.3", "new keys with two bytes", .Decode_Error, false, proc(p: ^Pair) { after(p, 22, {24, 0, 0, 2, 0, 0}) }},
	{"4.6.3", "new keys with no byte", .Decode_Error, false, proc(p: ^Pair) { after(p, 22, {24, 0, 0, 0}) }},
	{"4.6.3", "new keys, for ever", .Unexpected_Message, false, proc(p: ^Pair) { opened(p); for _ in 0 ..< 40 { _ = tls.update(p.client, false) }; send_out(p) }},
	{"4.6.3", "new keys, for ever, with data between them", .None, false, proc(p: ^Pair) { opened(p); for _ in 0 ..< 200 { _ = tls.update(p.client, true); _ = tls.seal(p.client, {'q'}) }; send_out(p) }},
	{"4.6.3", "new keys before the Finished", .Unexpected_Message, false, proc(p: ^Pair) { begin(p); send_out(p); server_reads(p); tls.with_its_keys(p.client, p.server); tls.say_anything(p.client, 22, {24, 0, 0, 1, 0}); send_out(p) }},

	// Alerts
	{"6.2", "the client says that something is wrong", .Bad_Certificate, false, proc(p: ^Pair) { after(p, 21, {2, 42}) }},
	{"6.2", "an alert that nobody knows is as bad", tls.Alert(77), false, proc(p: ^Pair) { after(p, 21, {1, 77}) }},
	{"6.1", "a goodbye, and we can still talk", .None, false, proc(p: ^Pair) { opened(p); tls.close(p.client); go_on(p); assert(p.server.deaf && !p.server.silent && tls.seal(p.server, {'a', 'b'}), "it still listens"); client_reads(p); assert(string(p.answers[:]) == "ab"); p.done = true }},
	{"6.1", "Java's way to say goodbye: canceled first", .None, false, proc(p: ^Pair) { opened(p); tls.say_anything(p.client, 21, {1, 90}); tls.close(p.client); go_on(p); assert(p.server.deaf && !p.server.silent && p.server.alert == .Close_Notify && tls.seal(p.server, {'a', 'b'}), "it still listens"); client_reads(p); assert(string(p.answers[:]) == "ab"); p.done = true }},
	{"6.1", "canceled, and then it goes on", .None, false, proc(p: ^Pair) { after(p, 21, {1, 90}) }},
	{"6.1", "canceled, for ever", .Unexpected_Message, false, proc(p: ^Pair) { opened(p); for _ in 0 ..< 40 { tls.say_anything(p.client, 21, {1, 90}) }; send_out(p) }},
	{"6.1", "nothing counts after a goodbye", .None, false, proc(p: ^Pair) { opened(p); b := record(23, {1, 2, 3}); tls.close(p.client); send_out(p); to_server(p, b); server_reads(p); server_reads(p); assert(!p.failed && len(p.wire) == 0, "the rest is thrown away"); p.done = true }},
	{"6.1", "after our goodbye nothing is said, and we still listen", .None, false, proc(p: ^Pair) { opened(p); tls.close(p.server); n := len(said(p.server)); tls.close(p.server); assert(len(said(p.server)) == n && !tls.seal(p.server, {'a'}), "nothing after a goodbye"); _ = tls.seal(p.client, {'q'}); go_on(p); assert(string(p.heard[:]) == "q", "it still listens"); p.done = true }},
	{"6", "an alert with one byte", .Decode_Error, false, proc(p: ^Pair) { after(p, 21, {1}) }},
	{"6", "an alert with three bytes", .Decode_Error, false, proc(p: ^Pair) { after(p, 21, {1, 0, 0}) }},
	{"6", "a plain alert when the connection is open", .Unexpected_Message, false, proc(p: ^Pair) { opened(p); to_server(p, record(21, {1, 0})) }},
}

// long_hello fills the hello up to so many bytes, with an extension that is made for that.
long_hello :: proc(p: ^Pair, size: int) {
	@(static) n: int
	begin(p)
	n = size - len(p.client.hand.mine.hello) - 4
	change(p, proc(h: ^Parts) { append(&h.extensions, Extension{21, make([]u8, n)}) })
	assert(len(p.client.hand.mine.hello) == size)
	send_out(p)
}

// kinds looks at the records that the server wants to send.
kinds :: proc(p: ^Pair, want: []u8) {
	got: [dynamic]u8
	for b := said(p.server); len(b) > 0; { append(&got, b[0]); b = b[5 + (int(b[3]) << 8 | int(b[4])):] }
	fmt.assertf(string(got[:]) == string(want), "records %v and not %v", got[:], want)
}

// again is for the second hello. The client knows of what is allowed, so both still have the same script.
again :: proc(p: ^Pair, how: proc(h: ^Parts), is_allowed := false) {
	p.cfg.groups = ONLY_P256
	begin(p); send_out(p); server_reads(p); client_reads(p)
	h := apart(slice.clone(p.client.hand.mine.hello[:]))
	how(&h)
	msg := together(h)
	if is_allowed { p.client.hand.script = p.server.hand.script; crypt.script_add(&p.client.hand.script, msg) }
	empty(p.client)
	to_server(p, record(20, {1})); to_server(p, record(22, msg))
}

// in_between puts a record between the two halves of the second hello.
in_between :: proc(p: ^Pair, b: []u8) {
	p.cfg.groups = ONLY_P256
	hello(p, proc(h: ^Parts) { append(&h.extensions, Extension{42, nil}) })
	server_reads(p); client_reads(p)
	msg := slice.clone(p.client.hand.mine.hello[:])
	empty(p.client)
	to_server(p, record(20, {1})); to_server(p, record(22, msg[:90])); to_server(p, b); to_server(p, record(22, msg[90:]))
}

// behind_the_key puts something behind the first key of the client.
behind_the_key :: proc(h: ^Parts, b: []u8) {
	e := find(h, 51)
	all := e.body[2:]
	n := len(all) + len(b)
	e.body = slice.concatenate([][]u8{{u8(n >> 8), u8(n)}, all, b})
}

main :: proc() {
	for &c, i in certificates {
		der := make([]u8, 20_000 if i == 1 else 30)
		for &x, j in der { x = u8(j * 7 + i) }
		der[0] = FIRST[i]
		if !crypt.PRETENDED { panic("this is for the pretended cryptography") }
		c.names, c.message, c.mark = NAMES[i], tls.certificate_message({der}), tls.mark_of(der)
		crypt.signer_read(&c.key, der)
	}
	good, total := 0, 0
	for list in ([][]Rule{RULES, TICKETS, NAMED}) { for r in list { for cut in Cut {
		total += 1
		seed = 1
		p := pair_make()
		p.cut = cut
		seen = 0
		r.act(p)
		ok := false
		if r.want == .None { ok = works(p) && p.server.resumed == r.resumed && p.client.resumed == r.resumed } else {
			go_on(p)
			// It has to say so, and after that it neither reads nor says anything.
			silent := p.server.silent && p.server.deaf && !tls.seal(p.server, {'a'}) && len(said(p.server)) == 0
			ok = p.failed && p.alert == r.want && silent && (p.client.alert == r.want || p.client.state == .Answer || p.client.state == .Open)
		}
		if ok { good += 1 } else { fmt.printfln("%s: %s (cut: %v): wanted %v, got %v (failed: %v, the server is %v)", r.section, r.text, cut, r.want, p.alert, p.failed, p.server.state) }
	} } }
	fmt.println(good, "of", total, "times a rule holds")
	fine, all := memory()
	clean, looks := stack()
	fmt.println(clean, "of", looks, "times no secret is left on the stack")
	good += clean; total += looks
	fmt.println(fine, "of", all, "connections with too little memory end as they should")
	good += fine; total += all
	right, tried := sides()
	fmt.println(right, "of", tried, "questions about threads and new certificates have the right answer")
	good += right; total += tried
	right, tried = ratchets()
	fmt.println(right, "of", tried, "times the keys for tickets are the same, whoever was asleep")
	good += right; total += tried
	if good != total { os.exit(1) }
	fmt.println("all", total, "are right")
}
