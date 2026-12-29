package main

import "core:slice"
import shared "../../tls"
import tls "../../tls13"

// The rules about coming back with a ticket, and about data that a client sends before it knows our answer.

// first lives through one connection, so that the client has a ticket. The second one begins `later` seconds after it.
first :: proc(p: ^Pair, later: i64 = 10) {
	opened(p)
	assert(works(p) && p.wallet.size > 0, "there has to be a ticket")
	p.came_back = p.server.resumed
	tls.destroy(p.server); tls.destroy(p.client)
	clear(&p.wire); clear(&p.heard); clear(&p.answers)
	p.now += later
	p.wallet.life = 1 << 40        // the client does not care how old it is
}

// for_days lets a client come back every hour for so long, each time with the ticket of the time before. It has seen a certificate only at the beginning,
// and what a ticket says about its life does not matter to it.
for_days :: proc(p: ^Pair, seconds: i64) {
	first(p, 0)
	until := p.now + seconds
	for p.now < until {
		first(p, min(until - p.now, 3600))
		assert(p.came_back, "it has to come back")
	}
}

// shown changes what the client says about its tickets, and then proves it again: only the list is strange, not the proof.
shown :: proc(p: ^Pair, how: proc(h: ^Parts, ticket: []u8), prove := true) {
	begin(p)
	m := p.client.hand.mine
	h := apart(slice.clone(m.hello[:]))
	how(&h, slice.clone(m.ticket.text[:m.ticket.size]))
	msg := together(h)
	if e := h.extensions[len(h.extensions) - 1]; prove && e.id == 41 {
		// All proofs have 32 bytes, and stand at the end. The one that counts is the last.
		ids := int(e.body[0]) << 8 | int(e.body[1])
		before := len(msg) - (len(e.body) - 2 - ids)
		tls.prove(p.client, msg[:before], msg[len(msg) - 32:])
	}
	clear(&m.hello); append(&m.hello, ..msg)
	empty(p.client); put(p.client, record(22, msg))
	send_out(p)
}

// tickets is the extension for these tickets, with a proof for each.
tickets :: proc(ids: [][]u8, proofs: int = -1) -> Extension {
	b := make([dynamic]u8)
	n := 0
	for id in ids { n += len(id) + 6 }
	append(&b, u8(n >> 8), u8(n))
	for id in ids { append(&b, u8(len(id) >> 8), u8(len(id))); append(&b, ..id); append(&b, 0, 0, 0, 0) }
	k := len(ids) if proofs < 0 else proofs
	append(&b, u8(33 * k >> 8), u8(33 * k))
	for _ in 0 ..< k { append(&b, 32); for _ in 0 ..< 32 { append(&b, 0) } }
	return {41, b[:]}
}

// early puts data behind the hello that nobody has asked for.
early :: proc(p: ^Pair, bytes, count: int) {
	x := make([]u8, bytes)
	for &b, i in x { b = u8(i * 3) }
	to_server(p, record(20, {1}))
	for _ in 0 ..< count { to_server(p, record(23, x)) }
}

wants_early :: proc(h: ^Parts, ticket: []u8) { inject_at(&h.extensions, 0, Extension{42, nil}) }
stranger :: proc(n: int) -> []u8 { b := make([]u8, n); for &x, i in b { x = u8(i + 1) }; return b }

TICKETS := []Rule {
	{"4.6.1", "a ticket", .None, true, proc(p: ^Pair) { first(p); begin(p) }},
	{"4.6.1", "two tickets after a full handshake, and one after a short one", .None, true, proc(p: ^Pair) {
		opened(p); _ = works(p); assert(p.wallet.count == 2, "two tickets"); p.now += 1
		p.wallet.count = 0; opened(p); _ = works(p); assert(p.server.resumed && p.wallet.count == 1, "one ticket"); begin(p)
	}},
	{"4.6.1", "a server that gives no tickets", .None, false, proc(p: ^Pair) { p.cfg.tickets = 0; opened(p); _ = works(p); assert(p.wallet.count == 0, "no tickets") }},
	{"4.6.1", "a ticket at the end of its life", .None, true, proc(p: ^Pair) { first(p, 3600); begin(p) }},
	{"4.6.1", "a ticket one second later", .None, false, proc(p: ^Pair) { first(p, 3601); begin(p) }},
	{"4.6.1", "a ticket whose key is gone", .None, false, proc(p: ^Pair) { first(p, 9000); begin(p) }},
	{"4.6.1", "a ticket from another server", .None, false, proc(p: ^Pair) { first(p); seeded(&p.ratchet, p.now, 9, 9); begin(p) }},
	{"4.6.1", "another thread with the same seed takes it", .None, true, proc(p: ^Pair) { first(p); seeded(&p.ratchet, 1_000_000, 1, 2, 3); begin(p) }},
	{"4.6.1", "a ticket for a certificate that is not here any more", .None, false, proc(p: ^Pair) { first(p); p.cfg.certificates = certificates[1:]; begin(p) }},
	{"4.6.1", "a ticket for a name with the same certificate", .None, true, proc(p: ^Pair) { p.name = "two.test"; first(p); begin(p, "three.test") }},
	{"4.6.1", "a ticket for a name with another certificate", .None, false, proc(p: ^Pair) { first(p); begin(p, "two.test") }},
	{"4.6.1", "tickets out of tickets, for a week", .None, true, proc(p: ^Pair) { for_days(p, shared.WEEK); begin(p) }},
	{"4.6.1", "the same, and one second more", .None, false, proc(p: ^Pair) { for_days(p, shared.WEEK); p.now += 1; begin(p) }},
	{"4.6.1", "a ticket says for how long it is good, and that is no longer than the week", .None, true, proc(p: ^Pair) {
		opened(p); _ = works(p); assert(p.wallet.life == 3600, "as long as the server says")
		for_days(p, shared.WEEK - 100); opened(p); _ = works(p); assert(p.server.resumed && p.wallet.life == 100, "until the end of the week"); begin(p)
	}},
	{"4.6.1", "a ticket in which somebody has changed a bit", .None, false, proc(p: ^Pair) { first(p); p.wallet.text[40] ~= 1; begin(p) }},
	{"4.6.1", "a ticket whose period somebody has changed", .None, false, proc(p: ^Pair) { first(p); p.wallet.text[3] ~= 1; begin(p) }},
	{"4.2.9", "a ticket, and no word about how to use it", .Missing_Extension, false, proc(p: ^Pair) { first(p); shown(p, proc(h: ^Parts, t: []u8) { drop(h, 45) }) }},
	{"4.2.9", "a ticket, but only without a new key, which we do not want", .None, false, proc(p: ^Pair) { first(p); shown(p, proc(h: ^Parts, t: []u8) { find(h, 45).body = by(1, 0) }) }},
	{"4.2.9", "a client that cannot come back with a new key gets no ticket", .None, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { find(h, 45).body = by(1, 0) }); go_on(p); _ = works(p); assert(p.wallet.count == 0, "no ticket") }},
	{"4.2.9", "an empty list of ways", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { find(h, 45).body = by(0) }) }},
	{"4.2.11", "the ticket is not the last extension", .Illegal_Parameter, false, proc(p: ^Pair) { first(p); shown(p, proc(h: ^Parts, t: []u8) { append(&h.extensions, Extension{0x7777, nil}) }) }},
	{"4.2.11", "a proof that proves nothing", .Decrypt_Error, false, proc(p: ^Pair) { first(p); shown(p, proc(h: ^Parts, t: []u8) { h.extensions[len(h.extensions) - 1] = tickets({t}) }, false) }},
	{"4.2.11", "more tickets than proofs", .Decode_Error, false, proc(p: ^Pair) { first(p); shown(p, proc(h: ^Parts, t: []u8) { h.extensions[len(h.extensions) - 1] = tickets({stranger(70), stranger(71)}, 1) }, false) }},
	{"4.2.11", "more proofs than tickets", .Decode_Error, false, proc(p: ^Pair) { first(p); shown(p, proc(h: ^Parts, t: []u8) { h.extensions[len(h.extensions) - 1] = tickets({stranger(70)}, 2) }, false) }},
	{"4.2.11", "a ticket without bytes", .Decode_Error, false, proc(p: ^Pair) { first(p); shown(p, proc(h: ^Parts, t: []u8) { h.extensions[len(h.extensions) - 1] = tickets({nil, t}) }, false) }},
	{"4.2.11", "a proof of 31 bytes", .Decode_Error, false, proc(p: ^Pair) { first(p); shown(p, proc(h: ^Parts, t: []u8) { e := tickets({t}); n := len(e.body); e.body = e.body[:n - 1]; e.body[n - 33] = 31; e.body[n - 34] = 32; h.extensions[len(h.extensions) - 1] = e }, false) }},
	{"4.2.11", "a list of tickets that is cut, and we would take none of them", .Decode_Error, false, proc(p: ^Pair) { first(p); shown(p, proc(h: ^Parts, t: []u8) { find(h, 45).body = by(1, 0); h.extensions[len(h.extensions) - 1].body = by(0, 40, 0, 30, 1, 2) }, false) }},
	{"4.2.11", "proofs that are cut, and the server has no tickets", .Decode_Error, false, proc(p: ^Pair) { first(p); p.cfg.ratchet = nil; shown(p, proc(h: ^Parts, t: []u8) { e := tickets({t}); n := len(e.body); e.body = e.body[:n - 1]; e.body[n - 34] = 32; h.extensions[len(h.extensions) - 1] = e }, false) }},
	{"4.2.11", "a list of tickets that is cut", .Decode_Error, false, proc(p: ^Pair) { first(p); shown(p, proc(h: ^Parts, t: []u8) { h.extensions[len(h.extensions) - 1].body = by(0, 40, 0, 30, 1, 2) }, false) }},
	{"4.2.11", "somebody else's ticket before ours", .None, true, proc(p: ^Pair) { first(p); shown(p, proc(h: ^Parts, t: []u8) { h.extensions[len(h.extensions) - 1] = tickets({stranger(70), t}) }); p.client.hand.mine.which = 1 }},
	{"4.2.11", "three of them before ours", .None, true, proc(p: ^Pair) { first(p); shown(p, proc(h: ^Parts, t: []u8) { h.extensions[len(h.extensions) - 1] = tickets({stranger(70), stranger(9), stranger(300), t}) }); p.client.hand.mine.which = 3 }},
	{"4.2.11", "four of them, and then we do not look any further", .None, false, proc(p: ^Pair) { first(p); shown(p, proc(h: ^Parts, t: []u8) { h.extensions[len(h.extensions) - 1] = tickets({stranger(70), stranger(9), stranger(300), stranger(66), t}) }) }},
	{"4.2.11", "ours twice: the first one counts", .Decrypt_Error, false, proc(p: ^Pair) { first(p); shown(p, proc(h: ^Parts, t: []u8) { h.extensions[len(h.extensions) - 1] = tickets({t, t}) }) }},
	{"4.2.11", "ours twice, and both are proven: the first one counts", .None, true, proc(p: ^Pair) {
		first(p)
		shown(p, proc(h: ^Parts, t: []u8) { h.extensions[len(h.extensions) - 1] = tickets({t, t}) })
		// Both sign the same, so what stands in the last place also belongs into the first.
		m := p.client.hand.mine
		n := len(m.hello)
		copy(m.hello[n - 65:n - 33], m.hello[n - 32:])
		clear(&p.wire); to_server(p, record(22, m.hello[:]))
	}},
	{"4.6.1", "two tickets have nothing in common", .None, true, proc(p: ^Pair) {
		p.cfg.tickets = 1
		opened(p); _ = works(p); a := p.wallet
		p.wallet.size = 0
		opened(p); _ = works(p); b := p.wallet
		assert(a.add != b.add && a.secret != b.secret && string(a.text[4:20]) != string(b.text[4:20]) && a.add != 0, "nothing in common")
		begin(p)
	}},
	{"4.2.11", "a ticket for the other hash", .None, false, proc(p: ^Pair) { p.mine.suites = AES_256; first(p); p.mine.suites = AES_128; begin(p); p.client.hand.mine.which = -1 }},
	{"9.2", "a ticket and no kinds of signatures", .None, true, proc(p: ^Pair) { first(p); shown(p, proc(h: ^Parts, t: []u8) { drop(h, 13) }) }},
	{"9.2", "a ticket that is not ours, and no kinds of signatures", .Missing_Extension, false, proc(p: ^Pair) { first(p); seeded(&p.ratchet, p.now, 9); shown(p, proc(h: ^Parts, t: []u8) { drop(h, 13) }) }},
	{"4.1.4", "a ticket, and we ask for another key", .None, true, proc(p: ^Pair) { first(p); p.cfg.groups = ONLY_P256; begin(p) }},

	// Data that comes too early. We never take it, but a client may have a ticket from somebody who does.
	{"4.2.10", "data too early", .None, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { append(&h.extensions, Extension{42, nil}) }); early(p, 1000, 5) }},
	{"4.2.10", "data too early, with a ticket of ours", .None, true, proc(p: ^Pair) { first(p); shown(p, wants_early); early(p, 1000, 5) }},
	{"4.2.10", "data too early, and we ask for another key", .None, false, proc(p: ^Pair) { p.cfg.groups = ONLY_P256; hello(p, proc(h: ^Parts) { append(&h.extensions, Extension{42, nil}) }); early(p, 1000, 5) }},
	{"4.2.10", "24 KB of it", .None, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { append(&h.extensions, Extension{42, nil}) }); early(p, 1024, 24) }},
	{"4.2.10", "and one byte more", .Bad_Record_Mac, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { append(&h.extensions, Extension{42, nil}) }); early(p, 1024, 24); x: [40]u8; to_server(p, record(23, x[:])) }},
	{"4.2.10", "data too early, and not a word about it", .Bad_Record_Mac, false, proc(p: ^Pair) { begin(p); send_out(p); early(p, 100, 1) }},
	{"4.2.10", "a word about it with something in it", .Decode_Error, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { append(&h.extensions, Extension{42, by(0)}) }) }},
	{"4.2.10", "data too early after the Finished", .Bad_Record_Mac, false, proc(p: ^Pair) { hello(p, proc(h: ^Parts) { append(&h.extensions, Extension{42, nil}) }); go_on(p); x: [40]u8; to_server(p, record(23, x[:])) }},
}
AES_128, AES_256 := []tls.Suite{.AES_128}, []tls.Suite{.AES_256}
