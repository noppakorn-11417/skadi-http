package main

import "base:runtime"
import "core:encoding/base64"
import "core:fmt"
import "core:mem"
import "core:strings"
import "../../tls"
import "../../tls13"

// What a side does for many threads: each has its own config, all have the same keys for tickets, and new certificates take the place of the old
// ones without anybody who has to wait. Here all threads are one, which looks at what each of them would see. ../library_test.odin has real ones.

DAY1 :: 1_800_000_000

// paper is a certificate that is its own key: a letter, its names, and a number, so that two with the same names are not the same.
paper :: proc(letter: string, names: string, number: int) -> tls.Certificate {
	b := fmt.tprintf("%s%s\n%d", letter, names, number)
	text := fmt.tprintf("-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n", base64.encode(transmute([]u8)b, allocator = context.temp_allocator))
	return {transmute([]u8)text, transmute([]u8)text}
}

Meeting :: struct { ok, resumed: bool, protocol: string, letter: u8 }

// meet lets a client talk to the server on one thread, with whatever ticket it has.
meet :: proc(side: ^tls.Side, here: rawptr, wallet: ^tls13.Ticket, name: string, now: i64, protocols: []string = nil) -> (m: Meeting) {
	@(static) letter: u8
	letter = 0
	mine: tls13.Config
	tls13.config_default(&mine)
	mine.random.fill, mine.protocols = fill, protocols
	mine.trust = proc(name: string, certificate: []u8) -> bool { letter = certificate[0]; return true }
	server := side.accept(side, here, context.allocator, now)
	if server == nil { return }
	defer side.destroy(server)
	c: tls13.Conn
	if !tls13.connect(&c, &mine, name, context.allocator, now, wallet) { return }
	defer tls13.destroy(&c)
	got_q, got_a := false, false
	for turn in 0 ..< 4 {
		for b := said(&c); true; { used, event, text := side.step(server, b); if event == .Data { got_q ||= string(text) == "q" }; b = b[used:]; if event == .More { break } }
		empty(&c)
		if server.open && turn == 1 { if !side.seal(server, {'a'}) { return } }
		for b := server.out.data[:server.out.len]; true; { used, event, text := tls13.step(&c, b); if event == .Data { got_a ||= string(text) == "a" }; b = b[used:]; if event == .More { break } }
		server.out.len = 0
		if c.open && turn == 0 { if !tls13.seal(&c, {'q'}) { return } }
	}
	return {got_q && got_a && server.open, c.resumed, server.protocol, letter}
}

sides :: proc() -> (good, total: int) {
	Score :: struct { good, total: int }
	s: Score
	is :: proc(s: ^Score, what: string, ok: bool, loc := #caller_location) { s.total += 1; if ok { s.good += 1 } else { fmt.printfln("sides: line %d: %s", loc.line, what) } }
	seed = 7
	random := tls13.For_Tests{random = {fill = fill}}
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	before := context.allocator
	context.allocator = mem.tracking_allocator(&track)
	a, b, c := paper("A", "a.test,*.star.test", 1), paper("B", "a.test", 2), paper("R", "c.test", 3)

	// What is not good is refused, and says why.
	bad :: proc(list: []tls.Certificate) -> tls.Error { side, err := tls13.server({certificates = list}, {random = {fill = fill}}); if side != nil { side.free(side) }; return err }
	is(&s, "a side without certificates", bad({}) == .No_Certificate)
	is(&s, "a chain that is no text", bad({{{1, 2, 3}, a.key}}) == .Bad_Certificate)
	is(&s, "a chain that is empty", bad({{nil, a.key}}) == .Bad_Certificate)
	is(&s, "a key that is empty", bad({{a.chain, nil}}) == .Bad_Key)
	is(&s, "the key of another certificate", bad({{a.chain, b.key}}) == .Key_Does_Not_Fit)
	is(&s, "the second one is bad", bad({a, {b.chain, a.key}}) == .Key_Does_Not_Fit)

	side, err := tls13.server({certificates = {a, c}, seed = {3 = 7}}, random)
	is(&s, "two certificates", err == .None)
	threads: [3]rawptr
	for &t in threads { ok: bool; t, ok = side.begin(side, {"x", "http/1.1"}, context.allocator); is(&s, "a thread begins", ok) }
	is(&s, "the first certificate", meet(side, threads[0], nil, "a.test", DAY1) == {true, false, "", 'A'})
	is(&s, "the second one, for RSA", meet(side, threads[1], nil, "c.test", DAY1) == {true, false, "", 'R'})
	is(&s, "a star out of the certificate itself", meet(side, threads[2], nil, "Q.star.test", DAY1) == {true, false, "", 'A'})
	is(&s, "what the server likes best", meet(side, threads[2], nil, "a.test", DAY1, {"http/1.1", "x"}).protocol == "x")
	is(&s, "what both know", meet(side, threads[2], nil, "a.test", DAY1, {"y", "http/1.1"}).protocol == "http/1.1")
	is(&s, "nothing that both know", !meet(side, threads[2], nil, "a.test", DAY1, {"y"}).ok)

	// A ticket is good on every thread, also for one that has not had a client for days, and for one that begins now.
	w: tls13.Ticket
	with_ticket :: proc(side: ^tls.Side, here: rawptr, w: ^tls13.Ticket, now: i64) -> bool { w.life = 1 << 40; m := meet(side, here, w, "a.test", now); return m.ok && m.resumed }
	_ = meet(side, threads[0], &w, "a.test", DAY1)
	is(&s, "the ticket of another thread", with_ticket(side, threads[1], &w, DAY1 + 100))
	_ = meet(side, threads[0], &w, "a.test", DAY1 + 400_000)
	is(&s, "the other thread was asleep for days", with_ticket(side, threads[1], &w, DAY1 + 400_001))
	is(&s, "and the first one takes what that one gave", with_ticket(side, threads[0], &w, DAY1 + 400_002))
	late, ok := side.begin(side, {"x"}, context.allocator)
	is(&s, "a thread that begins later", ok && with_ticket(side, late, &w, DAY1 + 400_003))
	is(&s, "the clock goes back by a day", with_ticket(side, threads[2], &w, DAY1 + 400_003 - 86_400))
	is(&s, "a ticket that is too old", !with_ticket(side, threads[2], &w, DAY1 + 400_003 + 7_201))

	// Another server with the same seed, and one with another.
	same, other: ^tls.Side
	same, err = tls13.server({certificates = {a}, seed = {3 = 7}}, random)
	is(&s, "a second server", err == .None)
	other, err = tls13.server({certificates = {a}}, random)
	is(&s, "a third one", err == .None)
	there, _ := same.begin(same, {}, context.allocator)
	elsewhere, _ := other.begin(other, {}, context.allocator)
	now := i64(DAY1 + 500_000)
	_ = meet(side, threads[0], &w, "a.test", now)
	is(&s, "after a restart with the same seed", with_ticket(same, there, &w, now + 5))
	is(&s, "and back", with_ticket(side, threads[1], &w, now + 6))
	is(&s, "with another seed", !with_ticket(other, elsewhere, &w, now + 7))

	// A machine without a clock: no ticket may be sealed with a key that everybody knows.
	fourth, _ := tls13.server({certificates = {a}, seed = {3 = 7}}, random)
	fifth, _ := fourth.begin(fourth, {}, context.allocator)
	w.size = 0
	_ = meet(fourth, fifth, &w, "a.test", 0)
	is(&s, "without a clock there are tickets", w.size > 0)
	forged := w
	tls13.forge({}, 0, tls.TWO_HOURS, 0, random.random, &forged)
	is(&s, "but none with zeros for a key", !with_ticket(fourth, fifth, &forged, 0))
	is(&s, "and a real one is good", with_ticket(fourth, fifth, &w, 5))
	fourth.end(fourth, fifth); fourth.free(fourth)

	// New certificates. Who is connected keeps what it has, and whoever comes gets the new one.
	old := side.accept(side, threads[0], context.allocator, now)
	is(&s, "new ones that are bad", side.renew(side, {{b.chain, a.key}}) == .Key_Does_Not_Fit)
	is(&s, "then the old ones stay", meet(side, threads[0], nil, "a.test", now).letter == 'A')
	is(&s, "none at all", side.renew(side, {}) == .No_Certificate)
	is(&s, "new ones", side.renew(side, {b}) == .None)
	is(&s, "the first thread has them", meet(side, threads[0], nil, "a.test", now) == {true, false, "", 'B'})
	is(&s, "and the second one", meet(side, threads[1], nil, "a.test", now).letter == 'B')
	is(&s, "newer ones, before the third thread has seen the last", side.renew(side, {c, a}) == .None)
	is(&s, "the third thread has the newest", meet(side, threads[2], nil, "a.test", now).letter == 'A')
	is(&s, "the first one too", meet(side, threads[0], nil, "nobody.test", now).letter == 'R')
	_ = meet(side, threads[1], &w, "a.test", now)
	is(&s, "newest", side.renew(side, {b}) == .None)
	is(&s, "a ticket outlives a certificate", with_ticket(side, threads[1], &w, now + 1))
	side.destroy(old)

	for t in threads { side.end(side, t) }
	side.end(side, late); same.end(same, there); other.end(other, elsewhere)
	side.end(side, nil)
	side.free(side); same.free(same); other.free(other)
	for _, x in track.allocation_map { fmt.println("sides: lost:", x.size, "bytes of", x.location) }
	is(&s, "all memory is given back", len(track.allocation_map) == 0 && len(track.bad_free_array) == 0)
	context.allocator = before

	// Every piece of memory of a thread and of its connections is refused once.
	third, _ := tls13.server({certificates = {a}}, random)
	for refuse := 1; ; refuse += 1 {
		purse := Purse{refuse = refuse}
		mine := runtime.Allocator{purse_proc, &purse}
		here, begun := third.begin(third, {"x"}, mine)
		if begun {
			if x := third.accept(third, here, mine, DAY1); x != nil { third.destroy(x) }
			third.end(third, here)
		}
		is(&s, "little memory", purse.live == 0 && purse.broken == "" && (begun || refuse == 1))
		if refuse > purse.asked { is(&s, "three pieces", refuse == 4); break }
	}
	third.free(third)
	return s.good, s.total
}
_ :: strings.clone
