package main

import "core:fmt"
import tls "../../tls13"

// Which certificate a client gets: the one with its name, then one with a star, and among those the first whose signature it
// can check.

for_name :: proc(p: ^Pair, name: string, letter: u8, only_rsa := false) {
	begin(p, name)
	if only_rsa { change(p, proc(h: ^Parts) { find(h, 13).body = by(0, 2, 8, 4) }) }
	go_on(p)
	if seen != letter { fmt.printfln("%q gets the certificate %c and not %c", name, seen, letter); p.failed, p.alert = true, .Bad_Certificate }
}

NAMED := []Rule {
	{"RFC 6066", "the first name", .None, false, proc(p: ^Pair) { for_name(p, "a.test", 'A') }},
	{"RFC 6066", "a name in capitals", .None, false, proc(p: ^Pair) { for_name(p, "LONG.Test", 'L') }},
	{"RFC 6066", "a certificate of 20,000 bytes", .None, false, proc(p: ^Pair) { for_name(p, "long.test", 'L') }},
	{"RFC 6066", "nobody has this name, so it gets the first one", .None, false, proc(p: ^Pair) { for_name(p, "nobody.test", 'A') }},
	{"RFC 6066", "no name", .None, false, proc(p: ^Pair) { p.name = ""; for_name(p, "", 'A') }},
	{"RFC 6066", "a name that begins like ours", .None, false, proc(p: ^Pair) { for_name(p, "long.tes", 'A') }},
	{"RFC 6066", "a name with a sign that is a capital letter but for one bit", .None, false, proc(p: ^Pair) { for_name(p, "long\x0etest", 'A') }},
	{"RFC 6125", "a star", .None, false, proc(p: ^Pair) { for_name(p, "x.star.test", 'S') }},
	{"RFC 6125", "a star in capitals", .None, false, proc(p: ^Pair) { for_name(p, "X.STAR.TEST", 'S') }},
	{"RFC 6125", "a star is no two levels", .None, false, proc(p: ^Pair) { for_name(p, "x.y.star.test", 'A') }},
	{"RFC 6125", "a star is not nothing", .None, false, proc(p: ^Pair) { for_name(p, "star.test", 'A') }},
	{"RFC 6125", "nor nothing with a dot", .None, false, proc(p: ^Pair) { for_name(p, ".star.test", 'A') }},
	{"RFC 6125", "the name itself goes before a star", .None, false, proc(p: ^Pair) { for_name(p, "one.star.test", 'O') }},
	{"4.4.2.2", "the second name of a certificate", .None, false, proc(p: ^Pair) { for_name(p, "three.test", 'T') }},
	{"4.4.2.2", "two for one name, and the client knows both kinds", .None, false, proc(p: ^Pair) { for_name(p, "two.test", 'T') }},
	{"4.4.2.2", "two for one name, and it knows only RSA", .None, false, proc(p: ^Pair) { for_name(p, "two.test", 'R', true) }},
	{"4.4.2.2", "another name, but only that one is for RSA", .None, false, proc(p: ^Pair) { for_name(p, "a.test", 'R', true) }},
	{"4.4.2.2", "the client does not trust it", .Bad_Certificate, false, proc(p: ^Pair) { begin(p, "bad.test") }},

	// The keys of tickets
	{"4.6.1", "a ticket that somebody has sealed with zeros, for the time before we began", .None, false, proc(p: ^Pair) { first(p, 1); tls.forge({}, p.ratchet.period - 1, 3600, p.ratchet.period * 3600 - 1, p.now, certificates[0].mark, p.mine.random, &p.wallet); begin(p) }},
	{"4.6.1", "the same for now", .None, false, proc(p: ^Pair) { first(p, 1); tls.forge({}, p.ratchet.period, 3600, p.now, p.now, certificates[0].mark, p.mine.random, &p.wallet); begin(p) }},
	{"4.6.1", "one with the right keys, to see that this is how it is done", .None, true, proc(p: ^Pair) { first(p, 1); tls.forge(p.ratchet.keys, p.ratchet.period, 3600, p.now, p.now, certificates[0].mark, p.mine.random, &p.wallet); begin(p) }},
	{"4.6.1", "one with the key of today, for the time after the next", .None, false, proc(p: ^Pair) { first(p, 1); k := p.ratchet.keys; n := p.ratchet.period; p.now += 3600; opened(p); _ = works(p); tls.forge(k, n + 1, 3600, p.now, p.now, certificates[0].mark, p.mine.random, &p.wallet); begin(p) }},
	{"4.6.1", "a ticket from the future", .None, false, proc(p: ^Pair) { first(p, 1); tls.forge(p.ratchet.keys, p.ratchet.period + 1, 3600, p.now, p.now, certificates[0].mark, p.mine.random, &p.wallet); begin(p) }},
	{"4.6.1", "the beginning of a ticket of ours", .None, false, proc(p: ^Pair) { first(p); p.wallet.size = 20; begin(p) }},
	{"4.6.1", "a ticket of ours with something behind it", .None, false, proc(p: ^Pair) { first(p); p.wallet.size = 400; begin(p) }},
}
