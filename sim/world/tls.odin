package world

import "base:runtime"
import "core:encoding/base64"
import "core:fmt"
import "core:strings"
import buf "../../buf"
import core "../../core"
import "../../crypt"
import "../../crypt/pretended"
import tls "../../tls"
import "../../tls13"

// Some doors speak TLS. Both sides of it are the real ../../tls13, and only the cryptography pretends. It tells this world of every record that is
// sealed and of every secret, so the judge also knows whether cryptography is used as it has to be.

// What a client that means no good can do to a connection, or somebody on the way.
Attack :: enum u8 {
	None,
	// Instead of the handshake
	Rubbish,       // neither TLS nor HTTP
	Long_Hello,    // a first message that says that it is longer than anybody allows
	Silent,        // half a hello, and then nothing
	Only_H2,       // it speaks only what nobody here does
	Wrong_Proof,   // a Finished that proves nothing
	Too_Early,     // data before the Finished
	// Instead of a request
	Flip,          // somebody changes one bit
	Again,         // somebody sends a record a second time
	Empty,         // records with nothing in them, for ever
	New_Keys,      // new keys, for ever
	Cut,           // the network ends in the middle of a record
}

// What the client has to be told then. When it is a goodbye, the server only has to end.
@(rodata)
TOLD := [Attack]tls13.Alert {
	.None = .Close_Notify, .Rubbish = .Decode_Error, .Long_Hello = .Illegal_Parameter, .Silent = .Close_Notify, .Only_H2 = .No_Application_Protocol,
	.Wrong_Proof = .Decrypt_Error, .Too_Early = .Bad_Record_Mac, .Flip = .Bad_Record_Mac, .Again = .Bad_Record_Mac, .Empty = .Unexpected_Message,
	.New_Keys = .Unexpected_Message, .Cut = .Close_Notify,
}

// Shown is a set of certificates that a door has had, and since when.
Shown :: struct { set: int, since: i64 }

Tls_World :: struct {
	on:           bool,                       // some door has it
	sides:        [MOST_DOORS]^tls.Side,      // nobody where everybody can read along
	shown:        [MOST_DOORS][16]Shown,
	shows:        [MOST_DOORS]int,
	same_seed:    bool,                       // both doors take each other's tickets
	seconds:      i64,                        // how long a ticket is good
	most_records: int,
	reader:       int,                        // the client that reads now
	wallet:       Wallet,                     // the last ticket that somebody got. The next one who comes takes it along
	state:        u64,                        // of the random numbers
	seals:        map[[2]u64]bool,
	records:      map[u64]int,                // how many a key of the server has sealed
	secrets:      map[u64]bool,
	perhaps:      [512]u64,                   // one bit for each secret, so that most words need no look into the map
}

// Wallet is a ticket, who has given it, and when that was: the server writes into it when the connection began, as its own clock says.
Wallet :: struct { ticket: tls13.Ticket, door: int, from, to: i64 }

// A second of the wall is a millisecond here, so that a ticket can get old in a run.
SECOND  :: 1000
wall_at :: proc(at: i64) -> i64 { return tls.ORIGIN + at / SECOND }
wall    :: proc() -> i64 { return wall_at(here.now) }

// ---- certificates

// What the certificates of a door are for. In the second set one name stands after a star, which is good for it too, and in the third one a
// certificate is very long.
@(private)
SETS := [3][2]string{{"a.test", "*.b.test"}, {"*.b.test", "a.test,x.b.test"}, {"*.b.test", "long.test,a.test"}}
NAMES := [5]string{"a.test", "x.b.test", "", "nobody.test", "long.test"}
// Which one of a set each of these names has to get: its own, or else one with a star, or else the first one.
@(private, rodata)
RIGHT_ONE := [3][5]int{{0, 1, 0, 0, 0}, {1, 1, 0, 0, 0}, {1, 0, 0, 0, 1}}

// papers are the same in all worlds. Each says who it is: the door, the set, and its place there.
@(private)
papers: [MOST_DOORS][3][2]tls.Certificate
@(private)
bad_papers: [3]tls.Certificate

@(private)
@(init)
make_papers :: proc "contextless" () {
	context = runtime.default_context()
	pem :: proc(text: string) -> []u8 { return transmute([]u8)fmt.aprintf("-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n", base64.encode(transmute([]u8)text)) }
	for &door, d in papers { for &set, s in door { for &p, i in set {
		filler := strings.repeat("the numbers of a key. ", 900 if strings.has_prefix(SETS[s][i], "long") else 4)
		text := pem(fmt.aprintf("%s%s\n%d%d%d%s", "R" if i == 1 && s == 0 else "E", SETS[s][i], d, s, i, filler))
		p = {text, text}
	} } }
	good := papers[0][0][0]
	bad_papers = {{good.chain[:len(good.chain) - 40], good.key}, {good.chain, papers[0][0][1].key}, {good.chain, nil}}
}
@(private, rodata)
WHY_BAD := [3]tls.Error{.Bad_Certificate, .Key_Does_Not_Fit, .Bad_Key}

random_bytes :: proc(data: rawptr, b: []u8) {
	w := (^World)(data)
	for &x in b {
		w.tls.state = w.tls.state * 6364136223846793005 + 1442695040888963407
		x = u8(w.tls.state >> 33)
	}
}

// begin_tls gives a door the certificates of a set, or none when that is below 0.
begin_tls :: proc(w: ^World, seed: int, sets: [MOST_DOORS]int, same_seed: bool, seconds: i64, most_records: int) {
	t := &w.tls
	t.on, t.state, t.wallet, t.same_seed, t.seconds, t.most_records = true, u64(seed) * 2 + 1, {}, same_seed, seconds, most_records
	fresh(&t.seals); fresh(&t.records); fresh(&t.secrets)
	t.perhaps, t.sides, t.shows = {}, {}, 0
	pretended.watch = {
		data = w,
		sealed = proc(data: rawptr, key, nonce: u64) {
			w := (^World)(data)
			if w.tls.seals[{key, nonce}] { fail(w, "two records are sealed with the same key and the same nonce") }
			w.tls.seals[{key, nonce}] = true
			if w.t == nil { return }                  // that was a client
			w.tls.records[key] += 1
			// The word that new keys come, and a goodbye, may go on top.
			if n := w.tls.records[key]; w.tls.most_records > 0 && n > w.tls.most_records + 2 { fail(w, "%d records are sealed with one key", n) }
		},
		secret = proc(data: rawptr, first: u64, what: string) {
			t := &(^World)(data).tls
			t.secrets[first] = true
			at := first * 0x9e3779b97f4a7c15 >> 49
			t.perhaps[at >> 6] |= 1 << (at & 63)
		},
	}
	context.allocator = allocator_of(&w.drawer)
	for set, d in sets {
		if set < 0 { continue }
		seed := [32]u8{7 = 1, 8 = 0 if same_seed else u8(d)}
		err: tls.Error
		t.sides[d], err = tls13.server({certificates = papers[d][set][:], tickets = seconds, seed = seed}, {random = {random_bytes, w}, most_records = u64(most_records)})
		fmt.assertf(err == .None, "good certificates are refused: %v", err)
		t.shown[d][0], t.shows[d] = {set, 0}, 1
	}
}

// fresh empties a map. To clear one takes as long as it was large once, and one world in many thousand makes it very large.
@(private)
fresh :: proc(m: ^$M/map[$K]$V) { if cap(m^) > 2048 { delete(m^); m^ = make(M) } else { clear(m) } }

// end_tls comes after all threads are gone. By then nothing of the certificates may be left.
end_tls :: proc(w: ^World) {
	for side in w.tls.sides { if side != nil { side.free(side) } }
	if w.drawer.live > 0 { fail(w, "the last one is gone, and %d pieces of memory for certificates are left", w.drawer.live) }
	if w.drawer.broken != "" { fail(w, "%s", w.drawer.broken) }
	for &c in w.clients { if c.tls != nil { tls13.destroy(c.tls); free(c.tls); c.tls = nil } }
	pretended.watch = {}
	w.tls.on, w.tls.sides = false, {}
}

// renew: somebody has new certificates for a door. When they are no good, those that are there have to stay.
renew :: proc(w: ^World, door: int) {
	t := &w.tls
	if t.sides[door] == nil { return }
	side := t.sides[door]
	set, bad := pick(&w.c, len(SETS)), pick(&w.c, 5) - 2
	refused := w.drawer.refused
	err: tls.Error
	with_mistakes(w, true)
	if bad >= 0 { err = side.renew(side, {papers[door][set][0], bad_papers[bad]}) } else { err = side.renew(side, papers[door][set][:]) }
	with_mistakes(w, false)
	judge_the_certificates(w)
	if w.telling { tell(w, "somebody brings new certificates for door %d: %v", door, err) }
	switch {
	case w.drawer.refused > refused && err != .None:
	case bad >= 0: if err != WHY_BAD[bad] { fail(w, "certificates that are no good are taken, or for the wrong reason: %v and not %v", err, WHY_BAD[bad]) }
	case err != .None: fail(w, "good certificates are refused: %v", err)
	case t.shows[door] == len(t.shown[door]):
	case: t.shown[door][t.shows[door]] = {set, w.now}; t.shows[door] += 1
	}
}

// judge_the_certificate: it has to be one that this door had since the client said its first word, and the right one for this name.
@(private)
judge_the_certificate :: proc(w: ^World, who: int, certificate: []u8) {
	c := &w.clients[who]
	_, _, rest := strings.partition(string(certificate), "\n")
	if len(rest) < 3 || rest[0] < '0' || rest[1] < '0' || rest[2] < '0' || rest[0] > '1' || rest[1] > '2' || rest[2] > '1' { fail(w, "client %d gets something that is no certificate", who); return }
	door, set, which := int(rest[0] - '0'), int(rest[1] - '0'), int(rest[2] - '0')
	if door != c.door { fail(w, "client %d came to door %d, and gets a certificate of door %d", who, c.door, door); return }
	t := &w.tls
	found := t.shows[door] == len(t.shown[door])
	for x, i in t.shown[door][:t.shows[door]] { found |= x.set == set && x.since <= w.now && (i + 1 == t.shows[door] || t.shown[door][i + 1].since >= w.socks[c.sock].first_at) }
	if !found { fail(w, "client %d gets a certificate that door %d has not had since it came", who, door); return }
	name := 0
	for NAMES[name] != c.name { name += 1 }
	if right := RIGHT_ONE[set][name]; which != right { fail(w, "client %d wants %q, and gets certificate %d of that set and not %d", who, c.name, which, right) }
}

// has_a_secret looks into memory that the server gives back.
has_a_secret :: proc(data: rawptr, p: rawptr, size: int) -> bool {
	w := (^World)(data)
	if !w.tls.on || size > 4096 { return false }
	for x in ([^]u64)(p)[:size / 8] {
		at := x * 0x9e3779b97f4a7c15 >> 49
		if w.tls.perhaps[at >> 6] >> (at & 63) & 1 == 1 && x != 0 && w.tls.secrets[x] { return true }
	}
	return false
}

// ---- the client

// Whatever they are, the server knows one of them. Without a share it has to ask for one, and then the client says hello a second time.
@(private, rodata)
GROUPS_OF_A_CLIENT := [4][]crypt.Group{{.X25519, .P256}, {.P256, .X25519}, {.X25519MLKEM768, .X25519, .P256}, {.X25519, .X25519MLKEM768, .P256}}
@(private, rodata)
SUITES_OF_A_CLIENT := [3][]crypt.Suite{{.AES_128, .AES_256, .CHACHA20}, {.AES_256}, {.CHACHA20, .AES_256}}
@(private, rodata)
PROTOCOLS_OF_A_CLIENT := [3][]string{{"http/1.1"}, {"h2", "http/1.1"}, {}}
@(private, rodata)
ONLY_H2 := []string{"h2"}

speak_as :: proc(w: ^World, who, groups, shares, suites, protocols: int) {
	c := &w.clients[who]
	c.secure = true
	tls13.config_default(&c.mine)
	c.mine.random = {random_bytes, w}
	c.mine.groups, c.mine.shares, c.mine.suites = GROUPS_OF_A_CLIENT[groups], shares, SUITES_OF_A_CLIENT[suites]
	c.mine.protocols = PROTOCOLS_OF_A_CLIENT[protocols] if c.attack != .Only_H2 else ONLY_H2
	c.mine.trust = proc(name: string, certificate: []u8) -> bool { judge_the_certificate(here, here.tls.reader, certificate); return true }
}

// tls_begin: the client has connected and says hello.
@(private)
tls_begin :: proc(w: ^World, who: int) {
	c := &w.clients[who]
	c.tls = new(tls13.Conn)
	c.wallet, w.tls.wallet.ticket.size = w.tls.wallet, 0
	c.wallet.ticket.life = 1 << 20           // it does not care how old a ticket is. The server has to
	c.offered, c.offers = c.wallet.ticket.size > 0, c.wallet.ticket.suite
	ok := tls13.connect(c.tls, &c.mine, c.name, runtime.default_allocator(), wall(), &c.wallet.ticket)
	assert(ok, "a client has all the memory that it wants")
	hello := c.tls.out.len
	#partial switch c.attack {
	case .Rubbish:
		append(&c.wire, 0x80, 0x2e, 1, 3, 1)       // so began SSL, very long ago
		for i in 0 ..< 35 { append(&c.wire, u8(i)) }
		c.tls.out.len = 0
	case .Long_Hello:
		append(&c.wire, 22, 3, 1, 4, 0, 1, 0, 0x50, 0)
		for _ in 0 ..< 1020 { append(&c.wire, 'x') }
		c.tls.out.len = 0
	case .Silent:
		append(&c.wire, ..buf.bytes(c.tls.out)[:hello / 2])
		c.tls.out.len = 0
	case .Wrong_Proof: c.tls.hand.mine.lies = true
	}
	flush(c)
	c.greeting = len(c.wire)
	if c.attack >= .Rubbish && c.attack <= .Only_H2 { c.attacked, c.strikes = true, len(c.wire) }
}

@(private)
flush :: proc(c: ^Client) { append(&c.wire, ..buf.bytes(c.tls.out)); c.tls.out.len = 0 }

// tls_hear takes what came from the network, and gives what was in the records to the judge.
@(private)
tls_hear :: proc(w: ^World, who: int, data: []u8) {
	c := &w.clients[who]
	w.tls.reader = who
	rest := slice_of(w, data)
	loop: for {
		before, keys := c.tls.out.len, c.tls.rx.secret
		used, event, text := tls13.step(c.tls, rest)
		rest = rest[used:]
		if w.failure != "" { return }
		if c.tls.rx.secret != keys { c.new_keys += 1 }
		if w.telling && event != .More && event != .Data { tell(w, "client %d hears %v, and is in %v%s", who, event, c.tls.state, fmt.tprintf(": %v", c.tls.alert) if event == .Failed || event == .Closed else "") }
		#partial switch event {
		case .More: break loop
		case .Next: if !c.shook { c.greeted_by = w.now }
		case .Data: hear(w, who, text)
		case .Closed: c.goodbye = true
		case .Failed:
			switch {
			case c.tls.out.len > before: fail(w, "client %d cannot read what the server says: %v", who, c.tls.alert)
			case c.attacked && c.tls.alert == TOLD[c.attack], w.memory.refused > 0 && c.tls.alert == .Internal_Error: c.told = true
			case: fail(w, "client %d is told %v for no reason", who, c.tls.alert)
			}
		}
		if w.failure != "" { return }
	}
	if c.wallet.ticket.count > 0 {
		w.tls.wallet = {c.wallet.ticket, c.door, w.socks[c.sock].first_at, w.now}
		w.tls.wallet.ticket.count, c.wallet.ticket.count = 0, 0
	}
	if c.tls.state == .Answer && c.tls.out.len > 0 {
		// It has to say hello a second time, with another key. The server looks at the ticket in that one.
		flush(c)
		c.greeting, c.greeted_at = len(c.wire), 0
	}
	if c.tls.open && !c.shook {
		c.shook = true
		if c.attack == .Wrong_Proof { c.attacked = true }
		if c.attack == .Too_Early {
			// The last two records are the word that means nothing, and the Finished. Data comes before them.
			proof := strings.clone(string(buf.bytes(c.tls.out)), context.temp_allocator)
			c.tls.out.len = 0
			_ = tls13.seal(c.tls, c.script[:c.wants[0].end])
			flush(c)
			append(&c.wire, proof)
			c.attacked = true
		}
		flush(c)
		c.shaken = len(c.wire)
		if c.attacked { c.strikes = len(c.wire) }
		judge_the_ticket(w, who)
	}
	flush(c)
}

// slice_of copies what came, because it is opened where it lies, and gives room behind it for whoever reads past the end.
@(private)
slice_of :: proc(w: ^World, data: []u8) -> []u8 {
	b := make([]u8, len(data) + tls.SLACK, context.temp_allocator)
	copy(b, data)
	return b[:len(data)]
}

// judge_the_ticket: one is good on every thread and at every door that has the same keys, for so many seconds and not longer.
@(private)
judge_the_ticket :: proc(w: ^World, who: int) {
	c := &w.clients[who]
	speaks := false
	for p in c.mine.protocols { speaks |= p == "http/1.1" }
	if c.tls.protocol != ("http/1.1" if speaks else "") { fail(w, "client %d speaks %q", who, c.tls.protocol); return }
	if !c.offered { if c.tls.resumed { fail(w, "client %d comes back with a ticket that it does not have", who) }; return }
	if !w.tls.same_seed && c.wallet.door != c.door || crypt.hash_size(c.offers) != crypt.hash_size(c.tls.suite) {
		if c.tls.resumed { fail(w, "client %d comes back with a ticket that nobody here can have given", who) }
		return
	}
	// The clock of a thread may be late, but never early. That counts for the one who gave the ticket and for the one who gets it.
	late := (w.f.wall + w.f.tolerance) / SECOND + 1
	least := wall_at(w.socks[c.sock].first_at) - late - wall_at(c.wallet.to)
	most  := wall_at(w.now) - wall_at(c.wallet.from) + late
	if c.tls.resumed && least > w.tls.seconds { fail(w, "client %d comes back with a ticket that is %d s old, and it was good for %d", who, least, w.tls.seconds) }
	if !c.tls.resumed && most <= w.tls.seconds && w.memory.refused == 0 && !w.stalled { fail(w, "the ticket of client %d is not older than %d s, and the server does not take it", who, most) }
}

// say_up_to puts the script up to here on the wire: as it is, or in as many records as the client likes.
@(private)
say_up_to :: proc(w: ^World, who, upto: int) {
	c := &w.clients[who]
	if c.tls == nil {
		for &x in c.wants {
			if x.begin >= c.said && x.begin < upto { x.from, x.begun = x.begin, true }
			if x.end > c.said && x.end <= upto { x.to = x.end }
		}
		append(&c.wire, ..c.script[c.said:upto])
		c.said = upto
		return
	}
	together := pick(&w.c, 2) == 1
	for c.said < upto {
		k := 0
		for k < len(c.wants) && c.wants[k].end <= c.said { k += 1 }
		stop := upto if together || k == len(c.wants) else min(upto, c.wants[k].end)
		for rest := c.script[c.said:stop]; len(rest) > 0; {
			keys := len(c.wire)
			if chance(&w.c, w.f.new_keys) {
				wanted := pick(&w.c, 2) == 1
				_ = tls13.update(c.tls, wanted)
				if wanted && !c.wants_keys { c.wants_keys, c.old_keys, c.asked_keys = true, c.new_keys, stop - len(rest) }
			} else if c.tls.owes { _ = tls13.update(c.tls, false) }
			n := some(w, len(rest), w.f.cut)
			flush(c)
			c.record = len(c.wire)
			// New keys are no request. It begins with the record that has its first byte.
			at := stop - len(rest)
			for &x in c.wants { if x.begin >= at && x.begin < at + n { x.from, x.keys, x.begun = c.record, {from = keys, to = c.record}, true } }
			_ = tls13.seal(c.tls, rest[:n])
			flush(c)
			rest = rest[n:]
		}
		for &x in c.wants { if x.end > c.said && x.end <= stop { x.to = len(c.wire) } }
		c.said = stop
	}
}

// judge_the_keys: whoever has asked for new keys gets them before the answer to anything that he said after that.
@(private)
judge_the_keys :: proc(w: ^World, who: int, k: ^Want) {
	c := &w.clients[who]
	if !c.wants_keys || k.begin < c.asked_keys { return }
	if c.new_keys == c.old_keys { fail(w, "client %d has asked for new keys, and gets an answer with the old ones", who) }
	c.wants_keys = false
}

// attack_now does it, instead of a request. After it no request may be answered, and the client says nothing more.
@(private)
attack_now :: proc(w: ^World, who: int) {
	c := &w.clients[who]
	k := c.wants[c.attack_want]
	if c.attack == .Again && c.record == 0 { c.attack = .Flip }
	before := len(c.wire)
	#partial switch c.attack {
	case .Flip:
		_ = tls13.seal(c.tls, c.script[k.begin:k.end])
		flush(c)
		c.wire[before + 5 + pick(&w.c, len(c.wire) - before - 5)] ~= u8(1 << uint(pick(&w.c, 8)))
	case .Again: for i in c.record ..< before { append(&c.wire, c.wire[i]) }
	case .Empty: for _ in 0 ..< 40 { tls13.say_anything(c.tls, 23, nil) }
	case .New_Keys: for _ in 0 ..< 40 { _ = tls13.update(c.tls, false) }
	case .Cut:
		_ = tls13.seal(c.tls, c.script[k.begin:k.end])
		flush(c)
		resize(&c.wire, len(c.wire) - 1 - pick(&w.c, len(c.wire) - before - 1))
		c.cut = true
	}
	flush(c)
	c.attacked, c.strikes = true, len(c.wire)
	c.said = len(c.script)
	if w.telling { tell(w, "client %d: %v", who, c.attack) }
}

// judge_a_session looks at what the server has of one, when everything that came is done.
@(private)
judge_a_session :: proc(w: ^World, c: ^core.Conn) {
	x := (^tls13.Conn)(c.tls)
	switch {
	case c.state != .Open: fail(w, "a connection that has come to its end still has everything for TLS")
	case x.open && x.hand != nil: fail(w, "the handshake is through, and its secrets are still there")
	case !x.partial && x.raw.cap > 0 && !x.deaf && !c.last: fail(w, "%d bytes are kept for a record that is not there", x.raw.cap)
	// The memory may still be that of a longer record before this one.
	case int(x.raw.cap) > 2 * w.socks[w.fds[c.fd]].read + tls.SLACK: fail(w, "%d bytes have come, and %d are kept for a record", w.socks[w.fds[c.fd]].read, x.raw.cap)
	case x.part.cap > 0 && x.part.len == 0: fail(w, "%d bytes are kept for a message that is not there", x.part.cap)
	case x.hand != nil:
		if _, period := tls13.what_it_has(w.server.heres[c.door]); period < x.hand.now / w.tls.seconds { fail(w, "the keys for tickets are those of period %d, and this one is %d", period, x.hand.now / w.tls.seconds) }
	}
}

// judge_the_certificates: what a thread has now may not be gone.
@(private)
judge_the_certificates :: proc(w: ^World) {
	for &t in w.sides[:w.f.threads] {
		if t.server == nil { continue }
		for here in t.server.heres {
			if here == nil { continue }
			if p, _ := tls13.what_it_has(here); len(p) > 0 && !is_live(&w.drawer, p) { fail(w, "thread %d has certificates that somebody has thrown away", t.number); return }
		}
	}
}

// takes_the_wrong_door: somebody speaks TLS where nobody does, or the other way round. Both hear that in plain text, and then it is over.
@(private)
takes_the_wrong_door :: proc(w: ^World, who: int) {
	c := &w.clients[who]
	k := Want{kind = .Broken, id = c.wants[0].id, status = 400, end = c.wants[0].end}
	if w.tls.sides[c.door] == nil {
		HELLO := [?]u8{22, 3, 1, 0, 60, 1, 0, 0, 56, 3, 3, 13, 10, 13, 10}
		clear(&c.script)
		append(&c.script, ..HELLO[:])
		for i in 0 ..< 50 { append(&c.script, u8(i)) }
		k.end = len(c.script)
	} else { k.n = len("only https is spoken here\n") }
	clear(&c.wants)
	append(&c.wants, k)
	resize(&c.script, k.end)
}
