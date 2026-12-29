package skadi_tls13

import "base:runtime"
import "../buf"
import "../crypt"
import "../tls"

// accept begins a connection on the side of the server. `now` is in seconds, and only tickets need it.
@(require_results)
accept :: proc(c: ^Conn, config: ^Config, memory: runtime.Allocator, now: i64) -> bool {
	c^ = {config = config, memory = memory, alert = .None, state = .Hello}
	return hand_make(c, now)
}

@(private)
Hello :: struct {
	session, suites, packing, names, groups, schemes, protocols, versions, ways, shares, tickets, proofs: []u8,
	name:       string,
	before:     int,      // so many bytes of the message come before the proofs of its tickets
	early, dhe: bool,
}

// read_hello finds everything in the first message, and looks whether it is whole: also what this server does not need, such as a key behind the one that
// it takes. After that a list only has to be gone through. Its 8 KB of stack are free again before the cryptography begins, so that `burn` of ../crypt
// still reaches below everything.
@(private)
read_hello :: #force_no_inline proc(msg: []u8) -> (h: Hello, a: Alert) {
	r := Reader{b = msg[4:]}
	version := number(&r, 2)
	take(&r, 32)
	h.session = list(&r, 1)
	h.suites  = list(&r, 2)
	h.packing = list(&r, 1)
	if r.bad || len(h.session) > 32 || len(h.suites) < 2 || len(h.suites) & 1 == 1 || len(h.packing) == 0 { return h, .Decode_Error }
	if len(r.b) == 0 { return h, .Protocol_Version }     // no extensions at all: TLS 1.2 or older
	exts := Reader{b = list(&r, 2)}
	if r.bad || len(r.b) != 0 { return h, .Decode_Error }

	seen: [1024]u64          // one bit for each extension that there can be. None may come twice, also of those that nobody here knows
	for len(exts.b) > 0 {
		id := number(&exts, 2)
		e := list(&exts, 2)
		if exts.bad { return h, .Decode_Error }
		if seen[id >> 6] >> uint(id & 63) & 1 == 1 { return h, .Illegal_Parameter }
		seen[id >> 6] |= 1 << uint(id & 63)
		ok := true
		switch id {
		case 0:
			// Once there were to be several kinds of names, and there never was another one. So everybody takes one name and nothing behind it.
			h.names, ok = all_of(e, 2)
			n := Reader{b = h.names}
			if number(&n, 1) == 0 { h.name = string(list(&n, 2)) }
			ok &&= !n.bad && len(h.name) > 0 && len(n.b) == 0
		case 10:
			h.groups, ok = all_of(e, 2)
			ok &&= len(h.groups) >= 2 && len(h.groups) & 1 == 0
		case 13:
			h.schemes, ok = all_of(e, 2)
			ok &&= len(h.schemes) >= 2 && len(h.schemes) & 1 == 0
		case 16:
			h.protocols, ok = all_of(e, 2)
			ok &&= entries(h.protocols, 0, 1, 1, 0) > 0
		case 41:
			// It proves everything before it, so it has to be the last one.
			if len(exts.b) != 0 { return h, .Illegal_Parameter }
			p := Reader{b = e}
			h.tickets = list(&p, 2)
			h.before = len(msg) - len(p.b)
			h.proofs = list(&p, 2)
			n := entries(h.tickets, 0, 2, 1, 4)
			ok = !p.bad && len(p.b) == 0 && n > 0 && n == entries(h.proofs, 0, 1, 32, 0)
		case 42: h.early, ok = true, len(e) == 0
		case 43:
			h.versions, ok = all_of(e, 1)
			ok &&= len(h.versions) >= 2 && len(h.versions) & 1 == 0
		case 45:
			h.ways, ok = all_of(e, 1)
			ok &&= len(h.ways) > 0
			for way in h.ways { h.dhe |= way == 1 }
		case 51:
			h.shares, ok = all_of(e, 2)
			ok &&= entries(h.shares, 2, 2, 1, 0) >= 0
		}
		if !ok { return h, .Decode_Error }
	}
	if !has16(h.versions, 0x0304) { return h, .Protocol_Version }
	if version != 0x0303 || len(h.packing) != 1 || h.packing[0] != 0 { return h, .Illegal_Parameter }
	if h.groups == nil || h.shares == nil || h.schemes == nil && h.tickets == nil || h.tickets != nil && h.ways == nil { return h, .Missing_Extension }
	return h, .None
}

// what_stays is a digest of everything in a hello that has to be the same when we ask again: whatever this server looks at, but for the keys, the tickets
// and the word about early data. Of an extension that nobody here knows, nobody can say whether it may change.
@(private)
what_stays :: proc(msg: []u8, h: ^Hello) -> (d: [32]u8) {
	s: crypt.Script
	crypt.script_start(&s, .AES_128)
	for x in ([?][]u8{msg[4:38], h.session, h.suites, h.packing, h.names, h.groups, h.schemes, h.protocols, h.versions, h.ways}) {
		crypt.script_add(&s, {u8(x == nil), u8(len(x) >> 8), u8(len(x))})
		crypt.script_add(&s, x)
	}
	crypt.script_now(&s, d[:])
	return
}

// So much data may come that a client has sent too early: what a server takes at most by default, and what is around it.
@(private) EARLY :: 24 << 10
@(private) MOST_TRIED :: 4       // so many tickets of a client are opened

@(private)
client_hello :: proc(c: ^Conn, msg: []u8) -> Alert {
	h, bad := read_hello(msg)
	if bad != .None { return bad }
	cfg, hand, second := c.config, c.hand, c.state == .Hello_Again
	if second && what_stays(msg, &h) != hand.stays && !tls.planted(.Second_Hello_Not_Compared) { return .Illegal_Parameter }

	suite := Suite.None
	for ours in cfg.suites { if has16(h.suites, int(ours)) { suite = ours; break } }
	if suite == .None { return .Handshake_Failure }
	if second && suite != c.suite { return .Illegal_Parameter }
	c.suite = suite

	c.protocol = ""
	if h.protocols != nil && len(cfg.protocols) > 0 {
		all: for ours in cfg.protocols {
			for n := (Reader{b = h.protocols}); len(n.b) > 0; { if string(list(&n, 1)) == ours { c.protocol = ours; break all } }
		}
		if c.protocol == "" && !tls.planted(.Any_Protocol) { return .No_Application_Protocol }
	}

	// A group that both know and for which the client has sent a key. Or else one for which it has to send one.
	key: []u8
	wanted, chosen: Group
	outer: for ours in cfg.groups {
		if !has16(h.groups, int(ours)) { continue }
		if wanted == .None { wanted = ours }
		for s := (Reader{b = h.shares}); len(s.b) > 0; {
			if g, k := number(&s, 2), list(&s, 2); g == int(ours) { key, chosen = k, ours; break outer }
		}
	}
	if wanted == .None { return .Handshake_Failure }
	if key == nil {
		if second { return .Illegal_Parameter }
		c.group = wanted
		hand.early = EARLY if h.early else 0
		hand.stays = what_stays(msg, &h)
		return ask_again(c, msg, h.session)
	}
	if second && (chosen != c.group || len(h.shares) != 4 + len(key) || h.early) { return .Illegal_Parameter }
	c.group = chosen
	if !hand.begun { crypt.script_start(&hand.script, c.suite); hand.begun = true }

	// Whoever comes with a ticket has seen a certificate before. It is only good as long as this server would show the same one again.
	certificate, named := certificate_for(cfg, h.name, h.schemes)
	known: Kept
	defer crypt.wipe(&known, size_of(known))
	which := -1
	if h.tickets != nil && h.dhe && cfg.ratchet != nil && certificate != nil {
		if which, bad = ticket_choose(c, msg, &h, certificate, &known); bad != .None { return bad }
	}
	c.resumed = which >= 0
	if !c.resumed {
		if h.schemes == nil { return .Missing_Extension }
		if certificate == nil { return .Handshake_Failure }
		hand.shown = hand.now
	} else { hand.shown = known.shown }
	hand.mark = certificate.mark
	hand.early = EARLY if h.early else 0
	hand.dhe = h.dhe
	crypt.script_add(&hand.script, msg)
	if !c.resumed { return answer(c, h.session, key, certificate, named, nil, -1) }
	return answer(c, h.session, key, nil, false, known.secret[:crypt.hash_size(suite)], which)
}

// ticket_choose takes the first ticket that is ours. Then the client has to prove that it knows what is in it.
@(private)
ticket_choose :: proc(c: ^Conn, msg: []u8, h: ^Hello, certificate: ^Certificate, known: ^Kept) -> (which: int, a: Alert) {
	n := crypt.hash_size(c.suite)
	ids, proofs := Reader{b = h.tickets}, Reader{b = h.proofs}
	for i := 0; len(ids.b) > 0 && i < MOST_TRIED; i += 1 {
		id := list(&ids, 2)
		number(&ids, 4)          // how old the client thinks that it is. Only early data needs that
		proof := list(&proofs, 1)
		if !ticket_open(c.config, id, c.hand.now, known) || crypt.hash_size(known.suite) != n { continue }
		if known.mark != certificate.mark && !tls.planted(.Ticket_For_Any_Certificate) { continue }
		right: [crypt.MOST_HASH]u8
		proof_of_a_ticket(c.suite, &c.hand.script, msg[:h.before], known.secret[:n], right[:n])
		return i, .None if crypt.same(right[:n], proof) else .Decrypt_Error
	}
	return -1, .None
}

// proof_of_a_ticket signs all messages so far and the hello up to its proofs with the secret of a ticket.
@(private)
proof_of_a_ticket :: proc(s: Suite, before: ^crypt.Script, hello, known, dst: []u8) {
	n := crypt.hash_size(s)
	zero, key, digest: [crypt.MOST_HASH]u8
	crypt.digest(s, nil, digest[:n])
	crypt.extract(s, zero[:n], known, key[:n])
	label(s, key[:n], "res binder", digest[:n], key[:n])
	label(s, key[:n], "finished", nil, key[:n])
	so_far := before^
	crypt.script_add(&so_far, hello)
	crypt.script_now(&so_far, digest[:n])
	crypt.mac(s, key[:n], digest[:n], dst)
	crypt.wipe(&key, size_of(key))
}

@(rodata, private)
RETRY := [32]u8{0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C}

// begin_again puts the digest of the first hello in its place, and gives the script from there on.
@(private)
begin_again :: proc(c: ^Conn, hello: []u8) {
	digest: [crypt.MOST_HASH]u8
	n := crypt.hash_size(c.suite)
	crypt.digest(c.suite, hello, digest[:n])
	crypt.script_start(&c.hand.script, c.suite)
	crypt.script_add(&c.hand.script, {254, 0, 0, u8(n)})
	crypt.script_add(&c.hand.script, digest[:n])
	c.hand.begun = true
}

// ask_again asks for a key of the group that we want.
@(private)
ask_again :: proc(c: ^Conn, msg, session: []u8) -> Alert {
	if !room(c, 128 + len(session)) { return .Internal_Error }
	begin_again(c, msg)
	start := server_hello(c, RETRY[:], session, nil, -1)
	crypt.script_add(&c.hand.script, buf.bytes(c.out)[start + HEAD:])
	buf.append(&c.out, {20, 3, 3, 0, 1, 1})
	c.hand.ccs = true
	c.state = .Hello_Again
	return .None
}

// server_hello writes the message as a record of its own and gives where it begins.
@(private)
server_hello :: proc(c: ^Conn, random, session, share: []u8, which: int) -> (start: int) {
	start = int(c.out.len)
	of_share := 2 if share == nil else 4 + len(share)
	extensions := 6 + 4 + of_share + (6 if which >= 0 else 0)
	n := 2 + 32 + 1 + len(session) + 2 + 1 + 2 + extensions
	buf.append(&c.out, {22, 3, 3, u8((n + 4) >> 8), u8(n + 4), 2, 0, u8(n >> 8), u8(n), 3, 3})
	buf.append(&c.out, random)
	buf.append(&c.out, {u8(len(session))})
	buf.append(&c.out, session)
	buf.append(&c.out, {u8(u16(c.suite) >> 8), u8(c.suite), 0, u8(extensions >> 8), u8(extensions)})
	buf.append(&c.out, {0, 43, 0, 2, 3, 4})
	buf.append(&c.out, {0, 51, u8(of_share >> 8), u8(of_share), u8(u16(c.group) >> 8), u8(c.group)})
	if share != nil {
		buf.append(&c.out, {u8(len(share) >> 8), u8(len(share))})
		buf.append(&c.out, share)
	}
	if which >= 0 { buf.append(&c.out, {0, 41, 0, 2, 0, u8(which)}) }
	return
}

// answer says everything that a server has to say: its key, and either its certificate with the proof that it has the key
// of that, or that it knows the ticket. All of it goes out at once.
@(private)
answer :: proc(c: ^Conn, session, theirs: []u8, certificate: ^Certificate, named: bool, known: []u8, which: int) -> Alert {
	cfg, hand, n := c.config, c.hand, crypt.hash_size(c.suite)
	flight := 4 + 2 + 4 + 9 + len(c.protocol) + (len(certificate.message) if certificate != nil else 0) + 8 + crypt.MOST_SIGNATURE + 4 + n
	if !room(c, 128 + len(session) + crypt.MOST_SHARE + flight + (flight / MAX_TEXT + 1) * AROUND) { return .Internal_Error }

	share: [crypt.MOST_SHARE]u8 = ---
	shared: [crypt.MOST_SECRET]u8 = ---
	random: [32]u8
	defer crypt.wipe(&shared, size_of(shared))
	k, m, ok := crypt.agree(c.group, theirs, cfg.random, share[:], shared[:])
	if !ok { return .Illegal_Parameter }
	crypt.random(cfg.random, random[:])
	start := server_hello(c, random[:], session, share[:k], which)
	crypt.script_add(&hand.script, buf.bytes(c.out)[start + HEAD:])
	if !hand.ccs && len(session) > 0 { buf.append(&c.out, {20, 3, 3, 0, 1, 1}) }
	secrets_of_the_handshake(c, shared[:m], known)

	// Up to four messages, which are sealed where they stand.
	start = int(c.out.len)
	buf.append(&c.out, {23, 3, 3, 0, 0})
	mark := int(c.out.len)
	a := len(c.protocol)
	size := (7 + a if a > 0 else 0) + (4 if named else 0)
	buf.append(&c.out, {8, 0, 0, u8(size + 2), 0, u8(size)})
	if named { buf.append(&c.out, {0, 0, 0, 0}) }
	if a > 0 { buf.append(&c.out, {0, 16, 0, u8(a + 3), 0, u8(a + 1), u8(a)}); buf.append(&c.out, transmute([]u8)c.protocol) }
	if certificate != nil { buf.append(&c.out, certificate.message) }
	crypt.script_add(&hand.script, buf.bytes(c.out)[mark:])
	if certificate != nil {
		text: [64 + 34 + crypt.MOST_HASH]u8
		signature: [crypt.MOST_SIGNATURE]u8 = ---
		l, signed := crypt.sign(&certificate.key, signed_text(c, &text), cfg.random, signature[:])
		if !signed { c.out.len = u32(start); return .Internal_Error }       // nothing of this is sealed yet, so nothing of it may go out
		mark = int(c.out.len)
		scheme := u16(certificate.key.scheme)
		buf.append(&c.out, {15, 0, u8((l + 4) >> 8), u8(l + 4), u8(scheme >> 8), u8(scheme), u8(l >> 8), u8(l)})
		buf.append(&c.out, signature[:l])
		crypt.script_add(&hand.script, buf.bytes(c.out)[mark:])
	}
	mark = int(c.out.len)
	proof: [crypt.MOST_HASH]u8
	finished(c, c.tx.secret[:n], proof[:n])
	buf.append(&c.out, {20, 0, 0, u8(n)})
	buf.append(&c.out, proof[:n])
	crypt.script_add(&hand.script, buf.bytes(c.out)[mark:])
	seal_long(c, start, 22)

	// Our keys for the data count from now on, those of the client after its Finished.
	finished(c, c.rx.secret[:n], hand.proof[:n])
	secrets_of_the_data(c)
	c.tx.secret = hand.tx
	keys_make(c, &c.tx)
	c.state = .Finished
	return .None
}

@(private)
client_finished :: proc(c: ^Conn, msg: []u8) -> Alert {
	hand, n := c.hand, crypt.hash_size(c.suite)
	if !crypt.same(msg[4:], hand.proof[:n]) && !tls.planted(.Finished_Not_Looked_At) { return .Decrypt_Error }
	c.rx.secret = hand.rx
	keys_make(c, &c.rx)
	c.state, c.open = .Open, true
	count := 1 if c.resumed else c.config.tickets
	if c.config.ratchet != nil && hand.dhe && count > 0 {
		crypt.script_add(&hand.script, msg)
		give_tickets(c, count)
	}
	if !tls.planted(.Handshake_Kept) { forget_handshake(c) }
	return .None
}

// give_tickets seals them into one record, which waits for the first answer to go out with it. Without memory there are none.
@(private)
give_tickets :: proc(c: ^Conn, count: int) {
	if !room(c, AROUND + count * (18 + MOST_TICKET)) { return }
	hand, n := c.hand, crypt.hash_size(c.suite)
	// A ticket out of a ticket gets no older than the first one may: sooner or later everybody has to see a certificate again.
	life := min(c.config.ratchet.seconds, hand.shown + c.config.longest - hand.now)
	if life <= 0 { return }
	master, digest: [crypt.MOST_HASH]u8
	kept := Kept{suite = c.suite, made = hand.now, shown = hand.shown, mark = hand.mark}
	defer { crypt.wipe(&master, size_of(master)); crypt.wipe(&kept, size_of(kept)) }
	crypt.script_now(&hand.script, digest[:n])
	label(c.suite, hand.secret[:n], "res master", digest[:n], master[:n])
	start := int(c.out.len)
	buf.append(&c.out, {23, 3, 3, 0, 0})
	for i in 0 ..< count {
		label(c.suite, master[:n], "resumption", {u8(i)}, kept.secret[:n])
		ticket: [MOST_TICKET]u8
		l := ticket_seal(c.config, &kept, &ticket)
		add: [4]u8
		crypt.random(c.config.random, add[:])
		buf.append(&c.out, {4, 0, u8((l + 14) >> 8), u8(l + 14), u8(life >> 24), u8(life >> 16), u8(life >> 8), u8(life)})
		buf.append(&c.out, add[:])
		buf.append(&c.out, {1, u8(i), u8(l >> 8), u8(l)})
		buf.append(&c.out, ticket[:l])
		buf.append(&c.out, {0, 0})
	}
	seal_long(c, start, 22)
}
