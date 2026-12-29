// package skadi_tls13 is TLS 1.3 (RFC 9846) of our own, without a socket: bytes of the other side go into `step`, and what has to be sent stands in
// `out`. It knows no event loop, no thread and no clock, so a test can feed it anything, and a simulation can live with it.
//
// Nobody from outside has looked at it. It is tested against five other implementations and in a simulation, and that is not the same. Whoever
// needs what many people have looked at takes `../openssl`, which has the same words.
//
// It is both sides. The server is what this is for, see server.odin and side.odin. The client is there to judge it, in the simulation and against
// others. All memory comes from one allocator, which may refuse: then the connection fails, and nothing else.
//
// What a server does not have here: certificates of clients, early data, ECH, and TLS 1.2.
package skadi_tls13

import "base:runtime"
import "../buf"
import "../crypt"
import "../tls"

Suite  :: crypt.Suite
Group  :: crypt.Group
Scheme :: crypt.Scheme

@(rodata) SUITES := []Suite{.AES_128, .AES_256, .CHACHA20}
@(rodata) SUITES_WITHOUT_AES := []Suite{.CHACHA20, .AES_128, .AES_256}
@(rodata) GROUPS := []Group{.X25519MLKEM768, .X25519, .P256}

Alert :: enum u8 {
	Close_Notify            = 0,
	Unexpected_Message      = 10,
	Bad_Record_Mac          = 20,
	Record_Overflow         = 22,
	Handshake_Failure       = 40,
	Bad_Certificate         = 42,
	Illegal_Parameter       = 47,
	Decode_Error            = 50,
	Decrypt_Error           = 51,
	Protocol_Version        = 70,
	Internal_Error          = 80,
	User_Canceled           = 90,
	Missing_Extension       = 109,
	Unsupported_Extension   = 110,
	No_Application_Protocol = 120,
	None                    = 255,
}

State :: enum u8 {
	// The server waits for
	Hello,        // the first message
	Hello_Again,  // a second one, because the first had no key that we can use
	Finished,     // the proof that the client has the same keys. Our side is through and may send
	// The client waits for
	Answer,       // the hello of the server
	Extensions,
	Certificate,
	Proof,        // that the server has the key of its certificate
	End,          // the Finished of the server
	// Both
	Open,
}

Event :: tls.Event      // when it is .Failed, `alert` says why

Keys :: struct {
	key:    crypt.Key,
	secret: [crypt.MOST_HASH]u8,
	iv:     [12]u8,
	seq:    u64,
}

// Conn is what stays for as long as the connection lives.
Conn :: struct {
	using session: tls.Session,    // has to be the first
	rx, tx:   Keys,
	config:   ^Config,
	hand:     ^Handshake,      // only until the handshake is through
	wallet:   ^Ticket,         // the client: where a ticket of the server goes
	memory:   runtime.Allocator,
	raw:      buf.Buf,         // a record that is not whole yet
	part:     buf.Buf,         // a handshake message that is not whole yet
	state:    State,
	suite:    Suite,
	group:    Group,
	alert:    Alert,           // why it failed, or what the other side has said
	client:   bool,            // which side we are
	resumed:  bool,            // with a ticket, and so without a certificate
	deaf:     bool,            // nothing is read any more
	owes:     bool,            // the other side wants new keys from us, before the next data and not at once
	taken:    bool,            // what is in `raw` was a whole record, and somebody still reads its text
	idle:     u8,              // records in a row that brought nothing: empty ones, and new keys
}

MAX_TEXT  :: 1 << 14
HEAD, TAG :: 5, crypt.TAG
AROUND    :: HEAD + 1 + TAG    // so much a record takes on top of its text
MOST_IDLE :: 32                // so many records may bring nothing, or a client keeps us busy with them

destroy :: proc(c: ^Conn) {
	forget_handshake(c)
	buf.delete(&c.out, c.memory)
	buf.delete(&c.raw, c.memory)
	buf.delete(&c.part, c.memory)
	crypt.wipe(c, size_of(Conn))
}

// step takes one record from what came. A record that is whole is opened where it stands, and one that is not stays here until the rest comes: only
// then something is copied, and never more than this one record.
step :: proc(c: ^Conn, data: []u8) -> (used: int, event: Event, text: []u8) {
	if c.taken { c.raw.len, c.taken = 0, false }
	if c.deaf { buf.delete(&c.raw, c.memory); c.partial = false; return len(data), .More, nil }
	if c.raw.len == 0 {
		used, event, text = record(c, data)
		if event != .More { return }
		if len(data) == 0 { if !tls.planted(.Record_Kept) { buf.delete(&c.raw, c.memory) }; return }
	}
	for {
		// First its head, which says how long it is, and then the rest.
		have := int(c.raw.len)
		whole := HEAD if have < HEAD else HEAD + size_of_record(buf.bytes(c.raw))
		n := min(whole - have, len(data) - used)
		// Never more than twice what has come: a head alone may say that there will be 16 KB, and then nothing comes.
		most := 2 * (have + n) if !tls.planted(.Room_For_What_The_Head_Says) else whole
		if have + n + tls.SLACK > int(c.raw.cap) && buf.reserve(&c.raw, min(whole, most) + tls.SLACK, c.memory) != nil { return fail(c, .Internal_Error) }
		buf.append(&c.raw, data[used:][:n])
		used += n
		c.partial = true
		if have + n < whole { return used, .More, nil }
		_, event, text = record(c, buf.bytes(c.raw))
		if event != .More { break }
	}
	c.partial, c.taken = false, true
	return
}

@(private)
size_of_record :: #force_inline proc(b: []u8) -> int { return int(b[3]) << 8 | int(b[4]) }

// record takes one whole record from the start of `data`. It gives how many bytes it used and what came of them. The text of a record with data
// stands where the record stood.
@(private)
record :: proc(c: ^Conn, data: []u8) -> (used: int, event: Event, text: []u8) {
	if len(data) < HEAD { return 0, .More, nil }
	kind, size := data[0], size_of_record(data)
	sealed := kind == 23
	first := c.state == .Hello && c.part.len == 0
	if size > (MAX_TEXT + 256 if sealed else MAX_TEXT) { return fail(c, .Record_Overflow) }
	if kind < 20 || kind > 23 || data[1] != 3 { return fail(c, .Decode_Error if first else .Unexpected_Message) }
	if len(data) < HEAD + size { return 0, .More, nil }
	used = HEAD + size
	body := data[HEAD:used]

	if sealed {
		if c.state == .Hello_Again && c.part.len == 0 && skip_early(c, size) { return used, .Next, nil }
		if c.state <= .Hello_Again || c.state == .Answer { return fail(c, .Unexpected_Message) }
		if size < TAG + 1 { return fail(c, .Bad_Record_Mac) }
		end := size - TAG
		iv := nonce(&c.rx)
		if !crypt.open(&c.rx.key, &iv, data[:HEAD], body[:end], body[end:]) {
			// The client may have sent data before it knew whether we take that. We never do, and throw it away.
			if c.state == .Finished && c.rx.seq == 0 && skip_early(c, size) || tls.planted(.What_Does_Not_Open_Is_Skipped) { return used, .Next, nil }
			return fail(c, .Bad_Record_Mac)
		}
		c.rx.seq += 1
		for end > 0 && body[end - 1] == 0 { end -= 1 }
		if end == 0 { return fail(c, .Unexpected_Message) }
		kind, body = body[end - 1], body[:end - 1]
		if len(body) > MAX_TEXT { return fail(c, .Record_Overflow) }
		if kind == 20 { return fail(c, .Unexpected_Message) }
	}
	// A message may come in several records, but nothing else may come between them.
	if c.part.len > 0 && kind != 22 && !tls.planted(.Something_In_Between) { return fail(c, .Unexpected_Message) }

	switch kind {
	case 20:
		// Means nothing any more, but it is sent so that old boxes on the way let the rest through.
		if c.state == .Open || first || size != 1 || body[0] != 1 { return fail(c, .Unexpected_Message) }
		return used, .Next, nil
	case 21:
		if len(body) != 2 { return fail(c, .Decode_Error) }
		// A client that does not understand our hello has no keys to say so with.
		if !sealed && must_be_sealed(c) && c.state != .Finished { return fail(c, .Unexpected_Message) }
		// Java says this before each goodbye, also when it still waits for an answer. Only the goodbye counts.
		if body[1] == u8(Alert.User_Canceled) { if !brings_something(c) { return fail(c, .Unexpected_Message) }; return used, .Next, nil }
		c.deaf = true
		c.alert = Alert(body[1])
		if c.alert == .Close_Notify { return used, .Closed, nil }
		c.silent = true
		return used, .Failed, nil
	case 23:
		if c.state != .Open { return fail(c, .Unexpected_Message) }
		if len(body) > 0 { c.idle = 0 } else if !brings_something(c) { return fail(c, .Unexpected_Message) }
		return used, .Data, body
	case 22:
		if !sealed && must_be_sealed(c) || len(body) == 0 { return fail(c, .Unexpected_Message) }
	case:
		return fail(c, .Unexpected_Message)
	}
	a := messages(c, body)
	crypt.burn()
	if a != .None { return fail(c, a) }
	return used, .Next, nil
}

// must_be_sealed: from here on the other side has the keys for it.
@(private)
must_be_sealed :: proc(c: ^Conn) -> bool { return c.state == .Open || c.state == .Finished || c.client && c.state > .Answer }

@(private)
brings_something :: proc(c: ^Conn) -> bool { c.idle += 1; return c.idle <= MOST_IDLE || tls.planted(.Nothing_For_Ever) }

// skip_early says whether this can be data that came too early, and counts it. The smallest record that somebody can seal has one byte in it.
@(private)
skip_early :: proc(c: ^Conn, size: int) -> bool {
	if c.hand == nil || size < TAG + 1 || c.hand.early < size { return false }
	c.hand.early -= size
	return true
}

// messages goes through what a record of the handshake brings. A message may come in several records, and a record may hold
// several. One that is whole is read where it stands.
@(private)
messages :: proc(c: ^Conn, body: []u8) -> Alert {
	data, kept := body, c.part.len > 0
	if kept { if !keep(c, body) { return .Internal_Error }; data = buf.bytes(c.part) }
	at := 0
	for at < len(data) {
		rest := data[at:]
		n := 4 + (int(rest[1]) << 16 | int(rest[2]) << 8 | int(rest[3])) if len(rest) >= 4 else 4
		if a := expected(c, rest[0], n, len(rest) >= 4); a != .None { return a }
		if len(rest) < n || len(rest) < 4 { break }
		was := c.state
		new_keys := rest[0] == 24
		if a := message(c, rest[:n]); a != .None { return a }
		at += n
		// Nothing may follow in the same record when the keys have changed after this message.
		new_keys |= c.state != was && (was <= .Finished || was == .Answer || was == .End)
		if new_keys && at < len(data) { return .Unexpected_Message }
	}
	if kept { buf.drop(&c.part, at) } else if at < len(data) && !keep(c, data[at:]) { return .Internal_Error }
	if c.part.len == 0 { buf.delete(&c.part, c.memory) }
	return .None
}

// expected: every state waits for one kind of message, and knows how long it can be. So nobody makes us keep more than that.
@(private)
expected :: proc(c: ^Conn, kind: u8, n: int, all_known: bool) -> Alert {
	want, least, most := u8(0), 4, 4
	switch c.state {
	case .Hello, .Hello_Again: want, most = 1, c.config.most_hello
	case .Finished, .End:      want, least = 20, 4 + crypt.hash_size(c.suite); most = least
	case .Answer:              want, most = 2, 4 << 10
	case .Extensions:          want, most = 8, 4 << 10
	case .Certificate:         want, most = 11, 256 << 10
	case .Proof:               want, most = 15, 1 << 10
	case .Open:
		if c.client && kind == 4 { want, most = 4, 4 << 10 } else { want, least, most = 24, 5, 5 }
	}
	if kind != want { return .Unexpected_Message }
	if all_known && (n < least || n > most) && !tls.planted(.Any_Length) { return .Illegal_Parameter if n > most && most > 5 && want != 20 else .Decode_Error }
	return .None
}

@(private)
message :: proc(c: ^Conn, msg: []u8) -> Alert {
	switch c.state {
	case .Hello, .Hello_Again: return client_hello(c, msg)
	case .Finished:    return client_finished(c, msg)
	case .Answer:      return server_answer(c, msg)
	case .Extensions:  return server_extensions(c, msg)
	case .Certificate: return server_certificate(c, msg)
	case .Proof:       return server_proof(c, msg)
	case .End:         return server_finished(c, msg)
	case .Open:
	}
	if msg[0] == 4 { return ticket_take(c, msg) }
	if msg[4] > 1 { return .Illegal_Parameter }
	if !brings_something(c) { return .Unexpected_Message }
	keys_next(c, &c.rx)
	if msg[4] == 1 && !tls.planted(.Owed_Keys_Forgotten) { c.owes = true }
	when tls.PLANTED { if c.owes && tls.at_once && !update(c, false) { return .Internal_Error } }
	return .None
}

// seal puts `text` into records at the end of `out`. It says false when there is no memory for that, or nothing can be said.
@(require_results)
seal :: proc(c: ^Conn, text: []u8) -> bool {
	if c.silent || !(c.state == .Open || c.state == .Finished) { return false }
	// Before each record the keys may have to change, and that takes a record too.
	if !room(c, len(text) + (len(text) + MAX_TEXT - 1) / MAX_TEXT * (2 * AROUND + 5)) { return false }
	for rest := text; len(rest) > 0; {
		n := min(len(rest), MAX_TEXT)
		if (c.owes || c.tx.seq >= c.config.most_records && !tls.planted(.Keys_For_Ever)) && !update(c, false) { return false }
		seal_record(c, 23, rest[:n])
		rest = rest[n:]
	}
	return true
}

// update takes new keys for what we send, and says so. When it is `wanted`, the other side has to do the same.
@(require_results)
update :: proc(c: ^Conn, wanted: bool) -> bool {
	if !room(c, AROUND + 5) { return false }
	seal_record(c, 22, {24, 0, 0, 1, u8(wanted)})
	keys_next(c, &c.tx)
	crypt.burn()
	c.owes = false
	return true
}

// close says that we send nothing more. What comes from the other side can still be read.
close :: proc(c: ^Conn) {
	if c.silent { return }
	say(c, 1, .Close_Notify)
	c.silent = true
}

@(private)
fail :: proc(c: ^Conn, a: Alert) -> (int, Event, []u8) {
	if !c.silent { say(c, 2, a) }
	c.deaf, c.silent, c.alert = true, true, a
	return 0, .Failed, nil
}

@(private)
say :: proc(c: ^Conn, level: u8, a: Alert) {
	if !room(c, AROUND + 2) { return }
	if c.tx.secret != {} && !tls.planted(.Goodbye_In_Plain) { seal_record(c, 21, {level, u8(a)}) } else { buf.append(&c.out, {21, 3, 3, 0, 2, level, u8(a)}) }
}

// seal_record needs `room` before. The text is not copied first: it is sealed on its way into `out`.
@(private)
seal_record :: proc(c: ^Conn, kind: u8, text: []u8) {
	start := c.out.len
	assert(len(text) <= MAX_TEXT && int(c.out.cap - start) >= len(text) + AROUND, "no room was made for a record")
	c.out.len += u32(len(text) + AROUND)
	seal_one(c, buf.bytes(c.out)[start:], kind, text)
}

// seal_one gets the whole record, with a text or with room for the one in `from`.
@(private)
seal_one :: proc(c: ^Conn, r: []u8, kind: u8, from: []u8 = nil, counted := true) {
	n := len(r) - HEAD
	r[0], r[1], r[2], r[3], r[4], r[len(r) - TAG - 1] = 23, 3, 3, u8(n >> 8), u8(n), kind
	iv := nonce(&c.tx)
	if counted { c.tx.seq += 1 }
	crypt.seal(&c.tx.key, &iv, r[:HEAD], r[HEAD:len(r) - TAG], r[len(r) - TAG:], from)
}

// seal_long seals what stands in `out` behind the head of a record. When it is too long for one, it becomes several.
@(private)
seal_long :: proc(c: ^Conn, start: int, kind: u8) {
	text := int(c.out.len) - start - HEAD
	count := max(1, (text + MAX_TEXT - 1) / MAX_TEXT)
	assert(int(c.out.cap) >= start + text + count * AROUND, "no room was made for a record")
	c.out.len = u32(start + text + count * AROUND)
	all := buf.bytes(c.out)[start:]
	for i := count - 1; i > 0; i -= 1 {
		size := min(MAX_TEXT, text - i * MAX_TEXT)
		copy(all[i * (MAX_TEXT + AROUND) + HEAD:][:size], all[HEAD + i * MAX_TEXT:][:size])
	}
	for i in 0 ..< count {
		size := min(MAX_TEXT, text - i * MAX_TEXT)
		seal_one(c, all[i * (MAX_TEXT + AROUND):][:size + AROUND], kind, nil, i == count - 1 || !tls.planted(.Same_Nonce))
	}
}

@(private)
room :: proc(c: ^Conn, n: int) -> bool { return buf.room(&c.out, n, c.memory) }

@(private)
keep :: proc(c: ^Conn, b: []u8) -> bool {
	if !buf.room(&c.part, len(b), c.memory) { return false }
	buf.append(&c.part, b)
	return true
}
