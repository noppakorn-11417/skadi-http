package world

import "core:fmt"
import "core:strings"
import "../../crypt"
import "../../tls13"

// A client has a script, which is all that it will ever send, and knows which answers have to come. It judges what it
// gets byte by byte, and when the connection ends too early it asks whether the server had a right to do that.

Want_Kind :: enum u8 { Now, Wait, Big, Echo, Chunked, Unknown, Broken, Too_Large, Long_Head, Endless, Waits, Head, Old, Whole, Head_Of_Big, Elsewhere, Elsewhere_With_A_Body, Ask }

Want :: struct {
	kind:        Want_Kind,
	id:          u32,
	n:           int,       // the size of the body that has to come
	status:      int,
	begin, end:  int,       // its bytes in the script
	from, to:    int,       // and on the wire, once they are there. With TLS the records around them
	begun:       bool,      // the first of them is there
	close:       bool,      // the client asks for the connection to end after it
	first, last: i64,       // when its first and its last byte came to the machine of the server
	body_at:     int,       // where in the script a body with a length begins. 0: there is none
	dawdled:     bool,      // so little of that had come at some moment that the server could give up
	pause:       int,       // from here in the script on, it waits for a word of the server before it says the rest. 0: it does not wait
	go_on:       bool,      // that word was there, or it has waited for long enough
	heard:       bool,      // the word was there
	asked_at:    i64,       // since when it waits
	keys:        Span,      // the new keys that the client takes right before it: a record that is no request
}

// Span is a record on the wire, and when its first and its last byte came to the machine of the server.
Span :: struct { from, to: int, first, last: i64 }

Client_State :: enum u8 { Coming, Talking, Done }

Client :: struct {
	sock:      int,
	door:      int,         // the one that it comes to
	follows:   int,         // it comes when so many others have left. 0: at its own time
	state:     Client_State,
	script:    [dynamic]u8,
	wants:     [dynamic]Want,
	// how it behaves
	ahead:     int,         // so many requests may be without an answer when it writes on
	pace:      int,         // at most so many bytes at a time
	gap:       i64,         // between two of them
	think:     i64,         // before the next request
	eats:      int,         // at most so many bytes at a time
	chews:     i64,         // between two of them
	window:    int,         // so many bytes may wait for it
	half:      bool,        // says that it has said everything, and still listens
	stays:     i64,         // after the last answer. -1: until the server ends it
	breaks_at: int,         // it is gone all of a sudden after so many bytes. -1: never
	stuck_at:  int,         // it never reads again after so many bytes. -1: always reads
	// how far it is
	said:      int,         // so much of the script is on the wire
	wire:      [dynamic]u8, // what goes over the network: the script, or records
	written:   int,         // and so much of it has gone
	eaten:     int,
	answered:  int,
	write_at:  i64,
	read_at:   i64,
	arrive_at: i64,
	done_at:   i64,         // when the last answer was there
	at:        i64,         // the next time that it does something
	ended:     bool,        // it has said that it sends nothing more
	broke:     bool,
	saw_end:   bool,
	saw_reset: bool,
	lost:      bool,        // its own system threw away what had come, because it did not read in time
	closing:   bool,        // an answer has said that it is the last one
	head:      [160]u8,
	head_len:  int,
	body_left: int,
	in_body:   bool,
	body_at:   int,
	status:    int,
	last:      bool,
	// for the judge
	fair:      int,         // when its request is there, so many of others may be answered before it. 0: nobody counts
	called:    int,         // so many of its requests the handler has seen
	passed:    int,         // and since the next one is there so many of others
	moved_at:  i64,         // when bytes came last, or began to wait
	worst:     i64,         // the longest time that bytes waited for this client
	// with TLS
	secure:      bool,        // it speaks TLS
	keen:        int,         // so often it asks for new keys before every few bytes
	mine:        tls13.Config,
	tls:         ^tls13.Conn,
	name:        string,      // for whom it wants a certificate
	wallet:      Wallet,
	paper:       int,         // the certificate that it has seen
	offered:     bool,        // it has shown a ticket, which belongs to this suite
	offers:      crypt.Suite,
	shook:       bool,        // the handshake is through, as the client sees it
	shaken:      int,         // where its part of the handshake ends on the wire
	shaken_at:   i64,         // when that was there
	greeting:    int,         // the same for its hello
	greeted_at:  i64,
	goodbye:     bool,        // the server has said that nothing more comes
	record:      int,         // where its last record begins
	new_keys:    int,         // so often the server has taken new keys
	wants_keys:  bool,        // it has asked for that, by then so often, and so much was said
	old_keys:    int,
	asked_keys:  int,
	attack:      Attack,
	attack_want: int,         // from this request on nothing may be answered
	attacked:    bool,
	strikes:     int,         // where the attack ends on the wire
	struck:      bool,        // and it is there
	struck_at:   i64,
	only_a_word: bool,        // it says goodbye, and leaves it to the server to end the connection
	told:        bool,        // the server has said why it ends the connection
	cut:         bool,        // the network ends without a goodbye
}

look :: proc(w: ^World, who: int, at: i64 = 0) {
	c := &w.clients[who]
	when_ := max(at, w.now)
	if c.state != .Talking || when_ >= c.at { return }
	c.at = when_
	plan(w, when_, .Client, who)
}

act :: proc(w: ^World, who: int) {
	c := &w.clients[who]
	c.at = max(i64)
	if c.state != .Talking { return }
	s := &w.socks[c.sock]
	patience(w, who)
	if w.failure != "" { return }

	stuck := c.stuck_at >= 0 && c.eaten >= c.stuck_at
	if w.now >= c.read_at && !stuck {
		if n := min(s.delivered - c.eaten, c.eats, c.stuck_at - c.eaten if c.stuck_at >= 0 else max(int)); n > 0 {
			if c.tls != nil { tls_hear(w, who, s.stream[c.eaten:][:n]) } else { hear(w, who, s.stream[c.eaten:][:n]) }
			if w.failure != "" { return }
			c.eaten += n
			c.read_at = w.now + c.chews
			// There is room for more.
			if s.delivered < len(s.stream) || s.shut { deliver(w, c.sock) }
		}
	}
	if c.eaten == s.delivered && (c.saw_end || c.saw_reset) {
		judge_the_end(w, who)
		if !c.ended && !c.saw_reset { c.ended = true; send_end(w, who) }
		c.state = .Done
		return
	}

	quiet := c.ended || c.closing || c.goodbye || c.told || c.saw_reset
	if w.now >= c.write_at && !quiet {
		// What may be said now goes onto the wire, and from there into the network, cut as it comes.
		if n := may_say(c); c.written == len(c.wire) && n > c.said {
			if c.attack >= .Flip && c.said == c.wants[c.attack_want].begin { attack_now(w, who) } else { say_up_to(w, who, n) }
		}
		if c.written < len(c.wire) {
			n := min(len(c.wire) - c.written, c.pace, w.f.receive_buffer - (c.written - s.read))
			if c.breaks_at >= 0 { n = min(n, c.breaks_at - c.written) }
			if n > 0 {
				send(w, who, n)
				c.write_at = w.now + c.gap
				for &k in c.wants {
					if k.to == c.written && k.to > 0 { c.write_at = w.now + c.think }
					if k.pause > 0 && k.pause == c.said && c.written == len(c.wire) { k.asked_at = w.now }
				}
			}
			if c.written == c.breaks_at {
				c.broke = true
				c.state = .Done
				c.arrive_at = max(c.arrive_at, w.now + travel(w))
				plan(w, c.arrive_at, .Reset_To_Server, c.sock)
				if w.telling { tell(w, "client %d is gone all of a sudden", who) }
				return
			}
		}
	}
	if !c.ended {
		all_said := c.said == len(c.script) && c.written == len(c.wire)
		if (c.half || c.cut) && all_said || c.answered == len(c.wants) && c.stays >= 0 && w.now >= c.done_at + c.stays { c.ended = true; send_end(w, who) }
	}

	// When does it have to look again without being told?
	next := max(i64)
	quiet = c.ended || c.closing || c.goodbye || c.told || c.saw_reset
	if s.delivered > c.eaten && !(c.stuck_at >= 0 && c.eaten >= c.stuck_at) { next = min(next, max(c.read_at, w.now + 1)) }
	if !quiet && (c.written < len(c.wire) || may_say(c) > c.said) {
		if c.write_at > w.now { next = min(next, c.write_at) } else if w.f.receive_buffer > c.written - s.read { next = min(next, w.now + 1) }
	}
	for k in c.wants { if k.asked_at > 0 && !k.go_on { next = min(next, max(k.asked_at + PATIENCE, w.now + 1)) } }
	if c.answered == len(c.wants) && !c.ended && c.stays >= 0 { next = min(next, max(c.done_at + c.stays, w.now + 1)) }
	if next != max(i64) { look(w, who, next) }
}

// may_say is up to where in the script the client may speak now: so many requests ahead of the answers, and with TLS not before the handshake is
// through. An attack comes instead of a request.
may_say :: proc(c: ^Client) -> int {
	if c.said == len(c.script) || c.tls != nil && (!c.shook || c.attacked) { return c.said }
	k := 0
	for c.wants[k].end <= c.said { k += 1 }
	if k >= c.answered + c.ahead { return c.said }
	last := k if c.think > 0 else min(len(c.wants), c.answered + c.ahead) - 1
	if c.attack >= .Flip && k < c.attack_want { last = min(last, c.attack_want - 1) }
	for i in k ..= last { if x := c.wants[i]; x.pause > 0 && !x.go_on { return x.pause } }
	return c.wants[last].end
}

// patience: nobody waits for ever before a body. But when nothing else is in the way, the word has to be there by then.
PATIENCE :: 7000

patience :: proc(w: ^World, who: int) {
	c := &w.clients[who]
	s := &w.socks[c.sock]
	for &k, i in c.wants {
		if k.asked_at == 0 || k.go_on || w.now < k.asked_at + PATIENCE { continue }
		k.go_on = true
		if i != c.answered || c.stuck_at >= 0 || c.eaten < s.delivered || c.worst > w.f.tolerance || s.arrived < c.written || w.stalled || refused_since(&w.memory, s.accepted) || w.stopped_at > 0 || s.accepted == 0 || c.closing || c.told || c.saw_end || c.saw_reset || c.attacked { continue }
		// Its head was cut into pieces, and the last one came late. Or it could only come in when somebody else had left. Or it has asked for so many new
		// keys that they are still on their way.
		if w.now - max(s.accepted, s.arrived_at, s.last_ask, c.done_at, c.moved_at) < w.f.tolerance + 4 * i64(w.f.net + w.f.net_more) + c.chews { continue }
		if w.f.descriptors <= len(w.clients) || w.config.slots <= len(w.clients) { continue }
		fail(w, "client %d waits for a word before it sends a body, and nobody says it", who)
		return
	}
}

send :: proc(w: ^World, who, n: int) {
	c := &w.clients[who]
	c.written += n
	c.arrive_at = max(c.arrive_at, w.now + travel(w))
	plan(w, c.arrive_at, .To_Server, c.sock, c.written)
	if w.telling {
		if c.tls == nil { tell(w, "client %d writes %q", who, string(c.wire[c.written - n:c.written])) } else { tell(w, "client %d writes %d bytes, until %d", who, n, c.written) }
	}
}

send_end :: proc(w: ^World, who: int) {
	c := &w.clients[who]
	if c.tls != nil && !c.cut && !c.attacked && c.written == len(c.wire) && pick(&w.c, 3) != 1 {
		// Most say goodbye. The others are only gone.
		tls13.close(c.tls)
		flush(c)
		send(w, who, len(c.wire) - c.written)
		if pick(&w.c, 4) == 1 { c.only_a_word = true; return }
	}
	c.arrive_at = max(c.arrive_at, w.now + travel(w))
	plan(w, c.arrive_at, .End_To_Server, c.sock)
	if w.telling { tell(w, "client %d says that nothing more comes", who) }
}

// slow says whether a request took so long to come that the server may give up. Or the new keys before it did: as long as a record is not whole,
// nobody can say what it is.
slow :: proc(w: ^World, s: ^Socket, k: ^Want) -> bool {
	if has_its_pace(w, k) && k.first > 0 { return k.dawdled || k.last == 0 && dawdles(w, s, k) }
	too_long :: proc(w: ^World, first, last: i64) -> bool { return first > 0 && (last == 0 || last - first > w.config.request_us - w.f.tolerance) }
	return too_long(w, k.first, k.last) || too_long(w, k.keys.first, k.keys.last)
}

// has_its_pace: for so many bytes of a body its client has more time. Around the chunks of one there are bytes that do not count, and with TLS too, so there
// the judge knows less.
@(private)
has_its_pace :: proc(w: ^World, k: ^Want) -> bool { return w.config.pace > 0 && k.body_at > 0 && !w.tls.on }

// dawdles says whether the time for a request is up now, with what has come of it.
@(private)
dawdles :: proc(w: ^World, s: ^Socket, k: ^Want) -> bool {
	came := i64(clamp(s.arrived - k.body_at, 0, k.end - k.body_at))
	return w.now - k.first > w.config.request_us + came * 1_000_000 / w.config.pace - w.f.tolerance
}

hear :: proc(w: ^World, who: int, data: []u8) {
	c := &w.clients[who]
	for b in data {
		if c.closing { fail(w, "client %d gets bytes after the last answer", who); return }
		if c.in_body {
			k := &c.wants[c.answered]
			if c.status == 200 {
				good: u8
				text: [32]u8
				switch k.kind {
				case .Now, .Old, .Whole: good = fmt.bprintf(text[:], "now %d", k.id)[c.body_at]
				case .Wait: good = fmt.bprintf(text[:], "wait %d", k.id)[c.body_at]
				case .Ask: good = fmt.bprintf(text[:], "ask %d", k.id)[c.body_at]
				case .Big, .Echo, .Chunked, .Waits: good = big_byte(k.id, c.body_at)
				case .Elsewhere, .Elsewhere_With_A_Body: good = fmt.bprintf(text[:], "elsewhere %d", k.id)[c.body_at]
				case .Head, .Head_Of_Big: fail(w, "client %d only wants the head of answer %d, and gets a body", who, c.answered); return
				case .Unknown, .Broken, .Too_Large, .Long_Head, .Endless:
				}
				if b != good { fail(w, "client %d: byte %d of answer %d is %q and not %q", who, c.body_at, c.answered, rune(b), rune(good)); return }
			}
			c.body_at += 1
			if c.body_at == c.body_left { answer_done(w, who) }
			continue
		}
		if c.head_len == len(c.head) { fail(w, "client %d gets a head without an end", who); return }
		c.head[c.head_len] = b
		c.head_len += 1
		if b != '\n' || c.head_len < 4 || string(c.head[c.head_len - 4:c.head_len]) != "\r\n\r\n" { continue }
		if w.telling { tell(w, "client %d reads %q", who, string(c.head[:c.head_len])) }
		head := string(c.head[:c.head_len])
		c.head_len = 0
		if head == "HTTP/1.1 100 Continue\r\n\r\n" {
			if c.answered == len(c.wants) || c.wants[c.answered].pause == 0 || c.wants[c.answered].heard { fail(w, "client %d is told to go on, and has not asked", who); return }
			c.wants[c.answered].go_on, c.wants[c.answered].heard = true, true
			continue
		}
		number :: proc(s: string) -> (n: int) { for r in s { if r < '0' || r > '9' { break }; n = n * 10 + int(r - '0') }; return }
		at := strings.index(head, "content-length: ")
		if !strings.has_prefix(head, "HTTP/1.1 ") || at < 0 { fail(w, "client %d gets something that is no answer: %q", who, head); return }
		if c.answered == len(c.wants) { fail(w, "client %d gets an answer that it has not asked for: %q", who, head); return }
		status, size := number(head[9:]), number(head[at + 16:])
		c.last = strings.contains(head, "connection: close")
		k := &c.wants[c.answered]
		c.status = status
		if c.tls != nil && c.attack != .None && c.answered >= c.attack_want && status != 408 { fail(w, "client %d gets an answer after %v", who, c.attack); return }
		// A request that took too long gets its answer before anybody could read what came with it.
		if c.tls != nil && status != 408 { judge_the_keys(w, who, k); if w.failure != "" { return } }
		if status == 500 && refused_since(&w.memory, w.socks[c.sock].accepted) && c.last { c.lost = true; c.closing = true; return }
		// The answer to a question can get lost in two ways: the database is gone, or there is no memory for the letter with it.
		no_answer := status == 503 && k.kind == .Ask && w.gone_asks[k.id] || status == 500 && (k.kind == .Ask || k.kind == .Wait) && w.papers.refused > 0
		if status != k.status && !(status == 408 && (slow(w, &w.socks[c.sock], k) || c.attacked)) && !no_answer { fail(w, "client %d: answer %d is %d and not %d", who, c.answered, status, k.status); return }
		if status == k.status && size != k.n { fail(w, "client %d: answer %d has %d bytes and not %d", who, c.answered, size, k.n); return }
		if (k.close || status >= 400 && status != 404 && !no_answer) && !c.last { fail(w, "client %d: answer %d does not say that it is the last one", who, c.answered); return }
		if c.last && !k.close && !w.socks[c.sock].elsewhere && (status < 400 || status == 404 || no_answer) && w.stopped_at == 0 { fail(w, "client %d: answer %d is the last one for no reason", who, c.answered); return }
		c.in_body, c.body_at, c.body_left = true, 0, size if k.kind != .Head && k.kind != .Head_Of_Big else 0
		if c.body_left == 0 { answer_done(w, who) }
	}
}

answer_done :: proc(w: ^World, who: int) {
	c := &w.clients[who]
	c.in_body = false
	c.answered += 1
	c.closing = c.last
	c.done_at = w.now
	c.write_at = max(c.write_at, w.now + c.think)
}

// judge_the_end: the server has ended a connection. If there are answers missing, it needs a reason.
judge_the_end :: proc(w: ^World, who: int) {
	c := &w.clients[who]
	s := &w.socks[c.sock]
	if c.lost || s.refused || s.elsewhere || refused_since(&w.memory, s.accepted) || s.accepted == 0 { return }
	// The server had to stop, and nobody had any time left.
	if out_of_time(w) { return }
	unread := max(c.worst, w.now - c.moved_at if s.delivered < len(s.stream) else 0) > w.config.write_us - w.f.tolerance
	if w.tls.sides[c.door] != nil && !unread {
		if c.told { return }
		// The handshake took too long.
		up := s.accepted + w.config.shake_us - w.f.tolerance
		over := w.now > up && (c.shaken_at == 0 || c.shaken_at > up || c.attack != .None && c.attack < .Flip)
		// Or the server had to stop, and the client had not said anything until then.
		unsaid := w.stopped_at > 0 && (s.first_at == 0 || s.first_at > w.stopped_at - w.f.tolerance)
		if s.heard == 0 && (over || unsaid) { return }
		// When something of the server was still on its way, there is no place for a goodbye. Otherwise nobody could say without one whether the server
		// ends it or somebody on the way.
		if over && c.tls != nil && !c.goodbye && s.behind { return }
		// Whoever breaks the rules in time hears of it. For a hello and the like that is the time for the handshake.
		in_time := s.accepted + w.config.shake_us if c.attack < .Flip else max(s.accepted, s.taken_at) + w.config.idle_us
		if w.stopped_at > 0 && c.attack >= .Flip { in_time = min(in_time, w.stopped_at) }
		if c.struck && TOLD[c.attack] != .Close_Notify && s.heard >= c.strikes && c.struck_at < in_time - w.f.tolerance && !c.closing { fail(w, "client %d has done %v, and nobody tells it what is wrong", who, c.attack); return }
		if c.tls != nil && !c.goodbye { fail(w, "the connection of client %d ends without a goodbye", who); return }
		if over || unsaid { return }
	}
	if c.answered == len(c.wants) || c.closing { return }
	k := &c.wants[c.answered]
	// It was idle for too long, and the next request had not come, or came at the last moment.
	idle_at := max(s.accepted, s.taken_at) + w.config.idle_us
	if k.first == 0 && w.now >= idle_at || k.first > idle_at - w.f.tolerance { return }
	// The server had to stop, and the next request came after that.
	if w.stopped_at > 0 && (k.first == 0 || k.first > w.stopped_at - w.f.tolerance) { return }
	if unread { return }
	if c.attacked && (TOLD[c.attack] == .Close_Notify || !c.struck) { return }
	if c.struck { fail(w, "client %d has done %v, and nobody tells it what is wrong", who, c.attack); return }
	if slow(w, s, k) { fail(w, "client %d was too slow, and nobody tells it", who); return }
	fail(w, "client %d gets %d of %d answers, and then the connection ends", who, c.answered, len(c.wants))
}

// write_script makes up what a client will say.
write_script :: proc(w: ^World, who, count: int) {
	c := &w.clients[who]
	b := strings.builder_from_slice(w.paper[:])
	for i in 0 ..< count {
		id := u32(who * 16 + i + 1)
		k := Want{id = id, status = 200, begin = strings.builder_len(b)}
		kinds := [?]Want_Kind{.Now, .Now, .Now, .Wait, .Wait, .Big, .Big, .Echo, .Echo, .Chunked, .Chunked, .Unknown, .Broken, .Too_Large, .Long_Head, .Endless, .Waits, .Waits, .Head, .Old, .Whole, .Head_Of_Big, .Elsewhere, .Elsewhere_With_A_Body}
		k.kind = kinds[pick(&w.c, len(kinds) if !w.c.small else 7)]
		if w.f.database && pick(&w.c, 3) == 1 { k.kind = .Ask }
		k.close = chance(&w.c, w.f.asks_to_close)
		last := "connection: close\r\n" if k.close else ""
		text: [32]u8
		switch k.kind {
		case .Now:
			k.n = len(fmt.bprintf(text[:], "now %d", id))
			fmt.sbprintf(&b, "GET /now/%d HTTP/1.1\r\nhost: a\r\n%s\r\n", id, last)
		case .Wait:
			k.n = len(fmt.bprintf(text[:], "wait %d", id))
			fmt.sbprintf(&b, "GET /wait/%d/%d HTTP/1.1\r\nhost: a\r\n%s\r\n", pick(&w.c, 30_000) if !w.c.small else pick(&w.c, 2) * 1000, id, last)
		case .Ask:
			k.n = len(fmt.bprintf(text[:], "ask %d", id))
			fmt.sbprintf(&b, "GET /ask/%d/%d HTTP/1.1\r\nhost: a\r\n%s\r\n", pick(&w.c, 10_000), id, last)
		case .Big, .Head_Of_Big:
			k.n = 1 + pick(&w.c, w.f.big) if !w.c.small else 90
			fmt.sbprintf(&b, "%s /big/%d/%d HTTP/1.1\r\nhost: a\r\n%s\r\n", "GET" if k.kind == .Big else "HEAD", k.n, id, last)
		case .Echo, .Too_Large:
			k.n = pick(&w.c, w.config.body_max + 1) if k.kind == .Echo else w.config.body_max + 1 + pick(&w.c, 300)
			fmt.sbprintf(&b, "POST /echo HTTP/1.1\r\nhost: a\r\ncontent-length: %d\r\n%s\r\n", k.n, last)
			k.body_at = strings.builder_len(b) if k.kind == .Echo else 0
			for j in 0 ..< k.n { strings.write_byte(&b, big_byte(id, j)) }
			if k.kind == .Too_Large { k.n, k.status = 0, 413 }
		case .Chunked:
			k.n = pick(&w.c, w.config.body_max + 1)
			piece := 1 + pick(&w.c, 40) if pick(&w.c, 6) != 1 else 1000
			fmt.sbprintf(&b, "POST /echo HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\n%s\r\n", last)
			// The bytes around the chunks have a limit too, however they arrive: a hundred, and eight for each byte of the body.
			Around :: struct { size, n: int, over: bool, w: ^World }
			x := Around{w = w}
			around :: proc(b: ^strings.Builder, x: ^Around, s: string) {
				strings.write_string(b, s)
				for _ in s { x.n += 1; if x.n > x.w.config.extra_max + 8 * x.size { x.over = true } }
			}
			long := pick(&w.c, 6) == 1
			for at := 0; at < k.n; at += piece {
				size := min(piece, k.n - at)
				around(&b, &x, fmt.bprintf(text[:], "%x", size))
				if long { around(&b, &x, ";x=\""); for _ in 0 ..< pick(&w.c, 120) { around(&b, &x, "y") }; around(&b, &x, "\"") }
				around(&b, &x, "\r\n")
				x.size += size
				for j in at ..< at + size { strings.write_byte(&b, big_byte(id, j)) }
				around(&b, &x, "\r\n")
			}
			around(&b, &x, "0\r\n")
			if pick(&w.c, 4) == 1 { around(&b, &x, "x-sum: 1\r\n") }
			around(&b, &x, "\r\n")
			if x.over { k.n, k.status = 0, 413 }
		case .Waits:
			// With a long body somebody first asks whether anybody wants it.
			k.n = 1 + pick(&w.c, w.config.body_max)
			in_chunks := pick(&w.c, 3) == 1
			fmt.sbprintf(&b, "POST /echo HTTP/1.1\r\nhost: a\r\nexpect: 100-Continue\r\n%s\r\n%s\r\n", "transfer-encoding: chunked" if in_chunks else fmt.bprintf(text[:], "content-length: %d", k.n), last)
			k.pause = strings.builder_len(b)
			if in_chunks { fmt.sbprintf(&b, "%x\r\n", k.n) }
			for j in 0 ..< k.n { strings.write_byte(&b, big_byte(id, j)) }
			if in_chunks { strings.write_string(&b, "\r\n0\r\n\r\n") }
		case .Head:
			k.n = len(fmt.bprintf(text[:], "now %d", id))
			fmt.sbprintf(&b, "HEAD /now/%d HTTP/1.1\r\nhost: a\r\n%s\r\n", id, last)
		case .Old:
			k.n, k.close = len(fmt.bprintf(text[:], "now %d", id)), true
			fmt.sbprintf(&b, "GET /now/%d HTTP/1.0\r\n\r\n", id)
		case .Whole:
			k.n = len(fmt.bprintf(text[:], "now %d", id))
			fmt.sbprintf(&b, "GET HTTP://b:80/now/%d?x HTTP/1.1\r\nhost: a\r\n%s\r\n", id, last)
		case .Elsewhere:
			k.n = len(fmt.bprintf(text[:], "elsewhere %d", id))
			fmt.sbprintf(&b, "GET /elsewhere/%d HTTP/1.1\r\nhost: a\r\n%s\r\n", id, last)
		case .Elsewhere_With_A_Body:
			// What is too much for the server may be right for him, and he does not get a body that somebody has taken apart.
			k.n = len(fmt.bprintf(text[:], "elsewhere %d", id))
			size := pick(&w.c, 3 * w.config.body_max)
			in_chunks := pick(&w.c, 2) == 1
			if in_chunks { fmt.sbprintf(&b, "POST /elsewhere/%d HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\n%s\r\n%x\r\n", id, last, size + 1) } else { fmt.sbprintf(&b, "POST /elsewhere/%d HTTP/1.1\r\nhost: a\r\ncontent-length: %d\r\n%s\r\n", id, size + 1, last) }
			for j in 0 ..= size { strings.write_byte(&b, big_byte(id, j)) }
			if in_chunks { strings.write_string(&b, "\r\n0\r\n\r\n") }
		case .Unknown:
			k.status = 404
			fmt.sbprintf(&b, "GET /nowhere HTTP/1.1\r\nhost: a\r\n%s\r\n", last)
		case .Broken:
			k.status = 400
			strings.write_string(&b, "GET /now/1 HTTP/1.1\r\nho st: a\r\n\r\n")
		case .Long_Head:
			k.status = 431
			strings.write_string(&b, "GET /now/1 HTTP/1.1\r\nhost: a\r\nx: ")
			for _ in 0 ..< w.config.head_max + pick(&w.c, 200) { strings.write_byte(&b, 'x') }
			strings.write_string(&b, "\r\n\r\n")
		case .Endless:
			// A head that never ends. The server has to stop reading, and may not wait until it is whole.
			k.status = 431
			strings.write_string(&b, "GET /now/1 HTTP/1.1\r\nhost: a\r\nx: ")
			for _ in 0 ..< 3000 { strings.write_byte(&b, 'x') }
		}
		k.end = strings.builder_len(b)
		append(&c.wants, k)
		if k.kind == .Endless { break }
	}
	append(&c.script, strings.to_string(b))
}
