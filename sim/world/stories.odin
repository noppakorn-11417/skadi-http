package world

import "core:fmt"
import "core:strings"
import io "../../io"

// Small worlds, for going through all of them: a few requests, and each place where something can go otherwise is a
// choice of two. Whoever changes at most three of these choices has seen every such story, and not only many.
// Each is told four times: with the pretended io_uring and with the pretended epoll, and each of them once with a kernel that says
// everything at once, and once with one that does or says a single thing for each call. That one also puts what comes into the same buffer,
// one behind the other.
TALES   :: 82
STORIES :: 4 * TALES

small_story :: proc(w: ^World, number: int) {
	which, kernel := number % TALES, number / TALES
	w.f = {
		slow = 1, lag = 10, tolerance = 2000, net = 100,
		cut = 1, short = 1, end_recv = 1, end_accept = 1, busy = 1, part = 1, stall = 1, deaf = 1, empty = 1,
		descriptors = 32, send_buffer = 4096, receive_buffer = 4096, by_ready = kernel >= 2, per_call = kernel & 1, dense = kernel & 1 == 1,
	}
	if w.f.by_ready { w.f.deaf, w.f.idle_talk, w.f.share = 0, 1, 1 }
	w.config = {
		slots = 2, buffers = 2, buffer_size = 64, head_max = 160, body_max = 200, extra_max = 100, memo = 1, in_max = 64, out_max = 64,
		idle_us = 20_000, request_us = 15_000, write_us = 12_000, linger_us = 6_000, shake_us = 10_000, knock_us = 5_000, tick = 9,
	}
	w.config.direct_min = 1 if kernel & 1 == 1 else 1 << 30      // half of the kernels send a body that stays from where it lies
	now, wait, big, echo :: Want_Kind.Now, Want_Kind.Wait, Want_Kind.Big, Want_Kind.Echo
	switch which {
	case 0: // one request
		say(w, 0, {now})
	case 1: // two at once, and the second answer waits for the first, which is long
		say(w, 0, {big, now}).ahead = 2
		w.f.send_buffer = 64
	case 2: // two clients for one place
		say(w, 0, {now}); say(w, 10, {now})
		w.config.slots, w.f.descriptors = 1, 2
	case 3: // one is gone while its answer is on the way, and the next one gets its place
		say(w, 0, {wait}).breaks_at = 37   // the whole request, and then it is gone
		say(w, 400, {now})
		w.config.slots = 1
	case 4: // the server has to stop meanwhile
		say(w, 0, {now, now}).think = 100
		w.f.stop_at = 1150
	case 5: // a body in several buffers, and a next request behind it
		say(w, 0, {echo, now}).ahead = 2
		w.config.buffers = 1
	case 6: // the client says that it has said everything, and still wants its answer
		say(w, 0, {wait}).half = true
	case 7: // too much at once: the receive is paused
		say(w, 0, {wait, now, now, now}).ahead = 4
	case 8: // the last answer, and the client goes on talking
		k := say(w, 0, {now, now, now})
		k.ahead = 3
		k.wants[0].close = false
		w.config.buffer_size = 32
		w.f.receive_buffer = 40
	case 9: // something that is no request, and more behind it
		say(w, 0, {.Broken, now}).ahead = 2
		w.f.receive_buffer = 50
	case 10: // the client wants the connection to end, and does not wait for that
		k := say(w, 0, {now, big}, true)
		k.ahead = 2
		w.f.send_buffer = 64
	case 11: // it stops to read in the middle of a long answer
		say(w, 0, {big}).stuck_at = 10
		w.f.send_buffer = 64
		w.clients[0].window = 32
	case 12: // it writes slowly, but in time
		k := say(w, 0, {echo})
		k.pace, k.gap = 30, 2500
		w.config.buffers, w.config.buffer_size = 1, 16
	case 13: // a head that is too long, in pieces
		k := say(w, 0, {.Long_Head})
		k.pace, k.gap = 100, 10
	case 14: // two clients, one descriptor, and the first one keeps it for a while
		say(w, 0, {now}).stays = 500
		say(w, 10, {now, now})
		w.f.descriptors = 1
	case 15: // it has to stop at the moment when somebody comes
		say(w, 0, {now})
		say(w, 150, {now})
		w.f.stop_at = 1150
	case 16: // for a while the system has no files
		say(w, 0, {now})
		w.f.short_from, w.f.short_to, w.f.short_of = 1000, 4000, io.NO_FILES
	case 17: // the last answer, a client that has said everything, and the next one waits for its descriptor
		say(w, 0, {now}, true).half = true
		say(w, 10, {now})
		w.f.descriptors = 1
	case 18: // five ask somebody else, and the answers come in another order
		for takes, i in ([5]int{4000, 7000, 10_000, 13_000, 1000}) { say(w, i64(i), {wait}, takes = takes) }
		w.config.slots, w.config.buffers = 5, 5
	case 19: // one waits for a word before its body, and another one comes in between
		say(w, 0, {.Waits, now}).ahead = 2
		say(w, 300, {now})
	case 20: // the server has to stop, one client takes a little now and then, and another one has said half of something
		k := say(w, 0, {big})
		k.eats, k.chews, k.window = 10, 3000, 32
		say(w, 20, {echo}).breaks_at = 90
		w.f.send_buffer, w.f.stop_at, w.config.stop_us = 64, 1500, 8000
	case 21: // it is gone just when the server says that nothing more comes
		k := say(w, 0, {.Broken, now})
		k.ahead, k.pace, k.gap = 2, k.wants[0].end, 2
		k.breaks_at = k.wants[0].end + 1
	case 22: // the client is gone, and then its answer comes. The next one has the place by then
		say(w, 0, {wait}, takes = 3000).breaks_at = 40
		say(w, 200, {wait, now}, takes = 4000)
		w.config.slots = 1
	case 23: // only the head is wanted, and then a long answer behind it
		say(w, 0, {.Head_Of_Big, big, now}).ahead = 3
	case 24: // two ask the database of their thread
		say(w, 0, {.Ask, .Ask}); say(w, 10, {.Ask})
		w.f.breaks = 1
	case 25: // it answers at the moment when nobody wants to wait any longer
		say(w, 0, {.Ask, now}, takes = 3800)
	case 26: // two threads, and two clients
		say(w, 0, {now}); say(w, 10, {now})
		w.f.threads = 2
	case 27: // two threads and one descriptor: whoever leaves one of them makes room at the other
		say(w, 0, {now}); say(w, 10, {now}); say(w, 20, {now})
		w.f.threads, w.f.descriptors = 2, 1
	case 28: // two threads with one place each, and somebody comes when the last one leaves
		say(w, 0, {now}).stays = 5000
		say(w, 10, {now})
		say(w, 30_000, {now}).follows = 2
		w.f.threads, w.config.slots = 2, 1
	case 29: // two threads have to stop when somebody comes
		say(w, 0, {now}); say(w, 150, {now})
		w.f.threads, w.f.stop_at = 2, 1150
	case 30: // two doors
		say(w, 0, {now}); say(w, 10, {now}).door = 1
		w.f.doors, w.f.stop_at = 2, 1400
	case 31: // somebody does anything with the loop of the only thread
		w.f.busybody, w.f.deeds = 6, "0.24.6"
	case 32: // or with those of two, and they have to stop meanwhile
		w.f.threads, w.f.busybody, w.f.deeds, w.f.stop_at = 2, 4, "4206", 1200
	case 33: // a thread that somebody needs has to stop
		say(w, 0, {now})
		w.f.holds, w.f.stop_at, w.config.stop_us = 1, 1300, 8000
	case 34: // the answer comes from another thread when the server has to stop
		say(w, 0, {wait, now}).ahead = 2
		say(w, 10, {wait})
		w.f.threads, w.f.stop_at = 2, 1400
	case 35: // somebody waits for a line in both ways, and the server has something to do as well
		say(w, 0, {.Ask}); say(w, 100, {now})
		w.f.breaks, w.f.no_waits, w.f.busybody, w.f.deeds = 1, 1, 2, "46"
	case 36: // he waits for something, and takes it back at once
		w.f.busybody, w.f.deeds = 4, "4747"
	case 37: // he watches a line, takes that back while he is called, and puts something off
		w.f.busybody, w.f.deeds = 5, "6.700"
	case 38: // many times, and most of them are taken back
		w.f.busybody, w.f.deeds = 10, "222277722."
	case 39: // two lines are watched, and one of them says something in every round
		say(w, 0, {now})
		w.f.no_waits, w.f.busybody, w.f.deeds = 1, 4, "664."
	// With TLS
	case 40: // two requests at once
		say(w, 0, {now, now}).ahead = 2
		speak_tls(w)
	case 41: // an answer that comes later, in pieces
		say(w, 0, {wait, big}, true)
		w.f.send_buffer = 200
		speak_tls(w)
	case 42: // the second one comes back with the ticket of the first one, and has to send another key
		say(w, 0, {now}); say(w, 2000, {now})
		speak_tls(w, shares = 0)
	case 43: // new keys between the records
		say(w, 0, {now, now, now}).ahead = 3
		w.f.new_keys = 1
		speak_tls(w, most_records = 1)
	case 44: // the client reads slowly, and somebody else is asked for an answer, when somebody changes a bit
		k := say(w, 0, {now, wait, now})
		k.ahead, k.attack, k.attack_want = 3, .Flip, 2
		k.eats, k.chews, k.window = 40, 400, 40
		w.f.send_buffer = 100
		speak_tls(w)
	case 45: // the network ends in the middle of a record
		k := say(w, 0, {now, now})
		k.attack, k.attack_want = .Cut, 1
		speak_tls(w)
	case 46: // a proof that proves nothing, and data that comes too early
		say(w, 0, {now}).attack = .Wrong_Proof
		say(w, 200, {now}).attack = .Too_Early
		speak_tls(w)
	case 47: // somebody says half a hello, and then nothing. The server has to stop meanwhile
		say(w, 0, {now}).attack = .Silent
		say(w, 10, {now})
		w.f.stop_at = 1200
		speak_tls(w)
	case 48: // two doors, and only one of them has TLS. Two clients take the wrong one
		for door, i in ([4]int{0, 1, 0, 1}) { say(w, i64(50 * i), {now}).door = door }
		w.f.doors, w.config.slots = 2, 4
		speak_tls(w, {-1, 0})
		takes_the_wrong_door(w, 0); takes_the_wrong_door(w, 1)
		w.clients[1].secure = false
	case 49: // two doors, each with its own certificates, and somebody brings new ones when the clients come
		say(w, 0, {now}); say(w, 50, {now}).door = 1; say(w, 300, {now})
		w.f.doors, w.config.slots = 2, 3
		speak_tls(w, {0, 1})
		plan(w, 1150, .Renew, 0); plan(w, 1250, .Renew, 0)
	case 50: // a ticket of one thread is shown to the other one in the next period, and another one when it is too late
		say(w, 9000, {now}).stays = 15_000
		say(w, 21_000, {now}); say(w, 80_000, {now})
		w.f.threads = 2
		speak_tls(w, seconds = 20)
	case 51: // the server has to stop in the middle of a handshake
		say(w, 0, {now}); say(w, 100, {now, now}).think = 100
		w.f.stop_at = 1300
		speak_tls(w)
	case 52: // a body that stays, for a client that takes a little now and then, and longer than anybody waits for a handshake
		k := say(w, 0, {big, now})
		k.eats, k.chews, k.window = 30, 500, 60
		w.f.send_buffer = 60
		speak_tls(w)
	case 53: // three that do not even say hello as they should
		say(w, 0, {now}).attack = .Rubbish
		say(w, 100, {now}).attack = .Long_Hello
		say(w, 200, {now}).attack = .Only_H2
		w.config.slots = 3
		speak_tls(w)
	case 54: // a certificate that does not fit into one record
		say(w, 0, {now})
		speak_tls(w, {2, -1})
	case 55: // a client that takes a byte of the handshake now and then
		k := say(w, 0, {now})
		k.eats, k.chews, k.window = 4, 1000, 30
		w.f.send_buffer = 30
		speak_tls(w)
	case 56: // it asks for new keys again and again, gets them at once, and takes none of them
		k := say(w, 0, {echo, echo, echo})
		k.ahead, k.keen = 3, 20
		k.stuck_at, k.window = 450, 40
		w.f.send_buffer, w.f.receive_buffer = 64, 64
		speak_tls(w)
		w.tls.at_once = true
	case 57: // two of three leave the second door at the same moment, somebody comes in at the first one, and another one still waits at the second
		for _ in 0 ..< 3 { say(w, 0, {now}).door = 1 }
		for stays, i in ([3]i64{8000, 30_000, 8000}) { w.clients[i].stays = stays }
		say(w, 5000, {now}).door = 1
		// The descriptors are closed by then, and the thread that did it has not looked yet whether somebody waits.
		say(w, 8325, {now}).stays = 8000
		w.f.threads, w.f.doors, w.f.descriptors, w.f.behind = 2, 2, 3, 1
	case 58: // the third one comes with the ticket of the second one, and that one came with the ticket of the first one, who has seen a certificate long ago
		say(w, 0, {now}); say(w, 14_000, {now}); say(w, 30_000, {now})
		speak_tls(w, seconds = 20, longest = 24)
	case 59: // there is another certificate for this name when the second one comes back
		say(w, 0, {now}); say(w, 5000, {now})
		speak_tls(w, {1, -1})
		plan(w, 4000, .Renew, 0, 1)
	case 60: // the certificate for this name stays, another one changes, and the server makes its own keys
		say(w, 0, {now}); say(w, 5000, {now})
		speak_tls(w, {1, -1}, keys = .Own)
		for &c in w.clients { c.name = "nobody.test" }
		plan(w, 4000, .Renew, 0, 3)
	case 61: // nobody comes for a minute after there are new certificates
		say(w, 0, {now})
		w.f.threads, w.f.minutes = 2, 2
		speak_tls(w, seconds = 20)
		plan(w, 4000, .Renew, 0, 2)
	case 62: // one says another hello the second time, and the other one says something in the middle of a message
		say(w, 0, {now}).attack = .Other_Hello
		say(w, 100, {now, now}).attack = .In_Between
		speak_tls(w, shares = 0)
	case 63: // the answers to new keys are in the way of a request that is whole, for longer than one may take. Behind it is the first half of the next one
		k := say(w, 0, {echo, now})
		k.ahead, k.keen = 2, 1
		k.pace, k.gap, k.window, k.chews = 460, 8000, 500, 9000
		w.f.send_buffer, w.config.out_max = 200, 40
		speak_tls(w)
		w.tls.at_once = true
	case 64: // somebody waits long for an answer, and breaks the rules meanwhile
		k := say(w, 0, {wait, now}, takes = 15_000)
		k.ahead, k.attack, k.attack_want = 2, .Flip, 1
		speak_tls(w)
	case 65: // as 21, and the kernel never says by itself that a client is gone
		k := say(w, 0, {.Broken, now})
		k.ahead, k.pace, k.gap = 2, k.wants[0].end, 2
		k.breaks_at = k.wants[0].end + 1
		if !w.f.by_ready { w.f.deaf = 100 }
	case 66: // somebody breaks the rules, and takes nothing any more, also not what is wrong with him
		k := say(w, 0, {big, now})
		k.ahead, k.attack, k.attack_want = 2, .Flip, 1
		k.stuck_at, k.window = 450, 40
		w.f.send_buffer, w.f.receive_buffer = 64, 64
		speak_tls(w)
	// With somebody else
	case 67: // the second request is for him, and more has come behind it
		say(w, 0, {now, .Elsewhere, now}).ahead = 3
	case 68: // his has a body that is too long for the server, and all of it comes in pieces
		k := say(w, 0, {.Elsewhere_With_A_Body})
		k.pace, k.gap = 25, 40
	case 69: // the next client gets the number of the descriptor that he has closed
		say(w, 0, {.Elsewhere}); say(w, 1500, {now, big})
		w.config.slots, w.f.descriptors = 1, 1
	case 70: // a long answer is still on its way to a client that reads slowly, and then one that comes later
		k := say(w, 0, {big, wait, .Elsewhere})
		k.ahead, k.eats, k.chews, k.window = 3, 20, 200, 32
		w.f.send_buffer = 64
	case 71: // the client has said everything
		say(w, 0, {now, .Elsewhere}).half = true
	case 72: // it is gone right behind its request, and the server has to stop
		say(w, 0, {.Elsewhere}).breaks_at = 40
		say(w, 100, {.Elsewhere})
		w.f.stop_at = 1250
	case 74: // a body comes so slowly that it takes longer than a short one may, and still fast enough
		k := say(w, 0, {echo, now})
		k.pace, k.gap = 30, 4500
		w.config.pace = 5000
	case 73: // nobody else has the keys
		say(w, 0, {now, .Elsewhere})
		speak_tls(w)
	// With a line
	case 75: // six want much, and there is one buffer. Then somebody comes who wants one thing
		for _ in 0 ..< 6 { say(w, 0, {now, now, now, now, now, now}).ahead = 6 }
		say(w, 150, {now}).fair = 7
		one_at_a_time(w, 40)
	case 76: // the other way round: one wants much, and all the time others come who want one thing
		k := say(w, 0, {now, now, now, now})
		k.ahead, k.fair = 4, 17
		for i in 0 ..< 20 { say(w, i64(i / 2) * 10, {now}) }
		one_at_a_time(w, 40)
	case 77: // six want much, and all of it is there when it is their turn. Somebody comes together with them, and somebody else later
		for _ in 0 ..< 6 { say(w, 0, {now, now, now, now, now, now}).ahead = 6 }
		say(w, 20, {now}).fair = 16
		say(w, 120, {now}).fair = 7
		one_at_a_time(w, 512)
	case 78: // one is there already, and says everything at once and that nothing more comes, when others stand in the line
		k := say(w, 0, {now, now, now})
		k.ahead, k.half, k.write_at = 3, true, 1060
		for _ in 0 ..< 4 { say(w, 0, {now, now, now, now, now, now}).ahead = 6 }
		one_at_a_time(w, 512)
	case 79: // everybody stands there for longer than anybody may be silent
		for _ in 0 ..< 12 { k := say(w, 0, {now, now}); k.ahead, k.stays = 2, 40_000 }
		one_at_a_time(w, 512)
		w.f.takes, w.f.tolerance, w.config.idle_us = 1000, 9000, 4000
	case 80: // fourteen come at once, each of them for one thing, and then one more
		for _ in 0 ..< 14 { say(w, 0, {now}) }
		say(w, 15, {now}).fair = 8
		one_at_a_time(w, 40)
	case 81: // four come at once, and then one after the other, as fast as anybody can answer
		for _ in 0 ..< 4 { say(w, 0, {now}).fair = 9 }
		for i in 0 ..< 11 { say(w, i64(i + 1) * 10, {now}) }
		one_at_a_time(w, 40)
	}
}

// one_at_a_time: there is one buffer, and in a round one has his turn, with one request. That takes longer than it takes a client to say it.
@(private)
one_at_a_time :: proc(w: ^World, piece: int) {
	w.config.slots, w.config.buffers, w.config.buffer_size, w.config.piece = 24, 1, 512, piece
	w.config.calls, w.config.in_a_turn, w.config.rounds, w.config.late_us = 1, 1, 1, 20
	w.f.takes, w.f.net, w.f.stall, w.f.cut, w.f.per_call, w.f.dense = 10, 1, 0, 0, 0, false
}

@(private)
speak_tls :: proc(w: ^World, sets := [MOST_DOORS]int{0, -1}, shares := 1, seconds: i64 = 1000, longest: i64 = 0, most_records := 0, keys := Keys.Same) {
	begin_tls(w, 7, sets, keys, seconds, longest, most_records)
	w.f.wall = 1
	for &c, i in w.clients { if c.name = "a.test"; w.tls.sides[c.door] != nil { speak_as(w, i, 0, shares, 0, 0) } }
}

@(private)
say :: proc(w: ^World, after: i64, kinds: []Want_Kind, closes := false, takes := 300) -> ^Client {
	who := len(w.clients)
	append(&w.clients, Client{breaks_at = -1, stuck_at = -1, ahead = 1, pace = 1 << 20, eats = 1 << 20, window = 4096})
	c := &w.clients[who]
	b := strings.builder_from_slice(w.paper[:])
	text: [32]u8
	for kind, i in kinds {
		id := u32(who * 16 + i + 1)
		k := Want{kind = kind, id = id, status = 200, begin = strings.builder_len(b), close = closes && i == len(kinds) - 1}
		last := "connection: close\r\n" if k.close else ""
		#partial switch kind {
		case .Now:  k.n = len(fmt.bprintf(text[:], "now %d", id)); fmt.sbprintf(&b, "GET /now/%d HTTP/1.1\r\nhost: a\r\n%s\r\n", id, last)
		case .Wait: k.n = len(fmt.bprintf(text[:], "wait %d", id)); fmt.sbprintf(&b, "GET /wait/%d/%d HTTP/1.1\r\nhost: a\r\n\r\n", takes, id)
		case .Ask:  k.n = len(fmt.bprintf(text[:], "ask %d", id)); fmt.sbprintf(&b, "GET /ask/%d/%d HTTP/1.1\r\nhost: a\r\n\r\n", takes, id)
		case .Big, .Head_Of_Big: k.n = 90; fmt.sbprintf(&b, "%s /big/90/%d HTTP/1.1\r\nhost: a\r\n%s\r\n", "GET" if kind == .Big else "HEAD", id, last)
		case .Waits:
			k.n = 30
			fmt.sbprintf(&b, "POST /echo HTTP/1.1\r\nhost: a\r\nexpect: 100-continue\r\ncontent-length: 30\r\n\r\n")
			k.pause = strings.builder_len(b)
			for j in 0 ..< k.n { strings.write_byte(&b, big_byte(id, j)) }
		case .Elsewhere: k.n = len(fmt.bprintf(text[:], "elsewhere %d", id)); fmt.sbprintf(&b, "GET /elsewhere/%d HTTP/1.1\r\nhost: a\r\n\r\n", id)
		case .Elsewhere_With_A_Body:
			k.n = len(fmt.bprintf(text[:], "elsewhere %d", id))
			fmt.sbprintf(&b, "POST /elsewhere/%d HTTP/1.1\r\nhost: a\r\ncontent-length: 210\r\n\r\n", id)
			for j in 0 ..< 210 { strings.write_byte(&b, big_byte(id, j)) }
		case .Broken: k.status = 400; strings.write_string(&b, "GET /now/1 HTTP/1.1\r\nho st: a\r\n\r\n")
		case .Long_Head:
			k.status = 431
			strings.write_string(&b, "GET /now/1 HTTP/1.1\r\nhost: a\r\nx: ")
			for _ in 0 ..< 170 { strings.write_byte(&b, 'x') }
			strings.write_string(&b, "\r\n\r\n")
		case .Echo:
			k.n = 70
			fmt.sbprintf(&b, "POST /echo HTTP/1.1\r\nhost: a\r\ncontent-length: 70\r\n\r\n")
			k.body_at = strings.builder_len(b)
			for j in 0 ..< k.n { strings.write_byte(&b, big_byte(id, j)) }
		}
		k.end = strings.builder_len(b)
		append(&c.wants, k)
	}
	append(&c.script, strings.to_string(b))
	plan(w, 1000 + after, .Connect, who)
	return c
}
