// package script has small questions about a kernel, which the real one and the pretended one both get.
package script

import "core:fmt"
import "core:strings"
import io "../../io"

Ask     :: struct { kind: io.Kind, name: u32, size, most: int, target: io.Kind, of: u32, now, both, out, stays: bool }   // the server wants something
Write   :: struct { size: int }                                                       // the client sends
End     :: struct {}                                                                  // and sends nothing more
Break   :: struct {}                                                                  // it is gone, with a reset
Read    :: struct {}                                                                  // it reads what is there
Quiet   :: struct {}                                                                  // until nothing happens any more
Now     :: struct {}                                                                  // everything until here goes to the kernel at once
Buffers :: struct { count: int }
Fill    :: struct {}                                                                  // the server sends until there is no room for a single byte
Come    :: struct {}                                                                  // somebody connects. This and what follows only with `door`
Room    :: struct { count: int }                                                      // so many descriptors are free from now on
Take    :: struct {}                                                                  // the server reads what is there by itself, with calls of its own
Gone    :: struct {}                                                                  // and closes the descriptor by itself
Step    :: union { Ask, Write, End, Break, Read, Quiet, Now, Buffers, Fill, Come, Room, Take, Gone }

// With `door` nobody is there at first, and a request for a connection is for the one that came in last. With `file` it is for a file.
Script :: struct { name: string, steps: []Step, small, door, file: bool, times: int }
End_Kind :: enum { Open, End, Reset }

RECV :: Ask{kind = .Recv, name = 1}
AGAIN :: Ask{kind = .Recv, name = 2}
PIECE   :: Ask{kind = .Recv, name = 1, most = 4}        // of so many bytes
PIECE_2 :: Ask{kind = .Recv, name = 2, most = 4}
PIECE_3 :: Ask{kind = .Recv, name = 3, most = 4}
STOP :: Ask{kind = .Cancel, name = 1, target = .Recv, of = 1}
ALL_OF_IT :: Ask{kind = .Cancel, name = 2}
ACCEPT :: Ask{kind = .Accept, name = 1}
NO_MORE :: Ask{kind = .Cancel, name = 1, target = .Accept, of = 1}
UNREAD :: Ask{kind = .Unread, name = 1}
UNTAKEN :: Ask{kind = .Untaken, name = 1}
BOTH :: Ask{kind = .Shutdown, name = 1, both = true}
// These are for a descriptor that is not a client's. The server is only told that it can read, or write.
WAIT      :: Ask{kind = .Wait, name = 1}
WAIT_2    :: Ask{kind = .Wait, name = 2}
WRITING   :: Ask{kind = .Wait, name = 1, out = true}
WRITING_2 :: Ask{kind = .Wait, name = 2, out = true}
WATCH     :: Ask{kind = .Wait, name = 1, stays = true}
TAKE_BACK :: Ask{kind = .Unwait, name = 1, target = .Wait, of = 1}

ALL := []Script {
	{name = "data, more, end",               steps = {Buffers{4}, RECV, Quiet{}, Write{5}, Quiet{}, Write{3}, Quiet{}, End{}, Quiet{}}},
	{name = "data and end at once",          steps = {Buffers{4}, RECV, Quiet{}, Write{5}, End{}, Quiet{}}},
	{name = "armed after everything",        steps = {Buffers{4}, Write{5}, End{}, RECV, Quiet{}}},
	{name = "again after the end",           steps = {Buffers{4}, End{}, RECV, Quiet{}, AGAIN, Quiet{}}},
	{name = "no buffer",                     steps = {RECV, Quiet{}, Write{5}, Quiet{}}},
	{name = "more than the buffers",         steps = {Buffers{2}, Write{150}, RECV, Quiet{}, Buffers{1}, AGAIN, Quiet{}}},
	{name = "piece by piece",                steps = {Buffers{4}, Write{10}, Quiet{}, PIECE, Quiet{}, PIECE_2, Quiet{}, PIECE_3, Quiet{}}},
	{name = "a piece that is all",           steps = {Buffers{4}, Write{4}, Quiet{}, PIECE, Quiet{}, PIECE_2, Quiet{}, Write{1}, Quiet{}}},
	{name = "a piece, and nothing is there", steps = {Buffers{4}, PIECE, Quiet{}, Write{10}, Quiet{}, AGAIN, Quiet{}}},
	{name = "a piece, and no buffer",        steps = {PIECE, Quiet{}, Write{10}, Quiet{}, Buffers{1}, PIECE_2, Quiet{}}},
	{name = "a piece, and the end after it", steps = {Buffers{4}, Write{6}, End{}, Quiet{}, PIECE, Quiet{}, PIECE_2, Quiet{}, PIECE_3, Quiet{}}},
	{name = "a piece after a reset",         steps = {Buffers{4}, Write{10}, Quiet{}, Break{}, Quiet{}, PIECE, Quiet{}, PIECE_2, Quiet{}}},
	{name = "cancel a piece",                steps = {Buffers{4}, PIECE, Quiet{}, STOP, Quiet{}, Write{5}, Quiet{}, AGAIN, Quiet{}}},
	{name = "pieces from two buffers",       steps = {Buffers{2}, Write{100}, Quiet{}, Ask{kind = .Recv, name = 1, most = 40}, Quiet{}, Ask{kind = .Recv, name = 2, most = 40}, Quiet{}, AGAIN, Quiet{}}},
	{name = "reset, nothing before",         steps = {Buffers{4}, RECV, Quiet{}, Break{}, Quiet{}}},
	{name = "reset after data",              steps = {Buffers{4}, RECV, Quiet{}, Write{5}, Quiet{}, Break{}, Quiet{}}},
	{name = "reset right after data",        steps = {Buffers{4}, RECV, Quiet{}, Write{5}, Break{}, Quiet{}}, times = 2000},
	{name = "reset before it is armed",      steps = {Buffers{4}, Write{5}, Break{}, Quiet{}, RECV, Quiet{}, AGAIN, Quiet{}}},
	{name = "asked again after a reset",     steps = {Buffers{4}, RECV, Quiet{}, Write{5}, Break{}, Quiet{}, STOP, Quiet{}, AGAIN, Quiet{}}, times = 2000},
	{name = "cancel",                        steps = {Buffers{4}, RECV, Quiet{}, STOP, Quiet{}}},
	{name = "cancel nothing",                steps = {STOP, Quiet{}}},
	{name = "cancel while data comes",       steps = {Buffers{4}, RECV, Quiet{}, Write{5}, STOP, Quiet{}, AGAIN, Quiet{}}},
	{name = "cancel with the receive",       steps = {Buffers{4}, Write{5}, RECV, STOP, Quiet{}, AGAIN, Quiet{}}},
	{name = "cancel everything",             steps = {Buffers{4}, RECV, Ask{kind = .Send, name = 1, size = 1 << 20}, Quiet{}, ALL_OF_IT, Quiet{}}, small = true},
	{name = "send",                          steps = {Ask{kind = .Send, name = 1, size = 5}, Quiet{}, Read{}}},
	{name = "send after the client's end",   steps = {End{}, Quiet{}, Ask{kind = .Send, name = 1, size = 5}, Quiet{}, Read{}}},
	{name = "send after a reset",            steps = {Break{}, Quiet{}, Ask{kind = .Send, name = 1, size = 5}, Quiet{}, Ask{kind = .Send, name = 2, size = 5}, Quiet{}}},
	{name = "send after shutdown",           steps = {Ask{kind = .Shutdown, name = 1}, Quiet{}, Ask{kind = .Send, name = 1, size = 5}, Quiet{}, Read{}}},
	{name = "send and shutdown at once",     steps = {Ask{kind = .Send, name = 1, size = 5}, Ask{kind = .Shutdown, name = 1}, Quiet{}, Read{}}},
	{name = "shutdown after a reset",        steps = {Break{}, Quiet{}, Ask{kind = .Shutdown, name = 1}, Quiet{}}},
	{name = "close",                         steps = {Ask{kind = .Close, name = 1}, Quiet{}, Read{}}},
	{name = "close with a receive armed",    steps = {Buffers{4}, RECV, Quiet{}, Ask{kind = .Close, name = 1}, Quiet{}, Read{}, STOP, Quiet{}, Read{}}},
	{name = "close with unread data",        steps = {Write{5}, Quiet{}, Ask{kind = .Close, name = 1}, Quiet{}, Read{}}},
	{name = "answer, close, unread data",    steps = {Write{5}, Quiet{}, Ask{kind = .Send, name = 1, size = 5}, Quiet{}, Ask{kind = .Close, name = 1}, Quiet{}, Read{}}},
	{name = "data after the close",          steps = {Ask{kind = .Send, name = 1, size = 5}, Quiet{}, Ask{kind = .Close, name = 1}, Quiet{}, Write{5}, Quiet{}, Read{}}},
	{name = "shutdown and close at once",    steps = {Ask{kind = .Shutdown, name = 1}, Ask{kind = .Close, name = 1}, Quiet{}, Read{}}, times = 500},
	{name = "how much is unread",            steps = {Buffers{4}, Write{5}, Quiet{}, UNREAD, Quiet{}, RECV, Quiet{}, Ask{kind = .Unread, name = 2}, Quiet{}}},
	{name = "unread, and the end behind it", steps = {Write{5}, End{}, Quiet{}, UNREAD, Quiet{}}},
	{name = "unread after a reset",          steps = {Write{5}, Break{}, Quiet{}, UNREAD, Quiet{}, Ask{kind = .Unread, name = 2}, Quiet{}}},
	{name = "unread while it comes",         steps = {Buffers{1}, RECV, Quiet{}, Write{150}, UNREAD, Quiet{}}, times = 500},
	{name = "armed and unread at once",      steps = {Buffers{4}, Write{150}, Quiet{}, RECV, UNREAD, Quiet{}}},
	{name = "unread after a reset, no data",  steps = {Break{}, Quiet{}, UNREAD, Quiet{}, Ask{kind = .Unread, name = 2}, Quiet{}}},
	{name = "unread, nobody has said that it is gone", steps = {Buffers{4}, RECV, Quiet{}, Write{5}, Break{}, Quiet{}, UNREAD, Quiet{}}, times = 500},
	{name = "nothing is untaken",            steps = {Ask{kind = .Send, name = 1, size = 5}, Quiet{}, UNTAKEN, Quiet{}}},
	{name = "both ways, a receive waits",    steps = {Buffers{4}, RECV, Quiet{}, BOTH, Quiet{}, Read{}}},
	{name = "both ways, unread data",        steps = {Buffers{4}, Write{5}, Quiet{}, RECV, BOTH, Quiet{}}},
	{name = "both ways, a send waits",       steps = {Fill{}, Ask{kind = .Send, name = 1, size = 5}, Quiet{}, BOTH, Quiet{}}, small = true},
	{name = "both ways after a reset",       steps = {Buffers{4}, RECV, Quiet{}, Write{5}, Break{}, Quiet{}, BOTH, Quiet{}}, times = 500},
	{name = "data, and both ways at once",   steps = {Buffers{4}, RECV, Quiet{}, Write{5}, BOTH, Quiet{}, Ask{kind = .Shutdown, name = 2, both = true}, Quiet{}}, times = 500},
	{name = "data, a reset, both ways at once", steps = {Buffers{4}, RECV, Quiet{}, Write{5}, Break{}, BOTH, Quiet{}, Ask{kind = .Shutdown, name = 2, both = true}, Quiet{}}, times = 500},
	{name = "one way, then both",            steps = {Buffers{4}, RECV, Quiet{}, Ask{kind = .Shutdown, name = 1}, Quiet{}, Ask{kind = .Shutdown, name = 2, both = true}, Quiet{}}},
	{name = "a send that does not wait",     steps = {Ask{kind = .Send, name = 1, size = 5, now = true}, Quiet{}, Read{}}},
	{name = "a send that would have to wait", steps = {Fill{}, Ask{kind = .Send, name = 1, size = 5, now = true}, Quiet{}}, small = true},
	{name = "waits, is canceled, asks again", steps = {Fill{}, Ask{kind = .Send, name = 1, size = 5}, Quiet{}, Ask{kind = .Cancel, name = 1, target = .Send, of = 1}, Quiet{}, Ask{kind = .Send, name = 2, size = 5, now = true}, Quiet{}}, small = true},
	{name = "accept, one comes",             door = true, steps = {ACCEPT, Quiet{}, Come{}, Quiet{}}},
	{name = "accept, one is there",          door = true, steps = {Come{}, ACCEPT, Quiet{}}},
	{name = "accept, two come",              door = true, steps = {ACCEPT, Quiet{}, Come{}, Come{}, Quiet{}}},
	{name = "accept, two are there",         door = true, steps = {Come{}, Come{}, ACCEPT, Quiet{}}},
	{name = "accept, gone before",           door = true, steps = {Buffers{4}, Come{}, Break{}, Quiet{}, ACCEPT, Quiet{}, AGAIN, Quiet{}}},
	{name = "accept, gone with data",        door = true, steps = {Buffers{4}, Come{}, Write{5}, Break{}, Quiet{}, ACCEPT, Quiet{}, AGAIN, Quiet{}}},
	{name = "no descriptor, nobody comes",   door = true, steps = {Room{0}, ACCEPT, Quiet{}}},
	{name = "no descriptor, one is there",   door = true, steps = {Room{0}, Come{}, ACCEPT, Quiet{}}},
	{name = "one descriptor, two come",      door = true, steps = {Room{1}, ACCEPT, Quiet{}, Come{}, Come{}, Quiet{}}},
	{name = "one descriptor, two are there", door = true, steps = {Room{1}, Come{}, Come{}, ACCEPT, Quiet{}}},
	{name = "no more, nobody comes",         door = true, steps = {ACCEPT, Quiet{}, NO_MORE, Quiet{}}},
	{name = "no more, while one comes",      door = true, steps = {ACCEPT, Quiet{}, Come{}, NO_MORE, Quiet{}}, times = 500},
	{name = "no more, at once",              door = true, steps = {Come{}, ACCEPT, NO_MORE, Quiet{}}, times = 500},
	{name = "wait, something comes",         steps = {WAIT, Quiet{}, Write{5}, Quiet{}}},
	{name = "wait, it is there",             steps = {Write{5}, Quiet{}, WAIT, Quiet{}}},
	{name = "wait, the end comes",           steps = {WAIT, Quiet{}, End{}, Quiet{}}},
	{name = "wait, a reset comes",           steps = {WAIT, Quiet{}, Break{}, Quiet{}}},
	{name = "wait again, nobody has read",   steps = {WAIT, Quiet{}, Write{5}, Quiet{}, WAIT_2, Quiet{}}},
	{name = "wait again, it was read",       steps = {WAIT, Quiet{}, Write{5}, Quiet{}, Take{}, WAIT_2, Quiet{}, Write{5}, Quiet{}}},
	{name = "wait to write, there is room",  steps = {WRITING, Quiet{}}},
	{name = "wait to write, no room",        steps = {Fill{}, WRITING, Quiet{}, Read{}, Quiet{}}, small = true},
	{name = "wait to write, a reset comes",  steps = {Fill{}, WRITING, Quiet{}, Break{}, Quiet{}}, small = true},
	{name = "wait to write, the end comes",  steps = {Fill{}, WRITING, Quiet{}, End{}, Quiet{}}, small = true},
	{name = "wait, taken back",              steps = {WAIT, Quiet{}, TAKE_BACK, Quiet{}, Write{5}, Quiet{}}},
	{name = "wait, taken back at once",      steps = {WAIT, TAKE_BACK, Quiet{}}, times = 500},
	{name = "wait, taken back while it comes", steps = {WAIT, Quiet{}, Write{5}, TAKE_BACK, Quiet{}}, times = 500},
	{name = "nothing to take back",          steps = {TAKE_BACK, Quiet{}}},
	{name = "wait for what is closed",       steps = {Gone{}, WAIT, Quiet{}}},
	{name = "wait, taken back and closed",   steps = {WAIT, Quiet{}, TAKE_BACK, Gone{}, Quiet{}, Read{}}},
	{name = "two ways at once",              steps = {Write{5}, Quiet{}, WAIT, WRITING_2, Quiet{}}},
	{name = "two ways, one is told",         steps = {Fill{}, WAIT, WRITING_2, Quiet{}, Write{5}, Quiet{}, Read{}, Quiet{}}, small = true},
	{name = "two ways, one is taken back",   steps = {Fill{}, WAIT, WRITING_2, Quiet{}, TAKE_BACK, Quiet{}, Write{5}, Quiet{}, Read{}, Quiet{}}, small = true},
	{name = "watch",                         steps = {WATCH, Quiet{}, Write{5}, Quiet{}, Take{}, Quiet{}, Write{3}, Quiet{}}},
	{name = "watch, taken back",             steps = {WATCH, Quiet{}, Write{5}, Quiet{}, TAKE_BACK, Quiet{}}},
	{name = "watch, and wait to write",      steps = {Fill{}, WATCH, WRITING_2, Quiet{}, Read{}, Quiet{}, Write{5}, Quiet{}, Take{}, Quiet{}}, small = true},
	{name = "the number is somebody else's", door = true, steps = {ACCEPT, Come{}, Quiet{}, WAIT, Write{5}, Quiet{}, Gone{}, Come{}, Quiet{}, WAIT_2, Quiet{}, Write{5}, Quiet{}}},
	{name = "a file",                        file = true, steps = {WAIT, Quiet{}}},
	{name = "a file to write",               file = true, steps = {WRITING, Quiet{}}},
}

// write_down adds a completion to a line. How the bytes were cut does not matter, only how many came in a row.
write_down :: proc(line: ^strings.Builder, c: io.Completion) {
	if c.user.kind == .Stray { return }
	res := int(c.res)
	if c.user.kind == .Cancel && res >= 0 { res = 0 }   // the real one says how many
	s := strings.to_string(line^)
	name := fmt.tprintf("%v%d ", c.user.kind, c.user.slot)
	if c.user.kind == .Wait {
		// What is said again each time that somebody looks is written down once. The real one says what can be done, and not only that.
		text := fmt.tprintf("%s%s%s", name, "ready" if res > 0 else fmt.tprint(res), ", more" if .More in c.flags else "")
		if .More in c.flags && strings.has_suffix(s, text) { return }
		fmt.sbprintf(line, "%s%s", "; " if len(s) > 0 else "", text)
		return
	}
	if c.user.kind == .Recv && res > 0 {
		// Bytes for the same receive go into the piece before.
		if i := strings.last_index(s, "; "); i < 0 || true {
			from := i + 2 if i >= 0 else 0
			last := s[from:]
			if strings.has_prefix(last, name) && strings.has_suffix(last, " bytes") {
				n := 0
				for r in last[len(name):] { if r < '0' || r > '9' { break }; n = n * 10 + int(r - '0') }
				resize(&line.buf, from)
				fmt.sbprintf(line, "%s%d bytes", name, n + res)
				if .More not_in c.flags { strings.write_string(line, ended(c)) }
				return
			}
		}
	}
	if len(s) > 0 { strings.write_string(line, "; ") }
	switch {
	case c.user.kind == .Recv && res > 0: fmt.sbprintf(line, "%s%d bytes", name, res)
	case c.user.kind == .Accept && res >= 0: fmt.sbprintf(line, "%ssomebody", name)
	case c.user.kind == .Send && res > 0: fmt.sbprintf(line, "%staken", name)
	case: fmt.sbprintf(line, "%s%d", name, res)
	}
	if (c.user.kind == .Recv || c.user.kind == .Accept) && .More not_in c.flags { strings.write_string(line, ended(c)) }
}

@(private)
ended :: proc(c: io.Completion) -> string { return ", ended, more is there" if .Rest in c.flags else ", ended" }

// How much goes into a kernel until nothing fits any more is no question here.
read_name :: proc(n: int, end: End_Kind, filled := false) -> string { return fmt.tprintf("; [client has some, %v]", end) if filled else fmt.tprintf("; [client has %d, %v]", n, end) }
