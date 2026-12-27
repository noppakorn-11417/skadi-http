// The bell between two threads: a queue in memory, and a system call only when the other thread sleeps. It is the fastest
// way that the trials found (11 ns for a message), and the easiest to get wrong: when both look at the same moment, the
// message lies there and nobody wakes up. No test finds that for sure, so this goes through every order there is.
//
// A processor may keep what it writes for itself for a while. So each thread has a list of writes that the others do not
// see yet, and each of them comes out at any time: writes to different places in any order, unless one is a `release`,
// which waits for all before it. A fence waits until the list is empty. Reading ahead is not in the model.
//
//	bell            every version, every order
//	bell real       the wrong one on this machine, to see that it is no theory
package bell

import "core:fmt"
import "core:os"
import "core:sync"
import "core:thread"
import "core:time"

MESSAGES :: 3

Version :: struct {
	name:            string,
	fence_send:      bool,   // between the message and the look at `asleep`
	fence_sleep:     bool,   // between `asleep` and the last look at the queue
	look_again:      bool,   // the last look at the queue before sleeping
	release:         bool,   // the message can be seen before the number that says so
	takes_the_flag:  bool,   // whoever rings takes `asleep` back, so that the next one does not ring too
}

VERSIONS := []Version {
	{"as skadi wants it", true, true, true, true, true},
	{"the same, and the sender leaves the flag", true, true, true, true, false},
	{"no fence before the sender looks", false, true, true, true, true},
	{"no fence before the sleeper looks", true, false, true, true, true},
	{"the sleeper does not look again", true, true, false, true, true},
	{"the number may be seen before the message", true, true, true, false, true},
}

Place :: enum u8 { Asleep, Tail1, Tail2, Slot }      // one tail for each sender. Slot + n is the n-th message of the first one
Write :: struct { place: u8, value: u8, release: bool }

SENDERS_MOST :: 2
ROOM :: 4              // so many writes a thread can keep for itself. With a full list it has to wait
PLACES :: 3 + SENDERS_MOST * MESSAGES

State :: struct {
	memory: [PLACES]u8,
	bell:   u8,                                       // how often it was rung and not heard
	lists:  [SENDERS_MOST + 1][ROOM]Write,
	length: [SENDERS_MOST + 1]u8,
	at:     [SENDERS_MOST + 1]u8,                     // where each thread is in its program
	count:  [SENDERS_MOST + 1]u8,                     // messages sent, or for the sleeper: which queue it looks at
	seen:   [SENDERS_MOST]u8,                         // messages taken
}

SLEEPER :: SENDERS_MOST

Result :: struct { states: int, lost, garbage: bool, rings: int }

explore :: proc(v: Version, senders: int) -> (r: Result) {
	known: map[State]bool; defer delete(known)
	todo: [dynamic]State; defer delete(todo)
	first: State
	append(&todo, first)
	known[first] = true
	next :: proc(s: State, known: ^map[State]bool, todo: ^[dynamic]State) { if s not_in known^ { known^[s] = true; append(todo, s) } }
	// A thread sees its own writes first.
	read :: proc(s: ^State, t: int, place: int) -> u8 {
		for i := int(s.length[t]) - 1; i >= 0; i -= 1 { if int(s.lists[t][i].place) == place { return s.lists[t][i].value } }
		return s.memory[place]
	}
	write :: proc(s: ^State, t: int, place: int, value: u8, release := false) {
		s.lists[t][s.length[t]] = {u8(place), value, release}
		s.length[t] += 1
	}
	for len(todo) > 0 {
		s := pop(&todo)
		moved := false
		// One of the writes comes out.
		for t in 0 ..= SLEEPER {
			for i in 0 ..< int(s.length[t]) {
				w := s.lists[t][i]
				ok := !w.release || i == 0
				for j in 0 ..< i { if s.lists[t][j].place == w.place || s.lists[t][j].release && w.release { ok = false } }
				if !ok { continue }
				n := s
				n.memory[w.place] = w.value
				for j in i ..< int(s.length[t]) - 1 { n.lists[t][j] = n.lists[t][j + 1] }
				n.length[t] -= 1
				n.lists[t][n.length[t]] = {}
				next(n, &known, &todo)
				moved = true
			}
		}
		// Or a thread takes one step.
		for t in 0 ..< senders {
			if s.length[t] == ROOM { continue }
			n := s
			tail := int(Place.Tail1) + t
			slot := int(Place.Slot) + t * MESSAGES + int(s.count[t])
			switch s.at[t] {
			case 0: if s.count[t] == MESSAGES { continue }; write(&n, t, slot, 7); n.at[t] = 1
			case 1: write(&n, t, tail, s.count[t] + 1, v.release); n.at[t] = 2 if v.fence_send else 3
			case 2: if s.length[t] > 0 { continue }; n.at[t] = 3                      // the fence
			case 3: n.at[t] = 4 if read(&n, t, int(Place.Asleep)) == 1 else 5
			case 4:
				// Taking the flag is an exchange, which is a fence as well.
				if v.takes_the_flag {
					if s.length[t] > 0 { continue }
					if n.memory[Place.Asleep] == 1 { n.memory[Place.Asleep] = 0; n.bell += 1 }
				} else { n.bell += 1 }
				n.at[t] = 5
			case 5: n.count[t] += 1; n.at[t] = 0
			}
			next(n, &known, &todo)
			moved = true
		}
		{
			n := s
			q := int(s.count[SLEEPER])
			go := s.length[SLEEPER] < ROOM
			if !go { n.at[SLEEPER] = 9 }
			// It takes everything from every queue, says that it sleeps, looks once more, and sleeps.
			switch n.at[SLEEPER] {
			case 0:
				tail := read(&n, SLEEPER, int(Place.Tail1) + q)
				if s.seen[q] < tail {
					if n.memory[int(Place.Slot) + q * MESSAGES + int(s.seen[q])] != 7 { r.garbage = true }
					n.seen[q] += 1
				} else if q + 1 < senders { n.count[SLEEPER] += 1 } else { n.count[SLEEPER] = 0; n.at[SLEEPER] = 1 }
			case 1: write(&n, SLEEPER, int(Place.Asleep), 1); n.at[SLEEPER] = 2 if v.fence_sleep else 3
			case 2: if s.length[SLEEPER] > 0 { go = false } else { n.at[SLEEPER] = 3 }
			case 3:
				if !v.look_again { n.at[SLEEPER] = 4; break }
				if s.seen[q] < read(&n, SLEEPER, int(Place.Tail1) + q) { write(&n, SLEEPER, int(Place.Asleep), 0); n.count[SLEEPER] = 0; n.at[SLEEPER] = 0 }
				else if q + 1 < senders { n.count[SLEEPER] += 1 } else { n.count[SLEEPER] = 0; n.at[SLEEPER] = 4 }
			case 4:
				// Asleep, until somebody rings. A system call lets all writes out.
				if s.bell == 0 { go = false } else if s.length[SLEEPER] > 0 { go = false } else { n.bell -= 1; r.rings += 1; write(&n, SLEEPER, int(Place.Asleep), 0); n.at[SLEEPER] = 0 }
			}
			if go { next(n, &known, &todo); moved = true }
		}
		if !moved {
			// Nothing can happen any more. Has everything arrived?
			for t in 0 ..< senders { if s.seen[t] < MESSAGES { r.lost = true } }
		}
	}
	r.states = len(known)
	return
}

// real: the wrong one on this machine. Each of the two threads writes its own word and reads that of the other. When both
// read the old one, both would have gone the wrong way: the sender sees nobody asleep, the sleeper sees no message.
Pair :: struct { x: u32, _: [124]u8, y: u32, _: [124]u8, go: u32, _: [124]u8, a, b: u32, done: u32, fence: bool }

real :: proc(fence: bool) -> (both, rounds: int) {
	p := new(Pair); defer free(p)
	p.fence = fence
	ROUNDS :: 3_000_000
	other := thread.create_and_start_with_poly_data(p, proc(p: ^Pair) {
		for i in u32(1) ..= ROUNDS {
			for sync.atomic_load_explicit(&p.go, .Acquire) != i {}
			sync.atomic_store_explicit(&p.y, i, .Relaxed)
			if p.fence { sync.atomic_thread_fence(.Seq_Cst) }
			p.b = sync.atomic_load_explicit(&p.x, .Relaxed)
			sync.atomic_store_explicit(&p.done, i, .Release)
		}
	})
	for i in u32(1) ..= ROUNDS {
		sync.atomic_store_explicit(&p.go, i, .Release)
		sync.atomic_store_explicit(&p.x, i, .Relaxed)
		if fence { sync.atomic_thread_fence(.Seq_Cst) }
		a := sync.atomic_load_explicit(&p.y, .Relaxed)
		for sync.atomic_load_explicit(&p.done, .Acquire) != i {}
		if a != i && p.b != i { both += 1 }
	}
	thread.join(other)
	return both, ROUNDS
}

main :: proc() {
	if len(os.args) > 1 && os.args[1] == "real" {
		for fence in ([?]bool{false, true}) {
			both, rounds := real(fence)
			fmt.printfln("%s: both missed each other in %d of %d rounds", "with a fence   " if fence else "without a fence", both, rounds)
		}
		return
	}
	bad := false
	for senders in 1 ..= SENDERS_MOST {
		fmt.printfln("%d sender%s, %d messages each", senders, "" if senders == 1 else "s", MESSAGES)
		for v, i in VERSIONS {
			start := time.tick_now()
			r := explore(v, senders)
			fmt.printfln("  %-44s %9d states   %s%s   %.1f s", v.name, r.states, "A MESSAGE IS LOST" if r.lost else "nothing is lost", ", A MESSAGE IS READ BEFORE IT IS THERE" if r.garbage else "", time.duration_seconds(time.tick_since(start)))
			if (r.lost || r.garbage) != (i >= 2) { bad = true }
		}
	}
	if bad { os.exit(1) }
}
