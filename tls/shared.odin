package skadi_tls

import "base:intrinsics"
import "core:sync"

// What both sides need because many threads have them at once.

// Shelf has the newest of something, such as a set of certificates. Somebody puts a new one there, and nobody has to wait for that: every thread
// looks now and then whether there is another one than its own. Then it takes that one and leaves the old one, and the last who had the old one
// throws it away. T says in `held` how many have it.
Shelf :: struct($T: typeid) {
	lock:  sync.Mutex,         // of `now` and of every `held`
	now:   ^T,
	turns: u32,                // how often there was a new one. A thread looks at this alone, without the lock
	away:  proc(x: ^T),
}

// Place is what one thread has of a shelf.
Place :: struct($T: typeid) { mine: ^T, turn: u32 }

// put lets something new take the place of what is there. With nothing the shelf is empty after it.
put :: proc(s: ^Shelf($T), x: ^T) {
	if x != nil { x.held = 1 }
	sync.lock(&s.lock)
	old := s.now
	s.now = x
	last := let_go(old) || planted(.Thrown_Away_In_Use) && old != nil && x != nil
	sync.atomic_add_explicit(&s.turns, 1, .Release)
	sync.unlock(&s.lock)
	if last { s.away(old) }
}

// newest takes what is there now. It says whether that is another one than before.
newest :: proc(s: ^Shelf($T), p: ^Place(T)) -> bool {
	if p.mine != nil && (p.turn == sync.atomic_load_explicit(&s.turns, .Acquire) || planted(.Old_Certificates)) { return false }
	sync.lock(&s.lock)
	old := p.mine
	p.mine, p.turn = s.now, s.turns
	p.mine.held += 1
	last := let_go(old) if !planted(.Never_Thrown_Away) && !planted(.Thrown_Away_In_Use) else false
	sync.unlock(&s.lock)
	if last { s.away(old) }
	return true
}

leave :: proc(s: ^Shelf($T), p: ^Place(T)) {
	sync.lock(&s.lock)
	last := let_go(p.mine)
	sync.unlock(&s.lock)
	if last { s.away(p.mine) }
	p^ = {}
}

@(private)
let_go :: proc(x: ^$T) -> bool { if x == nil { return false }; x.held -= 1; return x.held == 0 }

// Ratchet has the keys that seal tickets: one for this period of time and one for the period before. Each comes out of the one before it, and that
// one is forgotten, so whoever steals the keys of today cannot open a ticket of last week. Whoever begins with the same seed at the same `origin`
// has the same keys at any time, and never has to ask anybody. A period on the way costs less than a microsecond, so a year of two hours each costs
// a few milliseconds.
Ratchet :: struct {
	period:  i64,
	seconds: i64,              // how long one lasts. A ticket lives at least so long and at most twice
	keys:    [2][32]u8,
	out_of:  Out_Of,
}

// Out_Of makes one secret out of another one and a name. Nobody can go back.
Out_Of :: #type proc(from: ^[32]u8, name: string, to: ^[32]u8)

// Here all keys begin, on the first of January 2026, so that servers with the same seed have the same ones.
ORIGIN :: 1_767_225_600

ratchet_start :: proc(r: ^Ratchet, seed: ^[32]u8, origin, seconds: i64, out_of: Out_Of) {
	r.period, r.seconds, r.out_of = origin / seconds, seconds, out_of
	out_of(seed, "skadi seed", &r.keys[0])
	out_of(&r.keys[0], "skadi old", &r.keys[1])        // nobody has sealed with this one
}

// ratchet_turn goes on to the period of `now`. It never goes back: when the clock does, the keys stay what they are.
ratchet_turn :: proc(r: ^Ratchet, now: i64) {
	for r.period < now / r.seconds && !planted(.Keys_Of_Tickets_Stay) {
		r.keys[1] = r.keys[0]
		r.out_of(&r.keys[1], "skadi next", &r.keys[0])
		r.period += 1
	}
}

// Wheel is the ratchet of a side. Every thread has a copy, and this one is never older than the newest of them.
Wheel :: struct { lock: sync.Mutex, ratchet: Ratchet }

wheel_start :: proc(w: ^Wheel, config: Config, chance: ^[32]u8, out_of: Out_Of) {
	seed := config.seed if config.seed != {} else chance^
	ratchet_start(&w.ratchet, &seed, ORIGIN, config.tickets if config.tickets > 0 else TWO_HOURS, out_of)
	wipe(&seed, size_of(seed))
	wipe(chance, size_of(chance^))
}

// wheel_turn gives a thread the keys of now. A copy that has none yet has no seconds either.
wheel_turn :: proc(w: ^Wheel, mine: ^Ratchet, now: i64) {
	if mine.seconds > 0 && mine.period >= now / mine.seconds { return }
	if planted(.Own_Keys_For_Tickets) { if mine.seconds == 0 { mine^ = w.ratchet; mine.period = now / mine.seconds }; ratchet_turn(mine, now); return }
	sync.lock(&w.lock)
	ratchet_turn(&w.ratchet, now)
	mine^ = w.ratchet
	sync.unlock(&w.lock)
}

wipe :: proc "contextless" (p: rawptr, n: int) { intrinsics.mem_zero_volatile(p, n) }
