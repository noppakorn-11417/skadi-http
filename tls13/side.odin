package skadi_tls13

import "base:runtime"
import "../crypt"
import "../tls"

// Side is this package behind the words of `tls`.
@(private)
Side :: struct {
	using side: tls.Side,      // has to be the first
	sets:       tls.Shelf(Set),
	wheel:      tls.Wheel,
	test:       For_Tests,
	memory:     runtime.Allocator,
}

// For_Tests is what nobody else wants.
For_Tests :: struct {
	random:       crypt.Random,
	most_records: u64,         // with one key. 0: as many as are safe
	longest:      i64,         // for so long tickets come out of tickets. 0: a week
}

@(private)
Set :: struct { certificates: []Certificate, held: int, memory: runtime.Allocator }

// Here is what one thread has. All its connections point to it.
@(private)
Here :: struct {
	config:  Config,
	ratchet: tls.Ratchet,
	set:     tls.Place(Set),
	memory:  runtime.Allocator,
}

// server makes what a door wants. All memory of the certificates comes from `context.allocator`, which has to be good for many threads.
@(require_results)
server :: proc(config: tls.Config, test: For_Tests = {}) -> (side: ^tls.Side, err: tls.Error) {
	s, bad := new(Side)
	if bad != nil { return nil, .No_Memory }
	s.side = {
		begin = begin, end = end, renew = renew, free = free_side, look = look,
		accept = accept_session,
		step = proc(s: ^tls.Session, data: []u8) -> (int, tls.Event, []u8) { return step((^Conn)(s), data) },
		seal = proc(s: ^tls.Session, text: []u8) -> bool { return seal((^Conn)(s), text) },
		close = proc(s: ^tls.Session) { close((^Conn)(s)) },
		destroy = proc(s: ^tls.Session) { c := (^Conn)(s); m := c.memory; destroy(c); free(c, m) },
	}
	s.memory, s.test, s.sets.away = context.allocator, test, let_go
	chance: [32]u8
	crypt.random(test.random, chance[:])
	tls.wheel_start(&s.wheel, config, &chance, out_of)
	if err = renew(s, config.certificates); err != .None { free_side(s); return nil, err }
	return s, .None
}

@(private)
renew :: proc(side: ^tls.Side, certificates: []tls.Certificate) -> tls.Error {
	s := (^Side)(side)
	context.allocator = s.memory
	runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()          // somebody may do this every day, and never give anything back
	if len(certificates) == 0 { return .No_Certificate }
	set := new(Set)
	if set == nil { return .No_Memory }
	set.memory = s.memory
	set.certificates = make([]Certificate, len(certificates))
	if set.certificates == nil { let_go(set); return .No_Memory }
	marks: crypt.Script
	crypt.script_start(&marks, .AES_128)
	for c, i in certificates {
		x := &set.certificates[i]
		if err := certificate_make(x, c.chain, c.key, s.test.random); err != .None { let_go(set); return err }
		crypt.script_add(&marks, x.mark[:])
	}
	all, chance: [32]u8
	crypt.script_now(&marks, all[:])
	crypt.random(s.test.random, chance[:])
	tls.wheel_is_for(&s.wheel, &all, &chance)
	tls.put(&s.sets, set)
	return .None
}

@(private)
let_go :: proc(set: ^Set) {
	context.allocator = set.memory
	for &c in set.certificates { certificate_delete(&c) }
	delete(set.certificates)
	free(set)
}

@(private)
begin :: proc(side: ^tls.Side, protocols: []string, memory: runtime.Allocator) -> (here: rawptr, ok: bool) {
	s := (^Side)(side)
	h, err := new(Here, memory)
	if err != nil || h == nil { return nil, false }
	h.memory = memory
	config_default(&h.config)
	h.config.protocols, h.config.random = protocols, s.test.random
	if s.wheel.on { h.config.ratchet = &h.ratchet }
	if s.test.most_records > 0 { h.config.most_records = s.test.most_records }
	if s.test.longest > 0 { h.config.longest = s.test.longest }
	return h, true
}

@(private)
end :: proc(side: ^tls.Side, here: rawptr) {
	h := (^Here)(here)
	if h == nil { return }
	tls.leave(&(^Side)(side).sets, &h.set)
	memory := h.memory
	crypt.wipe(h, size_of(Here))
	free(h, memory)
}

@(private)
look :: proc(side: ^tls.Side, here: rawptr, now: i64) {
	s, h := (^Side)(side), (^Here)(here)
	// With other certificates come other keys, also in the middle of a period.
	if tls.newest(&s.sets, &h.set) { h.config.certificates, h.ratchet.seconds = h.set.mine.certificates, 0 }
	tls.wheel_turn(&s.wheel, &h.ratchet, now)
}

@(private)
accept_session :: proc(side: ^tls.Side, here: rawptr, memory: runtime.Allocator, now: i64) -> ^tls.Session {
	look(side, here, now)
	h := (^Here)(here)
	c, err := new(Conn, memory)
	if err != nil || c == nil { return nil }
	if !accept(c, &h.config, memory, now) { free(c, memory); return nil }
	c.side = side
	return c
}

// what_it_has is for judges, and for a thief: the memory of the certificates that a thread has now, whether these are the newest ones, and its keys for
// tickets with their period.
what_it_has :: proc(side: ^tls.Side, here: rawptr) -> (certificates: []u8, newest: bool, period: i64, keys: [2][32]u8) {
	h := (^Here)(here)
	n := len(h.config.certificates) * size_of(Certificate)
	return ([^]u8)(raw_data(h.config.certificates))[:n], h.set.mine == (^Side)(side).sets.now, h.ratchet.period, h.ratchet.keys
}

@(private)
free_side :: proc(side: ^tls.Side) {
	s := (^Side)(side)
	tls.put(&s.sets, nil)
	memory := s.memory
	crypt.wipe(s, size_of(Side))
	free(s, memory)
}
