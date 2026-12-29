package world

import "base:runtime"
import "base:sanitizer"
import "core:mem"

// Memory for the server that remembers everything: what is freed is filled with rubbish and never used again in the same
// run, and every growing moves. So whoever still looks at the old place sees rubbish. It can also refuse.
Memory :: struct {
	room:    []u8,
	used:    int,
	blocks:  [dynamic]Block,
	live:    int,
	refuse:  int,            // percent
	refused: int,            // so often, and when that was the last time
	refused_at: i64,
	broken:  string,
	c:       ^Choices,
	data:    rawptr,
	look:    proc(data, p: rawptr, size: int) -> bool,   // into what is given back
}
Block :: struct { at: uintptr, size: int, live: bool }

memory_reset :: proc(m: ^Memory) { sanitizer.address_unpoison(m.room[:min(m.used + 256, len(m.room))]); sanitizer.address_poison(m.room[:min(m.used + 256, len(m.room))]); m.used, m.live, m.refuse, m.refused, m.broken = 0, 0, 0, 0, ""; clear(&m.blocks) }
// refused_since: whoever came after the last time has nothing to do with it.
refused_since :: proc(m: ^Memory, at: i64) -> bool { return m.refused > 0 && m.refused_at >= at }
allocator_of :: proc(m: ^Memory) -> runtime.Allocator { return {memory_proc, m} }

memory_proc :: proc(data: rawptr, mode: runtime.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]u8, runtime.Allocator_Error) {
	m := (^Memory)(data)
	take :: proc(m: ^Memory, size: int) -> ([]u8, runtime.Allocator_Error) {
		if chance(m.c, m.refuse) { m.refused, m.refused_at = m.refused + 1, here.now if here != nil else 0; return nil, .Out_Of_Memory }
		// Between two pieces lie at least 128 bytes that belong to nobody. AddressSanitizer notices whoever reads there.
		at := (m.used + 63) &~ 63 + 128
		if at + size > len(m.room) { m.broken = "a run needs more memory than there is"; return nil, .Out_Of_Memory }
		m.used = at + size
		append(&m.blocks, Block{uintptr(&m.room[at]), size, true})
		m.live += 1
		sanitizer.address_unpoison(m.room[at:][:size])
		return m.room[at:][:size], nil
	}
	drop :: proc(m: ^Memory, p: rawptr) {
		if p == nil { return }
		#reverse for &b in m.blocks {
			if b.at != uintptr(p) { continue }
			if !b.live { m.broken = "memory is given back twice"; return }
			b.live = false
			m.live -= 1
			if m.look != nil && m.look(m.data, p, b.size) && m.broken == "" { m.broken = "memory is given back with a secret in it" }
			mem.set(p, 0xdd, b.size)
			sanitizer.address_poison(p, b.size)
			return
		}
		m.broken = "memory is given back that nobody has taken"
	}
	switch mode {
	case .Alloc, .Alloc_Non_Zeroed:
		out, err := take(m, size)
		if err == nil { mem.set(raw_data(out), 0 if mode == .Alloc else 0xaa, size) }
		return out, err
	case .Resize, .Resize_Non_Zeroed:
		if size == 0 { drop(m, old); return nil, nil }
		out, err := take(m, size)
		if err != nil { return nil, err }
		mem.set(raw_data(out), 0xaa, size)
		mem.copy(raw_data(out), old, min(size, old_size))
		drop(m, old)
		return out, nil
	case .Free: drop(m, old)
	case .Free_All, .Query_Features, .Query_Info: return nil, .Mode_Not_Implemented
	}
	return nil, nil
}

// is_live says whether all of these bytes belong to somebody.
is_live :: proc(m: ^Memory, p: []u8) -> bool {
	#reverse for b in m.blocks {
		if uintptr(raw_data(p)) >= b.at && uintptr(raw_data(p)) + uintptr(len(p)) <= b.at + uintptr(b.size) { return b.live }
	}
	return false
}
