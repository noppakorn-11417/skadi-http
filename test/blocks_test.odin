package test

import "base:runtime"
import "core:math/rand"
import "core:mem"
import "core:testing"
import blocks "../blocks"

// What the cache of blocks gives is one's own for as long as one has it: whatever is asked, in any order and size, nobody writes into the block
// of another one, what is asked as zero is zero, and at the end everything goes back.
@(test)
a_block_is_ones_own :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()      // the one of the tests is for a single thread
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	c: blocks.Cache
	blocks.make_cache(&c, mem.tracking_allocator(&track))
	// Somebody counts what is held, and it is never less than what was asked for.
	@(static) counted: int
	counted = 0
	c.holds = proc(bytes: int) -> bool { counted += bytes; return true }
	a := blocks.allocator(&c)

	Held :: struct { data: []u8, mark: u8 }
	held: [40]Held
	size_of_it :: proc() -> int {
		// Around the edges of the classes more often than anywhere else.
		switch rand.int_max(4) {
		case 0: return 1 + rand.int_max(600)
		case 1: return rand.choice([]int{512, 1536, 4 << 10, 9 << 10, 17 << 10, 34 << 10, 67 << 10}) - 8 + rand.int_max(16)
		case 2: return 1 + rand.int_max(80_000)
		}
		return 1 + rand.int_max(5000)
	}
	whole :: proc(t: ^testing.T, h: Held, what: string) -> bool {
		for b in h.data { if b != h.mark { testing.expectf(t, false, "%s: a byte of a block of %d is %d and not %d", what, len(h.data), b, h.mark); return false } }
		return true
	}
	for round in 0 ..< 20_000 {
		h := &held[rand.int_max(len(held))]
		if h.data != nil && !whole(t, h^, "before") { break }
		switch {
		case h.data == nil:
			zeroed := rand.int_max(2) == 0
			data: []u8
			err: runtime.Allocator_Error
			if zeroed { data, err = runtime.mem_alloc_bytes(size_of_it(), 16, a) } else { data, err = runtime.mem_alloc_non_zeroed(size_of_it(), 16, a) }
			testing.expect(t, err == nil)
			if zeroed { for b in data { if b != 0 { testing.expect(t, false, "what was asked as zero is not"); break } } }
			h^ = {data, u8(1 + round % 250)}
		case rand.int_max(3) == 0:
			// Both ways of giving back: the one that says how long it was, and the one that does not.
			if rand.int_max(2) == 0 { runtime.mem_free_with_size(raw_data(h.data), len(h.data), a) } else { runtime.mem_free(raw_data(h.data), a) }
			h.data = nil
			continue
		case:
			size := size_of_it()
			data, err := runtime.mem_resize(raw_data(h.data), len(h.data), size, 16, a)
			testing.expect(t, err == nil)
			for i in 0 ..< min(size, len(h.data)) { if data[i] != h.mark { testing.expect(t, false, "a resize lost what was there"); break } }
			for i in len(h.data) ..< size { if data[i] != 0 { testing.expect(t, false, "what a resize adds is not zero"); break } }
			h.data = data
		}
		for i in 0 ..< len(h.data) { h.data[i] = h.mark }
		if round % 100 == 0 { asked := 0; for x in held { asked += len(x.data) }; testing.expectf(t, counted >= asked, "%d bytes are held, and %d are counted", asked, counted) }
		if round % 500 == 0 { for x in held { if x.data != nil && !whole(t, x, "another one") { return } } }
	}
	for &h in held { if h.data != nil { runtime.mem_free_with_size(raw_data(h.data), len(h.data), a) } }
	testing.expect_value(t, counted, 0)
	c.holds = proc(bytes: int) -> bool { return bytes < 1000 }
	_, refused := runtime.mem_alloc_bytes(2000, 16, a)
	testing.expect_value(t, refused, runtime.Allocator_Error.Out_Of_Memory)
	blocks.destroy_cache(&c)
	testing.expectf(t, len(track.allocation_map) == 0, "%d blocks are left", len(track.allocation_map))
	testing.expectf(t, len(track.bad_free_array) == 0, "something is given back that is not its own")
}
