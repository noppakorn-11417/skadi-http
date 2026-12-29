package world

// Whatever is left to chance in a run goes through `pick`, and 0 is always the simplest thing: no delay, nothing cut,
// nothing lost. So a run is a list of numbers, and four things come out of that:
//
//	chance      the numbers come from a seed
//	replay      they come from a list, and are 0 after its end
//	shrinking   a list that ends badly is made shorter and smaller, as long as it still ends badly
//	all of them one list after the other, until there is no other way to go
Choices :: struct {
	state:  u64,
	given:  []u32,
	replay: bool,
	small:  bool,            // for all of them: a question of percent is yes or no, and a delay has few values
	taken:  [dynamic]u32,
	among:  [dynamic]u32,
}

pick :: proc(c: ^Choices, n: int) -> int {
	if n <= 1 { return 0 }
	x: u32
	if c.replay {
		i := len(c.taken)
		x = c.given[i] % u32(n) if i < len(c.given) else 0
	} else {
		c.state += 0x9e3779b97f4a7c15
		z := c.state
		z = (z ~ z >> 30) * 0xbf58476d1ce4e5b9
		z = (z ~ z >> 27) * 0x94d049bb133111eb
		z ~= z >> 31
		x = u32(u64(u32(z)) * u64(n) >> 32)
	}
	// A mistake can make a loop that never ends. It once took 53 GB before somebody stopped it.
	assert(len(c.taken) < 4_000_000, "a world without an end")
	append(&c.taken, x)
	append(&c.among, u32(n))
	return int(x)
}

// chance is yes in so many of a hundred cases.
chance :: proc(c: ^Choices, percent: int) -> bool {
	if percent <= 0 || percent >= 100 { return percent > 0 }
	if c.small { return pick(c, 2) == 1 }
	return pick(c, 100) >= 100 - percent
}

// between gives lo most easily, and hi at most.
between :: proc(c: ^Choices, lo, hi: int) -> int { return lo + pick(c, hi - lo + 1) }
