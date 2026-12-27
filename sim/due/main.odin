// Does the table say the same as somebody who looks at every time by itself? And how fast is it?
//
//	odin run sim/due -o:speed
package due_check

import "core:fmt"
import "core:math/rand"
import "core:time"
import due "../../due"

NEVER :: due.NEVER

main :: proc() {
	rounds, looks := 0, 0
	for seed in 0 ..< u64(300) {
		context.random_generator = rand.default_random_generator(new_clone(rand.create(seed + 1), context.temp_allocator))
		n := 1 + rand.int_max(200)
		shift := uint(rand.int_max(12))
		now := i64(rand.int63_max(1 << 40))
		t: due.Table
		due.make_table(&t, n, shift)
		truth := make([]i64, n)          // when each of them has to be looked at, but not before somebody has said so
		for &x in truth { x = NEVER }
		batch := make([]u32, 1 + rand.int_max(40))
		must := make([]bool, n)          // everybody was told to come, and has not been looked at yet
		for _ in 0 ..< 2000 {
			rounds += 1
			// Some move away, some come nearer.
			for _ in 0 ..< rand.int_max(6) {
				i := rand.int_max(n)
				truth[i] = now + i64(rand.int_max((1 + rand.int_max(400)) << shift)) - i64(rand.int_max(3 if rand.int_max(4) > 0 else 100_000 << shift))
				if rand.int_max(10) == 0 { truth[i] = NEVER }
				if truth[i] != NEVER { due.put(&t, u32(i), truth[i], now); truth[i] = max(truth[i], now) }
			}
			// Also at the tick that does not exist.
			if odd := u16(now >> shift) == due.NOTHING; rand.int_max(2 if odd else 500) == 0 {
				all := rand.int_max(2) == 0
				due.all_now(&t, now, all)
				for x, i in truth { must[i] = all || x != NEVER }
			}
			for {
				got := due.take(&t, now, batch)
				for i in got {
					looks += 1
					if int(i) >= n { continue }
					must[i] = false
					if now >= truth[i] { truth[i] = now + i64(rand.int_max(100 << shift)) if rand.int_max(3) > 0 else NEVER }
					if truth[i] != NEVER { due.put(&t, i, truth[i], now) }
				}
				if len(got) < len(batch) && due.next(&t) > now { break }
				if len(got) == 0 { break }
			}
			for x, i in must { fmt.assertf(!x, "seed %d: all were told to come, and nobody looks at %d", seed, i) }
			// Nothing may be more than a tick late, and nobody may sleep beyond a time.
			for x, i in truth {
				if x == NEVER { continue }
				// One tick in 65,536 does not exist.
				most := i64(2 if u16(x >> shift) >= due.NOTHING - 1 else 1) << shift
				fmt.assertf(now - x < most, "seed %d: %d is %d late with ticks of %d", seed, i, now - x, 1 << shift)
				fmt.assertf(due.next(&t) < x + most, "seed %d: nobody looks at %d before %d, and its time is %d", seed, i, due.next(&t), x)
			}
			step := i64(rand.int_max(3 << shift))
			if rand.int_max(4) == 0 && due.next(&t) != NEVER { step = max(due.next(&t) - now, 0) }        // sleep as long as it says
			if rand.int_max(100) == 0 { step = i64(rand.int_max(200_000)) << shift }
			// Whoever sleeps longer than it says is late by himself.
			if rand.int_max(100) == 0 {
				now = ((now >> shift | 0xffff) << shift) + i64(rand.int_max(1 << shift)) if rand.int_max(2) == 0 else now + i64(rand.int_max(200_000)) << shift
				for &x in truth { x = max(x, now) }
			} else { now = min(now + step, max(due.next(&t), now)) }
		}
		due.destroy_table(&t); delete(truth); delete(batch); delete(must)
	}
	fmt.printfln("%d rounds, %d looks: never more than a tick late, and nobody sleeps too long", rounds, looks)

	for n in ([?]int{1 << 10, 1 << 14, 1 << 20}) {
		t: due.Table
		due.make_table(&t, n, 16)
		order := make([]u32, 1 << 16)
		for &x in order { x = u32(rand.int_max(min(n, 4096))) }
		for i in 0 ..< n { due.put(&t, u32(i), i64(60_000_000 + rand.int_max(1000)), 0) }
		best, pass := max(f64), max(f64)
		out: [256]u32
		for r in 0 ..< 200 {
			a := time.tick_now()
			for i in order { due.put(&t, i, 90_000_000 + i64(r), 1) }
			best = min(best, f64(time.duration_nanoseconds(time.tick_since(a))) / f64(len(order)))
			t.first = 0
			a = time.tick_now()
			_ = due.take(&t, 1 << 16, out[:])
			pass = min(pass, time.duration_microseconds(time.tick_since(a)))
		}
		fmt.printfln("%8d: %.2f ns to put a time that is later, %.2f us to go over all of them", n, best, pass)
	}
}
