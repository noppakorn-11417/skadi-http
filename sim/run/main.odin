// The simulation: the server of ../../core in worlds that only pretend, with clients that know every byte that has to come. See ../README.md.
//
//	sim run <first seed> <how many> [mistake]   on all fast processors: how many go wrong, and how many runs a second
//	sim tell <seed> [mistake]                   the story of one run
//	sim shrink <seed> [mistake]                 the shortest story that ends the same way
//	sim hunt <mistake> [seconds]                how long it takes to find a mistake that was put in. mistakes.sh does all
//	sim names                                   the mistakes that can be put in
//	sim all <changes> [mistake]                 every small story, with every way to change it in at most so many places
//	sim story <which> [mistake] [choices]       one of them as it is, told, or with the choices that `all` prints
//	sim litmus <answers of the real kernel> [ready]   whether the pretended kernel knows each of them
//	sim same <how many>                         one number for so many runs, the same on every machine
package sim

import "base:runtime"
import "core:fmt"
import "core:mem"
import "core:os"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"
import "../script"
import "../world"

foreign import libc "system:c"
foreign libc { signal :: proc "c" (sig: i32, handler: proc "c" (sig: i32)) -> rawptr --- }
when ODIN_OS == .Darwin { foreign libc { pthread_set_qos_class_self_np :: proc "c" (class: u32, priority: i32) -> i32 --- } }
fast :: proc() { when ODIN_OS == .Darwin { pthread_set_qos_class_self_np(0x21, 0) } }

number :: proc(i, other: int) -> int { if len(os.args) <= i { return other }; n, ok := strconv.parse_int(os.args[i]); return n if ok else other }
// Mistake is one that is put in, or none.
Mistake :: struct { using what: world.Mistake, name: string }
RIGHT :: Mistake{name = "None"}

mistake_of :: proc(i: int) -> Mistake {
	if len(os.args) <= i || os.args[i] == "None" { return RIGHT }
	all := world.every_mistake()
	for x in all { if x.name == os.args[i] { return {x.mistake, x.name} } }
	fmt.eprintln("no such mistake:", os.args[i])
	for x in all { fmt.eprintln(" ", x.name) }
	os.exit(2)
}
is_right :: proc(m: Mistake) -> bool { return m.what == {} }

from_seed :: proc(w: ^world.World, seed: u64, bug: Mistake) -> string {
	w.c.state, w.c.replay, w.c.small = seed * 0x9e3779b97f4a7c15 ~ 0x5bf03635, false, false
	return world.run(w, bug.what, world.kind if only_kind else world.chaos)
}

by_ready:  bool     // litmus: ask the one that only says when something can be read
only_kind: bool     // --kind: nothing goes wrong in the world itself
at_first:  bool     // --first: stop as soon as something goes wrong

from_list :: proc(w: ^world.World, list: []u32, bug: Mistake, small := false) -> string {
	w.c.given, w.c.replay, w.c.small = list, true, small
	return world.run(w, bug.what, world.chaos)
}

hunting := RIGHT
began: time.Tick
@(thread_local) seed_now: u64
somebody_has: bool
crashed :: proc "c" (sig: i32) {
	context = runtime.default_context()
	// Two threads can crash at the same time, and one of them says so.
	if sync.atomic_exchange(&somebody_has, true) { for { time.sleep(time.Second) } }
	fmt.printfln("%-30v %10d %9.1f   seed %d: the server crashes, signal %d", hunting.name, seed_now, time.duration_milliseconds(time.tick_since(began)), seed_now, sig)
	os.exit(1 if is_right(hunting) else 0)
}
// Whoever puts a mistake in has found it as well when the server crashes. And without one we want to know in which world.
tell_of_a_crash :: proc(bug: Mistake) {
	hunting, began = bug, time.tick_now()
	for sig in ([?]i32{4, 5, 6, 8, 10, 11}) { signal(sig, crashed) }
}

// capped gives no piece of memory that is larger than 64 MB. A mistake that is put in can make something grow without an end, and
// four threads of that are more than a computer has.
capped :: proc() -> runtime.Allocator {
	return {procedure = proc(data: rawptr, mode: runtime.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]byte, runtime.Allocator_Error) {
		if size > 64 << 20 {
			fmt.printfln("%-30v %10d %9.1f   seed %d: something grows without an end", hunting.name, seed_now, time.duration_milliseconds(time.tick_since(began)), seed_now)
			os.exit(0 if !is_right(hunting) else 3)
		}
		return runtime.heap_allocator_proc(nil, mode, size, alignment, old, old_size, loc)
	}}
}

// Two failures are of one kind when their words are the same and only the numbers differ.
kind_of :: proc(s: string) -> string {
	b := strings.builder_make(context.temp_allocator)
	for r in s { if r == '"' { break }; if r < '0' || r > '9' { strings.write_rune(&b, r) } }
	return strings.to_string(b)
}

// ---- Many at once ----

Job :: struct { next: i64, last: i64, bug: Mistake, stop_at_first: bool, until: time.Tick, bad: i64, runs, events: i64, lock: sync.Mutex, found: [dynamic]Found, spoilt: string }
Found :: struct { seed: u64, what: string }

work :: proc(job: ^Job) {
	fast()
	context.allocator = capped()
	w := world.make_world()
	runs, events: i64
	for {
		from := sync.atomic_add(&job.next, 64)
		if from >= job.last { break }
		for seed in from ..< min(from + 64, job.last) {
			seed_now = u64(seed)
			what := from_seed(w, u64(seed), job.bug)
			runs += 1
			events += i64(w.events)
			if what != "" && !is_right(job.bug) {
				// It only counts when the right server gets through the same world. When it does not, that is worse than a mistake that nobody finds.
				said := strings.clone(what, context.temp_allocator)
				if right := from_seed(w, u64(seed), RIGHT); right != "" {
					sync.guard(&job.lock)
					if job.spoilt == "" { job.spoilt = fmt.aprintf("seed %d goes wrong without the mistake as well: %s", seed, right) }
					sync.atomic_store(&job.next, job.last)
					continue
				}
				what = said
			}
			if what != "" {
				sync.atomic_add(&job.bad, 1)
				sync.guard(&job.lock)
				if len(job.found) < 200 { append(&job.found, Found{u64(seed), strings.clone(what)}) }
				if job.stop_at_first { sync.atomic_store(&job.next, job.last) }
			}
		}
		free_all(context.temp_allocator)
		if job.until != {} && time.tick_diff(time.tick_now(), job.until) < 0 { break }        // and `next` says where to go on
	}
	sync.atomic_add(&job.runs, runs)
	sync.atomic_add(&job.events, events)
}

many :: proc(job: ^Job, threads: int) -> time.Duration {
	start := time.tick_now()
	t := make([]^thread.Thread, threads)
	for &x in t { x = thread.create_and_start_with_poly_data(job, work) }
	for x in t { thread.join(x); thread.destroy(x) }
	return time.tick_since(start)
}

// ---- Shorter ----

shrink :: proc(w: ^world.World, start: []u32, bug: Mistake, like: string) -> (best: []u32, tries: int) {
	best = slice.clone(start)
	kind := strings.clone(like)
	bad :: proc(w: ^world.World, list: []u32, bug: Mistake, kind: string, tries: ^int) -> bool {
		tries^ += 1
		what := from_list(w, list, bug)
		return what != "" && kind_of(what) == kind
	}
	// A world that goes round and round is a long one, so there is a limit.
	until := time.tick_add(time.tick_now(), 20 * time.Second)
	for better := true; better && tries < 60_000 && time.tick_diff(time.tick_now(), until) > 0; {
		better = false
		// Pieces go, large ones first.
		for size := max(1, len(best) / 2); size > 0; size /= 2 {
			for at := 0; at + size <= len(best) && time.tick_diff(time.tick_now(), until) > 0; {
				list := slice.concatenate([][]u32{best[:at], best[at + size:]})
				if bad(w, list, bug, kind, &tries) { delete(best); best = list; better = true } else { delete(list); at += size }
			}
			free_all(context.temp_allocator)
		}
		// Numbers become 0, then half of what they are, then one less.
		for i in 0 ..< len(best) {
			was := best[i]
			if was == 0 || time.tick_diff(time.tick_now(), until) <= 0 { continue }
			for value in ([?]u32{0, was / 2, was - 1}) {
				if value >= best[i] { continue }
				old := best[i]
				best[i] = value
				if bad(w, best, bug, kind, &tries) { better = true; break }
				best[i] = old
			}
		}
		free_all(context.temp_allocator)
	}
	for len(best) > 0 && best[len(best) - 1] == 0 { best = best[:len(best) - 1] }
	return
}

// ---- All of them ----

Walk :: struct { story, changes: int, bug: Mistake, runs, bad: int, lock: sync.Mutex, first: string, list: []u32, stop: bool }

@(thread_local) story_now: int
scene_now :: proc(w: ^world.World) { world.small_story(w, story_now) }

// go_through runs the story with these choices, and then with one more of them changed, for each one behind the last.
go_through :: proc(w: ^world.World, walk: ^Walk, list: ^[dynamic]u32, from, left: int, only := -1) {
	if sync.atomic_load(&walk.stop) { return }
	w.c.given, w.c.replay, w.c.small = list[:], true, true
	what := world.run(w, walk.bug.what, scene_now)
	sync.atomic_add(&walk.runs, 1)
	if what != "" {
		sync.atomic_add(&walk.bad, 1)
		sync.guard(&walk.lock)
		if walk.first == "" || len(list) < len(walk.list) { walk.first = strings.clone(what); walk.list = slice.clone(list[:]) }
		if !is_right(walk.bug) { sync.atomic_store(&walk.stop, true) }
		return
	}
	if left == 0 { return }
	among := slice.clone(w.c.among[:]); defer delete(among)
	before := len(list)
	for i in from ..< len(among) {
		// The first change is shared out among the threads.
		if only >= 0 && i % 4 != only { continue }
		resize(list, i + 1)
		for v in 1 ..< among[i] { slice.zero(list[before:i]); list[i] = v; go_through(w, walk, list, i + 1, left - 1) }
	}
	resize(list, before)
}

THREADS :: 4

all_stories :: proc(changes: int, bug: Mistake, quiet: bool) -> (total, bad, which: int, what: string) {
	for story in 0 ..< world.STORIES {
		walk := Walk{story = story, changes = changes, bug = bug}
		t: [THREADS]^thread.Thread
		for &x, i in t {
			x = thread.create_and_start_with_poly_data2(&walk, i, proc(walk: ^Walk, me: int) {
				fast()
				context.allocator = capped()
				story_now = walk.story
				w := world.make_world()
				list: [dynamic]u32
				go_through(w, walk, &list, 0, walk.changes, me)
			})
		}
		for x in t { thread.join(x); thread.destroy(x) }
		total += walk.runs; bad += walk.bad
		if !quiet && (is_right(bug) || walk.bad > 0) { fmt.printfln("story %d: %9d ways%s", story, walk.runs, fmt.tprintf(", %d go wrong. %s   %v", walk.bad, walk.first, walk.list) if walk.bad > 0 else "") }
		if !is_right(bug) && walk.bad > 0 { return total, bad, story, walk.first }
	}
	return
}

main :: proc() {
	fast()
	context.allocator = capped()
	for len(os.args) > 1 && strings.has_prefix(os.args[len(os.args) - 1], "--") {
		switch os.args[len(os.args) - 1] { case "--kind": only_kind = true; case "--first": at_first = true }
		os.args = os.args[:len(os.args) - 1]
	}
	switch os.args[1] if len(os.args) > 1 else "" {
	case "run":
		job := Job{next = i64(number(2, 1)), bug = mistake_of(4), stop_at_first = at_first}
		job.last = job.next + i64(number(3, 100_000))
		tell_of_a_crash(job.bug)
		took := many(&job, THREADS)
		slice.sort_by(job.found[:], proc(a, b: Found) -> bool { return a.seed < b.seed })
		kinds: map[string]int
		for f in job.found { kinds[strings.clone(kind_of(f.what))] += 1 }
		shown: map[string]bool
		for f in job.found { k := strings.clone(kind_of(f.what)); if !shown[k] { shown[k] = true; fmt.printfln("seed %d: %s   (%d like it among the first %d)", f.seed, f.what, kinds[k], len(job.found)) } }
		fmt.printfln("%d runs, %d go wrong. %.0f runs a second on %d threads, %.0f events in each", job.runs, job.bad, f64(job.runs) / time.duration_seconds(took), THREADS, f64(job.events) / f64(max(1, job.runs)))
		if job.spoilt != "" { fmt.println(job.spoilt) }
		if job.bad > 0 || job.spoilt != "" { os.exit(1) }
	case "tell":
		w := world.make_world()
		w.telling = true
		what := from_seed(w, u64(number(2, 1)), mistake_of(3))
		fmt.print(strings.to_string(w.story))
		fmt.println("how it ends:", what if what != "" else "well")
	case "shrink":
		w := world.make_world()
		bug := mistake_of(3)
		what := from_seed(w, u64(number(2, 1)), bug)
		if what == "" { fmt.println("this run ends well"); return }
		before := w.events
		list, tries := shrink(w, w.c.taken[:], bug, kind_of(what))
		w.telling = true
		what = from_list(w, list, bug)
		fmt.print(strings.to_string(w.story))
		fmt.printfln("%d events instead of %d, after %d tries. %s\nchoices: %v", w.events, before, tries, what, list)
	case "names":
		for x in world.every_mistake() { fmt.println(x.name) }
	case "hunt":
		bug := mistake_of(2)
		tell_of_a_crash(bug)
		job := Job{next = 1, last = max(i64) / 2, bug = bug, stop_at_first = true}
		start, tried, limit := time.tick_now(), 0, number(3, 5)
		so_far :: proc(start: time.Tick) -> f64 { return time.duration_milliseconds(time.tick_since(start)) }
		// First comes chance. Some need things to happen in an order that it hardly ever has, and the small stories have it. Whatever they do not have
		// either gets the rest of the time, and then stories with two changes.
		for part in ([]struct { seconds, changes: int }{{min(2, limit), 1}, {limit, 2}}) {
			job.until = time.tick_add(start, time.Duration(part.seconds) * time.Second)
			many(&job, THREADS)
			if job.spoilt != "" { fmt.printfln("%-30v %10s %9.1f   %s", bug.name, "", so_far(start), job.spoilt); os.exit(1) }
			if len(job.found) > 0 {
				first := job.found[0]
				for f in job.found { if f.seed < first.seed { first = f } }
				fmt.printfln("%-30v %10d %9.1f   seed %d: %s", bug.name, first.seed, so_far(start), first.seed, first.what)
				return
			}
			total, bad, story, what := all_stories(part.changes, bug, true)
			tried += total
			if bad > 0 { fmt.printfln("%-30v %10d %9.1f   story %d: %s", bug.name, int(job.runs) + tried, so_far(start), story, what); return }
		}
		fmt.printfln("%-30v %10d %9.1f   NOT FOUND", bug.name, int(job.runs) + tried, so_far(start))
		os.exit(1)
	case "story":
		w := world.make_world()
		w.telling = true
		w.c.replay, w.c.small = true, true
		story_now = number(2, 0)
		// With choices behind it, as `all` prints them.
		given: [dynamic]u32
		for i in 4 ..< len(os.args) { n, _ := strconv.parse_int(strings.trim(os.args[i], "[], ")); append(&given, u32(n)) }
		w.c.given = given[:]
		what := world.run(w, mistake_of(3).what, scene_now)
		fmt.print(strings.to_string(w.story))
		fmt.println("how it ends:", what if what != "" else "well")
	case "all":
		changes, bug := number(2, 2), mistake_of(3)
		start := time.tick_now()
		total, bad, _, _ := all_stories(changes, bug, false)
		fmt.printfln("%d ways to change %d stories in at most %d places, %d go wrong, %.1f s", total, world.STORIES, changes, bad, time.duration_seconds(time.tick_since(start)))
		if bad > 0 { os.exit(1) }
	case "litmus":
		w := world.make_world()
		text, err := os.read_entire_file(os.args[2], context.allocator)
		assert(err == nil, "no such file")
		unknown, answers := 0, 0
		by_ready = len(os.args) > 3 && os.args[3] == "ready"
		for s in script.ALL {
			known: map[string]int
			// Every way to change the choices in at most four places.
			search :: proc(w: ^world.World, s: script.Script, known: ^map[string]int, list: ^[dynamic]u32, from, left: int) {
				w.c.given, w.c.replay, w.c.small = list[:], true, true
				line := world.answer(w, s, by_ready)
				if line not_in known { known[strings.clone(line)] = 0 }
				known[line] += 1
				among := slice.clone(w.c.among[:]); defer delete(among)
				free_all(context.temp_allocator)
				if left == 0 { return }
				before := len(list)
				for i in from ..< len(among) { for v in 1 ..< among[i] { resize(list, i + 1); slice.zero(list[before:i]); list[i] = v; search(w, s, known, list, i + 1, left - 1) } }
				resize(list, before)
			}
			list: [dynamic]u32
			search(w, s, &known, &list, 0, 4)
			real, missing := 0, 0
			rest := string(text)
			for l in strings.split_lines_iterator(&rest) {
				parts := strings.split_n(l, "\t", 3)
				if len(parts) < 3 || parts[0] != s.name { continue }
				real += 1
				if parts[2] not_in known {
					missing += 1
					fmt.printfln("%s\n   the real one:      %s   (%s times)", s.name, parts[2], parts[1])
					shown := 0
					for k in known { fmt.printfln("   the pretended one: %s", k); shown += 1; if shown == 6 { break } }
				}
			}
			unknown += missing
			answers += real
			if real == 0 { unknown += 1; fmt.printfln("%s\n   the real one:      nobody asked it", s.name); continue }
			if missing == 0 { fmt.printfln("%-28s the real one gives %d answer%s, the pretended one knows %s and %d more", s.name, real, "" if real == 1 else "s", "it" if real == 1 else "them", len(known) - real) }
		}
		fmt.printfln("the real kernel has given %d answers to %d questions, and the pretended one does not know %d of them", answers, len(script.ALL), unknown)
		if unknown > 0 { os.exit(1) }
	case "same":
		w := world.make_world()
		sum: u64
		for seed in 1 ..= number(2, 10_000) {
			from_seed(w, u64(seed), RIGHT)
			first := w.hash
			from_seed(w, u64(seed), RIGHT)
			if w.hash != first { fmt.println("seed", seed, "is not the same twice"); os.exit(1) }
			sum = (sum ~ first) * 0x9e3779b97f4a7c15
			free_all(context.temp_allocator)
		}
		fmt.printfln("%d runs, each twice: %016x on %v %v", number(2, 10_000), sum, ODIN_OS, ODIN_ARCH)
	case:
		fmt.eprintln("run, tell, shrink, hunt, names, story, all, litmus or same")
		os.exit(2)
	}
	_ = mem.Megabyte
}
