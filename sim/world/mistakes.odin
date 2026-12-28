package world

import "core:fmt"
import core "../../core"
import crew "../../crew"
import door "../../door"
import h1 "../../h1"
import loop "../../loop"
import ready "../../ready"
import tls "../../tls"

// Mistake is one that somebody could make, and that a run puts in. Each package has a list of its own. Only one of them is set at a time.
Mistake :: struct { core: core.Bug, h1: h1.Bug, ready: ready.Bug, loop: loop.Bug, door: door.Bug, crew: crew.Bug, tls: tls.Bug }
Named   :: struct { name: string, mistake: Mistake }

every_mistake :: proc() -> []Named {
	list: [dynamic]Named
	for b in core.Bug  { if b != .None { append(&list, Named{fmt.aprint(b), {core = b}}) } }
	for b in ready.Bug { if b != .None { append(&list, Named{fmt.aprint(b), {ready = b}}) } }
	for b in h1.Bug    { if b != .None && b != .Somebody_Elses_Cookie { append(&list, Named{fmt.aprint(b), {h1 = b}}) } }      // that one is for ../cuts
	for b in door.Bug  { if b != .None { append(&list, Named{fmt.aprint(b), {door = b}}) } }
	for b in loop.Bug  { if b != .None { append(&list, Named{fmt.aprint(b), {loop = b}}) } }
	for b in crew.Bug  { if b != .None { append(&list, Named{fmt.aprint(b), {crew = b}}) } }
	for b in tls.Bug   { if b != .None { append(&list, Named{fmt.aprint(b), {tls = b}}) } }
	for a, i in list { for b in list[:i] { fmt.assertf(a.name != b.name, "two mistakes are called %s", a.name) } }
	return list[:]
}
