// An answer that has to wait for something, such as a database, comes from another thread. The one that has the connection goes on with the
// others meanwhile: odin run examples/later, and then: curl localhost:8080/slow
package later

import "core:fmt"
import "core:thread"
import "core:time"
import skadi "../.."

pool: thread.Pool

main :: proc() {
	thread.pool_init(&pool, context.allocator, 4)
	thread.pool_start(&pool)
	defer { thread.pool_join(&pool); thread.pool_destroy(&pool) }

	err := skadi.serve({port = 8080, handler = proc(q: ^skadi.Request, r: ^skadi.Response) {
		if skadi.path(q) != "/slow" { skadi.text(r, "ask for /slow\n", 404); return }
		// The request is gone when this returns, so whatever the other thread needs of it goes along.
		ticket := new_clone(skadi.later(r), pool.allocator)
		thread.pool_add_task(&pool, pool.allocator, proc(t: thread.Task) {
			ticket := (^skadi.Ticket)(t.data)
			defer free(ticket, t.allocator)
			time.sleep(200 * time.Millisecond)
			r: skadi.Response
			skadi.text(&r, "it took a while\n")
			skadi.answer(ticket^, r)
		}, ticket)
	}})
	if err != nil { fmt.eprintln("skadi:", err) }
}
