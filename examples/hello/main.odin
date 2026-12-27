// odin run examples/hello, and then: curl localhost:8080/?name=Fenris
package hello

import "core:fmt"
import skadi "../.."

main :: proc() {
	err := skadi.serve({port = 8080, handler = proc(q: ^skadi.Request, r: ^skadi.Response) {
		switch skadi.path(q) {
		case "/":
			name, given := skadi.param(q, "name")
			skadi.text(r, fmt.tprintf("hello, %s\n", name if given else "world"))
		case: skadi.text(r, "no such page\n", 404)
		}
	}})
	if err != nil { fmt.eprintln("skadi:", err) }
}
