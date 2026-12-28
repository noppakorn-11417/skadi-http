// A handler that has to ask somebody else first, as most of them ask a database. Every thread has a connection of its own to him. The handler
// sends its question, takes a ticket, and is done. When something comes back, the loop of the same thread calls. So nobody waits, and nothing
// goes from one thread to another: odin run examples/ask, and then: curl localhost:8080/7
package ask

import "core:fmt"
import "core:net"
import "core:strconv"
import "core:strings"
import "core:thread"
import "core:time"
import skadi "../.."

// Line is what one thread has: its connection, and whoever waits for something from there. The answers come in the order of the questions.
Line :: struct {
	socket:  net.TCP_Socket,
	watch:   skadi.Ref,
	waiting: [dynamic]skadi.Ticket,
	text:    [dynamic]u8,             // what has come, and is no whole line yet
}
@(thread_local) line: Line

main :: proc() {
	listener, err := net.listen_tcp({net.IP4_Loopback, 8081})
	if err != nil { fmt.eprintln("port 8081:", err); return }
	thread.run_with_poly_data(listener, somebody_who_knows)

	if err := skadi.serve({port = 8080, handler = handler, begins = begins, ends = ends}); err != nil { fmt.eprintln("skadi:", err) }
}

begins :: proc(l: ^skadi.Loop) {
	socket, err := net.dial_tcp(net.IP4_Loopback, 8081)
	if err != nil { return }
	net.set_blocking(socket, false)
	line.socket = socket
	line.watch = skadi.watch(l, socket, .In, heard)
}

handler :: proc(q: ^skadi.Request, r: ^skadi.Response) {
	question := fmt.tprintf("%s\n", skadi.path(q)[1:])
	if n, err := net.send_tcp(line.socket, transmute([]u8)question); err != nil || n < len(question) { skadi.text(r, "nobody is there\n", 502); return }
	append(&line.waiting, skadi.later(r))
}

heard :: proc(e: skadi.Event) {
	buffer: [4096]u8
	n, err := net.recv_tcp(line.socket, buffer[:])
	if err == .Would_Block { return }
	if err != nil || n == 0 {
		// He is gone, and nobody gets an answer any more. A real program opens the next connection here.
		skadi.take_back(skadi.here(), line.watch)
		for ticket in line.waiting { r: skadi.Response; skadi.text(&r, "nobody is there\n", 502); skadi.answer(ticket, r) }
		clear(&line.waiting)
		return
	}
	append(&line.text, ..buffer[:n])
	for len(line.waiting) > 0 {
		end := strings.index_byte(string(line.text[:]), '\n')
		if end < 0 { break }
		r: skadi.Response
		skadi.text(&r, string(line.text[:end + 1]))
		skadi.answer(pop_front(&line.waiting), r)
		remove_range(&line.text, 0, end + 1)
	}
}

ends :: proc(l: ^skadi.Loop) {
	skadi.take_back(l, line.watch)            // before the descriptor is closed: the next one may get its number
	net.close(line.socket)
	delete(line.waiting)
	delete(line.text)
}

// somebody_who_knows gives the square of each number, and thinks about it for a while.
somebody_who_knows :: proc(listener: net.TCP_Socket) {
	for {
		socket, _, err := net.accept_tcp(listener)
		if err != nil { return }
		thread.run_with_poly_data(socket, proc(socket: net.TCP_Socket) {
			buffer: [4096]u8
			for {
				n, err := net.recv_tcp(socket, buffer[:])
				if err != nil || n == 0 { net.close(socket); return }
				time.sleep(50 * time.Millisecond)
				rest := string(buffer[:n])
				for question in strings.split_lines_iterator(&rest) {
					x, ok := strconv.parse_int(question)
					net.send_tcp(socket, transmute([]u8)(fmt.tprintf("%d\n", x * x) if ok else "that is no number\n"))
				}
				free_all(context.temp_allocator)
			}
		})
	}
}
