// The TLS client of Odin's own core: written by others, and in Odin.
//
//	client <port> <roots.pem> <name>...
package client

import "core:crypto/cert_store"
import "core:crypto/tls"
import "core:fmt"
import "core:net"
import "core:os"
import "core:strconv"
import "core:strings"

says :: proc(name: string, good: bool, got: string) { fmt.printfln("%-8s%-46s %s", "ok" if good else "WRONG", fmt.tprintf("core:crypto/tls, %s", name), got) }

main :: proc() {
	port, _ := strconv.parse_int(os.args[1])
	pem, _ := os.read_entire_file(os.args[2], context.allocator)
	store: cert_store.Store
	cert_store.init(&store)
	assert(cert_store.append_pem(&store, pem) == nil, "roots")
	for name in os.args[3:] {
		tcp, e := net.dial_tcp(net.IP4_Loopback, port)
		assert(e == nil, "nobody is there")
		s: tls.Socket
		if err := tls.client_handshake(&s, tcp, name, &store, {.Http_1_1}); err != nil { says(name, false, fmt.tprint(err)); continue }
		sum := 0
		for i in 0 ..< 10 {
			_, _ = tls.send(&s, transmute([]u8)fmt.tprintf("GET /big/%d/%d HTTP/1.1\r\nhost: %s\r\n\r\n", 100_000 if i % 2 == 0 else 10, i, name))
			got: strings.Builder; defer strings.builder_destroy(&got)
			b := make([]u8, 1 << 16); defer delete(b)
			for {
				n, err := tls.recv(&s, b)
				if err != nil { says(name, false, fmt.tprint(err)); break }
				strings.write_bytes(&got, b[:n])
				all := strings.to_string(got)
				end := strings.index(all, "\r\n\r\n")
				if end < 0 { continue }
				at := strings.index(all, "content-length: ")
				size, _ := strconv.parse_int(all[at + 16:][:strings.index(all[at:], "\r\n") - 16])
				if len(all) >= end + 4 + size { sum += size; break }
			}
		}
		says(name, sum == 500_050, fmt.tprintf("10 answers, %d bytes, %v", sum, s.cipher_suite))
		tls.close(&s)
	}
}
