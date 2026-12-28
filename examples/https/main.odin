// HTTPS, and plain HTTP next to it that only says where to go.
//
//	https <chain.pem> <key.pem> [openssl]
//
// With `openssl` the library of that name does TLS, and otherwise our own. When the two files change while this runs, whoever comes from then on gets the
// new certificate: `kill -HUP` is not needed.
package main

import "core:fmt"
import "core:os"
import "core:strings"
import "core:thread"
import "core:time"
import skadi "../.."
import "../../openssl"
import "../../tls13"

answer :: proc(q: ^skadi.Request, r: ^skadi.Response) {
	if !q.tls {
		host, _ := skadi.header(q, "host")
		r.status = 301
		skadi.header(r, "location", fmt.tprintf("https://%s:8443%s", strings.trim_suffix(host, ":8080"), skadi.path(q)))
		return
	}
	skadi.text(r, "hello, and nobody has read along\n")
}

Files :: struct { side: ^skadi.Side, chain, key: string }

main :: proc() {
	if len(os.args) < 3 { fmt.eprintln("https <chain.pem> <key.pem> [openssl]"); os.exit(2) }
	f := Files{chain = os.args[1], key = os.args[2]}
	certificate, bad := skadi.read_certificate(f.chain, f.key)
	if bad == .None {
		if len(os.args) > 3 { f.side, bad = openssl.server({certificates = {certificate}}) } else { f.side, bad = tls13.server({certificates = {certificate}}) }
		skadi.delete_certificate(certificate)
	}
	if bad != .None { fmt.eprintln("no TLS:", bad); os.exit(1) }

	thread.create_and_start_with_data(&f, proc(data: rawptr) {
		f := (^Files)(data)
		last: [2]time.Time
		for {
			defer time.sleep(time.Second)
			now: [2]time.Time
			for path, i in ([2]string{f.chain, f.key}) { now[i], _ = os.last_write_time_by_name(path) }
			if now == last { continue }
			// A file that is only half there is no good certificate. Then the old one stays, and in a second this looks again.
			c, err := skadi.read_certificate(f.chain, f.key)
			if err == .None { err = skadi.renew(f.side, {c}) }
			skadi.delete_certificate(c)
			if err == .None { last = now } else { fmt.eprintln("the new certificate is not good:", err) }
		}
	})

	fmt.println("https://localhost:8443")
	if err := skadi.serve({handler = answer, doors = {{port = 8080}, {port = 8443, tls = f.side}}}); err != nil { fmt.eprintln(err); os.exit(1) }
	f.side.free(f.side)
}
