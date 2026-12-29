<h1 align="center">skadi</h1>

<p align="center">
    <em>A server library for HTTP/1.1 and HTTPS in Odin, and nothing but Odin.</em>
</p>

<p align="center">
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
<a href="https://odin-lang.org"><img src="https://img.shields.io/badge/language-Odin-60AFFE" alt="Language: Odin"></a>
<img src="https://img.shields.io/badge/status-early-orange" alt="Status: early">
</p>

---

**skadi** runs on io_uring, epoll and kqueue with the same code. It has no C library and no dependency. It is an engine, as hyper is one for Rust: it speaks the protocol and looks after the connections, and leaves routes and middleware to whoever stands on it. The part that decides everything never calls the kernel, so it can also live in a world that only pretends, and there it is tried a million times in a few seconds.

```odin
package hello

import skadi "skadi-http"

main :: proc() {
	skadi.serve({port = 8080, handler = proc(q: ^skadi.Request, r: ^skadi.Response) {
		switch skadi.path(q) {
		case "/": skadi.text(r, "hello")
		case:     skadi.text(r, "no such page", 404)
		}
	}})
}
```

## Highlights

- **All of HTTP/1.1 that a server needs:** connections that stay open, several requests at once, bodies with a length and in chunks, `Expect: 100-continue`, `HEAD`. What two servers could read differently is refused.
- **A thread for each processor,** and none has clearly more connections than another one. On Linux each of them lets people in.
- **HTTPS with a TLS 1.3 of its own,** and a key exchange that a quantum computer does not break. A new connection costs less than half of what it costs with OpenSSL. Whoever wants OpenSSL has it behind the same words. See [HTTPS](#https).
- **Answers that come later.** A handler that has to wait takes a ticket, and any thread gives the answer.
- **The loop is yours as well.** A handler that asks a database lets the loop of its thread call when the answer is there. Nobody blocks, and nothing goes from one thread to another.
- **Limits for everything a client can do:** a slow request, a slow reader, a head or a body that is too long, a connection that says nothing. A client is only blamed for its own time: before it has to go, the kernel is asked whether something of it lies there unread.
- **A flood keeps nobody out.** When more comes than a thread can read, whoever has not been heard yet goes first, and one turn is at most a buffer or 128 requests. With 32,768 clients that never stop sending requests, on one processor, half of those who come new have their answer within a millisecond, and nine of ten within a tenth of a second.
- **An idle connection takes 300 bytes** here, with TLS 1.8 KB, and about 4 KB in the kernel. What connections give back is kept for the next ones, up to about 10 MB for each thread.
- **It ends in order:** after SIGTERM nobody new comes in, and everybody gets the answer that he waits for. One that was killed can start again at once.

## Quick start

You need [Odin](https://odin-lang.org) dev-2026-12, on Linux or on macOS.

```console
$ git clone https://github.com/noppakorn-11417/skadi-http.git
$ cd skadi-http
$ odin run examples/hello -o:speed
$ curl "localhost:8080/?name=Fenris"
```

To use it, put the folder next to your program or into a collection, and import it. Each [release](https://github.com/noppakorn-11417/skadi-http/releases) says what is new in it. Names may still change before 1.0.

## What a handler can do

| | |
|---|---|
| `method(q)`, `path(q)`, `query(q)`, `host(q)` | What the client wants. The path is as it was written: `unescape` makes `%20` a space |
| `param(q, "page")` | One value of the query |
| `header(q, "accept")` | A field, whatever its large letters. `field(q, i)` gives all of them, of which there are `q.count` |
| `q.body` | The whole body |
| `text`, `html`, `json`, `bytes` | The answer: `skadi.json(r, data, 201)` |
| `static` | A body that stays where it is, such as a file from `#load`. A long one goes out from there without a copy |
| `header(r, "location", "/")` | One more field. It refuses what would end the line, so no client can write fields of its own |
| `later(r)` | A ticket for an answer that comes later: `skadi.answer(ticket, response)`, once and from any thread. See [examples/later](examples/later/main.odin) |

The handler runs on the thread that has the connection, so it may not wait for anything that takes long: see below. What it takes from `context.temp_allocator` is gone after its answer, and so is the request. The answer is copied before that. When a handler crashes, the program does.

`serve` runs until SIGINT or SIGTERM. A program that wants to go on uses `start`, `stop` and `wait`. [serve.odin](serve.odin) says what can be set: address, port, threads, limits and times. The system has a limit of its own for how many connections there can be: `ulimit -n`.

**A request can be for somebody else in the program,** such as one that asks for a WebSocket. `takes` hears of each one as soon as its head is there. When it says no, `leaves` gets the whole connection, with everything that was read and not answered. [serve.odin](serve.odin) says how. With `have_besides` such a program says how many connections it has on a thread itself, so that whoever comes next goes where there is room.

**Which kernel?** On Linux 6.12 and newer it takes io_uring where that is allowed, and epoll everywhere else. Docker forbids io_uring by default. With `engine = .Ready` it is always epoll.

## When a handler has to ask somebody

It may not wait for the answer, because its thread looks after thousands of others. So it sends the question, takes a ticket, and is done. The loop of the thread calls when something has come back. Every thread has a connection of its own to the database:

```odin
handler :: proc(q: ^skadi.Request, r: ^skadi.Response) {
	send_question(line, skadi.path(q))
	append(&line.waiting, skadi.later(r))
}

begins :: proc(l: ^skadi.Loop) {               // on each thread, before anybody comes in
	line = connect_to_the_database()
	skadi.watch(l, line.socket, .In, proc(e: skadi.Event) {
		for text in answers_that_have_come(line) {
			r: skadi.Response
			skadi.text(&r, text)
			skadi.answer(pop_front(&line.waiting), r)
		}
	})
}
```

| | |
|---|---|
| `wait_for(l, socket, .In, call, limit = 5 * time.Second)` | Calls once: when there is something to read, or with `.Out` when there is room to write, or when the limit is up |
| `watch(l, socket, .In, call)` | Calls in every round in which there is something, until it is taken back |
| `after(l, time.Second, call)`, `next(l, call)` | When the time is up, and after this round |
| `take_back(l, ref)` | Nobody is called for this any more. Do so before you close a descriptor |
| `tell(l, call)` | For every other thread: this happens on the thread of `l` |
| `hold(l)`, `let_go(l)` | This thread is still needed, also after `stop` |

Each of them also takes one or two values for the call, and none needs memory of its own. For each descriptor one may wait to read and one to write. A second one, or somebody who calls from another thread, is a mistake that ends the program and says where. The hooks `begins`, `closes` and `ends` of the server are the places to open and to close what a thread needs. [examples/ask](examples/ask/main.odin) is a whole program. One without a server can have the same loop: `begin_loop`, `tick` and `end_loop`.

## HTTPS

```odin
import "skadi-http/tls13"

certificate, _ := skadi.read_certificate("chain.pem", "key.pem")
side, err := tls13.server({certificates = {certificate}})
skadi.serve({handler = answer, doors = {{port = 80}, {port = 443, tls = side}}})
```

A server can have several doors. `q.door` says through which one a request came, and `q.tls` whether somebody could read along. [examples/https](examples/https/main.odin) is a whole program, which sends everybody from the plain door to the other one.

**Two of them can do TLS,** and the import says which. Both have the same words.

| | `tls13.server` | `openssl.server` |
|---|---|---|
| What it is | Our own, all in Odin | The OpenSSL of this machine, 3.0 to 4. The program looks for it when it begins |
| Speaks | TLS 1.3 | TLS 1.2 and 1.3 |
| A new connection | 39 µs | 93 µs |
| The same with ML-KEM | 47 µs | 121 µs |
| 16 KB of an answer | 1.5 µs | 2.7 µs |
| An idle connection | 1.8 KB | 22 KB |
| Who has looked for holes in it | We have, as well as we know how to: [see below](#how-it-is-tested) | Many people, for many years |

Browsers have spoken TLS 1.3 since about 2019, and so does everything that is kept up to date. Whoever has older clients, or has to say that the TLS comes from a library that everybody knows, takes OpenSSL.

- **Certificates** with ECDSA (P-256 and P-384), Ed25519 and RSA. There can be many: a client says whom it wants, and gets the one with that name. Take ECDSA with P-256 when you can choose. With RSA a new connection costs 740 µs here, and 395 with OpenSSL.
- **A new certificate without a restart:** `skadi.renew(side, certificates)`, from any thread. Whoever comes from then on gets it, and nobody is interrupted. When it is not good, the old one stays.
- **Whoever comes back** within two hours, or within as long as `tickets` says, needs no certificate again. That ends a week after the client has seen one, and as soon as that certificate is not here any more. With OpenSSL it ends when any of the certificates changes. The keys for all this turn by themselves, and nobody can go back to an older one.
- **When somebody has stolen a key,** a new certificate is enough: with it come other keys for whoever comes back. Only several servers that know each other's clients have to be given another `seed` as well.
- **Keys** are agreed on with X25519, with X25519 and ML-KEM-768 together, or with P-256. What is said is sealed with AES-GCM, or with ChaCha20 where a processor has no instructions for AES.
- There are no certificates for clients. What a client sends before the handshake is through (0-RTT) is not taken: somebody else could send it a second time.

**When it says `Bad_Certificate`** and the certificate looks good, it may have the whole curve in it and not the name of the curve. The `openssl` that comes with macOS writes such ones, and clients refuse them. With one option more they are right:

```console
$ openssl req -x509 -nodes -days 30 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve \
      -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout key.pem -out chain.pem
```

## What is not there yet

- HTTP/2, HTTP/3 and WebSockets.
- Bodies that a handler reads while they come. A body is whole when the handler sees it, and at most 1 MB unless you say otherwise.
- Windows.

A handler that hears of a request before its body is there comes next, and then bodies in pieces. HTTP/2 and WebSockets work as trials and come after that.

A router, middleware, cookies, compression and files from a disk are not planned. They belong to a framework, and this is what one can stand on.

## How it is tested

`./check` runs all of this, in three minutes on an M5, and `./check quick` in two and a half.

- **The simulation** ([sim](sim/README.md)) is a kernel, a network, clients, a database and a program that only pretend, with up to three threads. It cuts every read and every write, delays, loses, reorders, refuses memory and lets clients disappear, 20,000 worlds a second. The same seed is the same world on every machine, so whatever goes wrong goes wrong again.
- **Mistakes that are put in on purpose.** 174 of them, such as a buffer that goes back twice, a clock that is not stopped, or a bell that nobody rings. The simulation finds each, most of them within a hundred worlds. A test that cannot find a mistake is not worth much.
- **Every way to change 328 small stories** in up to two places: 7 million in two minutes.
- **The pretended kernel is held against the real ones** with 92 questions, such as "a receive waits, five bytes come, then a reset". io_uring, epoll and kqueue have answered them, and the pretended ones know every answer. Each push asks the kernels of GitHub's machines again, and `sim/ask.sh` asks yours.
- **The parser** gets about 100,000 streams of requests, two thirds of them damaged, whole and in pieces of any size. The same bytes have to give the same answer, and a second parser has to agree.
- **TLS** gets 839 questions that no good client asks, such as a ticket with one wrong bit, a hello that comes byte by byte, or new keys a thousand times in a row. Each has to end as RFC 9846 says.
- **Its clients are real ones:** curl, OpenSSL 3 and 4, GnuTLS, NSS (which is in Firefox), Go, Node, Java, Python, and the one in Odin's core. `test/clients/run.sh` lets all that are on a machine talk to both sides.
- **How long something takes says nothing about a secret.** [One program](test/secrets) marks every secret of a connection, and at each branch and each address somebody asks whether it depends on one. [Another one](test/steps) goes through the finished machine code, instruction by instruction, with seven secrets, and has to go the same way each time. Both find the mistakes that are put in.
- **No secret stays behind.** [A third one](test/traces) looks on the stack for 17,730 words of secrets after they were used, and finds none. It also measures how deep the stack was used, and that as much is cleared.

For this release the real thing answered 2.2 million requests of clients that cut, send several at once, stop halfway and disappear, with TLS and without, on io_uring and epoll with one thread and with four, and every answer was right. [Http11Probe](https://www.http-probe.com), the judge of HttpArena, gives 170 of 170. AddressSanitizer and ThreadSanitizer had nothing to say.

**What that does not show:** a real network card, other kernels than Linux 6.12 and 7.0 and macOS 15 and 26, weeks without a pause, and people who want to break in. Nobody whose trade it is has looked at our TLS from outside. It is new. Tell us what you find.

## How fast it is

A small answer on an open connection takes 1.9 µs of a processor with io_uring and 2.0 with epoll, with everything that the kernel does for it (Apple M5, Linux 6.12 in a virtual machine, one thread, 64 clients). Most of that is the kernel's. A static file of 64 KB takes 6.0 µs: it goes out without a copy, and without a page fault.

With HTTPS the small answer takes 0.1 µs more, and the 64 KB take 7 µs more, because every byte has to be sealed. A new connection takes 53 µs with everything around it, and 127 with OpenSSL.

**On x86-64 a long answer goes both ways.** A new connection takes a third to a half of the time of OpenSSL on every machine that we have tried, when the certificate is not one with RSA. But sealing 64 KB takes 17 µs on an AMD EPYC 7763, and 23 with OpenSSL. On an EPYC 9V74 it is 13 and 11, and on a machine of GitHub whose processor we do not know it was 15 and 7.6.

## How it is made

```
skadi.odin, serve.odin    what a program calls, and the threads
core/                     the server: `step` hears what has happened and what time it is, and says what it wants next
blocks/                   the memory of connections, kept for the next one
h1/, head/                requests out of a stream that comes in any pieces
loop/                     what goes round on each thread, and calls whoever wanted to know something
crew/, door/              the threads of a server together, and the port where people come in
engine/, ring/, ready/    io_uring, and epoll and kqueue, behind the same words
io/                       those words
tls/, tls13/, openssl/    what a door wants from TLS, and the two that do it
crypt/                    the cryptography for tls13/, and nothing that it does not need
due/                      which connection has to be looked at by now: two bytes for each
sim/                      the simulation
test/                     what else is only for tests: the questions, the clients, the secrets
```

There is one rule in `core`: `advance` looks at a connection and does whatever it needs next, and it may be called at any time. So nothing depends on having noticed an event at the right moment, and most mistakes of servers are just that.

`h1` can be used without the rest. It takes bytes and gives requests, calls nobody, and copies nothing when a request comes whole.

## License

[MIT](LICENSE)
