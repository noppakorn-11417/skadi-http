<h1 align="center">skadi</h1>

<p align="center">
    <em>An HTTP/1.1 server library in Odin, and nothing but Odin.</em>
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
- **A thread for each processor,** and each new connection goes to the one that has the fewest.
- **Answers that come later.** A handler that has to wait takes a ticket, and any thread gives the answer.
- **The loop is yours as well.** A handler that asks a database lets the loop of its thread call when the answer is there. Nobody blocks, and nothing goes from one thread to another.
- **Limits for everything a client can do:** a slow request, a slow reader, a head or a body that is too long, a connection that says nothing. A client is only blamed for its own time: before it has to go, the kernel is asked whether something of it lies there unread.
- **An idle connection takes 200 bytes** here, and about 4 KB in the kernel. What connections give back is kept for the next ones, up to about 9 MB for each thread.
- **It ends in order:** after SIGTERM nobody new comes in, and everybody gets the answer that he waits for. One that was killed can start again at once.

## Quick start

You need [Odin](https://odin-lang.org) dev-2026-12, on Linux or on macOS.

```console
$ git clone https://github.com/noppakorn-11417/skadi-http.git
$ cd skadi-http
$ odin run examples/hello -o:speed
$ curl "localhost:8080/?name=Fenris"
```

To use it, put the folder next to your program or into a collection, and import it.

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

Each of them also takes one or two values for the call, and none needs memory of its own. The hooks `begins`, `closes` and `ends` of the server are the places to open and to close what a thread needs. [examples/ask](examples/ask/main.odin) is a whole program. One without a server can have the same loop: `begin_loop`, `tick` and `end_loop`.

## What is not there yet

- **HTTPS.** Put a proxy in front, such as Caddy, nginx or HAProxy.
- HTTP/2, HTTP/3 and WebSockets.
- Bodies that a handler reads while they come. A body is whole when the handler sees it, and at most 1 MB unless you say otherwise.
- Windows.

TLS 1.3, HTTP/2 and WebSockets work as trials and come next, one after the other.

A router, middleware, cookies, compression and files from a disk are not planned. They belong to a framework, and this is what one can stand on.

## How it is tested

`./check` runs all of this, in half a minute on an M5.

- **The simulation** ([sim](sim/README.md)) is a kernel, a network, clients, a database and a program that only pretend, with up to three threads. It cuts every read and every write, delays, loses, reorders, refuses memory and lets clients disappear, 50,000 worlds a second. The same seed is the same world on every machine, so whatever goes wrong goes wrong again.
- **Mistakes that are put in on purpose.** 110 of them, such as a buffer that goes back twice, a clock that is not stopped, or a bell that nobody rings. The simulation finds each, most of them within a hundred worlds. A test that cannot find a mistake is not worth much.
- **Every way to change 160 small stories** in up to two places: 1.2 million in four seconds.
- **The pretended kernel is held against the real ones** with 84 questions, such as "a receive waits, five bytes come, then a reset". io_uring, epoll and kqueue have answered them, and the pretended ones know every answer. Each push asks the kernels of GitHub's machines again, and `sim/ask.sh` asks yours.
- **The parser** gets 150,000 streams of requests, two thirds of them damaged, whole and in pieces of any size. The same bytes have to give the same answer, and a second parser has to agree.

For this release the real thing answered 1.2 million requests of clients that cut, send several at once, stop halfway and disappear, on io_uring and epoll with one thread and with four, and every answer was right. [Http11Probe](https://www.http-probe.com), the judge of HttpArena, gives 170 of 170. AddressSanitizer and ThreadSanitizer had nothing to say.

**What that does not show:** a real network card, other kernels than Linux 6.12 and 7.0 and macOS 15 and 26, weeks without a pause, and people who want to break in. It is new. Tell us what you find.

## How fast it is

A small answer on an open connection takes 2.0 µs of a processor with io_uring and 2.5 with epoll, with everything that the kernel does for it (Apple M5, Linux 6.12 in a virtual machine, one thread, 64 clients). Most of that is the kernel's. A static file of 64 KB takes 7.7 µs: it goes out without a copy, and without a page fault.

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
due/                      which connection has to be looked at by now: two bytes for each
sim/                      the simulation, and what else is only for tests
```

There is one rule in `core`: `advance` looks at a connection and does whatever it needs next, and it may be called at any time. So nothing depends on having noticed an event at the right moment, and most mistakes of servers are just that.

`h1` can be used without the rest. It takes bytes and gives requests, calls nobody, and copies nothing when a request comes whole.

## License

[MIT](LICENSE)
