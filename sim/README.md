# The simulation

The server in [core](../core) never calls the kernel. It has one procedure, `step(server, now, completions)`, and leaves in `ops` what it wants next: receive, send, shut down, close. The [loop](../loop) that goes round, the [crew](../crew) of threads and the [door](../door) speak with the kernel through [engine](../engine) alone. So all of them run on a kernel that only pretends, with a clock of its own.

```console
$ odin build sim/run -o:speed -define:SKADI_SIM=true -out:sim.bin
$ ./sim.bin run 1 1000000          # a million worlds: how many go wrong
$ ./sim.bin tell 4711              # the story of one of them, step by step
$ ./sim.bin shrink 4711            # the shortest story that ends the same way
$ ./sim.bin hunt Two_Sends         # how long it takes to find a mistake that is put in
$ ./sim.bin all 2                  # every small story with up to two changes: two minutes. With three it takes a night
```

**Everything that is left to chance goes through one door,** `pick` in [world/choices.odin](world/choices.odin), and 0 is always the simplest thing: no delay, nothing cut, nothing lost. So a world is a list of numbers. They come from a seed, or from a list, and a list can be made shorter as long as it still ends badly.

**The kernel promises what the manual promises, and no more.** Requests that were made together happen in any order. A receive that stays armed ends whenever it likes. A cancel comes too late. A descriptor number belongs to the next one as soon as it is free.

**Several threads are one.** Each of them has its loop and its server, and they take turns in one world. While one is inside of a call to the kernel the others go on, so whatever could happen between two of them does. What a processor may do besides, with two threads that write and look at the same time, is for `bell/`.

**Somebody does anything with the loops.** Next to the server there is a program that waits for descriptors, watches them, sets times, puts things off, tells other threads something and takes it all back, whenever chance wants it to ([world/busybody.odin](world/busybody.odin)). It writes down what each of them has promised, and looks whether that is kept. There is a database as well, which some of the answers come from.

**TLS is in it too,** all but the cryptography. That only pretends ([crypt/pretended](../crypt/pretended/pretended.odin)): numbers small enough to break, that are right all the same, so that a wrong key, a nonce that comes twice or a secret in memory that goes back is noticed at once. Certificates are renewed in the middle, clients send new keys, wrong bits and half a hello, and come back with tickets ([world/tls.odin](world/tls.odin)).

**The clients judge.** They know every byte that has to come. When a connection ends too early, the server needs a reason. In the stories about a flood they also count how many others have their turn before them. In the end everything has to be back: buffers, memory, descriptors, places.

| | |
|---|---|
| `world/` | The two pretended kernels, the network, the clients with the judge, the threads, the program with its database, the small stories |
| `run/` | The program above |
| `mistakes.sh` | All mistakes that can be put in. A new one gets a name in the `Bug` of its package, and one line where it does the wrong thing |
| `ask.sh`, `litmus/`, `script/` | The same small questions for the kernel of this machine and for the pretended ones. Run it when there is a new kernel |
| `answers*.txt` | What Linux 6.12 and macOS 26 have answered, for `./check` |
| `cuts/`, `scalar/` | The parser, whole and in pieces, and next to a second one |
| `bell/` | Every order in which two threads can use the bell between them |
| `due/` | The table of times, next to one that does it the slow way |
