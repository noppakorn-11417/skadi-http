# The simulation

The server in [core](../core) never calls the kernel. It has one procedure, `step(server, now, completions)`, and leaves in `ops` what it wants next: accept, receive, send, shut down, close. So the same server runs on a kernel that only pretends, with a clock of its own.

```console
$ odin build sim/run -o:speed -define:SKADI_SIM=true -out:sim.bin
$ ./sim.bin run 1 1000000          # a million worlds: how many go wrong
$ ./sim.bin tell 4711              # the story of one of them, step by step
$ ./sim.bin shrink 4711            # the shortest story that ends the same way
$ ./sim.bin hunt Two_Sends         # how long it takes to find a mistake that is put in
$ ./sim.bin all 3                  # every small story with up to three changes
```

**Everything that is left to chance goes through one door,** `pick` in [world/choices.odin](world/choices.odin), and 0 is always the simplest thing: no delay, nothing cut, nothing lost. So a world is a list of numbers. They come from a seed, or from a list, and a list can be made shorter as long as it still ends badly.

**The kernel promises what the manual promises, and no more.** Requests that were made together happen in any order. A receive that stays armed ends whenever it likes. A cancel comes too late. A descriptor number belongs to the next one as soon as it is free.

**The clients judge.** They know every byte that has to come. When a connection ends too early, the server needs a reason. In the end everything has to be back: buffers, memory, descriptors, places.

| | |
|---|---|
| `world/` | The two pretended kernels, the network, the clients with the judge, the small stories, the app |
| `run/` | The program above |
| `mistakes.sh` | All mistakes that can be put in, one after the other. A new one gets a name in `Bug`, and one line where it does the wrong thing |
| `ask.sh`, `litmus/`, `script/` | The same small questions for the kernel of this machine and for the pretended ones. Run it when there is a new kernel |
| `answers*.txt` | What Linux 6.12 and macOS 26 have answered, for `./check` |
| `cuts/`, `scalar/` | The parser, whole and in pieces, and next to a second one |
| `bell/` | Every order in which two threads can use the bell between them |
| `due/` | The table of times, next to one that does it the slow way |
