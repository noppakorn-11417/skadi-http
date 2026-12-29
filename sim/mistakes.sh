#!/bin/sh
# ./mistakes.sh <program> [seconds for each]: puts in every mistake, one after the other, and says how many worlds it takes until the judge
# notices, and how many milliseconds. Three are looked for at the same time, each on four threads.
printf '%-30s %10s %9s   %s\n' mistake worlds ms 'what the judge says'
said=$(mktemp); trap 'rm -f "$said"' EXIT
"$1" names | xargs -P 3 -I{} perl -e 'alarm 90; exec @ARGV or exit 9' "$1" hunt {} "${2:-4}" 2>/dev/null | grep -v 'NOT FOUND' | tee "$said" | sort
# A world that goes wrong by itself is worse than a mistake that nobody finds, and a hunt ends there.
grep 'without the mistake' "$said"
missing=$("$1" names | while read -r name; do grep -q "^$name " "$said" || echo "$name"; done)
[ -z "$missing" ] && echo "all $("$1" names | wc -l | tr -d ' ') are found" || { echo "not found:" $missing; exit 1; }
