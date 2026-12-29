#!/bin/sh
# ./mistakes.sh <program> [seconds for each]: puts in every mistake, one after the other, and says how many worlds it takes until the judge
# notices, and how many milliseconds. Three are looked for at the same time, each on four threads.
names=$("$1" names); many=$(echo $names | wc -w | tr -d ' ')
[ "$many" -gt 0 ] || { echo "the program knows no mistakes"; exit 1; }
printf '%-30s %10s %9s   %s\n' mistake worlds ms 'what the judge says'
said=$(mktemp); trap 'rm -f "$said"' EXIT
echo "$names" | xargs -P 3 -I{} perl -e 'alarm 90; exec @ARGV or exit 9' "$1" hunt {} "${2:-4}" 2>/dev/null | tee "$said" | grep -v 'NOT FOUND\|without the mistake' | sort
# A world that goes wrong by itself is worse than a mistake that nobody finds, and a hunt ends there.
spoilt=$(grep 'without the mistake' "$said"); [ -z "$spoilt" ] || echo "$spoilt"
missing=$(echo "$names" | while read -r name; do grep "^$name " "$said" | grep -qv 'NOT FOUND\|without the mistake' || echo "$name"; done)
[ -z "$missing" ] && echo "all $many are found" || { echo "not found:" $missing; exit 1; }
