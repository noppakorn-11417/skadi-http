#!/bin/sh
# ./mistakes.sh <program> [seconds for each]: puts in every mistake, one after the other, and says how many worlds it takes until the judge
# notices, and how many milliseconds. Three are looked for at the same time, each on four threads.
printf '%-30s %10s %9s   %s\n' mistake worlds ms 'what the judge says'
said=$(mktemp); trap 'rm -f "$said"' EXIT
"$1" names | xargs -P 3 -I{} perl -e 'alarm 90; exec @ARGV or exit 9' "$1" hunt {} "${2:-4}" 2>/dev/null | tee "$said" | sort
all=$("$1" names | wc -l | tr -d ' '); found=$(grep -vc 'NOT FOUND' "$said")
echo "$((all - found)) of $all not found"
[ "$found" -eq "$all" ]
