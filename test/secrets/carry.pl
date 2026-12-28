# The memory sanitizer takes a bit of a sum as secret only when that same bit was in one of the two numbers, so what a carry brings is public for it:
# after (secret - 1) >> 63 nothing is secret any more, and neither is the upper half of a product. This changes the LLVM IR that it is given: every
# sum, difference and product becomes a call of one here, in which all bits above the lowest secret one are secret too. The numbers stay the same.
#
# A division takes longer with other numbers, and the sanitizer only looks at what is divided by. So one by a number that is not in the program asks
# for both. And it does not know pmull of ARM at all.
use strict; my %need;
my $type = qr/i\d+|<\d+ x i\d+>/; my $value = qr/<[^>]*>|splat \([^)]*\)|[^,<( ]+/;
while (<>) {
	s/^(target triple = ).*/$1"$ENV{MACHINE}-unknown-linux-gnu"/;
	s/^(attributes #\d+ = \{)/$1 sanitize_memory/;
	s/\@llvm\.aarch64\.neon\.pmull64\(/\@w.pmull(/ and $need{pmull} = 1;
	if (/^(\s*%\S+ = )(add|sub|mul|udiv|sdiv|urem|srem)(?: nuw| nsw| exact)* ($type) ($value), ($value)(,.*)?$/ and ($2 !~ /div|rem/ or $5 =~ /^%/)) {
		my ($to, $op, $t, $a, $b, $rest) = ($1, $2, $3, $4, $5, $6 // ""); (my $n = $t) =~ s/[^\w]//g;
		$need{"$op $t"} = "w.$op.$n"; $_ = "$to" . "call $t \@w.$op.$n($t $a, $t $b)$rest\n";
	}
	next if /^declare .*\@w\.pmull/;
	print;
}
my $how = "noinline optnone sanitize_memory";
for my $k (sort keys %need) {
	if ($k eq "pmull") {
		print "define internal <16 x i8> \@w.pmull(i64 %a, i64 %b) $how {\n  %x = zext i64 %a to i128\n  %r0 = xor i128 0, 0\n";
		for my $i (0 .. 63) {
			print "  %b$i = lshr i64 %b, $i\n  %c$i = trunc i64 %b$i to i1\n  %m$i = sext i1 %c$i to i128\n  %s$i = shl i128 %x, $i\n  %d$i = and i128 %s$i, %m$i\n";
			print "  %r", $i + 1, " = xor i128 %r$i, %d$i\n";
		}
		print "  %v = bitcast i128 %r64 to <16 x i8>\n  ret <16 x i8> %v\n}\n"; next;
	}
	my ($op, $t) = $k =~ /^(\w+) (.*)/; my ($bits) = $t =~ /i(\d+)/; my ($many) = $t =~ /<(\d+)/;
	my $all = sub { my $n = shift; $many ? "<" . join(", ", ("i$bits $n") x $many) . ">" : $n };
	print "define internal $t \@$need{$k}($t %a, $t %b) $how {\n  %r = $op $t %a, %b\n  %p = xor $t %a, %a\n  %q = xor $t %b, %b\n  %u0 = xor $t %p, %q\n";      # 0, and as secret as a and b are
	if ($op =~ /div|rem/) { print $many ? "  ret $t %r\n}\n" : "  %c = icmp ne $t %u0, 0\n  br i1 %c, label %one, label %two\none:\n  br label %two\ntwo:\n  ret $t %r\n}\n"; next }
	my $n = 0;
	for (my $s = 1; $s < $bits; $s *= 2) { print "  %s$n = shl $t %u$n, ", $all->($s), "\n  %u", $n + 1, " = xor $t %u$n, %s$n\n"; $n++ }
	print "  %x = xor $t %r, %u$n\n  ret $t %x\n}\n";
}
