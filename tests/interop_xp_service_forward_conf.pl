use strict;
use warnings;
# tests/interop_xp_service_forward_conf.pl - prepare the ephemeral test node's
# config: insert public peers (multi-hop path; NO direct link to the daemon
# under test) and move AdminListen off the daemon's 9001.
#   yggstack-c -genconf > rn_node.conf && perl interop_xp_service_forward_conf.pl rn_node.conf
my $f = shift @ARGV or die "usage: conf.pl FILE\n";

open my $fh, "<:raw", $f or die "OPEN-FAIL: $!";
local $/;
my $b = <$fh>;
close $fh;

my $peers = 'Peers: ["tcp://waw01.yggdrasil.hosted-by.skhron.eu:8883?key=030602cee88a761c68f5f14e1dad430f25238a703b69dc382321a38f833035b0","tcp://box.paulll.cc:13337"],';

# 1) Peers: [],  ->  Peers: [ ... ],
my $n1 = ($b =~ s/Peers: \[\],/$peers/);
# 2) AdminListen off 9001 (the daemon under test owns it)
my $n2 = ($b =~ s/tcp:\/\/localhost:9001/tcp:\/\/localhost:9101/);

print "PEERS-PATCHED=$n1 ADMIN-PATCHED=$n2\n";
die "PATCH-COUNT-NE-1" unless $n1 == 1 && $n2 == 1;

open my $out, ">:raw", $f or die "OPEN-W-FAIL: $!";
print $out $b;
close $out;
print "CONF-READY\n";
