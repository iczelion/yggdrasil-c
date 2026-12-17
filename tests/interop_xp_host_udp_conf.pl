use strict;
use warnings;
# tests/interop_xp_host_udp_conf.pl - prepare a test node config produced by
# `yggdrasil-c -genconf`:
#   perl interop_xp_host_udp_conf.pl FILE PEERS_CSV LISTEN_CSV ADMINPORT
# PEERS_CSV/LISTEN_CSV are comma-separated URI strings ("-" = leave empty).
my ($f, $peers_csv, $listen_csv, $admin_port) = @ARGV;
die "usage: conf.pl FILE PEERS_CSV LISTEN_CSV ADMINPORT\n"
    unless defined $admin_port;

open my $fh, "<:raw", $f or die "OPEN-FAIL: $!";
local $/;
my $b = <$fh>;
close $fh;

$peers_csv = "" if !defined $peers_csv || $peers_csv eq "-";
$listen_csv = "" if !defined $listen_csv || $listen_csv eq "-";

my $n1 = ($b =~ s/Peers: \[\],/Peers: [$peers_csv],/);
my $n2 = ($b =~ s/Listen: \[\],/Listen: [$listen_csv],/);
my $n3 = ($b =~ s/tcp:\/\/localhost:9001/tcp:\/\/localhost:$admin_port/);

print "PEERS=$n1 LISTEN=$n2 ADMIN=$n3\n";
die "PATCH-COUNT-NE-1" unless $n1 == 1 && $n2 == 1 && $n3 == 1;

open my $out, ">:raw", $f or die "OPEN-W-FAIL: $!";
print $out $b;
close $out;
print "CONF-READY\n";
