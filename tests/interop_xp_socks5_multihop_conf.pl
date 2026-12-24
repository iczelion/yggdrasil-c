use strict;
use warnings;
# tests/interop_xp_socks5_multihop_conf.pl - prepare the ephemeral SOCKS5
# test node's config (contract item C6):
#   * public peers ONLY (multi-hop path; NO LAN link, NO DEV-PC peer),
#   * no listeners, no admin clash with the daemon under test,
#   * multicast off (the test must not peer with the daemon over the LAN),
#   * IfName "none" (the SOCKS5 proxy needs no TUN adapter).
#   yggstack-c -genconf > s5m_node.conf && perl interop_xp_socks5_multihop_conf.pl s5m_node.conf
my $f = shift @ARGV or die "usage: conf.pl FILE\n";

open my $fh, "<:raw", $f or die "OPEN-FAIL: $!";
local $/;
my $b = <$fh>;
close $fh;

my $peers = 'Peers: ["tcp://waw01.yggdrasil.hosted-by.skhron.eu:8883?key=030602cee88a761c68f5f14e1dad430f25238a703b69dc382321a38f833035b0","tcp://yggdrasil.sunsung.fun:4442","tcp://box.paulll.cc:13337"],';

# 1) Peers: [],  ->  public peers
my $n1 = ($b =~ s/Peers: \[\],/$peers/);
# 2) Listen: [] stays; AdminListen off 9001 (daemon) and 9101 (other tests).
#    The -genconf default differs per platform (unix socket on POSIX,
#    tcp://localhost:9001 on Windows) - match any value.
my $n2 = ($b =~ s{AdminListen: "[^"]*",}{AdminListen: "tcp://localhost:9102",});
# 3) MulticastInterfaces: [ ... ],  ->  []
my $n3 = ($b =~ s{MulticastInterfaces: \[.*?\],}{MulticastInterfaces: [],}s);
# 4) IfName: "auto"/"Yggdrasil"  ->  IfName: "none" (any default value)
my $n4 = ($b =~ s{IfName: "[^"]*"}{IfName: "none"});
# 5) NodeInfoPrivacy: false -> true (probe stays private)
my $n5 = ($b =~ s{NodeInfoPrivacy: false}{NodeInfoPrivacy: true});

print "PEERS=$n1 ADMIN=$n2 MCAST=$n3 IFNAME=$n4 PRIVACY=$n5\n";
die "PATCH-FAIL" unless $n1 == 1 && $n2 == 1 && $n3 == 1 && $n4 == 1 && $n5 == 1;

open my $out, ">:raw", $f or die "OPEN-W-FAIL: $!";
print $out $b;
close $out;
print "CONF-READY\n";
