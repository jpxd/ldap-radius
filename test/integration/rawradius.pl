#!/usr/bin/perl
# Minimal RADIUS PAP Access-Request sender. radclient always adds a
# Message-Authenticator, so this is used to test requests without one.
# Usage: rawradius.pl host port secret user password with_message_authenticator(0|1)
# Prints "Received Access-Accept|Access-Reject|code N" or "No reply".
use strict;
use warnings;
use Digest::MD5 qw(md5);
use IO::Socket::INET;

my ($host, $port, $secret, $user, $pass, $with_ma) = @ARGV;
die "usage: $0 host port secret user password 0|1\n" unless defined $with_ma;

sub hmac_md5 {
    my ($key, $data) = @_;
    $key = md5($key) if length($key) > 64;
    $key .= "\0" x (64 - length $key);
    return md5(($key ^ ("\x5c" x 64)) . md5(($key ^ ("\x36" x 64)) . $data));
}

my $auth = join '', map { chr int rand 256 } 1 .. 16;
my $id   = int rand 256;

# RFC 2865 5.2 User-Password hiding
my $p = $pass . ("\0" x ((16 - length($pass) % 16) % 16));
$p = "\0" x 16 if $p eq '';
my ($enc, $prev) = ('', $auth);
for (my $i = 0; $i < length $p; $i += 16) {
    my $b = md5($secret . $prev) ^ substr($p, $i, 16);
    $enc .= $b;
    $prev = $b;
}

my $attrs = pack('CC', 1, 2 + length $user) . $user . pack('CC', 2, 2 + length $enc) . $enc;
$attrs .= pack('CC', 80, 18) . ("\0" x 16) if $with_ma;
my $pkt = pack('CCn', 1, $id, 20 + length $attrs) . $auth . $attrs;
substr($pkt, -16, 16, hmac_md5($secret, $pkt)) if $with_ma;

my $s = IO::Socket::INET->new(PeerAddr => $host, PeerPort => $port, Proto => 'udp') or die "socket: $!\n";
$s->send($pkt) or die "send: $!\n";
my $rin = '';
vec($rin, fileno($s), 1) = 1;
if (select($rin, undef, undef, 2)) {
    my $buf;
    $s->recv($buf, 4096);
    my %names = (2 => 'Access-Accept', 3 => 'Access-Reject', 11 => 'Access-Challenge');
    my $code = unpack('C', $buf);
    print 'Received ' . ($names{$code} // "code $code") . "\n";
} else {
    print "No reply\n";
}
