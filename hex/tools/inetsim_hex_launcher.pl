#! /usr/bin/perl
#
# inetsim-hex - start the INetSim fake network on this host.
#
# INetSim 1.3.2 (the Debian package) does not start its DNS service
# against a modern Net::DNS.  Two facts, both measured:
#
#   * Net::DNS 1.54's Net::DNS::Nameserver::start_server begins with
#       croak 'Attempt to start ... in a subprocess' unless $$ == $pid,
#     where $pid is a file-scoped variable captured when the module was
#     loaded.  INetSim forks a child per service and calls
#     INetSim::DNS::dns() inside that child, so $$ has changed and the
#     croak fires.  INetSim's own stderr shows exactly that:
#         Attempt to start Net::DNS::Nameserver in a subprocess
#              at /usr/share/perl5/INetSim/DNS.pm line 69.
#     The DNS service's child exits immediately and nothing ever listens
#     on the DNS port.
#
#   * Net::DNS 1.54 is NOT the broken 0.65 that INetSim checks for, and
#     the same nameserver answers correctly when it is started in a
#     process that is not a fork of the main process.  So the fix is to
#     remove the pre-fork guard, not to change the Net::DNS version.
#
# The patch below re-implements start_server without the guard.  It
# forks a TCP child and a UDP child per bind address, exactly as the
# original does, so the listening behaviour is unchanged.
#
# The HTTP service is moved off port 80 in the config file, because this
# host's own nginx owns port 80 -- INetSim's http_80_tcp then "failed!"
# and a probe of port 80 would silently measure the host's nginx rather
# than the simulation.
#
use strict;
use warnings;

use INetSim;
use Net::DNS::Nameserver;

{
    no warnings 'once';
    *Net::DNS::Nameserver::start_server = sub {
        my ($self, $timeout) = @_;
        $timeout ||= 600;
        my @kids;
        for my $ip (@{$self->{LocalAddr}}) {
            my $port = $self->{LocalPort};
            for my $kind ('_TCP_server', '_UDP_server') {
                my $pid = fork();
                if (!$pid) {
                    local $SIG{'TERM'} = sub { exit 0 };
                    local $SIG{'INT'}  = sub { exit 0 };
                    $self->$kind($ip, $port, $timeout);
                    exit 0;
                }
                push @kids, $pid;
            }
        }
        return;
    };
}

INetSim::main();

exit 0;
