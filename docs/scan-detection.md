# Recognising scans and attempts to get in

The console says when somebody scans a server, for example with nmap, or tries to get in
([#151](https://github.com/Alan-Huangzy233/secagent-riskops/issues/151)). Stage 1 of the
four stages below is implemented, and stage 2 is there for hosts with UFW. This page holds the
facts, what stage 1 does and what is planned.

## What a firewall log can show

These facts hold for a Linux firewall with the usual UFW rules.

- UFW limits its log lines for all senders together. So the number of lines that one scan
  leaves depends on the other traffic. With a limit for each sender it does not.
- Packets that no TCP program sends (no flag at all, FIN without ACK, SYN together with
  FIN or RST) prove that a tool was used, for example `nmap -O`, `-sN`, `-sF` or `-sX`.
- A log line also names the length, TTL, window, ID and DF bit of a packet. They tell
  `nmap` (run with full rights), `masscan` and `zmap` from ordinary programs. The parser
  checks these fields and does not keep them.
- An allowed packet usually leaves no line in a firewall log. The log of the offered
  program is the right source for attempts there.

## What stage 1 does

A scan is what one address does on all servers until it has asked for nothing new for six
hours. Knocking at the same port again and again neither begins it nor makes it go on; only a
packet of a tool or a line with the label `[SCAN]` does so at the same port, too. It is a scan
if the retained lines of blocked TCP packets show

| Sign | Rule |
| --- | --- |
| many ports | four different ports of one server within ten minutes |
| a slow scan | six different ports within a day, on all servers together |
| a tool | three packets within 15 minutes that no TCP program sends: no flag, FIN without ACK, or two of SYN, FIN and RST together |
| nmap's system detection | during the scan also one without any flag and one with SYN, FIN, PSH and URG |
| from inside | a private address with any of the other signs, or with three different ports within ten minutes; also through the interface of a VPN that is not enrolled |
| a line with the label `[SCAN]` | [the log rule of stage 2](scan-log-rule.md) writes it for a sender who asks for more than seven closed ports, or more than six an hour; if 11 of its first 12 ports, counted anew after an hour's pause, are among those that nmap always asks for first, the way is that of nmap |

Each scan is one row of the list on the page 网络检测, the latest beginning first, and every
scan is told once. The notice waits two minutes, because most scans are over by then. Scans that
follow within ten minutes share the next notice. It names each of them: own devices, private
addresses and ways like that of nmap first. More than 20 are several notices, at most five every
ten minutes. Only when more than 1,000 wait, which takes a flood of forged senders, are the rest
counted instead of named, and even then those that come first by this order get a place.

So a second scan from the same address within six hours brings no second notice, also not when it
reaches another server. Lines that were there before the first start fill the list without a
notice, and a scan that goes on at that time stays in the list only. What came in while an
earlier release was running is told after the return.

A record is a row of `network_analysis_meta` with the first 256 ports of each server. It is
kept for 90 days after its latest line, longer than the lines behind it, and there are about
20,000 at most. An earlier release leaves these rows alone. Above the list stands for every server what its log
can show, from the enrolled profile and the state of the collection: a log that is limited, has
been silent for six hours or holds no blocked packets is never shown as "no scans". If received
lines wait for more than three hours without being looked at, a notice says so.

What stage 1 cannot see, whatever the log holds:

- a visit that asks for fewer ports than the table names, or for ports that are open,
- UDP, and packets with ACK or RST alone, as `nmap -sA`, `-sW` and `-sM` send them,
- a slow scan by an address that knocks at one port hundreds of times in between, because a
  decision looks at the last 300 lines of an address,
- a sender that takes another IPv6 address for every packet.

If a server delivers its lines hours late, one visit can become two scans.

Notices of the kind `access` tell who tries to get in. Four come from the login lines:

- the first successful login from an address; under IPv6 the first half of a public address
  counts, because a device changes the rest all the time,
- a private address that no retained line knows,
- the first public address at a server that no other public address has reached before;
  protected addresses do not count here,
- three different kinds of host keys that one address asks for within ten seconds, one at a
  time, as the scripts of nmap do.

The first two come at most once in 14 days for an address, the third at most once in 14 days
for a server, and the last at most once in six hours for an address, or an IPv6 network, and a
server. The retained
lines are the memory: who comes less often than they are kept is new again. What a server had
logged before the console first heard from it is no news, and an outage delays a notice but
does not swallow it.

The fifth comes from the console itself: five different wrong logins within ten minutes, name
or password. A page that repeats an old password counts once, and only keyed digests of the
latest 100 are kept, in memory. The console cannot name the address behind a proxy.

Protected addresses carry their mark in the list and in every notice. They can be whole
networks, so the mark does not say that a device is an own one.

## Stages

1. **Console only.** Implemented, see above.
2. **An optional log rule with a limit for each sender.** It only writes and decides
   nothing. The number of lines for one scan stays bounded. A program puts it in and takes
   it out, see [the log rule](scan-log-rule.md). A source needs a new enrolment for it.
3. **More kinds of sources**, for example the logs of offered services.
4. **Memory and tuning.** Visitors that come back, known survey scanners folded away, and
   thresholds that are tested with recorded lines.

## Rules for every stage

- Nothing is blocked by itself, and protected addresses are never proposed for a block.
- A scan is no break-in, an address is no person, and a sender address can be forged. The
  pages and notices say so.
- Everything stays on the console's host. Country and network come from the local database.
- Protected addresses are shown with their mark.
