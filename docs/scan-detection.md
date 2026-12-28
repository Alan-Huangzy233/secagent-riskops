# Recognising scans and attempts to get in

Status: planned ([#151](https://github.com/Alan-Huangzy233/secagent-riskops/issues/151)).
The console should say when somebody scans a server, for example with nmap, or tries to get
in. This page holds the facts and the stages.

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

## Stages

1. **Console only.** A list with one row for each scan: address, servers, ports, first and
   last time, what speaks for a scan. One scan is one notice, however long it goes on.
   Unknown addresses at SSH are told as well. Beside every result stands what the logs
   behind it cannot show; a missing log is never "no scans".
2. **An optional log rule with a limit for each sender.** It only writes and decides
   nothing. The number of lines for one scan stays bounded. A source needs a new enrolment
   for it.
3. **More kinds of sources**, for example the logs of offered services.
4. **Memory and tuning.** Visitors that come back, known survey scanners folded away, and
   thresholds that are tested with recorded lines.

## Rules for every stage

- Nothing is blocked by itself, and protected addresses are never proposed for a block.
- A scan is no break-in, an address is no person, and a sender address can be forged. The
  pages and notices say so.
- Everything stays on the console's host. Country and network come from the local database.
- Protected addresses are shown with their mark.
