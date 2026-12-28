# A log rule that shows short scans

Stage 2 of [scan detection](scan-detection.md)
([#213](https://github.com/Alan-Huangzy233/secagent-riskops/issues/213)). UFW writes a few
lines a minute for all senders together. Where this is used up by the usual noise of the
Internet, a scan of some seconds can pass without a trace. This optional rule has a limit for
each sender instead. It writes lines with the label `[SCAN]`, which the console understands
since stage 1.

It is made for a host with UFW 0.36, iptables 1.8 and a default policy that drops incoming
packets. It covers IPv4 and TCP.

## What the rule does

It stands at the front of the chain `ufw-after-input`. UFW leads a packet there after every
rule that lets something in, so only packets arrive that will be dropped. The rule itself
decides nothing: it writes a line, or it does not. A packet has to pass every part:

| Part | Why |
| --- | --- |
| the first packet of a TCP connection | nothing else asks for a port |
| not one of the ports left out | ports that the host passes on or offers although UFW does not know it; lines about their visitors would say nothing about scans |
| the first 150 packets of an address, then one a minute; after two silent minutes it starts anew | one sender must not fill the tables behind this |
| 12 packets a second for all together, with 2,000 in reserve | a flood with forged senders must not do so either |
| each port of an address once an hour | knocking at the same port again and again is not a scan |
| not the first seven of these, later not the first six in an hour | who asks for up to six ports an hour stays silent |
| 15 lines for a /24 network, then 12 a day; after six silent hours it starts anew | addresses that ask for ports all day long must not use up what is there for all |
| two lines a minute for everything, with 300 in reserve | the upper bound: at most 3,180 lines in 24 hours |

`scan_log_rule.py rule` prints it.

The reserve of 300 lines is full again after two and a half quiet hours and after every load
of the firewall. With iptables-legacy every change of any rule loads the whole table again,
also a ban by another program, so there the upper bound does not hold.

### When a table is full

A table holds 65,536 addresses. If more senders than that come within two minutes, for example
in a flood with forged addresses, the kernel drops the packets of every further one at this
place. Behind a policy that drops them anyway this changes nothing for anybody. But for as
long as it lasts UFW's own lines about new senders are missing, too, and the kernel writes up
to two lines a second about the full table.

That is why the program refuses a firewall in which, as far as it can see, a packet could still
be accepted, answered or remembered after this place, now or after the next start. For this it
reads the running firewall, the default policy and `after.rules`. It does not read
`before.rules` and the programs `before.init` and `after.init`, which can also change a firewall
at its start.

## Putting it in and taking it out

The program `scripts/scan_log_rule.py` needs only Python 3.10 and runs on the host itself, as
root. It knows nothing of the console.

```bash
python3 scan_log_rule.py check --leave-out 8080,9000:9100
python3 scan_log_rule.py apply --leave-out 8080,9000:9100
```

These ports are made up. Most hosts need no `--leave-out`: without it the rule leaves out none.

- `check` only looks: can the rule be put in, or is it there and right, would the next start
  load it, which ports does it leave out, and how many lines has it written since the firewall
  was loaded?
- `apply` shows the rule and asks once. It keeps a copy of `/etc/ufw/after.rules` in
  `/var/backups`, tries the rule in a chain that nothing leads to, writes it into the file and
  puts it into the running firewall. There is no reload, so connections and counters stay.
  Then it compares: exactly this line has to be new. If anything fails, you press Ctrl-C or
  the connection to the host is cut, it puts everything back as it was. Only the copy stays.
- `remove` takes the rule out of the firewall and our lines out of the file. Later changes of
  the file stay, and so does every rule that this program has not made. If something is wrong
  with the file or the disk is full, the running rule is gone all the same, and the program
  says what is left.

If the program was killed half way, `check` says which half is there. `apply` completes it,
`remove` takes it out. Exit codes: 0 done, 1 failed and undone, 2 refused, 3 a person has to
look.

The program refuses if UFW is switched off, if incoming packets are not dropped by default, if
the chains are not where UFW puts them, if something behind the place could treat a TCP packet
in another way, if another rule uses the label or the tables, if the kernel does not have what
the rule needs, or if `after.rules` has another form than UFW gives it, for example a second
part or a line with `-I`. It always says why, and it changes nothing then.

### Afterwards

- **Before the firewall changes** in one of these ways, take the rule out: another default
  policy, or rules of your own behind this place that let something in or keep lists. Run
  `check` after every change. If the rule should not be there any more, it says so.
- **At every start** UFW now needs the kernel module `xt_hashlimit`. On a kernel without it
  UFW refuses the whole file `after.rules` and reports an error. The default policy and the
  allowed ports are loaded all the same. Run `check` after a change to another kernel, and
  take the rule out if the module is missing there. Do this before you run `ufw enable` or
  `ufw reload`: after such an error both leave UFW switched off for the next start, and then
  the host has no firewall.

## Enrolling the source again

The new rule changes the fingerprint of the firewall log, so the collection of this source
stops until it is enrolled again, see [network enrollment](network-enrollment.md):

- log labels: `[UFW BLOCK]` and `[SCAN]`,
- rejected and local input: only `[UFW BLOCK]`, because a line of the new rule says nothing
  about what happens to the packet,
- with the check `netfilter-log-rules-v4` the fingerprint covers both rules and the way to
  them. It does not change while senders come and go. A missing, changed or moved rule stops the
  collection and is reported.

Enrol it again right after the change. The journal of the host keeps the lines of the time
between, but a new enrolment begins at its validity time and reads back ten minutes at most.
Take a release of the console that knows the label first. An older one would treat these
lines like all others.

## What it still cannot show

- a visit to ports that are open or left out,
- ports and addresses that another rule already drops or rejects, such as `ufw deny` or a ban,
- a scan of fewer than eight closed ports, or of fewer than seven an hour,
- a scan spread thinly over many addresses,
- a scan during a flood: if many senders together ask for closed ports faster than the limit
  for all lets through, most packets of the scan are not counted, and the number of lines does
  not tell this,
- TCP over IPv6: blocked packets are rare there on most hosts, and the lines of UFW itself then
  show a scan,
- UDP: UFW writes lines about it, but the console does not call them a scan,
- packets that no TCP program sends, such as FIN alone. UFW's own lines show them as before.

If more addresses really sweep the host all day long than the two lines a minute allow for,
scans can go missing in those hours. The number of lines then stays close to that limit.

## How sure the name nmap is

The console calls a scan like nmap if 11 of the first 12 ports that its lines name are among
the 28 that nmap asks for before all others. Whoever uses nmap's list of frequent ports in
another tool looks the same, and `nmap -r`, which goes through the ports in their order, does
not. The name says how somebody scans, not who they are.
