# ProtonVPN for Windows breaks loopback connections of other programs when it connects

While ProtonVPN for Windows connects, it blocks all IPv4 and IPv6 traffic a moment before it permits loopback traffic. Programs that talk to themselves or to
their own service over `127.0.0.1` lose those connections, and they stay dead after the block is gone. It can happen on every connection attempt. Going by the
source, switching the kill switch off does not help; I only saw it with the kill switch on.

This repository holds a test that reproduces it with ProtonVPN's own filter library, the results, and a proposed fix. The ProtonVPN repository has issues
switched off, so this is the technical part of a report to Proton support.

Seen with ProtonVPN 5.1.10 on Windows 11 (build 26300).

My settings: kill switch on, split tunneling in include mode with the Brave browser as the only app. So PingPlotter and AdGuard are not meant to use the VPN at
all, and they still lose connections that never leave the PC. The fault does not depend on split tunneling, going by the source: include mode lifts the general
block only once the VPN is connected
([`KillSwitch.EnableLeakProtection`](https://github.com/ProtonVPN/win-app/blob/52b9967ae9b196117adce7a52774dc148672b72c/src/ProtonVPN.Service/KillSwitch/KillSwitch.cs#L188)),
while connecting it applies to every program. I did not test other settings.

## What a user sees

- **PingPlotter 5.27.13**: the window reports "Connection Lost" and closes each time ProtonVPN connects. It talks to its service on `127.0.0.1:9636`.
- **AdGuard for Windows 8.0.5**: the service sometimes loses its internal loopback sockets and cannot create new ones (error 10013). After that it passes no
  traffic, and the PC has no working internet connection until AdGuard is restarted. ProtonVPN then cannot connect either and keeps retrying.

Neither program is at fault for losing the connection, although both could recover from it better. Other programs that use loopback connections can be hit too.

## Cause

[`Firewall.EnableBaseLeakProtection`](https://github.com/ProtonVPN/win-app/blob/52b9967ae9b196117adce7a52774dc148672b72c/src/ProtonVPN.Service/Firewall/Firewall.cs#L341-L356)
adds its WFP filters one at a time, without a transaction:

1. block all IPv4, block all IPv6
2. DHCP, ProtonVPN's own processes, neighbour discovery
3. permit loopback IPv4, permit loopback IPv6
4. private networks

Each filter is active at once. Between steps 1 and 3 every loopback connection that sends something is blocked by Windows, and new ones are refused.

The order was changed in commit [`f2ae5b86`](https://github.com/ProtonVPN/win-app/commit/f2ae5b86e3b55b2d1390465258d8310bce671cad) ("Fix IPv6 issues with Split
tunneling"). Version 4.3.5 still added the permits first. 4.3.7 and every later tag up to 5.1.10 add the blocks first.

`DisableLeakProtection` has a similar gap. The comment in `EnableBaseLeakProtection` says that the blocks are added first because cleanup follows the insertion
order. For `DestroyAllFilters` it did not in my test: it deletes the filters one at a time in the order Windows lists them, and the loopback permit was listed
before the block in 163 of 384 pairs. So a permit can go before a block. This runs at the start of every connection attempt too. It is also why the patch uses a
transaction and not the old order: the old order closes the gap when adding, but not the one when removing.

## Test

[wfp-repro.ps1](wfp-repro.ps1) adds block filters and loopback permits in the order of the app, and removes them, through the installed
`ProtonVPN.NetworkFilter.dll`, and watches its own loopback connections. It leaves out the other filters of the app. Its block filters match only its own random
ports, so other programs keep working. All filters belong to a dynamic session, which Windows removes when the script ends.

It needs PowerShell 7.6 or later, an elevated prompt and ProtonVPN installed. It looks for version 5.1.10; for another version add `-ProtonFolder 'C:\Program
Files\Proton\VPN\v<version>'`. The short run takes about 2 minutes, without `-Short` it runs more cases. My results were made with the VPN connected; the script
prints which state it finds.

```powershell
pwsh -NoProfile -File .\wfp-repro.ps1 -Short
```

Results, see [results.txt](results.txt) for all cases:

| Case | Existing connections | New connections |
|---|---|---|
| Filters added one by one, as in 5.1.10 | dead in all 10 rounds | refused with error 10013 during the gap |
| The same in one transaction | fine in all 10 rounds | 0 of 2107 refused |
| Permits first, as in 4.3.5 | fine in all 6 rounds | 0 of 1124 refused |
| Filters removed one by one | dead in some rounds: 1 to 3 of 8 in run 1, 6 to 9 of 16 in run 2 | refused in the same rounds |
| The same in one transaction | fine in all 16 rounds | 0 of 5088 refused |

The gap in the cases that add filters is a pause in the script: 70 ms in the table, 30 to 600 ms in results.txt. It stands for the time the app needs to add the
filters in between, which I did not measure. The whole "Blocking internet" step took 55 to 608 ms in the 29 cases in my log, median 129 ms. The cases that
remove filters have no added pause.

A gap of 30 ms was enough to kill a connection that was sending every few milliseconds. A connection that keeps writing, like the one of PingPlotter, ended with
an error within 14 ms.

[timeline.md](timeline.md) compares the real disconnects of one day with the ProtonVPN service log.

## Proposed fix

[atomic-leak-protection-filters.patch](atomic-leak-protection-filters.patch), against `52b9967a` (5.1.10), adds and removes these filters in one WFP
transaction, so that they take effect at once. The app already uses `Session.StartTransaction` for split tunneling. The order of the filters stays as it is.

What it does when something fails:

- An error while adding: the filters added so far are committed, so the block filters stay, as they do today.
- An error while removing: that transaction is aborted, so none of its filters is removed. The dynamic and the permanent filters are removed in two separate
  transactions. `DestroyAllFilters` does not report a single filter that it could not delete; that has not changed.
- The commit fails: the changes are repeated one by one, as they are made today.
- The transaction cannot be ended at all: the caller gets the error.

`AppFilter` and `PermittedRemoteAddress` use the same WFP session from other threads. They now wait for an open transaction, because their filters would
otherwise become part of it.

Two things to know when judging the patch:

- The block filters take effect at the commit instead of one after the other from the first call on, which is later by about the time it takes to add them. I
  did not measure that; the whole "Blocking internet" step took 55 to 608 ms in my log. As far as I can see this matters only when a server is lost while split
  tunneling is in include mode.
- One failure is not handled fully. If a commit or a removal fails and the abort right after it fails too, the caller gets an error, but the transaction can
  stay open. Single filter changes made after that on the same session, such as the DNS block or a split tunneling filter, then seem to succeed but have no
  effect, and the next transaction discards them. It takes two failing WFP calls in a row, which a program without administrator rights cannot cause. A flag per
  session would close it; I left it out to keep the patch small.

[test-ipfilter-transactions.ps1](test-ipfilter-transactions.ps1) runs the patched `IpFilter.cs` against a simulated filter engine and checks these cases. It
needs no elevation and changes no real filter. Run this in the folder of this repository; it should print 14 lines with PASS and `failed: 0`:

```powershell
git clone https://github.com/ProtonVPN/win-app; git -C win-app checkout 52b9967a; git -C win-app apply ..\atomic-leak-protection-filters.patch
pwsh -NoProfile -File .\test-ipfilter-transactions.ps1
```

## Limits

- The test uses ProtonVPN's library and filter order, not the whole app. Its block filters are tied to ports, the real ones have no condition.
- The changed files compile against the installed 5.1.10 libraries, but the app was not built or run with the patch.
- All of this comes from one PC.
- The test connection that keeps writing ended with error 10054, the PingPlotter window logged 10053. Both mean that the connection was cut; I did not find out
  why the code differs.
- For one AdGuard fault, the one at 14:22:32 with error 10013 three times, the ProtonVPN log shows no firewall step at that moment, see the timeline.

The analysis, the test and the patch were made with the help of an AI assistant (Claude). I ran the tests on my own PC.

## Licence

GPL-3.0-or-later, like the ProtonVPN app that the patch changes; the text is in [LICENSE](LICENSE). It covers the scripts and the patch. The patch contains
lines of the ProtonVPN source, Copyright (c) 2023-2026 Proton AG. This is not an official Proton project.
