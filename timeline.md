# Real disconnects compared with the ProtonVPN log

One day, 2026-12-29, all times in UTC. "Blocking" is the time between "Blocking internet" and "Internet blocked" in the ProtonVPN service log, "Restoring" the
time between "Restoring internet" and "Internet restored". The log covers the day from 12:03:51 on.

## PingPlotter: its service logs the end of the connection to its window

| Disconnect | ProtonVPN at that moment | Length of the step | Disconnect after its start |
|---|---|---|---|
| 12:04:18.671 | Restoring | 897 ms | 231 ms |
| 12:04:25.909 | Blocking | 121 ms | 72 ms |
| 12:04:50.743 | Blocking | 130 ms | 94 ms |
| 13:23:25.515 | Blocking | 120 ms | 62 ms |
| 13:49:34.737 | Blocking | 119 ms | 98 ms |
| 15:19:37.152 | Blocking, 6 ms after its end | 186 ms | 192 ms |

These are all disconnects in that time. The session that ended at 13:23:25 had lasted 75 minutes with the VPN not connected; it ended 1.2 s after the next
connect request. In the session that ended at 15:19:37 the VPN was disconnected at 15:19:33 without any effect; the connection ended only when ProtonVPN
connected again.

For two earlier disconnects of the day the window logged the reason itself:

```
2026-12-29T11:51:05.304Z System.IO.IOException: Unable to write data to the transport connection: An established connection was aborted by the software
in your host machine. (10053)
```

The PingPlotter service logged that disconnect at 11:51:05.300.

## AdGuard: its service logs that an internal loopback socket is gone

| Fault | Error 10013 | ProtonVPN at that moment | After the start of the step |
|---|---|---|---|
| 14:18:06.591 | no | Blocking, 186 ms | 124 ms |
| 14:22:13.749 | no | Blocking, 131 ms | 53 ms |
| 14:22:32.478 to .773 | yes, 3 times | no firewall step logged | - |
| 14:28:31.300 | no | Blocking, 111 ms | 43 ms |
| 15:19:37.001 | yes, at .110 | Blocking, 186 ms | 41 ms |

After each fault with 10013 AdGuard handled no more traffic until its service was restarted: 5 of 5 cases in the logs of four days. After the 3 faults without
10013 it went on.

The faults at 14:22:32 came 1.3 s after ProtonVPN lost its server. Split tunneling was set to include mode (my setting, the log does not show it). From the
source, `ApplyChange` calls `EnableBaseLeakProtection` again in that situation and does not log it. That is an inference; the log does not show it.
