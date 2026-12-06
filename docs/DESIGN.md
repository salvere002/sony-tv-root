# Design notes: why this port differs from upstream

This documents the decisions behind the chain, so the next device port does not have to
rediscover them. Everything here was verified on the target TV (see docs/LOG.md for the
run log style that proves each step).

## 1. The exit: synchronous in-task commit_creds, not eret/ROP

Upstream (pipa, hitv205n) ends the chain with a stack pivot (`mov sp, x19`) and an
`eret` back to EL0 with root creds. On this kernel that exit is impossible:

* `ret_to_user` reads `x28` **before** restoring it — at the `__sk_destruct` call site
  `x28` is whatever netlink left there.
* `finish_ret_to_user` (`kbase+0x84518`) clobbers `sp_el0`.
* The alternative frame (`kbase+0x84550`) keeps `sp_el0 == current` but requires live
  `x21`/`x22`.

So this port never leaves the syscall. The chain is:

    sk_data_ready(victim) -> netlink_sock_destruct_work -> sk_free(fake)
      -> __sk_destruct -> fake->sk_destruct = commit_creds(fake)

and `commit_creds` runs **in our own task**, inside our own `sendto()`. The trigger must
therefore be a delivery that happens synchronously in our context — which is why the
close-based trigger is unusable here:

* **close trigger cannot work**: netlink socket destruction is deferred
  (`deferred_put_nlk_sk` -> RCU softirq), so the chain fires on `swapper/0` in interrupt
  context — creds land on the idle task and the box panics ("Fatal exception in
  interrupt"). Observed, not theorized.
* **The working trigger is the ACK path**: `sendto(victim_fd, RTM_GETLINK + NLM_F_ACK,
  portid 0)`. `dst_portid == 0` needs no `CAP_NET_ADMIN` (any non-zero destination or
  group is EPERM on NETLINK_ROUTE), and `netlink_ack -> netlink_unicast ->
  skb_queue_tail -> sk_data_ready(victim)` runs inside our own syscall.

## 2. Victim identification must not touch the portid

`netlink_getsockbyportid()` hashes and re-compares `nlk->portid`, so the classic
"mark portid += 0x100000" probe makes the ACK undeliverable. This port marks
`sk_priority` instead (offset 448 in `struct sock`, the LOW dword of its qword — an
OOB u64 increment of ~0x100000 only raises it), read back with
`getsockopt(SOL_SOCKET, SO_PRIORITY)`. `sk_priority` participates in no netlink lookup.

The fallback identification path must reject closed fds (`VFD_GUARD`): the groom closes
sockets to punch holes, and a closed victim makes the trigger a silent EBADF no-op.

## 3. The cred memory lifetime problem (the actual hard part)

The fake cred lives at `f = victim - 0x440` inside the payload skb that reclaims the
freed 2048 values slot. `__sk_destruct` ends with `sk_prot_free -> kfree(f)` — an
**interior** free that puts `f` on the kmalloc-2048 freelist while the syscall is still
running. Any later 2048 allocation (ours or another task's — the freelist is per-cpu)
takes that slot and overwrites the cred. Measured consequences:

* `cred->security` (at `f+120`) recycled into argv/envp bytes -> the first SELinux hook
  deref after returning to user space faults (oops pc: `selinux_file_permission+0x40`,
  fault address = ASCII "…dev=" — run log in docs/LOG.md).
* Fix A: the payload tsec is placed at `payload offset base-400` (**before** `f`,
  never reached by the recycled `[f, f+2048)` region) and `cred->security = f-400`.
* Fix B: the uid/caps fields at `f+0..72` are still recycled; therefore the
  **first user-space action is an unconditional `setuid(1); setuid(0)`** — the recycled
  `cap_effective` almost always still has `CAP_SETUID`, `setuid(1)` forces
  `prepare_creds -> selinux_cred_prepare` which allocates a REAL tsec (copied from the
  stable one) and a real `cred_jar` cred, after which the task no longer depends on the
  payload at all.

Marker order matters: any `write()` before the conversion is a cred deref that can
fault first. Markers go: S (returned from trigger) -> R (root live) -> F1/C0 (setuid
results), written with raw `write()` on a pre-opened fd, no stdio, no allocation.

## 4. The SELinux sid is per-boot: never hardcode it

The payload tsec carries a sid, and a wrong sid silently lands the forged cred in the
wrong domain. On this build 719 is `stats_service` (measured: the surviving run showed
`scontext=u:object_r:stats_service:s0`, `setuid` and fd-use denied). Sids are assigned
at policy load, so they change **per boot** — 720 on one boot, 722 on the next.

Therefore the final version leaks its own task's sid at startup (`SID_AUTO`): the
perf-regs sampler watches this task's own `avc` calls (`avc_audit`, `avc_noaudit`,
`avc_has_perm` call sites) and takes the most frequent u32. `--tsec-sid N` remains as an
override. If the domain is wrong, everything looks fine except every privilege check
fails — check the logcat avc denials if `setuid` returns EPERM.

## 5. The command channel

`root_out`/FIFO-style file channels (as in the hitv205n port) DAC-fail here: the
recycled caps lose `CAP_DAC_OVERRIDE`, and `/data/local/tmp` is owned by `shell`. The
working channel is the root shell's own stdout: the server loop prints between
`===CMD===` / `===END===` markers, and the driver reads them from the run log. Commands
go in via `/data/local/tmp/rcmd` (world-writable, written by the adb shell).

## 6. Operational rules (all paid for)

* One attempt per boot: the 8446 sibling events exhaust `perf_event_mlock_kb=516`.
* Never `kill -9` an instance past the calibration phase; reboot instead.
* adbd drops the connection every ~4-5 min under this load — reconnect, check `uptime`
  before concluding anything rebooted.
* Runs launched < ~10 min after boot lose the geometry often; idle a few minutes.
* Two instances running concurrently poison each other's heap grooming. One at a time.
