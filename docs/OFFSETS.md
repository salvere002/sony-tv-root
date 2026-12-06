# Offsets and symbol provenance

The exploit is driven by three device-specific tables. **They must be regenerated for
any other firmware build** — do not reuse these on a different kernel, the chain will
jump to garbage and oops.

## Where they came from

1. The device firmware (`sony_atvotafull_2020_1608246100_naa_auth` OTA payload) was
   unpacked with `payload-dumper-go`:
   * `payload.bin -> boot.img -> kernel Image`
   * `vmlinux-to-elf kernel.raw vmlinux-260.elf` (78,566 symbols rebuilt)
2. `ro_syms.h` / `text_syms.h` are generated from that ELF (base `0xffffff8008000000`).
   Verify a rebuild like this:

```sh
nm vmlinux-260.elf | egrep " (commit_creds|netlink_sock_destruct_work|sk_free)$"
# expect (matches the constants compiled into exploit.c):
#   ffffff80080f3f44 T commit_creds
#   ffffff8008894f64 t netlink_sock_destruct_work
#   ffffff800881bbec T sk_free
```

If those three match, the table and the exploit agree with the running kernel.

## Key constants (this firmware)

| symbol | value |
|---|---|
| `commit_creds` | `kbase + 0xf3f44` |
| `prepare_creds` | `kbase + 0xf3bd8` |
| `sk_free` / `__sk_free` / `__sk_destruct` | `+0x81bbec` / `+0x81bc20` / `+0x81ba70` |
| `netlink_sock_destruct_work` | `+0x894f64` |
| `sock_def_readable` | `+0x81df98` |
| arming delta = `_work - _readable` | `0x76fcc` |
| `netlink_proto` | `+0x120fe88` |

## Struct offsets (this build, from the config-matched DWARF)

* `struct sock`: `sk_priority 448`, `sk_rcvbuf 260`, `sk_filter 264`, `sk_wmem_alloc 0x144`,
  `sk_prot 0x188`, `sk_prot_creator 0x218`, `sk_data_ready 672`, `sk_destruct 704`,
  `sk_security 0x280`, `sk_cgrp_data 0x288`, `sk_memcg 0x290`
* `struct cred`: `security 120`, `user 128`, `user_ns 136`, `group_info 144`
* `struct netlink_sock`: `work` at `0x440` (the `container_of` the chain rides on),
  `portid 0x320`, `groups 0x338`

## Geometry constants (empirical on this build)

| constant | value | meaning |
|---|---|---|
| `NR_SIBLINGS` | 8446 | perf group size that overflows `read_size` u16 |
| `PAYLOAD_LEN` | 1640 | 2048-class skb that reclaims the freed values slot |
| `FAKE_SLOT` | 960 | fake sock offset in the payload (`f = victim-0x440`) |
| `P_OFF` | 44 | skb data offset inside the head (calibrate with `--skbprobe`) |
| mark value | `0x100000` | `sk_priority` probe mark |
| stable tsec | `base-400` | payload offset of the tsec, before `f` |

The OOB write maps sibling index to victim offset as
`values[n] -> victim + 672 + 8*(n-339)`; e.g. probe mark sibling 311 -> `victim+448`
(`sk_priority`), arming sibling 339 -> `victim+672` (`sk_data_ready`).

## Reproducing the chain safely

A config-matched kernel (same source and config) with two test hooks (`/proc/sim_free`
for SLUB consistency checks, `/proc/sim_arm` that calls `sk_free(payload+960)` from a
syscall) can be booted in an emulator to reproduce the interior-free behaviour before
touching the real device. See docs/LOG.md for what each experiment proved.
