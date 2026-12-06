# Driver details (scripts/tv-root.sh)

    --start      launch + poll until the root server is up (auto-retry on TV reboot,
                 auto adb reconnect; the TV's adbd drops every few minutes under load)
    --status     show live root shell processes
    "cmd"        run a command as root; prints only the first result block, then
                 clears the queue so the server does not re-execute it

Files on the TV:
    /data/local/tmp/ekf        exploit binary
    /data/local/tmp/rcmd       command queue (written by the adb shell)
    /data/local/tmp/run.out    root server output (===CMD=== / ===END=== blocks)
    /data/local/tmp/selfmark   S R F1 C0 progress markers
    /data/local/tmp/exploit.prog  verbose progress log

Why stdout instead of root_out/FIFO: the recycled capabilities lose CAP_DAC_OVERRIDE,
so file creation in /data/local/tmp (owned by the shell user) is DAC-denied; the
server's own stdout (the run log) is always usable.
