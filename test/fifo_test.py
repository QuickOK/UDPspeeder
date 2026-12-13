#!/usr/bin/env python3
"""usage: fifo_test.py BIN. Sends fifo commands to each end (client and server) of a sanitizer build.

Over-long commands must not crash it, the longest valid fec list (253 entries) must apply whole,
and a normal command must still work afterwards. test/decoder_bounds.mk builds BIN and runs this.
"""
import errno
import os
import subprocess
import sys
import tempfile
import time

LONGEST = ",".join(f"{x}:{254 - x}" for x in range(1, 254))
COMMANDS = [b"fec " + b"1" * 3790, b"fec " + b"1:1," * 1200, b"x" * 3800, b"fec " + b"7" * 2645,
            b"fec " + b"1:1," * 661 + b"1", ("fec " + LONGEST + "\n").encode(), b"fec 8:2\n"]


def open_writer(fifo, p, deadline=10.0):
    """Open the fifo for writing once the process has opened it for reading; None if it exited."""
    end = time.monotonic() + deadline
    while True:
        try:
            return os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
        except OSError as e:
            if e.errno != errno.ENXIO or p.poll() is not None or time.monotonic() > end:
                if p.poll() is not None:
                    return None
                raise
            time.sleep(0.05)


def run(binary, role):
    with tempfile.TemporaryDirectory() as d:
        fifo = os.path.join(d, "fifo")
        os.mkfifo(fifo)
        with open(os.path.join(d, "log"), "wb") as log:
            p = subprocess.Popen([os.path.abspath(binary), "-s" if role == "server" else "-c", "-l", "127.0.0.1:0", "-r", "127.0.0.1:9",
                                  "-f", "8:4", "-k", "test", "--fifo", fifo], stdout=log, stderr=log,
                                 env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0"})
            try:
                for c in COMMANDS:
                    fd = open_writer(fifo, p)
                    if fd is None:
                        break  # it died: nothing reads the fifo any more
                    os.write(fd, c)
                    os.close(fd)
                    time.sleep(0.4)
                alive = p.poll() is None
            finally:
                p.kill()
                p.wait()
        with open(os.path.join(d, "log"), "rb") as f:
            out = f.read()
    longest = ("fec_str=" + LONGEST + "\n").encode() in out
    ok = (alive and longest and b"fec_str=8:2\n" in out
          and b"ERROR: AddressSanitizer" not in out and b"runtime error" not in out)
    print("PASS" if ok else "FAIL", f"fifo {role}: alive={alive} longest list applied={longest}")
    if not ok:
        print("\n".join(l for l in out.decode(errors="replace").splitlines()
                        if "SUMMARY" in l or "ERROR:" in l or "runtime error" in l)[:600])
    return ok


if __name__ == "__main__":
    results = [run(sys.argv[1], role) for role in ("client", "server")]
    sys.exit(0 if all(results) else 1)
