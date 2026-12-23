"""Processes of the lab whose system calls the agent watches.

procs.py serve [PORT]   does what stdin asks, one request a line, and answers "ok" or "err NAME"
procs.py act            makes a call of every traced kind and prints the process IDs it used
"""

import ctypes
import errno
import json
import mmap
import os
import signal
import socket
import sys
import time

libc = ctypes.CDLL(None, use_errno=True)
NR = {"execveat": 322, "ptrace": 101, "finit_module": 313, "init_module": 175, "dup3": 292, "bpf": 321}
EXEC = "/usr/local/bin/lab-exec"  # a copy of a shell, so that its runs are easy to find
FAR = "198.18.50.2"


def serve(port=None):
    if port:
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("0.0.0.0", int(port)))
        server.listen(8)
    print("ready", flush=True)
    for line in sys.stdin:
        verb, _, path = line.strip().partition(" ")
        try:
            if verb == "open":
                open(path).close()
            elif verb == "unlink":
                os.unlink(path)
            elif verb == "memfd":
                os.close(os.memfd_create("lab-deny"))
            print("ok", flush=True)
        except OSError as error:
            print("err", errno.errorcode.get(error.errno, error.errno), flush=True)


class Actor:
    def __init__(self):
        self.pids = [os.getpid()]

    def child(self, work, parent=None):
        pid = os.fork()
        if pid == 0:
            try:
                work()
            finally:
                os._exit(0)
        self.pids.append(pid)
        if parent:
            parent(pid)
        os.waitpid(pid, 0)

    def processes(self):
        argv = (ctypes.c_char_p * 4)(b"lab-exec", b"-c", b":", None)
        env = (ctypes.c_char_p * 1)(None)
        self.child(lambda: os.execv(EXEC, ["lab-exec", "-c", ":"]))
        self.child(lambda: libc.syscall(NR["execveat"], -100, EXEC.encode(), argv, env, 0))
        self.child(lambda: time.sleep(5), lambda pid: (time.sleep(0.05), os.kill(pid, signal.SIGTERM)))

        def trace(pid):
            time.sleep(0.05)
            if libc.syscall(NR["ptrace"], 16, pid, 0, 0) == 0:  # attach, wait, detach
                os.waitpid(pid, 0)
                libc.syscall(NR["ptrace"], 17, pid, 0, 0)
            os.kill(pid, signal.SIGKILL)

        self.child(lambda: time.sleep(5), trace)
        self.child(lambda: os.setgid(65534))
        self.child(lambda: os.setuid(65534))
        self.child(lambda: libc.prctl(38, 1, 0, 0, 0))  # no new privileges
        self.child(lambda: libc.syscall(NR["dup3"], os.open("/dev/null", os.O_RDWR), 0, 0))
        read, write = os.pipe2(os.O_CLOEXEC)
        os.close(read)
        os.close(write)

    def files(self):
        for path in ("/tmp/lab-open", "/tmp/lab-unlink", "/tmp/lab-rename", "/tmp/lab-chmod", "/tmp/lab-chown"):
            # The run of the other agent left some owned by nobody, which some kernels refuse to open in /tmp.
            if os.path.exists(path):
                os.unlink(path)
            open(path, "w").close()
        os.unlink("/tmp/lab-unlink")
        os.rename("/tmp/lab-rename", "/tmp/lab-renamed")
        os.chmod("/tmp/lab-chmod", 0o4755)
        # fchownat, as the chown command does it.
        folder = os.open("/tmp", os.O_RDONLY)
        os.chown("lab-chown", 65534, 65534, dir_fd=folder)
        os.close(folder)
        os.close(os.memfd_create("lab-memfd"))

    def network(self):
        with socket.socket() as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(("127.0.0.1", 7003))
            server.listen(1)
            with socket.create_connection(("127.0.0.1", 7003), timeout=2):
                server.accept()[0].close()
        with socket.socket() as out:
            out.settimeout(1)
            out.connect_ex((FAR, 7001))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as out:
            out.sendto(b"x", (FAR, 7004))

    def system(self):
        os.makedirs("/tmp/lab-mnt", exist_ok=True)
        libc.mount(b"tmpfs", b"/tmp/lab-mnt", b"tmpfs", 0, None)
        libc.umount2(b"/tmp/lab-mnt", 0)
        with open("/tmp/lab-module", "wb") as out:
            out.write(b"not a module")
        fd = os.open("/tmp/lab-module", os.O_RDONLY)
        libc.syscall(NR["finit_module"], fd, b"", 0)
        os.close(fd)
        image = ctypes.create_string_buffer(64)
        libc.syscall(NR["init_module"], image, 64, b"")
        page = mmap.mmap(-1, mmap.PAGESIZE)
        address = ctypes.addressof(ctypes.c_char.from_buffer(page))
        libc.mprotect(ctypes.c_void_p(address), mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
        array = (ctypes.c_uint32 * 30)(2, 4, 8, 1)  # create an array map of one element
        made = libc.syscall(NR["bpf"], 0, array, ctypes.sizeof(array))
        if made >= 0:
            os.close(made)


def act():
    actor = Actor()
    actor.processes()
    actor.files()
    actor.network()
    actor.system()
    print(json.dumps({"pids": actor.pids}), flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(*sys.argv[2:])
    else:
        act()
