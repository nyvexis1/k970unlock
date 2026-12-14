import importlib.util, struct, sys, os, tempfile
spec = importlib.util.spec_from_file_location("k970",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "k970unlock.py"))
k = importlib.util.module_from_spec(spec); spec.loader.exec_module(k)

fails = []
def check(name, cond, extra=""):
    print(("  PASS  " if cond else "  FAIL  ") + name + (("   " + extra) if extra and not cond else ""))
    if not cond: fails.append(name)

class FakeFB:
    """Records commands; slot value follows what gets written to it."""
    def __init__(self, patch_sticks=True, fire_raises=False):
        self.cmds = []; self.slot = k.ORIG
        self.patch_sticks = patch_sticks; self.fire_raises = fire_raises
    def send(self, cmd, timeout=20000):
        self.cmds.append(cmd)
        if cmd.startswith("oem write@"):
            _, a, v = cmd.split("@")
            if int(a, 16) == k.SLOT and self.patch_sticks:
                self.slot = int(v, 16)
            return "OKAY"
        if cmd.startswith("oem read@"):
            if self.fire_raises: raise RuntimeError("usb pipe error")
            return "OKAY"
        return "OKAY"
    def mem_read(self, addr, n):
        return struct.pack("<Q", self.slot) if addr == k.SLOT else b"\0" * n

print("\n== happy path ==")
fb = FakeFB(); k.do_write(fb, "unlock", dry=False)
check("3 commands sent", len(fb.cmds) == 3, str(fb.cmds))
check("1: patch slot -> lockstat_write", fb.cmds[0] == f"oem write@0x{k.SLOT:x}@0x{k.LSW:x}", fb.cmds[0])
check("2: fire with arg 1",             fb.cmds[1] == "oem read@0x1@0x0", fb.cmds[1])
check("3: restore original handler",    fb.cmds[2] == f"oem write@0x{k.SLOT:x}@0x{k.ORIG:x}", fb.cmds[2])
check("slot left at ORIG",              fb.slot == k.ORIG, hex(fb.slot))

print("\n== relock uses arg 2 ==")
fb = FakeFB(); k.do_write(fb, "relock", dry=False)
check("fires arg 2", fb.cmds[1] == "oem read@0x2@0x0", fb.cmds[1])

print("\n== patch does not take -> must NOT fire ==")
fb = FakeFB(patch_sticks=False)
try: k.do_write(fb, "unlock", dry=False); raised = False
except RuntimeError: raised = True
check("raises", raised)
check("never fired", not any(c.startswith("oem read@") for c in fb.cmds), str(fb.cmds))
check("still restored", fb.cmds[-1] == f"oem write@0x{k.SLOT:x}@0x{k.ORIG:x}", str(fb.cmds))

print("\n== fire blows up -> restore still runs ==")
fb = FakeFB(fire_raises=True)
try: k.do_write(fb, "unlock", dry=False)
except RuntimeError: pass
check("restore ran in finally", fb.cmds[-1] == f"oem write@0x{k.SLOT:x}@0x{k.ORIG:x}", str(fb.cmds))

print("\n== dry run writes nothing ==")
fb = FakeFB(); k.do_write(fb, "unlock", dry=True)
check("no commands at all", fb.cmds == [], str(fb.cmds))

print("\n== storage_read: command format + chunking ==")
class EpOut:
    def __init__(s, log): s.log = log
    def write(s, data, timeout=0): s.log.append(data.decode())
class EpIn:
    """OKAY frame, then the requested bytes, then a trailing frame.

    Honours the caller's n, like a real bulk endpoint: _bulk_read asks for at
    most 1 MiB at a time, so a 2 MiB chunk must come back in two reads. A mock
    that returned everything at once would never exercise that loop."""
    def __init__(s, log): s.log = log; s.q = []; s.reads = []
    def read(s, n, timeout=0):
        if s.q:
            head = s.q[0]
            if len(head) > n:                 # split, don't over-deliver
                s.q[0] = head[n:]
                s.reads.append(n)
                return head[:n]
            s.reads.append(len(head))
            return s.q.pop(0)
        cmd = s.log[-1]
        if cmd.startswith("getvar:storage:"):
            return b"OKAY" + b"0000000001000000:0000000004000000"
        if cmd.startswith("upload_storage:"):
            want = int(cmd.split(":")[2], 16)
            s.q = [b"\xaa" * want, b"OKAY"]
            return b"OKAY"
        return b"OKAY"
fb = k.FB.__new__(k.FB)
log = []; fb.ep_out = EpOut(log); fb.ep_in = EpIn(log)
import usb.core as _uc
class _U: core = _uc
fb.usb = _U()
out = os.path.join(tempfile.gettempdir(), "k970_oeminfo_test.bin")
start, length = fb.storage_read("oeminfo", out)
check("start 0x1000000",  start == 0x1000000, hex(start))
check("len 64 MiB",       length == 0x4000000, hex(length))
check("file is 64 MiB",   os.path.getsize(out) == 0x4000000, str(os.path.getsize(out)))
reqs = [c for c in log if c.startswith("upload_storage:")]
check("32 chunks of 2 MiB", len(reqs) == 32, str(len(reqs)))
check("first chunk at abs 0x1000000", reqs[0] == "upload_storage:1000000:200000", reqs[0])
check("last chunk at abs 0x4e00000",  reqs[-1] == "upload_storage:4e00000:200000", reqs[-1])
check("offsets are absolute+contiguous",
      [int(r.split(":")[1],16) for r in reqs] == [0x1000000+i*0x200000 for i in range(32)])
# the payload reads themselves must be capped at 1 MiB, two per 2 MiB chunk
payload = [r for r in fb.ep_in.reads if r > 512]
check("payload reads capped at 1 MiB", payload and max(payload) == 0x100000,
      hex(max(payload)) if payload else "none")
check("64 payload reads (2 per chunk)", len(payload) == 64, str(len(payload)))
os.remove(out)

print("\n== mem_read format ==")
log2 = []
class EpIn2(EpIn):
    def read(s, n, timeout=0):
        if s.q: return s.q.pop(0)
        s.q = [struct.pack("<Q", k.ORIG), b"OKAY"]; return b"OKAY"
fb2 = k.FB.__new__(k.FB); fb2.ep_out = EpOut(log2); fb2.ep_in = EpIn2(log2); fb2.usb = _U()
val = struct.unpack("<Q", fb2.mem_read(k.SLOT, 8))[0]
check("upload_memory command", log2[0] == f"upload_memory:{k.SLOT:x}:8", log2[0])
check("little-endian decode",  val == k.ORIG, hex(val))

print("\n== OEMINFO lock-record check ==")
def oi(entries, size=0x4000000):
    """Build a fake OEMINFO holding the given (bank, id, len, age) items."""
    d = bytearray(b"\xff" * size)
    for bank, iid, ln, age in entries:
        o = bank + (iid - 1) * k.OI_STRIDE
        d[o:o+8] = k.OI_MAGIC
        struct.pack_into("<IIII", d, o + 0x0c, iid, 0xffffffff, ln, age)
    return bytes(d)

old = oi([(0x0, 0x5d, 0x80, 1), (0x0, 0x8f, 0x40, 111)])
new = oi([(0x0, 0x5d, 0x80, 1), (0x2000000, 0x5d, 0x20, 2), (0x0, 0x8f, 0x40, 113)])
check("real-shaped unlock accepted",      k.check_lock_record(old, new, "unlock") is True)
check("unchanged image rejected",         k.check_lock_record(old, old, "unlock") is False)
# the exact false positive a block diff would wave through
only8f = oi([(0x0, 0x5d, 0x80, 1), (0x0, 0x8f, 0x40, 113)])
check("age bump on 0x8f alone rejected",  k.check_lock_record(old, only8f, "unlock") is False)
check("block diff WOULD have passed it",  only8f != old)
# a bumped age but the wrong record size is not a valid record
badlen = oi([(0x0, 0x5d, 0x80, 1), (0x2000000, 0x5d, 0x80, 2)])
check("wrong record length rejected",     k.check_lock_record(old, badlen, "unlock") is False)
check("missing item rejected",            k.check_lock_record(old, oi([]), "unlock") is False)

print("\n== relock is gated ==")
import subprocess
r = subprocess.run([sys.executable, "k970unlock.py", "relock"],
                   capture_output=True, text=True, timeout=60,
                   cwd=os.path.dirname(os.path.abspath(__file__)))
check("plain relock refuses", r.returncode == 1 and "UNTESTED" in r.stdout,
      (r.stdout or r.stderr)[-120:].replace("\n", " "))

print("\n== loader gate against the real PotatoNV sets ==")
import contextlib, shutil, tempfile, io
_PN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "unlock",
                   "PotatoNV", "PotatoNV-next-v2.2.1-2022.03-x86", "bootloaders")

def verify(folder):
    """Run verify_loader, swallowing its output. -> (ok, text)."""
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            k.verify_loader(folder)
        return True, buf.getvalue()
    except SystemExit:
        return False, buf.getvalue()

if not os.path.isdir(_PN):
    print("   (PotatoNV not present - skipping the real-image tests)")
else:
    ok, out = verify(os.path.join(_PN, "hisi970"))
    check("genuine hisi970 accepted", ok, out[-160:].replace("\n", " "))
    # nvme.img sits in that folder but is not in the manifest, so it must be ignored
    check("unlisted nvme.img ignored",
          os.path.isfile(os.path.join(_PN, "hisi970", "nvme.img")) and ok)

    ok, out = verify(os.path.join(_PN, "hisi970_V2"))
    check("hisi970_V2 refused", not ok, out[-160:].replace("\n", " "))
    # V2 has the same order and addresses, so only the hash gate can catch it,
    # and the message has to name the folder or the user cannot act on it.
    check("V2 refusal names V2", (not ok) and "hisi970_V2" in out,
          out[-160:].replace("\n", " "))

    # a manifest that lies about the load address must not get through
    tmp = tempfile.mkdtemp()
    try:
        src = os.path.join(_PN, "hisi970")
        for f in os.listdir(src):
            shutil.copy2(os.path.join(src, f), tmp)
        mf = os.path.join(tmp, "manifest.xml")
        x = io.open(mf, encoding="utf-8").read().replace("0x00022000", "0x00023000")
        io.open(mf, "w", encoding="utf-8").write(x)
        ok, out = verify(tmp)
        check("doctored load address refused", not ok, out[-160:].replace("\n", " "))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # --check must exit clean and must never reach a serial port
    r = subprocess.run([sys.executable, "k970unlock.py", "--check",
                        "--loader", os.path.join(_PN, "hisi970")],
                       capture_output=True, text=True, timeout=60,
                       cwd=os.path.dirname(os.path.abspath(__file__)))
    check("--check exits 0 on a good folder", r.returncode == 0,
          (r.stdout or r.stderr)[-160:].replace("\n", " "))
    # Prove --check cannot reach the device, rather than grepping its output for
    # the word "COM": boobytrap every function that touches a port, then run main().
    # This is the guard that makes --check safe to use while something else owns
    # the serial port, so it is worth testing properly.
    def _boom(*_a, **_kw):
        raise AssertionError("--check reached the device layer")
    _saved = {n: getattr(k, n) for n in
              ("find_idt_port", "wait_idt_port", "open_idt", "upload_chain",
               "wait_fastboot")}
    _argv = sys.argv
    try:
        for n in _saved:
            setattr(k, n, _boom)
        sys.argv = ["k970unlock.py", "--check",
                    "--loader", os.path.join(_PN, "hisi970")]
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                k.main()
            check("--check never touches the device layer", True)
        except AssertionError as exc:
            check("--check never touches the device layer", False, str(exc))
        except SystemExit as exc:
            check("--check never touches the device layer", False,
                  f"exited early: {exc}")
    finally:
        sys.argv = _argv
        for n, fn in _saved.items():
            setattr(k, n, fn)
    r = subprocess.run([sys.executable, "k970unlock.py", "--check",
                        "--loader", os.path.join(_PN, "hisi970_V2")],
                       capture_output=True, text=True, timeout=60,
                       cwd=os.path.dirname(os.path.abspath(__file__)))
    check("--check exits 1 on V2", r.returncode == 1,
          (r.stdout or r.stderr)[-160:].replace("\n", " "))

print("\n" + ("ALL PASS" if not fails else f"{len(fails)} FAILED: {fails}"))
sys.exit(1 if fails else 0)
