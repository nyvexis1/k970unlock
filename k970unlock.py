#!/usr/bin/env python3
"""
k970unlock - one-click bootloader unlock for Kirin 970 (Huawei P20 Pro / Mate 10 / Honor V10 class)

Requires physical testpoint access. Nothing here is remote.

What it does, in order:
  1. verifies the loader images against known-good SHA-1
  2. waits for the BootROM serial port (12D1:3609) that appears when the testpoint is shorted
  3. uploads xloader / uce / fastboot into RAM over the HiSilicon IDT protocol  (nothing written to flash)
  4. waits for the factory loader's fastboot interface (18D1:D00D)
  5. backs up OEMINFO and NVME to ./backups/ before touching anything
  6. repoints the loader's own `oem read` handler at its own lockstat_write(),
     fires it with argument 1, then restores the handler
  7. re-reads OEMINFO and checks that item 0x5d itself gained a fresh 32-byte
     record with a higher age (a plain block diff would false-positive)

The device writes its own unlock record with its own hardware key. No signature is
forged and no Huawei code is modified on disk.

Author's device: CLT-L29, stock 9.1.0.311. Other builds are gated off by the slot check.
"""
import argparse, binascii, hashlib, os, signal, struct, sys, time
import xml.etree.ElementTree as ET

# ---------------------------------------------------------------- constants

# Factory loader (PotatoNV hisi970 set) addresses, derived by RE of a RAM dump.
# These are build-specific. The slot check below refuses to run against anything else.
SLOT = 0x16B16738          # cmd_process ops table +0x18  = the `oem read` handler slot
ORIG = 0x1682BADC          # the genuine `oem read` handler that lives there
LSW  = 0x16824AD8          # lockstat_write(w0):  1 = unlocked, 2 = locked

ARG_UNLOCK, ARG_RELOCK = 1, 2
EXPECT_PRODUCT = "kirin970"

# The proven upload order and destination addresses, exactly as signed3.py sent
# them for the run that actually unlocked a phone. Checked against the manifest.
GOOD_ORDER = [
    ("xloader.img",  0x22000),
    ("uce.img",      0x60049000),
    ("fastboot.img", 0x16800000),
]

# Known-good loader images: byte-identical to PotatoNV-next v2.2.1's
# bootloaders/hisi970 set. A swapped manifest cannot lie its way past this.
GOOD_SHA1 = {
    "xloader.img":  "9b02bbc87743b18b4ed8f151959f11b9bea9dc0f",
    "uce.img":      "3654556fbb158a55fd1a221bd161939757311362",
    "fastboot.img": "c2968fc1e4f002978d9fd91ff9bff6844049da75",
}

# PotatoNV also ships a hisi970_V2 set. Same images, same addresses, same order,
# different build - so GOOD_ORDER passes it and only the hashes catch it. Pointing
# at the wrong folder is the single most likely user mistake, so name it.
V2_SHA1 = {
    "867f3cc2cdafb5321003d8e43eccfadd4f20556c",
    "65809664948aa6d9e6b86479f43ceb1775f3a6eb",
    "4f00d546b3263a0b12b0faaec1d77059062183e2",
}

LOADER_HELP = (
    "   Copy the 'bootloaders/hisi970' folder out of PotatoNV-next v2.2.1 and put it\n"
    "   next to this program, or pass --loader <folder>.\n"
    "   Use 'hisi970', NOT 'hisi970_V2' - V2 is a different build and is refused.\n"
    "   This tool does not ship Huawei's bootloader images."
)

VERSION = "1.0.0"

IDT_VID, IDT_PID = 0x12D1, 0x3609       # BootROM "HUAWEI USB COM 1.0"
FB_VID,  FB_PID  = 0x18D1, 0xD00D       # factory loader fastboot

# --- HiSilicon IDT serial protocol ---------------------------------------
# The frame format below, calc_crc(), and send_img()'s head/data/tail sequence
# are derived from PotatoNV-crossplatform, usrlock/imageflasher.py, by
# Penn Mackintosh (2019) and Andrey Smirnoff (2020), used under the per-file
# MIT grant in that file. That file is in turn reworked from 96boards' HiKey970
# hisi-idt.py. Full notice and links: see NOTICE.
BAUD, MAX_DATA = 115200, 0x400
HEAD = bytes([0xFE, 0x00, 0xFF, 0x01])
DATA, TAIL, ACK = 0xDA, 0xED, 0xAA
ACK_TO = 8.0                            # the BootROM can stall for seconds mid-image

CHUNK = 0x200000                        # upload_storage max per request

# OEMINFO layout, decoded from before/after backups of a real unlock.
OI_MAGIC = b"OEM_INFO"
OI_BANKS = (0x0, 0x2000000)             # two banks; a new record goes to one of them
OI_STRIDE = 0x1000                      # item N lives at bank + (N-1)*0x1000
LOCK_ITEM = 0x5D                        # the lock-state record
LOCK_LEN = 0x20                         # a valid record is a 32-byte HMAC

# Where to look for the loader folder and where to put backups. When frozen into
# an .exe, sys._MEIPASS is a throwaway unpack dir - only the DLL lives there.
FROZEN = getattr(sys, "frozen", False)
APPDIR = (os.path.dirname(sys.executable) if FROZEN
          else os.path.dirname(os.path.abspath(__file__)))
RESDIR = getattr(sys, "_MEIPASS", APPDIR)


def say(msg=""):  print(msg, flush=True)
def step(n, msg): say(f"\n[{n}] {msg}")


def die(msg):
    say(f"\n!! {msg}")
    if FROZEN:
        try:
            input("\n  Press Enter to close. ")
        except Exception:
            pass
    sys.exit(1)


# ---------------------------------------------------------------- stage 1: BootROM serial

def verify_loader(bdir):
    man = os.path.join(bdir, "manifest.xml")
    if not os.path.isfile(man):
        die(f"no manifest.xml in {bdir}\n" + LOADER_HELP)
    images = [(i.get("path"), int(i.get("address"), 16), i.get("role"))
              for i in ET.parse(man).getroot().findall("image")]
    # The manifest is untrusted input: hashing the images only proves the files
    # are genuine, not that it sends them to the right place. A doctored
    # manifest with the right files at wrong addresses cannot brick anything
    # (this is all RAM) but it would wedge the chip and cost a physical
    # re-short, so check the addresses and the order against the proven set.
    got_order = [(os.path.basename(p), a) for p, a, _ in images]
    if got_order != GOOD_ORDER:
        fmt = lambda o: ", ".join(f"{n}@{a:#x}" for n, a in o) or "(nothing)"
        die("manifest does not match the proven loader layout\n"
            f"   expected {fmt(GOOD_ORDER)}\n"
            f"   got      {fmt(got_order)}\n"
            "   Refusing to upload: a wrong address wedges the chip.")
    for path, addr, role in images:
        full = os.path.join(bdir, path)
        if not os.path.isfile(full):
            die(f"missing image {path} in {bdir}")
        got = hashlib.sha1(open(full, "rb").read()).hexdigest()
        want = GOOD_SHA1.get(os.path.basename(path))
        if want is None:
            die(f"unexpected image {path} - not part of the known loader set")
        if got != want:
            if got in V2_SHA1:
                die(f"{path} is from the hisi970_V2 loader set.\n"
                    "   This tool's addresses were derived from the 'hisi970' set only.\n"
                    "   Point --loader at 'hisi970' instead. V2 is a different build and\n"
                    "   the handler slot would not be where this tool expects it.")
            die(f"{path} SHA-1 mismatch\n   expected {want}\n   got      {got}\n"
                "   The hardcoded addresses belong to one specific loader build.\n"
                "   Refusing to run against a different one.\n" + LOADER_HELP)
        say(f"    ok  {path:<14} {got}  @ {addr:#010x}  ({role})")
    return images


def find_idt_port():
    import serial.tools.list_ports
    for p in serial.tools.list_ports.comports():
        if p.vid == IDT_VID and p.pid == IDT_PID:
            return p.device
    return None


def wait_idt_port(timeout):
    say("    Short the testpoint to ground and plug the cable in.")
    say("    (one short is enough - it stays in BootROM mode until power-off)")
    t0 = time.time()
    while time.time() - t0 < timeout:
        port = find_idt_port()
        if port:
            say(f"    found BootROM on {port}")
            return port
        time.sleep(0.5)
    die("no BootROM device appeared (looking for USB 12D1:3609).\n"
        "   - is the testpoint actually shorted to ground?\n"
        "   - is the phone fully powered off first?\n"
        "   - Device Manager should show 'HUAWEI USB COM 1.0' under Ports.\n"
        "     If it shows an unknown device instead, the Huawei USB COM driver is missing.")


def calc_crc(data, crc=0):
    # From PotatoNV-crossplatform imageflasher.py (MIT); see NOTICE.
    for ch in data:
        crc = ((crc << 8) | ch) ^ binascii.crc_hqx(bytes([(crc >> 8) & 0xFF]), 0)
    for _ in range(2):
        crc = ((crc << 8) | 0) ^ binascii.crc_hqx(bytes([(crc >> 8) & 0xFF]), 0)
    return crc & 0xFFFF


def raw_frame(ser, data, ack_to):
    """Send one frame + CRC. Returns the ACK byte, or b'' if none came back."""
    ser.timeout = ack_to
    ser.reset_output_buffer(); ser.reset_input_buffer()
    ser.write(data + calc_crc(data).to_bytes(2, "big"))
    return ser.read(1)


def head_frame(ser, addr, length, retries=4):
    frm = HEAD + length.to_bytes(4, "big") + addr.to_bytes(4, "big")
    for _ in range(retries):
        if raw_frame(ser, frm, ACK_TO):
            return
    raise RuntimeError(f"head frame for {addr:#x} never ACKed")


def upload_one(ser, path, addr):
    blob = open(path, "rb").read()
    name = os.path.basename(path)
    nframes = (len(blob) + MAX_DATA - 1) // MAX_DATA
    head_frame(ser, addr, len(blob))
    seq = off = 0
    while off < len(blob):
        seq += 1
        frm = bytes([DATA, seq & 0xFF, (~seq) & 0xFF]) + blob[off:off + MAX_DATA]
        for _ in range(3):
            if raw_frame(ser, frm, ACK_TO):
                break
        else:
            raise RuntimeError(f"{name}: data frame {seq} never ACKed")
        off += MAX_DATA
        if seq % 200 == 0:
            say(f"      {name}: {seq}/{nframes} frames")
    raw_frame(ser, bytes([TAIL, (seq + 1) & 0xFF, (~(seq + 1)) & 0xFF]), 0.01)
    say(f"      {name} uploaded ({len(blob)} bytes @ {addr:#x})")


def open_idt(port, tries=30):
    # Hardware flow control OFF. With it on, a stalled retry wedges the Windows
    # serial driver, and recovering from that costs a physical re-short.
    import serial
    dev = port.replace("COM", r"\\.\COM")
    for _ in range(tries):
        try:
            return serial.Serial(dev, BAUD, rtscts=False, dsrdtr=False,
                                 timeout=1, write_timeout=8)
        except Exception:
            time.sleep(1)
    die(f"could not open {port} - something else may be holding it")


def upload_chain(port, bdir, images):
    ser = open_idt(port)
    # A half-finished transfer wedges the chip and costs a physical re-short.
    prev = signal.signal(signal.SIGINT, signal.SIG_IGN)
    say("    uploading - do not unplug or interrupt")
    try:
        for path, addr, role in images:
            full = os.path.join(bdir, path)
            say(f"    sending {path} -> {addr:#x}")
            try:
                upload_one(ser, full, addr)
            except Exception as exc:
                # The port can drop between images; reopen and resend this one.
                say(f"      {type(exc).__name__}: {exc}  - reopening and resending")
                try:
                    ser.close()
                except Exception:
                    pass
                time.sleep(2)
                ser = open_idt(port)
                upload_one(ser, full, addr)
            time.sleep(1.5)
    finally:
        signal.signal(signal.SIGINT, prev)
        try:
            ser.close()
        except Exception:
            pass
    say("    chain uploaded - the device is now running the factory loader from RAM")


# ---------------------------------------------------------------- stage 2: fastboot

def _libusb_path():
    for base in (RESDIR, APPDIR, os.path.join(os.path.dirname(APPDIR), "unlock")):
        for cand in ("libusb64.dll", "libusb-1.0.dll"):
            p = os.path.join(base, cand)
            if os.path.isfile(p):
                return p
    return None


class FB:
    """Minimal raw fastboot client. The factory loader speaks plain fastboot
       plus two extras: upload_memory: and upload_storage:."""

    def __init__(self):
        import usb.core, usb.util, usb.backend.libusb1
        self.usb = usb
        dll = _libusb_path()
        be = usb.backend.libusb1.get_backend(find_library=(lambda x: dll) if dll else None)
        if not be:
            die("no libusb backend found (need libusb64.dll next to this program)")
        self.d = usb.core.find(idVendor=FB_VID, idProduct=FB_PID, backend=be)
        if self.d is None:
            die(f"factory loader fastboot not found (looking for USB {FB_VID:04X}:{FB_PID:04X}).\n"
                "   If Device Manager does show the device, libusb could not claim it.\n"
                "   Binding WinUSB to it with Zadig fixes that. Note this changes the\n"
                "   driver for that USB ID until you revert it in Device Manager.")
        self.d.set_configuration()
        intf = self.d.get_active_configuration()[(0, 0)]
        self.ep_out = usb.util.find_descriptor(intf, custom_match=lambda e:
            usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_OUT)
        self.ep_in = usb.util.find_descriptor(intf, custom_match=lambda e:
            usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_IN)

    def send(self, cmd, timeout=20000):
        if isinstance(cmd, str):
            cmd = cmd.encode()
        self.ep_out.write(cmd, timeout=timeout)
        out = b""
        while True:
            try:
                resp = bytes(self.ep_in.read(4096, timeout=timeout))
            except self.usb.core.USBTimeoutError:
                break
            out += resp[4:]
            if resp[:4] in (b"OKAY", b"FAIL"):
                break
        return out.decode("latin-1", "replace").strip()

    def _bulk_read(self, cmd, n, timeout=30000):
        """OKAY frame, then n raw bytes, then a trailing status frame."""
        self.ep_out.write(cmd.encode(), timeout=timeout)
        head = bytes(self.ep_in.read(512, timeout=timeout))
        if not head.startswith(b"OKAY"):
            raise RuntimeError(f"{cmd!r} refused: {head!r}")
        buf = bytearray()
        while len(buf) < n:
            buf += bytes(self.ep_in.read(min(n - len(buf), 0x100000), timeout=timeout))
        try:
            self.ep_in.read(512, timeout=timeout)
        except Exception:
            pass
        return bytes(buf)

    def mem_read(self, addr, n):
        return self._bulk_read(f"upload_memory:{addr:x}:{n:x}", n)

    def storage_read(self, part, out_path):
        reply = self.send(f"getvar:storage:{part}")
        if ":" not in reply:
            raise RuntimeError(f"getvar:storage:{part} -> {reply!r}")
        start, length = (int(x, 16) for x in reply.split(":")[:2])
        with open(out_path, "wb") as fh:
            done = 0
            while done < length:
                want = min(CHUNK, length - done)
                fh.write(self._bulk_read(f"upload_storage:{start + done:x}:{want:x}", want))
                done += want
        return start, length


def wait_fastboot(timeout):
    import usb.core, usb.backend.libusb1
    dll = _libusb_path()
    be = usb.backend.libusb1.get_backend(find_library=(lambda x: dll) if dll else None)
    t0 = time.time()
    while time.time() - t0 < timeout:
        if usb.core.find(idVendor=FB_VID, idProduct=FB_PID, backend=be) is not None:
            return True
        time.sleep(0.5)
    return False


# ---------------------------------------------------------------- the unlock itself

def read_slot(fb):
    return struct.unpack("<Q", fb.mem_read(SLOT, 8))[0]


def oi_item(blob, item_id):
    """Every copy of one OEMINFO item, newest first.

    Header: 'OEM_INFO', then u32 id @+0x0c, type @+0x10, len @+0x14, age @+0x18.
    Payload starts at +0x200. There are two banks, so an item can appear twice;
    the higher age is the live one."""
    out = []
    for bank in OI_BANKS:
        off = bank + (item_id - 1) * OI_STRIDE
        if off + 0x20 > len(blob) or blob[off:off + 8] != OI_MAGIC:
            continue
        iid, typ, ln, age = struct.unpack_from("<IIII", blob, off + 0x0C)
        if iid != item_id:
            continue
        out.append({"off": off, "type": typ, "len": ln, "age": age})
    return sorted(out, key=lambda r: r["age"], reverse=True)


def check_lock_record(old, new, mode):
    """True only if item 0x5d itself got a fresh 32-byte record.

    A plain block diff is not enough: item 0x8f's age bumps on every loader run,
    so something always changes whether or not the unlock worked."""
    was = oi_item(old, LOCK_ITEM)
    now = oi_item(new, LOCK_ITEM)
    if not now:
        say(f"    !! no item {LOCK_ITEM:#04x} record found at all")
        return False
    for tag, recs in (("before", was), ("after ", now)):
        say(f"    {tag}: " + (", ".join(f"@{r['off']:#09x} len {r['len']:#x} age {r['age']}"
                                        for r in recs) or "(none)"))
    top_new = now[0]
    top_old = was[0]["age"] if was else -1
    if top_new["age"] <= top_old:
        say(f"    !! newest age did not increase ({top_old} -> {top_new['age']})")
        return False
    if top_new["len"] != LOCK_LEN:
        say(f"    !! newest record is {top_new['len']:#x} bytes, expected {LOCK_LEN:#x}")
        return False
    data = new[top_new["off"] + 0x200:top_new["off"] + 0x200 + LOCK_LEN]
    say(f"    fresh {LOCK_LEN}-byte record, age {top_new['age']}: {data.hex()}")
    say(f"    the device wrote its own {mode} record - that is the whole trick")
    return True


def do_write(fb, mode, dry):
    arg = ARG_UNLOCK if mode == "unlock" else ARG_RELOCK
    if dry:
        say(f"    DRY RUN - would now set slot -> {LSW:#x}, fire oem read@{arg:#x}@0x0, restore")
        return
    try:
        say(f"    repointing oem-read handler {ORIG:#x} -> lockstat_write {LSW:#x}")
        fb.send(f"oem write@0x{SLOT:x}@0x{LSW:x}")
        now = read_slot(fb)
        if now != LSW:
            raise RuntimeError(f"slot did not take the patch (reads {now:#x}) - aborting before firing")
        say(f"    firing lockstat_write({arg})")
        say(f"      -> {fb.send(f'oem read@0x{arg:x}@0x0') or '(no text)'}")
    finally:
        say("    restoring the original handler")
        try:
            fb.send(f"oem write@0x{SLOT:x}@0x{ORIG:x}")
            back = read_slot(fb)
            say(f"      slot now {back:#x} " + ("(restored)" if back == ORIG else "(!! NOT RESTORED)"))
        except Exception as exc:
            say(f"      !! restore failed: {exc}  - power-cycle the phone, nothing was written to flash by this step")


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="One-click Kirin 970 bootloader unlock (needs testpoint access)")
    ap.add_argument("mode", nargs="?", default="unlock", choices=["unlock", "relock"],
                    help="unlock (tested on a real device) or relock (UNTESTED)")
    ap.add_argument("--loader", default=None, help="folder with xloader/uce/fastboot + manifest.xml")
    ap.add_argument("--force-relock", action="store_true",
                    help="allow the untested relock path (stock partitions only)")
    ap.add_argument("--check", action="store_true",
                    help="verify the loader folder and exit. Touches no phone and opens "
                         "no serial port - safe to run any time")
    ap.add_argument("--dry-run", action="store_true",
                    help="everything except the two writes. NOT phone-free: it still "
                         "uploads the loader into RAM and reads NVME + 64 MiB of OEMINFO "
                         "from a live device")
    ap.add_argument("--no-backup", action="store_true", help="skip the OEMINFO/NVME backup (not advised)")
    ap.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    ap.add_argument("--version", action="version", version=f"k970unlock {VERSION}")
    ap.add_argument("--wait", type=int, default=120, help="seconds to wait for each device stage")
    a = ap.parse_args()

    default_bdir = os.path.join(APPDIR, "bootloaders", "hisi970")
    bdir = a.loader or next(
        (p for p in (default_bdir,
                     os.path.join(os.path.dirname(APPDIR), "unlock", "hisi970"))
         if os.path.isdir(p)), default_bdir)

    if a.check:
        # Deliberately before every other check, including the relock gate: this
        # path must never reach a serial port, so that it stays safe to run while
        # something else is talking to the device.
        step(1, "Verifying loader images (check only - no device is touched)")
        verify_loader(bdir)
        say(f"\n  Loader folder OK: {bdir}")
        # Also prove the libusb backend loads. Only the DLL is loaded here - no
        # device is enumerated or opened - so this stays safe to run any time,
        # and it catches a broken/missing libusb64.dll before the user shorts
        # anything. Under PyInstaller the DLL lands in _internal, which is what
        # RESDIR points at, so this is the check that the frozen layout works.
        dll = _libusb_path()
        if not dll:
            say("  !! libusb64.dll NOT FOUND - the fastboot stage would fail.")
        else:
            say(f"  libusb: {dll}")
            try:
                import usb.backend.libusb1
                if usb.backend.libusb1.get_backend(find_library=lambda x: dll):
                    say("  libusb backend loads OK.")
                else:
                    say("  !! libusb found but the backend would not load.")
            except Exception as exc:
                say(f"  !! libusb backend error: {type(exc).__name__}: {exc}")
        say("\n  Nothing else was done. Run without --check to unlock.")
        return   # __main__ pauses for us when frozen

    if a.mode == "relock" and not a.force_relock:
        die("relock is UNTESTED.\n"
            "   The unlock path is proven on a real device; relock only assumes that\n"
            "   argument 2 means 'locked' because that is what the loader's own code says.\n"
            "   It has never been fired. On a phone with a patched boot image or a\n"
            "   custom ROM, relocking can leave it refusing to boot.\n"
            "   Flash stock images first. Then pass --force-relock if you accept that.")

    say("=" * 70)
    say(f"  Kirin 970 bootloader {a.mode}  v{VERSION}"
        + ("   [DRY RUN]" if a.dry_run else ""))
    say("=" * 70)
    say("  Only use this on a device you own.")
    say("  It needs the phone opened and a testpoint shorted to ground.")
    say("  The bootloader screen will warn on every boot afterwards.")
    say()
    say("  THIS WIPES YOUR PHONE. On the reference device the first boot after")
    say("  unlocking factory reset it: apps, photos, messages, all of it. Back")
    say("  everything up and copy it off the phone before you continue.")
    say(f"  Loader folder: {bdir}")
    if not a.yes and not a.dry_run:
        say()
        if input(f"  Type {a.mode.upper()} to continue: ").strip() != a.mode.upper():
            die("cancelled")

    step(1, "Verifying loader images")
    images = verify_loader(bdir)

    step(2, "Waiting for the BootROM serial port")
    port = find_idt_port() or wait_idt_port(a.wait)

    step(3, "Uploading the loader chain into RAM (nothing is written to flash)")
    upload_chain(port, bdir, images)

    step(4, "Waiting for the factory loader's fastboot interface")
    if not wait_fastboot(a.wait):
        die(f"factory loader did not come up on USB {FB_VID:04X}:{FB_PID:04X}.\n"
            "   The screen stays black - that is normal for this loader.\n"
            "   If Device Manager lists the device but this cannot see it, libusb\n"
            "   could not claim it; bind WinUSB to it with Zadig.")
    fb = FB()
    say("    connected")

    step(5, "Identifying the device")
    product = fb.send("getvar:product")
    say(f"    product = {product!r}")
    if EXPECT_PRODUCT not in product:
        die(f"expected {EXPECT_PRODUCT!r} - this is not a Kirin 970 factory loader")

    backup_dir = os.path.join(APPDIR, "backups")
    if not a.no_backup:
        step(6, "Backing up NVME and OEMINFO")
        os.makedirs(backup_dir, exist_ok=True)
        stamp = time.strftime("%Y%m%d_%H%M%S")
        before = {}
        # Read order does not matter: lockstat_write looks "oeminfo" up by name
        # itself (adrp 0x169c2000+0x7e8) and passes item 0x5d / length 0x20
        # explicitly, so it cannot inherit a partition selection from these reads.
        # Note these reads are a step the proven manual run did only AFTER firing;
        # the slot check in step 7 runs between them and the write to catch a
        # loader disturbed by them. --no-backup reproduces the proven order.
        for part in ("nvme", "oeminfo"):
            dst = os.path.join(backup_dir, f"{part}_{stamp}.bin")
            try:
                start, length = fb.storage_read(part, dst)
                before[part] = dst
                say(f"    {part:<8} {length/1048576:.0f} MiB from {start:#x} -> {dst}")
            except Exception as exc:
                say(f"    !! {part} backup failed: {exc}")
        if "oeminfo" not in before:
            die("could not back up OEMINFO - refusing to write without a backup (use --no-backup to override)")
    else:
        before = {}
        step(6, "Skipping backup (--no-backup)")

    step(7, "Checking the handler slot")
    slot = read_slot(fb)
    say(f"    slot {SLOT:#x} = {slot:#x}")
    if slot != ORIG:
        die(f"expected {ORIG:#x}. This loader build is not the one these addresses were\n"
            "   derived from. Stopping - writing here would hit the wrong place.")
    say("    matches - safe to proceed")

    step(8, f"Performing the {a.mode}")
    do_write(fb, a.mode, a.dry_run)

    if not a.dry_run and "oeminfo" in before:
        step(9, "Verifying - re-reading OEMINFO")
        after = os.path.join(backup_dir, f"oeminfo_{time.strftime('%Y%m%d_%H%M%S')}_after.bin")
        try:
            fb.storage_read("oeminfo", after)
            ok = check_lock_record(open(before["oeminfo"], "rb").read(),
                                   open(after, "rb").read(), a.mode)
            if not ok:
                say(f"    the {a.mode} did NOT take. Nothing is broken - the loader runs")
                say("    from RAM, so power-cycling leaves the phone exactly as it was.")
        except Exception as exc:
            say(f"    !! verify read failed: {exc}")

    say("\n" + "=" * 70)
    if a.dry_run:
        say("  Dry run finished. Nothing was written.")
    else:
        say(f"  {a.mode} record written.")
        say("  Lock state shown by this loader is computed at loader start, so it is")
        say("  stale now - it will not reflect the change until you reboot.")
        say("\n  Next:  fastboot reboot")
        say("  A successful unlock shows \"Your device has been unlocked and can't be")
        say("  trusted\" on the next boot, and adb reports ro.boot.flash.locked=0.")
    say("=" * 70)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        die("interrupted")
    except SystemExit:
        raise
    except Exception as exc:
        # Everything, not just RuntimeError: a second upload failure raises
        # serial.SerialTimeoutException (an OSError) and the fastboot side
        # raises usb.core.USBError. A bare traceback would close a
        # double-clicked console instantly, so route them all through die(),
        # which pauses when frozen. The handler restore in do_write()'s
        # finally has already run by the time we get here.
        die(f"{type(exc).__name__}: {exc}")
    else:
        if FROZEN:
            try:
                input("\n  Press Enter to close. ")
            except Exception:
                pass
