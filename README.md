# k970unlock: one-click bootloader unlock for Kirin 970

Unlocks the bootloader on Kirin 970 phones without a Huawei unlock code, which Huawei
stopped issuing in 2018.

Proven on one device: a CLT-L29 (P20 Pro). Other Kirin 970 phones (Mate 10, Honor V10 and
the rest of the family) use the same SoC and should be in scope, but none has been tested,
and the pinned addresses belong to one loader build. See **Tested** below before you start.

**You need to open the phone and short a testpoint to ground.** There is no software-only
path on this SoC. That was checked exhaustively and closed. This tool automates everything
*after* the short: the loader upload, the unlock write, and the verification.

## How it works

The unlock state lives in OEMINFO item `0x5d` as an HMAC computed with a per-chip hardware
key. It can't be forged off-device, but the factory loader itself has a function that
writes a valid one.

1. The testpoint short drops the chip into its BootROM, which appears as a serial port
   (`HUAWEI USB COM 1.0`, USB `12D1:3609`).
2. Huawei's own signed factory loader chain (xloader → uce → fastboot) is uploaded into
   **RAM only** over the HiSilicon IDT protocol. Nothing is written to flash.
3. That loader exposes `oem write@ADDR@VAL`, a raw 32-bit RAM store, and `oem read@A@B`,
   which calls a handler from a function-pointer table in RAM.
4. The handler slot at `ops+0x18` is repointed at the loader's own `lockstat_write()`,
   then `oem read@0x1@0x0` is fired, so the device calls `lockstat_write(1)` and writes
   its own valid unlock record with its own hardware key. The slot is then restored.

No signature is forged, no Huawei code is modified on disk, and the loader's code pages are
read-only anyway (patching them crashes it; that was tried first).

## Why it refuses so often

The addresses are **specific to one loader build**. Two gates stop it running anywhere else:

- the three images must match known-good SHA-1 before anything is uploaded;
- the handler slot must read back as the expected original pointer before anything is written.

If either fails it stops without writing. The loader images are encrypted on disk and only
decrypted by the BootROM at load time, so the slot check can only happen live. There is no
way to validate it offline.

## Usage

    python k970unlock.py --check            # verify the loader folder, touch nothing
    python k970unlock.py --dry-run          # everything except the two writes
    python k970unlock.py unlock

    --loader PATH     folder with xloader/uce/fastboot + manifest.xml
    --check           verify the loader folder and exit
    --no-backup       skip the NVME/OEMINFO backup (not advised)
    --wait N          seconds to wait for each device stage
    --force-relock    allow the untested relock path

`--check` is the only phone-free mode. It hashes the loader images and exits before any
serial port is opened, so it is safe to run at any time.

**A dry run is not phone-free.** It uploads the chain into RAM, reads the slot, and takes
the backups; it only skips the two writes. Do not use it as a smoke test while anything
else is talking to the device - it will claim the COM port.

It backs NVME and OEMINFO up to `backups/` next to the program before writing.

Read order does not matter, and an earlier note here claiming otherwise was wrong.
`lockstat_write` looks the target up by name itself (`adrp x0, 0x169c2000 ; add x0, x0, #0x7e8`
is the string `"oeminfo"`) and then calls `x20->write(id=0x5d, len=0x20, buf)` with the item
id and length passed explicitly, so it cannot inherit a partition selection from a prior read.

One honest caveat: the proven manual run read OEMINFO only *after* firing, so taking a 64 MiB
backup beforehand is a step no successful run has done. The disassembly says it cannot
misdirect the write, and the slot read-back in step 7 sits between the backup and the fire to
catch a loader disturbed some other way, but if you want the exact proven sequence, pass
`--no-backup`.

The lock state this loader reports is computed at loader start, so it stays
stale until you reboot: `fastboot reboot`, then look for "Your device has been unlocked and
can't be trusted" and `ro.boot.flash.locked=0`.

### Verifying that it worked

OEMINFO is re-read afterwards and item `0x5d` is parsed directly, rather than diffed. A block
diff is not good enough: item `0x8f` bumps its age on every loader run, so *something* always
changes whether or not the unlock landed. The check requires the newest copy of item `0x5d` to
be a 32-byte record with a higher age than before.

The item format, decoded from before/after dumps of a real unlock: `OEM_INFO` magic, then u32
id at `+0x0c`, type `+0x10`, length `+0x14`, age `+0x18`, payload at `+0x200`. Item N lives at
`(N-1) * 0x1000`, and there are two banks (`0x0` and `0x2000000`). A new record is written to
whichever bank is not live, with the age incremented.

### Relock is untested

`relock` fires `lockstat_write(2)` instead. The argument mapping is confirmed in the
disassembly, not guessed: arg 1 takes the branch that builds its record from the string
`"ABABCDCDEF"` at `0x169c4e10`, arg 2 from `"EFEFABCDEF"` at `0x169c4e20`, and anything else
falls through to the error path. Both then write item `0x5d`, length `0x20`.

What is untested is the *firing*: **argument 2 has never actually been sent.** It therefore refuses unless
you pass `--force-relock`. Flash stock images first. Relocking a phone with a patched boot
image can leave it refusing to boot.

## Loader images are not included

This ships code only, and never Huawei's binaries.

Get them from **PotatoNV-next v2.2.1**, which distributes the Kirin 970 factory loader
publicly in `bootloaders/hisi970`. Copy that folder next to the program, or pass
`--loader <folder>`. Verified byte-identical to the set this tool was developed against:
the manifests diff clean and all three hashes match.

    xloader.img   9b02bbc87743b18b4ed8f151959f11b9bea9dc0f
    uce.img       3654556fbb158a55fd1a221bd161939757311362
    fastboot.img  c2968fc1e4f002978d9fd91ff9bff6844049da75

Use `hisi970`, **not** `hisi970_V2`. V2 is a different build of the same three images at the
same addresses, so only the hashes catch it; the tool refuses it by name and explains why.
The hardcoded handler-slot address belongs to the `hisi970` build alone.

`nvme.img` also sits in that folder. It is not in the manifest and this tool ignores it.

Note what PotatoNV itself says: it lists Kirin 970 as incompatible and points 970 owners at
paid tools. It ships the loader without being able to unlock the chip. The contribution here
is not the loader - it is finding that the loader's own `lockstat_write` can be reached
through the `oem read` handler slot.

## Drivers

- BootROM stage needs Huawei's USB COM driver bound to `12D1:3609`.
- Fastboot stage talks raw USB via libusb, so `libusb64.dll` must sit next to the program.
  If `18D1:D00D` shows up in Device Manager but the tool cannot see it, libusb could not
  claim the device; binding **WinUSB** to it with Zadig fixes that. Note that Zadig replaces
  the driver for that USB ID until you revert it in Device Manager, so only reach for it if
  the tool actually fails to find the device.

The BootROM port is opened with **hardware flow control off**. That is deliberate and was
learned the hard way: with RTS/CTS on, a stalled retry wedges the Windows serial driver, and
recovering from that costs another power-off and re-short.

## Risks

- Unlocking shows a warning screen on every boot, permanently.
- **Back up first, and get the backup off the phone.** It did not wipe on the reference
  device, and there is a reason to expect that: Huawei's own `oem unlock` flow ends with a
  factory-reset call, and this route writes the record directly without ever reaching it.
  But that is one device and one loader build, the normal unlock path on this platform does
  reset, and losing your data is not a recoverable mistake. Back up anyway.
- Don't interrupt the upload: a half-finished transfer wedges the chip and costs another
  power-off and re-short. The tool ignores Ctrl-C during that phase for this reason.
- Never `fastboot flash xloader`, `uce` or `fastboot` on these devices. That is a hard brick.
  This tool never flashes anything.

## Tested

The unlock path itself is proven: it unlocked a CLT-L29 on stock 9.1.0.311, confirmed by the
boot warning and `ro.boot.verifiedbootstate=orange`.

**On EMUI versions.** The installed firmware should not matter. The unlock never boots it: the
loader is uploaded over USB and writes the record itself, so what is on the phone is irrelevant
to the write. The record is an HMAC over a fixed string, and on the reference device the same
record was read back as unlocked by the 12.0 factory loader and then accepted by the stock 9.1
bootloader on the next boot. That is two schemes agreeing. It still is not a test: the reference
device was on 9.1 at the time, so no phone running EMUI 10 or 12 as its installed OS has been
through this.

Stage 1 is a port of the uploader that actually drove that unlock (`signed3.py` over
`up6.send_img`): same frame format, same 8-second ACK timeouts, same per-frame retries, same
flow-control setting, same reopen-and-resend on a dropped port, same 1.5 s gap between images.

Stage 2's addresses and command strings come from `ulk.py`, the four-step manual script that
performed the unlock.

This wrapper's offline logic is covered by `test_k970unlock.py`: command formats, chunking
against an endpoint mock that honours the 1 MiB read cap, the abort-before-fire guard,
restore-in-finally, dry run, both hash gates, the relock gate, and the OEMINFO record check
against six cases including the false positive a block diff would have passed.

The loader gate is additionally tested against the real images: PotatoNV's `hisi970` must be
accepted (with the unlisted `nvme.img` ignored), `hisi970_V2` must be refused *by name*, and a
manifest doctored to move the load address must be refused. `--check` is tested to exit 0 on a
good folder and exit 1 on V2, with the port-opening helpers replaced by functions that
raise, so a `--check` run that touched a port would fail the test.

The record check is also validated against the real before/after OEMINFO dumps from the
successful unlock.

**The wrapper itself has not been run end-to-end against a phone.** The individual steps are
proven; this exact sequence of them is not. Acceptance by a booted EMUI 10/12 stock
bootloader is unverified, though see the note above on why it is expected, and relock has never
been fired at all.

What would actually close that gap, in order:

1. A live `--dry-run` from a fresh power-off and re-short. That exercises stage 1, the fastboot
   handoff, the slot read, and the pre-fire backup reads - all with zero writes. The backup
   reads are the least proven part, because the manual run read OEMINFO only *after* firing.
2. A real unlock on an already-unlocked device. It should land a fresh 32-byte item 0x5d at the
   next age, which `check_lock_record` will confirm.

Start from a clean power-off rather than chaining onto an existing BootROM session: the
uploader was proven against a freshly shorted chip, not one that has already been poked at.

Only use this on a device you own.

## Credits

This tool stands on other people's work, and the parts that came from elsewhere are theirs.

**PotatoNV-crossplatform** by Penn Mackintosh (penn5) and Andrey Smirnoff (mashed-potatoes).
The entire Stage 1 serial uploader, meaning the HiSilicon IDT frame format, the CRC routine
and the chunked head/data/tail sequence, is derived from their `usrlock/imageflasher.py`,
used under the per-file MIT grant in that file. Without it there is no way to get the loader
into RAM and nothing here works.
<https://github.com/mashed-potatoes/PotatoNV-crossplatform>
(a separate project from mashed-potatoes/PotatoNV, the Windows GUI tool, which this
tool takes no code from)

**96boards HiKey970 board tooling**, `hisi-idt.py`. imageflasher.py states it was reworked
from this, so the IDT protocol itself traces back there.
<https://github.com/96boards-hikey/tools-images-hikey970>

**PotatoNV / mashed-potatoes** also for publishing the Kirin 970 factory loader images, which
this tool asks you to supply and does not redistribute. They are collected in
<https://github.com/mashed-potatoes/HiSiBootloaders> and ship in the PotatoNV-next release.

**libusb**, bundled as `libusb64.dll` under the LGPL. See NOTICE.

What is original here is narrow: finding that the factory loader's own `lockstat_write` can be
reached by repointing the `oem read` handler slot, and the gating, backup and verification
built around that. Everything else above belongs to the people named.

Full licence texts and notices are in NOTICE.
