# ChimeraVM USB passthrough notices

The USB helper links libusb, usbredirhost and usbredirparser statically.
QEMU runs as a separate process and uses libusb and usbredirparser.

| Component | Source in the ChimeraVM checkout | License text in this directory |
| --- | --- | --- |
| QEMU | `Source/vendor/qemu/` | `QEMU-GPL-2.0.txt` |
| libusb | `libusb/` in `Source/vendor/qemu-dependency-sources.tar.gz`, with `Source/vendor/patches/libusb-*.patch` | `libusb-LGPL-2.1.txt` |
| usbredirhost and usbredirparser | `Source/vendor/usbredir/` | `usbredir-LGPL-2.1.txt` |

The source files retain their individual copyright and license notices.
To rebuild the static libraries for Apple silicon, run
`python3 Source/scripts/build-host-runtime.py --component usb`.
The build scripts for the helper and QEMU are in `Source/scripts/`.
