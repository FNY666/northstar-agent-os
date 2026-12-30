# VirtIO block storage

Northstar now supports a modern PCI VirtIO 1.x block device as a sector device. BIOS still loads the kernel from the boot floppy; the kernel discovers the VirtIO disk through PCI and can use it as the FAT16/FAT32 root block device. If no supported VirtIO block device is present, the existing primary-master ATA path remains available.

The driver uses a single bounded split virtqueue and one synchronous request at a time. It supports 512-byte sector reads and writes plus the VirtIO block `FLUSH` request. Initialization requires both `VIRTIO_F_VERSION_1` and `VIRTIO_BLK_F_FLUSH`; a device that cannot provide a real flush operation is rejected rather than treated as durable. Requests are range checked, the queue is polled with a finite bound, and a failed or malformed completion is reported to the filesystem layer.

PCI BAR mappings use supervisor-only uncached 4 KiB PTEs in the 3–4 GiB identity-map slot. A static pool of 16 page tables supports distinct 2 MiB windows without displacing an earlier device BAR; overlap or capacity conflicts remain errors. The mapper permits only the x86 hardware-set Accessed/Dirty bits when checking an existing mapping.

## Why this is the next storage capability

The previous storage milestone introduced a `SectorDevice::flush` contract and placed barriers around journal redo, commit, home-sector application, and journal clearing. VirtIO block carries that contract to a standardized virtual device instead of limiting it to legacy IDE/ATA. The OASIS specification defines feature negotiation, split virtqueues, and the block-device flush feature; it is the protocol source for the driver’s negotiated subset. [VirtIO 1.2 specification](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html)

QEMU’s storage guidance recommends VirtIO storage over emulated storage controllers for virtual machines because it is designed for virtualization and generally offers higher performance and a fuller feature set. Northstar therefore keeps ATA as a compatibility path and tests a modern-only VirtIO PCI device as a first-class backend. [QEMU: Configuring virtio-blk and virtio-scsi](https://www.qemu.org/2021/01/19/virtio-blk-scsi-configuration/)

## QEMU validation

The FAT32 QEMU harness accepts `NORTHSTAR_VIRTIO_BLK_TEST=1` to attach the FAT32 test disk as a modern-only VirtIO PCI block device. The read-only BIOS run passed on QEMU’s modern-only device at BDF `0:4.0` with 68,639 sectors; FAT32 Unicode lookup, paginated directory reads, nested lookup, and cross-cluster reads passed, and the disk image hash stayed unchanged.

For the user-ABI run, the test formatter writes matching V2 journal markers to reserved sectors 2 and 3, then exercises journaled FAT32 mutations through the VirtIO device. The BIOS run completed 141 device `FLUSH` requests. The harness verified the resulting FAT mirrors, allocation chain, directory metadata, file payload and sector tail byte-for-byte, then rebooted and verified persistence. The same read-only and user-ABI harnesses without the VirtIO variable passed against ATA; FAT16 BIOS scenarios and ATA PIO identify/read/write/flush/cold-restart/range/error scenarios also passed. A standalone host harness ran 11 PCI/VirtIO unit tests successfully.

The QEMU results prove guest-driver operation and recovery against QEMU’s virtual-device behavior. They do not establish that a particular physical storage device honors power-loss durability promises.

## References

- [OASIS Virtual I/O Device (VIRTIO) Version 1.2](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html)
- [QEMU storage-device configuration guidance](https://www.qemu.org/2021/01/19/virtio-blk-scsi-configuration/)
