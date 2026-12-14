#!/usr/bin/env python3
"""Unpack an Android "super" partition (dynamic partitions) into its
logical partitions.

`lpunpack` is part of AOSP's `liblp` and is not packaged for Debian/Ubuntu
(the `android-sdk-*` packages do not carry it), and it is not on PyPI either.
This is a standalone reimplementation of the LP metadata walk, written
because I needed the partitions and could not get the tool.

What it reads:

    super
      +-- geometry (LpMetadataGeometry)  at LP_PARTITION_RESERVED_BYTES (4096)
      |     magic 0x616c4467
      +-- primary metadata superblock     at geometry + 4096 + 4096
            magic 0x616c5030
            LpMetadataHeader, followed by three LpMetadataTableDescriptor
            triples (offset / num_entries / entry_size) for the partitions,
            extents and groups tables.

Everything is streamed: the super image is 4+ GB and the host may not have
room to mmap it twice.

Usage: lpunpack.py <super.img> <outdir> [--list]

Authorisation note: this operates on a locally downloaded AOSP system image
(Google's public Android SDK repository). It reads local bytes only.
"""
import os
import struct
import sys

GEOMETRY_MAGIC = 0x616C4467      # "gDla"
HEADER_MAGIC = 0x414C5030        # "0PLA"
RESERVED_BYTES = 4096            # LP_PARTITION_RESERVED_BYTES
GEOMETRY_SIZE = 4096             # LP_METADATA_GEOMETRY_SIZE

TARGET_LINEAR = 0
TARGET_ZERO = 1

# LpMetadataHeader layout, 128 bytes:
#   uint32 magic; uint16 major; uint16 minor; uint32 hdr_size;
#   uint8  checksum[32];
#   uint32 tables_size;   uint32 tables_offset;
#   uint32 partitions_size; uint32 partitions_offset;
#   uint32 extents_size;  uint32 extents_offset;
#   uint32 groups_size;   uint32 groups_offset;
# The three (size, offset) pairs live at 44, 52, 60; the table descriptors
# are the last 48 bytes of the header, at hdr_size-48.
PART_SIZE_OFF, PART_SIZE_ABS = 52, 52


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def read_exact(f, off, n):
    f.seek(off)
    d = f.read(n)
    if len(d) != n:
        raise IOError(f"short read at {off} ({len(d)}/{n})")
    return d


def find_geometry(f, size):
    """Locate the LP metadata geometry.

    The geometry lives in the reserved area at the start of the *super
    partition*, but the file you are handed may be a GPT disk image whose
    `super` partition starts at some LBA, or the partition itself with the
    geometry at a fixed offset.  Rather than guess, scan the first 8 MiB for
    the geometry magic, and if that fails, scan the whole file in 1 MiB
    steps (the geometry is 52 bytes and always 4 KiB-aligned).
    """
    magic = struct.pack("<I", GEOMETRY_MAGIC)
    window = 1 << 20
    step = 1 << 20
    pos = 0
    while pos < min(size, 64 << 20):
        f.seek(pos)
        buf = f.read(window)
        if not buf:
            break
        i = buf.find(magic)
        if i >= 0:
            off = pos + i
            # the geometry must be 4 KiB aligned
            if off % 4096 == 0:
                return off
            # keep scanning after it in case of a false positive
            pos = off + 1
            continue
        pos += step
    raise ValueError("no LP geometry magic found in the first 64 MiB")


def parse_header(f, sb_off):
    hdr = read_exact(f, sb_off, 128)
    if u32(hdr, 0) != HEADER_MAGIC:
        raise ValueError(f"no LP header magic at {hex(sb_off)}")
    major, minor = struct.unpack_from("<HH", hdr, 4)
    hdr_size = u32(hdr, 8)
    # The three LpMetadataTableDescriptor triples (offset / num_entries /
    # entry_size) are the LAST 48 bytes of the header, in the order
    # partitions, extents, groups.  Each descriptor is 12 bytes, so they
    # sit at hdr_size-48, hdr_size-36 and hdr_size-24.
    # The table DATA follows the header, at sb + hdr_size + descriptor.offset.
    d = hdr_size - 48
    descs = {}
    for i, key in enumerate(("partitions", "extents", "groups")):
        o = d + i * 12
        descs[key] = (u32(hdr, o), u32(hdr, o + 4), u32(hdr, o + 8))
    return major, minor, hdr_size, descs


def read_table(f, sb_off, hdr_size, desc):
    off, num, esz = desc
    if num == 0:
        return []
    raw = read_exact(f, sb_off + hdr_size + off, num * esz)
    return [(off + i * esz, esz, raw[i * esz:(i + 1) * esz]) for i in range(num)]


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    path, outdir = sys.argv[1], sys.argv[2]
    list_only = "--list" in sys.argv[3:]

    size = os.path.getsize(path)
    with open(path, "rb") as f:
        geo_off = find_geometry(f, size)
        geo = read_exact(f, geo_off, 52)
        struct_size = u32(geo, 4)
        meta_max = u32(geo, 40)
        slots = u32(geo, 44)
        blk = u32(geo, 48)
        print(f"# geometry at {hex(geo_off)}  structSize={struct_size} "
              f"metadata_max_size={meta_max} slots={slots} logical_block_size={blk}")

        # The primary superblock follows the geometry. v10 puts it one
        # metadata_max_size block after it; find it by magic.
        sb_off = None
        for cand in range(geo_off + GEOMETRY_SIZE, geo_off + GEOMETRY_SIZE + slots * meta_max,
                          4096):
            f.seek(cand)
            if u32(f.read(4), 0) == HEADER_MAGIC:
                sb_off = cand
                break
        if sb_off is None:
            raise ValueError("no LP metadata superblock found")

        # EXTENT ARITHMETIC -- the part that is easy to get wrong.
        #
        # LpMetadataExtent.target_data is an offset in **512-byte sectors**
        # (the classic DOS/LBA unit), NOT in the geometry's
        # `logical_block_size` (4096 here).  LpMetadataExtent.num_sectors is
        # likewise in 512-byte sectors.
        #
        # The offsets are relative to the start of the SUPER PARTITION, which
        # in a disk image starts at the partition's own offset (here 0x200000,
        # GPT LBA 4096) -- the LP geometry sits at +0x1000 inside it.
        #
        # Getting the sector size wrong by 8x yields a file that is
        # *plausible-looking garbage* rather than an error: the extent still
        # lands inside the image and still has plausible entropy.  So the
        # calibration below is not optional -- it checks that the first
        # extent lands on an ext4 superblock and refuses to write silently
        # misaligned partitions.
        SECTOR = 512

        part_base = geo_off - 0x1000
        if part_base:
            print(f"# super partition starts at {hex(part_base)} in this file")
        else:
            print("# super partition starts at 0 in this file")

        ext_magic = b"\x53\xef"

        def fs_starts_at(byte_off):
            if byte_off < 0 or byte_off + 2048 > size:
                return False
            f.seek(byte_off + 1024)
            d = f.read(1024)
            return len(d) >= 1024 and d[56:58] == ext_magic
        major, minor, hdr_size, descs = parse_header(f, sb_off)
        print(f"# superblock at {hex(sb_off)}  v{major}.{minor}  hdr_size={hdr_size}")

        part_rows = read_table(f, sb_off, hdr_size, descs["partitions"])
        ext_rows = read_table(f, sb_off, hdr_size, descs["extents"])
        grp_rows = read_table(f, sb_off, hdr_size, descs["groups"])

        partitions = []
        for off, esz, raw in part_rows:
            if esz < 52 or len(raw) < 52:
                continue
            name = raw[:36].split(b"\x00")[0].decode("utf-8", "replace")
            attrs = u32(raw, 36)
            num_ext = u32(raw, 40)
            grp = u32(raw, 44)
            partitions.append(dict(name=name, attrs=attrs, num_extents=num_ext,
                                   group=grp, first_extent=off // esz))

        extents = []
        for off, esz, raw in ext_rows:
            if esz < 24 or len(raw) < 24:
                continue
            extents.append(dict(num_sectors=u64(raw, 0), target_type=u32(raw, 8),
                                target_data=u64(raw, 12), target_source=u32(raw, 20)))

        groups = []
        for off, esz, raw in grp_rows:
            if esz < 48 or len(raw) < 48:
                continue
            groups.append(dict(name=raw[:36].split(b"\x00")[0].decode("utf-8", "replace"),
                               flags=u32(raw, 36), maximum_size=u64(raw, 40)))

        print(f"# partitions={len(partitions)} extents={len(extents)} groups={len(groups)}")
        print("\n# partition            attrs  extents  group")
        for p in partitions:
            gname = groups[p["group"]]["name"] if p["group"] < len(groups) else "?"
            print(f"  {p['name']:<20} {p['attrs']:>5}  {p['num_extents']:>7}  "
                  f"{p['group']} ({gname})")

        if list_only:
            return 0

        os.makedirs(outdir, exist_ok=True)

        # Calibrate: the 'system' partition's primary extent must land on an
        # ext4 superblock.  Try both sector sizes and both bases; the one
        # that lands on a superblock is the right interpretation.
        data_base = None
        sector_size = None
        first = extents[0]["target_data"]
        for ssz in (512, blk):
            for base in (part_base, 0, geo_off, geo_off - 0x1000, part_base + 0x1000):
                if base < 0:
                    continue
                if fs_starts_at(base + first * ssz):
                    data_base, sector_size = base, ssz
                    break
            if data_base is not None:
                break
        if data_base is None:
            print("# WARNING: no ext4 superblock found at the expected offset; "
                  "the partition images below may be misaligned", file=sys.stderr)
            data_base, sector_size = part_base, 512
        print(f"# extent->file calibration: data_base={hex(data_base)} "
              f"sector_size={sector_size} "
              f"(extent[0].target_data={first} sectors)")

        for p in partitions:
            if not p["name"] or p["name"] == "metadata":
                continue
            out = os.path.join(outdir, p["name"] + ".img")
            written = 0
            with open(out, "wb") as w:
                # The primary extent is at the partition's own index; the
                # logical extents follow it consecutively.
                idxs = [p["first_extent"]] + [p["first_extent"] + 1 + i
                                              for i in range(p["num_extents"])]
                for idx in idxs:
                    if idx >= len(extents):
                        break
                    e = extents[idx]
                    nbytes = int(e["num_sectors"] * sector_size)
                    if e["target_type"] == TARGET_ZERO:
                        # sparse: write zeros in chunks, never one huge buffer
                        left = nbytes
                        chunk = b"\x00" * (1 << 20)
                        while left:
                            n = min(left, len(chunk))
                            w.write(chunk[:n])
                            left -= n
                    elif e["target_type"] == TARGET_LINEAR:
                        f.seek(data_base + e["target_data"] * sector_size)
                        left = nbytes
                        while left:
                            chunk = f.read(min(left, 1 << 22))
                            if not chunk:
                                break
                            w.write(chunk)
                            left -= len(chunk)
                    else:
                        print(f"  ! {p['name']}: unknown target type "
                              f"{e['target_type']}", file=sys.stderr)
                        break
                    written += e["num_sectors"]
            print(f"  wrote {out}  {written} sectors = {written * sector_size} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
