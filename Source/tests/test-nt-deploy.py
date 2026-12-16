#!/usr/bin/env python3
"""Read back a fresh, unencrypted, uncompressed standalone deployment disk."""
import argparse
import struct
import uuid
import zlib
from pathlib import Path


def field(buf, pos, fmt):
    return struct.unpack_from(fmt, buf, pos)[0]


def open_disk(file):
    h = file.read(104)
    if h[:4] != b'QFI\xfb':
        return file.seek(0, 2), lambda pos, size: pread(file, pos, size)
    assert field(h, 4, '>I') in (2, 3) and field(h, 8, '>Q') == 0
    cluster = 1 << field(h, 20, '>I')
    disk_size = field(h, 24, '>Q')
    table = field(h, 40, '>Q')
    mask = 0x00fffffffffffe00

    def read(pos, size):
        result = bytearray()
        while size:
            slot, delta = divmod(pos, cluster)
            a, b = divmod(slot, cluster // 8)
            l2 = field(pread(file, table + 8 * a, 8), 0, '>Q') & mask
            entry = field(pread(file, l2 + 8 * b, 8), 0, '>Q') if l2 else 0
            assert not (entry & (1 << 62)), 'compressed cluster'
            length = min(size, cluster - delta)
            if (entry & mask) and not entry & 1:
                result.extend(pread(file, (entry & mask) + delta, length))
            else:
                result.extend(bytes(length))
            size -= length
            pos += length
        return bytes(result)
    return disk_size, read


def pread(file, offset, length):
    file.seek(offset)
    data = file.read(length)
    assert len(data) == length
    return data


def partition_table(read, last, current, alternate):
    header = bytearray(read(current * 512, 512))
    assert header[:8] == b'EFI PART'
    size, crc = struct.unpack_from('<II', header, 12)
    header[16:20] = bytes(4)
    assert size == 92 and zlib.crc32(header[:size]) == crc
    assert struct.unpack_from('<4Q', header, 24) == (current, alternate, 34, last-33)
    start, count, stride, crc = struct.unpack_from('<QIII', header, 72)
    assert (count, stride) == (128, 128)
    assert start == (last-32 if current == last else 2)
    entries = read(start*512, count*stride)
    assert zlib.crc32(entries) == crc
    return bytes(header[56:72]), entries


def verify(path, mode, nt):
    with path.open('rb') as file:
        size, read = open_disk(file)
        last = size // 512 - 1
        mbr = read(0, 512)
        assert mbr[-2:] == b'\x55\xaa'
        parts = []
        if mode == 'bios':
            assert any(mbr[:440]) and any(mbr[440:444])
            assert mbr[446] == 0x80 and mbr[450] == 7
            parts.append(struct.unpack_from('<II', mbr, 454))
            assert parts == [(2048, size // 512 - 2048)]
            assert not any(mbr[462:510])
            vbr = read(2048*512, 8192)
            if nt == 5:
                assert vbr[:3] == b'\xeb\x52\x90' and 'NTLDR'.encode('utf-16le') in vbr
            else:
                assert 'BOOTMGR'.encode('utf-16le') in vbr
        else:
            assert nt != 5, 'NT 5.x requires BIOS/MBR'
            assert mbr[450] == 0xee and struct.unpack_from('<II', mbr, 454) == (1, last)
            primary = partition_table(read, last, 1, last)
            assert primary == partition_table(read, last, last, 1)
            ids = {primary[0]}
            entries = primary[1]
            for i, kind in enumerate(('c12a7328-f81f-11d2-ba4b-00a0c93ec93b',
                                      'e3c9e316-0b5c-4db8-817d-f92df00215ae',
                                      'ebd0a0a2-b9e5-4433-87c0-68b6b72699c7')):
                e = entries[i*128:i*128+128]
                assert uuid.UUID(bytes_le=e[:16]) == uuid.UUID(kind)
                assert any(e[16:32]) and e[16:32] not in ids
                ids.add(e[16:32])
                start, end, attr = struct.unpack_from('<QQQ', e, 32)
                assert attr == 0
                parts.append((start, end-start+1))
            assert not any(entries[384:]) and parts[1][1] == (128 if nt == 6 else 16)*2048
        serials = set()
        cursor = 2048
        for i, (lba, length) in enumerate(parts):
            assert lba == cursor and lba % 2048 == 0 and length > 0 and length % 2048 == 0
            cursor = lba + length
            bs = read(lba*512, 512)
            if mode != 'bios' and i == 1:
                assert bs == bytes(512)
                continue
            assert field(bs, 28, '<I') == lba and field(bs, 11, '<H') * bs[13] == 4096
            if mode != 'bios' and not i:
                assert bs[82:90] == b'FAT32   ' and bs == read((lba + 6)*512, 512)
                assert field(bs, 32, '<I') == length
                # Resolve the standard UEFI fallback file using 8.3 directory entries.
                data = lba + field(bs, 14, '<H') + bs[16]*field(bs, 36, '<I')
                cluster = field(bs, 44, '<I')
                target = b'BOOTIA32EFI' if mode == 'uefi32' else b'BOOTX64 EFI'
                for name in (b'EFI        ', b'BOOT       ', target):
                    d = read((data+(cluster-2)*bs[13])*512, 4096)
                    rec = next(d[j:j+32] for j in range(0, 4096, 32) if d[j:j+11] == name)
                    cluster = field(rec, 20, '<H')*65536 + field(rec, 26, '<H')
                pe = read((data+(cluster-2)*bs[13])*512, 4096)
                assert pe[:2] == b'MZ'
                assert field(pe, field(pe, 60, '<I')+4, '<H') == (0x14c if mode == 'uefi32' else 0x8664)
            else:
                assert bs[3:11] == b'NTFS    ' and field(bs, 40, '<Q') == length-1
                assert bs == read((cursor-1)*512, 512)
                serial = field(bs, 72, '<Q')
                assert serial and serial not in serials
                serials.add(serial)
                assert read(lba*512+field(bs, 48, '<Q')*4096, 4) == b'FILE'
        assert cursor == (last+1 if mode == 'bios' else last+1-2048)
        print(f'PASS {mode} 4 KiB clusters, 1 MiB alignment, starts in LBA: {[p[0] for p in parts]}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('disk', type=Path)
    parser.add_argument('mode', choices=['bios', 'uefi32', 'uefi64'])
    parser.add_argument('--nt', type=int, choices=[5, 6, 10], default=10)
    args = parser.parse_args()
    verify(args.disk, args.mode, args.nt)
