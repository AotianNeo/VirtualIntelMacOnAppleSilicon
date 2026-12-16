#!/bin/bash
# Build a self-contained helper without installing libraries or mounting devices.
set -eu
cd "$(dirname "$0")"
D="$(pwd)"
W="${1:-$D/../../Build/ntdeploy}"
mkdir -p "$W"
cd "$W"
W="$(pwd)"
N="$W/ntfs-3g_ntfsprogs-2022.10.3"
H="$W/hivex-1.3.24"
M="$W/wimlib-1.14.4"
P="$W/libmspack-1.11/libmspack"
fetch() {
    if [[ ! -f "$1" ]]; then
        curl --fail --location --retry 2 --proto '=https' "$2" -o "$1.part"
        mv "$1.part" "$1"
    fi
    echo "$3  $1" | shasum -a 256 -c -
}
fetch ntfs.tgz https://www.tuxera.com/opensource/ntfs-3g_ntfsprogs-2022.10.3.tgz f20e36ee68074b845e3629e6bced4706ad053804cbaf062fbae60738f854170c
fetch wim.tar.gz https://wimlib.net/downloads/wimlib-1.14.4.tar.gz 3633db2b6c8b255eb86d3bf3df3059796bd1f08e50b8c9728c7eb66662e51300
fetch hivex.tgz https://download.libguestfs.org/hivex/hivex-1.3.24.tar.gz a52fa45cecc9a78adb2d28605d68261e4f1fd4514a778a5473013d2ccc8a193c
fetch mspack.tar.gz https://github.com/kyz/libmspack/archive/refs/tags/v1.11.tar.gz 284e0e51fee991c40e8cbbc0f5e635f99722796a3642a14397989fc00b862f72
fetch ff15.zip https://elm-chan.org/fsw/ff/arc/ff15.zip e0d76654d877e6c74be5ea3c395808794d495169514e98cbf6046168b8f4f070
fetch ia32.bz2 https://raw.githubusercontent.com/qemu/qemu/v9.2.0/pc-bios/edk2-i386-code.fd.bz2 32e7e621e568598088a87b7008b63dcbaece1da4163ca6c294d80c142c62e695
fetch vars.bz2 https://raw.githubusercontent.com/qemu/qemu/v9.2.0/pc-bios/edk2-i386-vars.fd.bz2 83470f393b9a200838b2292a65ca5708a109005d65a6422f3fa23cb21c8179b9
bzip2 -dc ia32.bz2 > OVMF_IA32_CODE.fd
bzip2 -dc vars.bz2 > OVMF_IA32_VARS.fd
export PKG_CONFIG_PATH="$W/lib/lib/pkgconfig:$(xcrun --show-sdk-path)/usr/lib/pkgconfig:${PKG_CONFIG_PATH:-}"
export CFLAGS="-O2 -Wno-error=implicit-function-declaration -Wno-error=incompatible-function-pointer-types -Wno-error=int-conversion"
if [[ ! -f "$N/ntfsprogs/mkntfs-utils.o" ]]; then
    tar xf ntfs.tgz
    (cd "$N"; ./configure --prefix="$W/lib" --disable-shared --enable-static --disable-ntfs-3g --disable-mount-helper --disable-plugins --disable-crypto
     make -j6 -C libntfs-3g
     make -j6 -C ntfsprogs mkntfs
     make -C include install)
fi
mkdir -p lib/lib/pkgconfig
cp "$N/libntfs-3g/libntfs-3g.pc" lib/lib/pkgconfig/
cp "$N/libntfs-3g/.libs/libntfs-3g.a" lib/lib/
if [[ ! -f "$H/lib/.libs/libhivex.a" ]]; then
    tar xf hivex.tgz
    (cd "$H"; ./configure --prefix="$W/lib" --disable-shared --enable-static --disable-ocaml --disable-perl --disable-python --disable-ruby --disable-nls
     make -j6 -C gnulib/lib
     make -j6 -C lib)
fi
# gnulib and wimlib export incompatible full_read/full_write ABIs.
if [[ ! -f "$M/.libs/libwim.a" || ! -f "$M/.vim-symbols-ea1" ]]; then
    tar xf wim.tar.gz
    # An unsupported NTFS EA must stop deployment instead of silently dropping
    # metadata. This helper never uses wimlib's generic directory extractor.
    sed -i '' '/WARNING("Ignoring extended attributes of/i\
        if (extract_flags \& WIMLIB_EXTRACT_FLAG_NTFS) { ERROR("NTFS extended attributes are unsupported"); return WIMLIB_ERR_UNSUPPORTED; }
' "$M/src/extract.c"
    grep -q 'NTFS extended attributes are unsupported' "$M/src/extract.c"
    (cd "$M"; if [[ -f Makefile ]]; then make clean; fi
     export CPPFLAGS="-Dfull_read=vim_wim_full_read -Dfull_write=vim_wim_full_write -Dsafe_read=vim_wim_safe_read -Dsafe_write=vim_wim_safe_write"
     ./configure --prefix="$W/lib" --enable-static --disable-shared --without-fuse
     make -j6 libwim.la && touch .vim-symbols-ea1)
fi
if [[ ! -f ff.o || ! -f ffunicode.o ]]; then
    unzip -oq ff15.zip 'source/*'
    sed -E -i '' -e 's/^(#define FF_(USE_MKFS|USE_LFN|FS_NORTC))[[:blank:]]+[0-9]+/\1 1/' \
              -e 's/^(#define FF_CODE_PAGE)[[:blank:]]+[0-9]+/\1 437/' source/ffconf.h
    clang -O2 -c source/ff.c source/ffunicode.c
fi
if [[ ! -f libmspack.a ]]; then
    if [[ ! -d "$P" ]]; then tar xf mspack.tar.gz; fi
    mkdir -p mspack-obj
    for src in system cabd lzxd mszipd qtmd szddd kwajd lzssd; do
        clang -O2 -I"$P/mspack" -c "$P/mspack/$src.c" -o "mspack-obj/$src.o"
    done
    ar rcs libmspack.a mspack-obj/*.o
fi
# Patch a working copy of mkntfs.c so vim-deploy can format genuine NTFS 3.0
# for Windows 2000 (RTM/SP1/SP2/SP3/SP4) and NTFS 3.1 for XP/2003/Vista+.
cp "$N/ntfsprogs/mkntfs.c" "$W/mk.c"
python3 - "$W/mk.c" <<'PY'
import sys
p = sys.argv[1]
s = open(p, 'r', encoding='utf-8').read()
r1 = ('\t\tif ((type == AT_DATA)\n'
      '\t\t    && (m->mft_record_number\n'
      '\t\t\t\t == const_cpu_to_le32(FILE_LogFile)))')
t1 = ('\t\tif ((type == AT_DATA)\n'
      '\t\t    && (m == (MFT_RECORD *)(g_buf + FILE_LogFile * g_vol->mft_record_size)))')
r2 = '\t\t\tm->mft_record_number = cpu_to_le32(i);'
t2 = '\t\t\tif (g_vol->minor_ver >= 1) m->mft_record_number = cpu_to_le32(i);'
r3 = '\tg_vol->major_ver = 3;\n\tg_vol->minor_ver = 1;'
t3 = '\textern u8 vim_ntfs_minor;\n\tg_vol->major_ver = 3;\n\tg_vol->minor_ver = vim_ntfs_minor;'
for old, new in ((r1, t1), (r2, t2), (r3, t3)):
    assert old in s, f'mkntfs patch anchor missing: {old!r}'
    s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8').write(s)
PY
clang -O2 -I"$N" -I"$N/include" -I"$N/include/ntfs-3g" -I"$N/ntfsprogs" -DHAVE_CONFIG_H \
    -Dmain=vim_mkntfs -c "$W/mk.c" -o mk.o
clang -O2 -Wall -Wextra -Werror -I"$N" -DHAVE_CONFIG_H -Ilib/include -Isource -I"$M/include" -I"$H/include" -I"$P/mspack" \
    "$D"/*.c mk.o "$N"/ntfsprogs/mkntfs-{attrdef,boot,sd,utils}.o ff.o ffunicode.o \
    "$M/.libs/libwim.a" lib/lib/libntfs-3g.a "$H/lib/.libs/libhivex.a" "$H/gnulib/lib/.libs/libgnu.a" libmspack.a \
    -framework CoreFoundation -liconv -lz -o vim-deploy
mkdir -p licenses
cp "$N/COPYING" licenses/ntfs-3g.txt
cp "$N/COPYING.LIB" licenses/ntfs-3g-lib.txt
cp "$M/COPYING" licenses/wimlib.txt
cp "$M/COPYING.GPLv3" licenses/GPLv3.txt
cp "$M/COPYING.LGPLv3" licenses/LGPLv3.txt
cp "$H/LICENSE" licenses/hivex.txt
cp "$P/COPYING.LIB" licenses/libmspack.txt
head -19 source/ff.c > licenses/FatFs.txt
cp "$D/../../vendor/qemu/pc-bios/edk2-licenses.txt" licenses/edk2.txt
