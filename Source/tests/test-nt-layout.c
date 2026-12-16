// SPDX-License-Identifier: GPL-3.0-or-later
// Build with clang -I tools/ntdeploy tests/test-nt-layout.c tools/ntdeploy/layout.c -lz
#include "disk.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <libkern/OSByteOrder.h>
#include <zlib.h>

static uint8_t front[34*512],back[33*512];
void check(int ok,const char *what) { if(!ok){fprintf(stderr,"%s\n",what);abort();} }
void put(Partition p,uint64_t at,const void *b,size_t n)
{
    if (at<sizeof(front)) {
        assert(at+n<=sizeof(front)); memcpy(front+at,b,n);
    } else {
        assert(at+n<=p.bytes && at>=p.bytes-sizeof(back));
        memcpy(back+at-(p.bytes-sizeof(back)),b,n);
    }
}
void get(Partition p,uint64_t at,void *b,size_t n)
{ (void)p; (void)at; (void)b; (void)n; abort(); }
void select_partition(Partition p) { (void)p; abort(); }
void verify_ntfs(Partition p) { (void)p; abort(); }

int main(void)
{
    for (int minor=0;minor<=3;minor++) {
        assert(firmware_supported(6,minor,0,"bios"));
        assert(firmware_supported(6,minor,9,"bios"));
        assert(firmware_supported(6,minor,0,"uefi32")==(minor>=2));
        assert(firmware_supported(6,minor,9,"uefi64"));
        assert(!firmware_supported(6,minor,9,"uefi32"));
        assert(!firmware_supported(6,minor,0,"uefi64"));
    }
    assert(firmware_supported(10,0,0,"uefi32"));
    assert(firmware_supported(10,0,9,"uefi64"));
    assert(!firmware_supported(10,0,0,"uefi64"));
    assert(!firmware_supported(10,0,9,"uefi32"));
    assert(!firmware_supported(10,0,12,"bios"));
    for (int minor=0;minor<=2;minor++) {
        assert(firmware_supported(5,minor,0,"bios"));
        assert(firmware_supported(5,minor,9,"bios"));
        assert(!firmware_supported(5,minor,0,"uefi32"));
        assert(!firmware_supported(5,minor,9,"uefi64"));
        assert(!firmware_supported(5,minor,9,"uefi32"));
        assert(!firmware_supported(5,minor,0,"uefi64"));
    }
    assert(!firmware_supported(5,3,0,"bios"));
    assert(!firmware_supported(6,1,9,"efi"));
    puts("PASS NT 5.x, 6.x and 10.x firmware and architecture checks");
    const unsigned sizes[]={20,24,64,2048};
    for(size_t i=0;i<sizeof(sizes)/sizeof(*sizes);i++) {
        uint64_t bytes=(uint64_t)sizes[i]<<30;
        const int gens[]={5,6,10};
        for(size_t g=0;g<sizeof(gens)/sizeof(*gens);g++) {
            int generation=gens[g];
            for(int uefi=0;uefi<=(generation==5?0:1);uefi++) {
                Layout l=plan(bytes,uefi,generation);
                assert(l.esp.start==(uefi?MiB:0) && l.esp.bytes==(uefi?300*MiB:0));
                assert(l.msr.bytes==(uefi?(generation==6?128:16):0)*MiB);
                assert(l.windows.start==MiB+l.esp.bytes+l.msr.bytes);
                assert(l.windows.start%4096==0 && l.windows.bytes%4096==0);
                assert(l.windows.start+l.windows.bytes==bytes-(uefi?MiB:0));
                write_layout(&l,NULL);
                assert(front[510]==0x55 && front[511]==0xaa);
                if (uefi) {
                    assert(front[450]==0xee && !memcmp(front+512,"EFI PART",8));
                    assert(!memcmp(front+1024,back,16384));
                    assert(OSReadLittleInt32(front,512+88)==crc32(0,back,16384));
                    assert(OSReadLittleInt64(back,16384+24)==bytes/512-1);
                    assert(OSReadLittleInt64(back,16384+32)==1);
                    assert(OSReadLittleInt64(back,256+32)==l.windows.start/512);
                    assert(OSReadLittleInt64(back,256+40)==bytes/512-2049);
                    for (size_t j=384;j<16384;j++) assert(back[j]==0);
                } else {
                    assert(front[446]==128 && front[450]==7);
                    assert(OSReadLittleInt32(front,454)==2048);
                    assert(l.windows.start==MiB);
                    assert(OSReadLittleInt32(front,458)==bytes/512-2048);
                    for (size_t j=462;j<510;j++) assert(front[j]==0);
                }
            }
        }
    }
    puts("PASS 20 BIOS/UEFI layouts, NT 5.x, 6.x and 10.x, 20-2048 GiB");
}
