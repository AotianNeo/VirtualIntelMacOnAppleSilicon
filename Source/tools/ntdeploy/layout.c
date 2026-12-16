// SPDX-License-Identifier: GPL-3.0-or-later
#include "disk.h"
#include <stdlib.h>
#include <string.h>
#include <libkern/OSByteOrder.h>
#include <uuid/uuid.h>
#include <zlib.h>

static void guid(uint8_t *id,const char *s)
{
    uuid_t u;
    if (s) check(!uuid_parse(s,u),"GUID");
    else uuid_generate_random(u);
    static const int order[]={3,2,1,0,5,4,7,6,8,9,10,11,12,13,14,15};
    for (int i=0;i<16;i++) id[i]=u[order[i]];
}
static Partition region(uint64_t start,uint64_t bytes)
{
    Partition p={.start=start,.bytes=bytes};
    check(!(start%MiB) && !(bytes%MiB) && bytes,"unaligned partition");
    guid(p.guid,NULL);
    return p;
}
bool firmware_supported(int major,int minor,int arch,const char *mode)
{
    if (arch!=0 && arch!=9) return false;
    if (major==5) return minor>=0 && minor<=2 && !strcmp(mode,"bios");
    if (major!=6 && major!=10) return false;
    if (!strcmp(mode,"bios")) return true;
    if (arch==9) return !strcmp(mode,"uefi64");
    return !strcmp(mode,"uefi32") && (major!=6 || minor>=2);
}
Layout plan(uint64_t bytes,bool gpt,int major)
{
    check(!(bytes%MiB) && bytes>=8ULL*1024*MiB && bytes<=2048ULL*1024*MiB,"disk size");
    Layout l={.bytes=bytes,.gpt=gpt};
    if (gpt) guid(l.id,NULL);
    else do { arc4random_buf(l.id,4); } while (!OSReadLittleInt32(l.id,0));
    // 1 MiB front alignment. Reserve a full MiB for backup GPT at the end.
    uint64_t first=MiB;
    if (gpt) {
        l.esp=region(first,300*MiB);
        first+=l.esp.bytes;
        l.msr=region(first,(major<10?128:16)*MiB);
        first+=l.msr.bytes;
    }
    uint64_t end=bytes-(gpt?MiB:0);
    l.windows=region(first,end-first);
    return l;
}
static void chs(uint8_t *out,uint64_t lba)
{
    uint64_t cyl=lba/(255*63);
    if (cyl>1023) { memcpy(out,"\xfe\xff\xff",3); return; }
    out[0]=(lba/63)%255; out[1]=(lba%63+1)|((cyl>>2)&0xc0); out[2]=cyl;
}
static void mbr_entry(uint8_t *e,Partition p,unsigned type,bool active)
{
    uint64_t start=p.start/512,n=p.bytes/512;
    check(n && start<=UINT32_MAX && n<=UINT32_MAX && start+n-1<=UINT32_MAX,"MBR bounds");
    e[0]=active?0x80:0; e[4]=type;
    chs(e+1,start); chs(e+5,start+n-1);
    OSWriteLittleInt32(e,8,start); OSWriteLittleInt32(e,12,n);
}
static void gpt_entry(uint8_t *e,Partition p,const char *type,const char *name,uint64_t attr)
{
    guid(e,type); memcpy(e+16,p.guid,16);
    OSWriteLittleInt64(e,32,p.start/512); OSWriteLittleInt64(e,40,(p.start+p.bytes)/512-1);
    OSWriteLittleInt64(e,48,attr);
    for (unsigned i=0;name[i] && i<36;i++) e[56+i*2]=name[i];
}
static void tables(const Layout *l,const uint8_t *boot,bool verify)
{
    Partition disk={.bytes=l->bytes};
    uint8_t m[512]={0}, actual[16384];
    m[510]=0x55; m[511]=0xaa;
    if (!l->gpt) {
        if (boot) memcpy(m,boot,440);
        memcpy(m+440,l->id,4);
        mbr_entry(m+446,l->windows,7,true);
    } else {
        mbr_entry(m+446,(Partition){.start=512,.bytes=l->bytes-512},0xee,false);
        uint8_t entries[16384]={0};
        gpt_entry(entries,l->esp,"C12A7328-F81F-11D2-BA4B-00A0C93EC93B","EFI system partition",0);
        gpt_entry(entries+128,l->msr,"E3C9E316-0B5C-4DB8-817D-F92DF00215AE","Microsoft reserved partition",0);
        gpt_entry(entries+256,l->windows,"EBD0A0A2-B9E5-4433-87C0-68B6B72699C7","Windows",0);
        uint64_t last=l->bytes/512-1;
        for (int backup=1;backup>=0;--backup) {
            uint64_t self=backup?last:1,other=backup?1:last,table=backup?last-32:2;
            uint8_t h[512]={0};
            memcpy(h,"EFI PART",8);
            OSWriteLittleInt32(h,8,0x10000); OSWriteLittleInt32(h,12,92);
            OSWriteLittleInt64(h,24,self); OSWriteLittleInt64(h,32,other);
            OSWriteLittleInt64(h,40,34); OSWriteLittleInt64(h,48,last-33);
            memcpy(h+56,l->id,16);
            OSWriteLittleInt64(h,72,table);
            OSWriteLittleInt32(h,80,128); OSWriteLittleInt32(h,84,128);
            OSWriteLittleInt32(h,88,crc32(0,entries,sizeof(entries)));
            OSWriteLittleInt32(h,16,crc32(0,h,92));
            if (verify) {
                get(disk,table*512,actual,sizeof(entries));
                check(!memcmp(actual,entries,sizeof(entries)),"GPT entries");
                get(disk,self*512,actual,512);
                check(!memcmp(actual,h,512),"GPT header");
            } else {
                put(disk,table*512,entries,sizeof(entries));
                put(disk,self*512,h,512);
            }
        }
    }
    if (verify) {
        get(disk,0,actual,512);
        check(!memcmp(actual+440,m+440,72),"MBR readback");
    } else put(disk,0,m,512);
}
void write_layout(const Layout *l,const uint8_t *boot) { tables(l,boot,false); }
void verify_layout(const Layout *l)
{
    select_partition((Partition){0});
    tables(l,NULL,true);
    verify_ntfs(l->windows);
    if (l->gpt) {
        uint8_t a[512],b[512];
        get(l->esp,0,a,512); get(l->esp,6*512,b,512);
        check(!memcmp(a,b,512) && !memcmp(a+82,"FAT32   ",8) &&
              OSReadLittleInt32(a,28)==l->esp.start/512,"ESP FAT32 BPB");
    }
}
