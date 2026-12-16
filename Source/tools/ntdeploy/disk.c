// SPDX-License-Identifier: GPL-3.0-or-later
// One private, single-client QEMU export. The NTFS and FAT libraries only see
// the currently selected partition; only the layout writer sees the whole disk.
#include "disk.h"
#include <errno.h>
#include <fcntl.h>
#include <libkern/OSByteOrder.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <ntfs-3g/device.h>
#include <ntfs-3g/volume.h>
#include "ff.h"
#include "diskio.h"

static int sock = -1;
static uint64_t capacity, sequence;
static Partition part;
static bool broken;
static int exchange(void *buf, size_t n, bool send_data)
{
    unsigned char *ptr = buf;
    while (n) {
        ssize_t r = send_data ? write(sock, ptr, n) : read(sock, ptr, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { broken = true; errno = EIO; return -1; }
        ptr += r;
        n -= r;
    }
    return 0;
}

void nbd_open(const char *path, uint64_t size)
{
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    check(strlcpy(sa.sun_path,path,sizeof(sa.sun_path)) < sizeof(sa.sun_path),"socket name");
    for (unsigned i = 0; i < 500; i++) {
        sock = socket(AF_UNIX, SOCK_STREAM, 0);
        check(sock >= 0, "socket");
        if (!connect(sock,(struct sockaddr *)&sa,sizeof(sa))) break;
        close(sock); sock = -1;
        if (errno != ENOENT && errno != ECONNREFUSED) break;
        usleep(10000);
    }
    check(sock >= 0, "connect to qemu-nbd");
    struct timeval tv = {60,0};
    check(!setsockopt(sock,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv)) &&
          !setsockopt(sock,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv)), "NBD timeout");
    uint8_t hello[18], sel[20] = {0}, answer[134];
    check(!exchange(hello,sizeof(hello),false) && !memcmp(hello,"NBDMAGICIHAVEOPT",16)
          && (hello[17]&1), "NBD fixed newstyle");
    // Client FIXED_NEWSTYLE, NBD_OPT_EXPORT_NAME, empty name, retain zero padding.
    sel[3]=1; memcpy(sel+4,"IHAVEOPT",8); sel[15]=1;
    check(!exchange(sel,sizeof(sel),true) && !exchange(answer,sizeof(answer),false),
          "NBD negotiation");
    check(OSReadBigInt64(answer,0)==size && (answer[9]&7)==5, "NBD size/writable/flush");
    capacity = size;
}
static int request(unsigned op, uint64_t off, void *buf, uint32_t n)
{
    uint8_t req[28]={0}, reply[16];
    if (broken) { errno=EIO; return -1; }
    OSWriteBigInt32(req,0,0x25609513);
    OSWriteBigInt16(req,6,op);
    OSWriteBigInt64(req,8,++sequence);
    OSWriteBigInt64(req,16,off);
    OSWriteBigInt32(req,24,n);
    if (exchange(req,sizeof(req),true) || (op==1 && exchange(buf,n,true))) return -1;
    if (op==2) return 0; // DISC has no reply
    if (exchange(reply,sizeof(reply),false)) return -1;
    if (OSReadBigInt32(reply,0)!=0x67446698 || OSReadBigInt64(reply,8)!=sequence ||
        OSReadBigInt32(reply,4)!=0) {
        fprintf(stderr,"NBD operation %u at %llu failed (server error %u)\n",
                op,(unsigned long long)off,OSReadBigInt32(reply,4));
        broken=true; errno=EIO; return -1;
    }
    return op==0 ? exchange(buf,n,false) : 0;
}
// Bounded write-back, including small random MFT updates. A page is filled
// before any partial write. Always drain and invalidate at a volume handoff.
enum { Page = 65536, Slots = 1024 };
struct Cache { uint64_t at; bool valid,dirty; uint8_t data[Page]; };
static struct Cache pages[Slots];
static int push(struct Cache *p)
{
    if (p->dirty && request(1,p->at,p->data,Page)) return -1;
    p->dirty=false;
    return 0;
}
int flush_disk(void)
{
    for (size_t i=0;i<Slots;i++) if (push(&pages[i])) return -1;
    return request(3,0,NULL,0);
}
void nbd_close(void)
{
    check(!flush_disk() && !request(2,0,NULL,0),"final NBD flush");
    close(sock); sock=-1;
}
int transfer(Partition p,uint64_t offset,void *data,size_t count,bool writing)
{
    if (p.start>capacity || p.bytes>capacity-p.start || offset>p.bytes || count>p.bytes-offset) {
        errno=EINVAL; return -1;
    }
    uint8_t *buf=data;
    uint64_t pos=p.start+offset;
    while (count) {
        size_t in=pos%Page, n=Page-in;
        if (n>count) n=count;
        uint64_t base=pos-in;
        struct Cache *c=&pages[(base/Page)%Slots];
        if (!c->valid || c->at!=base) {
            if (push(c)) return -1;
            if ((!writing || n!=Page) && request(0,base,c->data,Page)) return -1;
            c->at=base; c->valid=true;
        }
        if (writing) { memcpy(c->data+in,buf,n); c->dirty=true; }
        else memcpy(buf,c->data+in,n);
        count-=n; buf+=n; pos+=n;
    }
    return 0;
}
void put(Partition p,uint64_t off,const void *data,size_t n)
{ check(!transfer(p,off,(void *)data,n,true),"write partition"); }
void get(Partition p,uint64_t off,void *data,size_t n)
{ check(!transfer(p,off,data,n,false),"read partition"); }
void select_partition(Partition p)
{
    check(!flush_disk(),"partition flush");
    for (size_t i=0;i<Slots;i++) pages[i].valid=false;
    part=p;
}

typedef struct ntfs_device Device;
static int dev_open(Device *d,int flags)
{
    if (strcmp(d->d_name,"@partition") || !part.bytes || NDevOpen(d)) { errno=EINVAL; return -1; }
    d->d_private=calloc(1,sizeof(s64));
    if (!d->d_private) return -1;
    NDevSetOpen(d); NDevSetBlock(d);
    if ((flags & O_ACCMODE)==O_RDONLY) NDevSetReadOnly(d);
    d->d_heads=255; d->d_sectors_per_track=63;
    return 0;
}
static int dev_sync(Device *d)
{
    if (flush_disk()) return -1;
    NDevClearDirty(d); return 0;
}
static int dev_close(Device *d)
{
    int e=dev_sync(d);
    free(d->d_private); d->d_private=NULL; NDevClearOpen(d);
    return e;
}
static s64 dev_seek(Device *d,s64 delta,int whence)
{
    s64 *pos=d->d_private, at;
    switch (whence) {
    case SEEK_SET: at=0; break;
    case SEEK_CUR: at=*pos; break;
    case SEEK_END: at=(s64)part.bytes; break;
    default: errno=EINVAL; return -1;
    }
    if (delta < -at || delta>(s64)part.bytes-at) { errno=EINVAL; return -1; }
    return *pos=at+delta;
}
static s64 dev_pread(Device *d,void *b,s64 n,s64 pos)
{
    (void)d;
    if (pos<0 || n<0) { errno=EINVAL; return -1; }
    if (pos==(s64)part.bytes) return 0;
    return transfer(part,pos,b,n,false) ? -1 : n;
}
static s64 dev_pwrite(Device *d,const void *b,s64 n,s64 pos)
{
    if (NDevReadOnly(d)) { errno=EROFS; return -1; }
    if (pos<0 || n<0) { errno=EINVAL; return -1; }
    if (transfer(part,pos,(void *)b,n,true)) return -1;
    NDevSetDirty(d); return n;
}
static s64 dev_read(Device *d,void *b,s64 n)
{
    s64 *p=d->d_private, r=dev_pread(d,b,n,*p);
    if (r>0) *p+=r;
    return r;
}
static s64 dev_write(Device *d,const void *b,s64 n)
{
    s64 *p=d->d_private, r=dev_pwrite(d,b,n,*p);
    if (r>0) *p+=r;
    return r;
}
static int dev_stat(Device *d,struct stat *s)
{
    (void)d; memset(s,0,sizeof(*s)); s->st_mode=S_IFBLK|0600;
    s->st_size=part.bytes; s->st_blocks=part.bytes/Sector; s->st_blksize=4096;
    return 0;
}
static int dev_ioctl(Device *d,unsigned long cmd,void *arg)
{ (void)d; (void)cmd; (void)arg; errno=ENOTTY; return -1; }

// This dedicated static helper links this backend instead of unix_io.o.
// Neither mkntfs nor wimlib has a path to a host disk device.
struct ntfs_device_operations ntfs_device_unix_io_ops = {
    .open=dev_open,.close=dev_close,.seek=dev_seek,.read=dev_read,.write=dev_write,
    .pread=dev_pread,.pwrite=dev_pwrite,.sync=dev_sync,.stat=dev_stat,.ioctl=dev_ioctl
};
extern int vim_mkntfs(int, char **);
uint8_t vim_ntfs_minor = 1;
static void verify_ntfs_version(Partition p, uint8_t expected_minor)
{
    select_partition(p);
    unsigned char bs[512],backup[512];
    get(p,0,bs,512); get(p,p.bytes-512,backup,512);
    check(!memcmp(bs+3,"NTFS    ",8) && OSReadLittleInt16(bs,11)==512 &&
          bs[13]==8 && OSReadLittleInt32(bs,28)==p.start/512 &&
          OSReadLittleInt64(bs,40)==p.bytes/512-1 && !memcmp(bs,backup,512) &&
          bs[510]==0x55 && bs[511]==0xaa, "NTFS geometry or backup boot sector");
    ntfs_volume *v=ntfs_mount("@partition",NTFS_MNT_RDONLY);
    check(v && v->major_ver==3 && v->minor_ver==expected_minor && v->cluster_size==4096 && !ntfs_umount(v,0),
          "reopen NTFS");
}
void format_ntfs_version(Partition p,const char *name,uint8_t minor_ver)
{
    select_partition(p);
    char start[32], length[32];
    snprintf(start,sizeof(start),"%llu",(unsigned long long)(p.start/Sector));
    snprintf(length,sizeof(length),"%llu",(unsigned long long)(p.bytes/Sector));
    char *args[]={"mkntfs","-Q","-q","-s","512","-c","4096","-p",start,
                  "-H","255","-S","63","-L",(char *)name,"@partition",length,NULL};
    vim_ntfs_minor = minor_ver;
    // mkntfs uses process globals, getopt and exit(). Isolate it before opening
    // a WIM for extraction. Parent does no I/O until the child has flushed.
    fflush(NULL);
    pid_t child=fork();
    check(child>=0,"fork mkntfs");
    if (!child) {
        int r=vim_mkntfs((int)(sizeof(args)/sizeof(args[0]))-1,args);
        _exit((r || flush_disk()) ? 1 : 0);
    }
    int status;
    check(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status),
          "format NTFS");
    // mkntfs seeds random() with whole seconds. Several new volumes are
    // formatted in the same second, so supply independent serials in both
    // copies of the boot sector before mounting. The formatter leaves the
    // optional NTFS checksum at zero.
    uint8_t bs[512];
    get(p,0,bs,sizeof(bs));
    check(!memcmp(bs+3,"NTFS    ",8) && !OSReadLittleInt32(bs,80),"fresh NTFS BPB");
    uint64_t serial;
    do { arc4random_buf(&serial,sizeof(serial)); } while (!serial);
    put(p,72,&serial,sizeof(serial));
    put(p,p.bytes-512+72,&serial,sizeof(serial));
    verify_ntfs_version(p, minor_ver);
}
void format_ntfs(Partition p,const char *name)
{
    format_ntfs_version(p, name, 1);
}
void verify_ntfs(Partition p)
{
    verify_ntfs_version(p, vim_ntfs_minor);
}

DSTATUS disk_initialize(BYTE d) { return d ? STA_NOINIT : 0; }
DSTATUS disk_status(BYTE d) { return disk_initialize(d); }
DRESULT disk_read(BYTE d,BYTE *b,LBA_t lba,UINT count)
{ return d || transfer(part,(uint64_t)lba*512,b,(size_t)count*512,false) ? RES_ERROR : RES_OK; }
DRESULT disk_write(BYTE d,const BYTE *b,LBA_t lba,UINT count)
{ return d || transfer(part,(uint64_t)lba*512,(void *)b,(size_t)count*512,true) ? RES_ERROR : RES_OK; }
DRESULT disk_ioctl(BYTE d,BYTE cmd,void *b)
{
    if (d) return RES_PARERR;
    switch (cmd) {
    case CTRL_SYNC: return flush_disk() ? RES_ERROR : RES_OK;
    case GET_SECTOR_COUNT: *(LBA_t *)b=part.bytes/512; return RES_OK;
    case GET_SECTOR_SIZE: *(WORD *)b=512; return RES_OK;
    case GET_BLOCK_SIZE: *(DWORD *)b=8; return RES_OK;
    default: return RES_PARERR;
    }
}
