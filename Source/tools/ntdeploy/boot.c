// SPDX-License-Identifier: GPL-3.0-or-later
// All Windows boot assets (including the registry template) come from the
// selected installation. Never run an executable extracted from guest media.
#include "disk.h"
#include <libkern/OSByteOrder.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <uuid/uuid.h>
#include <ntfs-3g/volume.h>
#include <ntfs-3g/dir.h>
#include <ntfs-3g/attrib.h>
#include <ntfs-3g/unistr.h>
#include <hivex.h>
#include "ff.h"

typedef struct { uint8_t *data; size_t size; } Blob;
static Blob allocate_blob(int64_t size)
{
    check(size>0 && size<=32*MiB,"boot file size");
    Blob b={malloc(size),(size_t)size};
    check(b.data!=NULL,"boot file buffer"); return b;
}
static Blob local_file(const char *name)
{
    FILE *f=fopen(name,"rb");
    check(f && !fseek(f,0,SEEK_END),name);
    Blob b=allocate_blob(ftell(f)); rewind(f);
    check(fread(b.data,1,b.size,f)==b.size && !fclose(f),name);
    return b;
}
static Blob read_ntfs(ntfs_volume *v,const char *name,bool required)
{
    ntfs_inode *file=ntfs_pathname_to_inode(v,NULL,name);
    if (!file && !required) return (Blob){0};
    check(file!=NULL,name);
    ntfs_attr *a=ntfs_attr_open(file,AT_DATA,AT_UNNAMED,0);
    check(a!=NULL,name);
    Blob b=allocate_blob(a->data_size);
    check(ntfs_attr_pread(a,0,b.size,b.data)==(s64)b.size,name);
    ntfs_attr_close(a); check(!ntfs_inode_close(file),name);
    return b;
}
static void write_ntfs(ntfs_volume *v,const char *path,Blob b)
{
    ntfs_inode *dir=ntfs_inode_open(v,FILE_root);
    check(dir!=NULL,"system root");
    char copy[256],*rest=copy,*component;
    check(strlcpy(copy,path,sizeof(copy))<sizeof(copy),"boot path");
    while ((component=strsep(&rest,"/"))) {
        ntfschar *name=NULL;
        int len=ntfs_mbstoucs(component,&name);
        check(len>0 && len<=255,path);
        ntfs_inode *node=rest?ntfs_pathname_to_inode(v,dir,component):NULL;
        if (!node) node=ntfs_create(dir,0,name,len,rest?S_IFDIR:S_IFREG);
        free(name);
        check(node!=NULL,path);
        check(!ntfs_inode_close(dir),path);
        dir=node;
    }
    ntfs_attr *a=ntfs_attr_open(dir,AT_DATA,AT_UNNAMED,0);
    check(a && ntfs_attr_pwrite(a,0,b.size,b.data)==(s64)b.size,path);
    ntfs_attr_close(a); check(!ntfs_inode_close(dir),path);
}
static hive_node_h child(hive_h *h,hive_node_h parent,const char *name)
{
    hive_node_h n=hivex_node_get_child(h,parent,name);
    if (!n) n=hivex_node_add_child(h,parent,name);
    check(n!=0,name); return n;
}
static void value(hive_h *h,hive_node_h n,const char *key,hive_type type,const void *p,size_t size)
{
    hive_set_value v={(char *)key,type,size,(char *)p};
    check(!hivex_node_set_value(h,n,&v,0),key);
}
static void string(hive_h *h,hive_node_h n,const char *key,const char *s,bool multi)
{
    uint16_t buf[256]={0};
    size_t len=strlen(s);
    check(len<254,"BCD string");
    for (size_t k=0;k<len;k++) buf[k]=(uint8_t)s[k];
    value(h,n,key,multi?hive_t_REG_MULTI_SZ:hive_t_REG_SZ,buf,(len+1+multi)*2);
}
static void element(hive_h *h,hive_node_h obj,const char *id,const char *s)
{ string(h,child(h,obj,id),"Element",s,id[1]=='4'); }
static void device(hive_h *h,hive_node_h obj,const char *id,const Layout *l,Partition p)
{
    uint8_t d[88]={0};
    // BCD DEVICE_PARTITION_EX: no options GUID, then the partition identifier,
    // partition style and disk identifier. MBR offsets are bytes, not LBAs.
    d[16]=6; d[24]=72;
    if (l->gpt) memcpy(d+32,p.guid,16);
    else { OSWriteLittleInt64(d,32,p.start); d[52]=1; }
    memcpy(d+56,l->id,16);
    value(h,child(h,obj,id),"Element",hive_t_REG_BINARY,d,sizeof(d));
}
static Blob make_bcd(const Layout *l,const char *tmp,Blob b)
{
    FILE *file=fopen(tmp,"wbx");
    check(file && fwrite(b.data,1,b.size,file)==b.size && !fclose(file),"stage BCD");
    hive_h *h=hivex_open(tmp,HIVEX_OPEN_WRITE);
    check(h!=NULL,"open BCD-Template");
    hive_node_h root=hivex_root(h),objects=hivex_node_get_child(h,root,"Objects");
    check(objects!=0,"BCD objects");
    uint32_t yes=1,type=0x10200003;
    hive_node_h description=child(h,root,"Description");
    string(h,description,"KeyName","BCD00000000",false);
    value(h,description,"System",hive_t_REG_DWORD,&yes,4);
    value(h,description,"TreatAsSystem",hive_t_REG_DWORD,&yes,4);
    hive_node_h manager=hivex_node_get_child(h,objects,"{9dea862c-5cdd-4e70-acc1-f32b344d4795}");
    check(manager!=0,"BCD boot manager");
    hive_node_h mgr=child(h,manager,"Elements");
    uuid_t u; char id[39]="{";
    uuid_generate_random(u); uuid_unparse_lower(u,id+1); id[37]='}'; id[38]=0;
    hive_node_h loader=child(h,objects,id);
    value(h,child(h,loader,"Description"),"Type",hive_t_REG_DWORD,&type,4);
    hive_node_h os=child(h,loader,"Elements");
    device(h,mgr,"11000001",l,l->gpt?l->esp:l->windows);
    element(h,mgr,"12000002",l->gpt?"\\EFI\\Microsoft\\Boot\\bootmgfw.efi":"\\bootmgr");
    element(h,mgr,"23000003",id); element(h,mgr,"24000001",id);
    uint64_t timeout=3;
    value(h,child(h,mgr,"25000004"),"Element",hive_t_REG_BINARY,&timeout,8);
    device(h,os,"11000001",l,l->windows); device(h,os,"21000001",l,l->windows);
    element(h,os,"12000002",l->gpt?"\\Windows\\system32\\winload.efi":"\\Windows\\system32\\winload.exe");
    element(h,os,"12000004","Windows"); element(h,os,"22000002","\\Windows");
    element(h,os,"14000006","{6efb52bf-1766-41db-a6b3-0ee5eff72bd7}");
    check(!hivex_commit(h,NULL,0) && !hivex_close(h),"commit BCD");
    h=hivex_open(tmp,0);
    check(h && hivex_node_get_child(h,hivex_node_get_child(h,hivex_root(h),"Objects"),id) &&
          !hivex_close(h),"reopen BCD");
    return local_file(tmp);
}
static void bios_code(const Layout *l,Blob exe)
{
    const uint8_t *mbr=NULL,*vbr=NULL;
    for (size_t i=0;i+512<=exe.size;i++) {
        const uint8_t *s=exe.data+i;
        if (s[510]!=0x55 || s[511]!=0xaa) continue;
        if (!memcmp(s,"\x33\xc0\x8e\xd0\xbc\x00\x7c",7)) mbr=s;
        if (i+8192<=exe.size && !memcmp(s+3,"NTFS    ",8) &&
            memmem(s,8192,"B\0O\0O\0T\0M\0G\0R\0",14)) vbr=s;
    }
    check(mbr && vbr,"NT60 boot records not found in bootsect.exe");
    write_layout(l,mbr);
    uint8_t sector[512];
    get(l->windows,0,sector,512);
    // Preserve mkntfs BPB, serial and volume geometry.
    memcpy(sector,vbr,3); memcpy(sector+84,vbr+84,512-84);
    put(l->windows,0,sector,512);
    put(l->windows,512,vbr+512,8192-512);
    put(l->windows,l->windows.bytes-512,sector,512);
}
static void fat_file(const char *name,Blob b)
{
    char path[256]; check(strlcpy(path,name,sizeof(path))<sizeof(path),"EFI path");
    for (char *s=path;*s;s++) if (*s=='/') {
        *s=0; FRESULT r=f_mkdir(path); *s='/';
        check(r==FR_OK || r==FR_EXIST,"EFI directory");
    }
    FIL f; UINT written=0;
    check(f_open(&f,path,FA_CREATE_NEW|FA_WRITE)==FR_OK &&
          f_write(&f,b.data,(UINT)b.size,&written)==FR_OK && written==b.size &&
          f_close(&f)==FR_OK,name);
}
static void fat32(Partition p,FATFS *fs)
{
    uint8_t work[65536];
    MKFS_PARM options={.fmt=FM_FAT32|FM_SFD,.n_fat=2,.align=8,.au_size=4096};
    check(f_mkfs("",&options,work,sizeof(work))==FR_OK,"format ESP");
    get(p,0,work,512);
    OSWriteLittleInt32(work,28,p.start/512);
    put(p,0,work,512); put(p,6*512,work,512);
    check(f_mount(fs,"",1)==FR_OK,"mount ESP");
}
static void check_pe(Blob file,int arch,const char *name)
{
    check(file.size>=64 && !memcmp(file.data,"MZ",2),name);
    uint32_t pe=OSReadLittleInt32(file.data,60);
    check(pe<=file.size-6 && !memcmp(file.data+pe,"PE\0\0",4) &&
          OSReadLittleInt16(file.data,pe+4)==(arch?0x8664:0x14c),name);
}
void install_boot(const Layout *l,int arch,const char *tmp,const char *iso_bootsect)
{
    select_partition(l->windows);
    ntfs_volume *v=ntfs_mount("@partition",NTFS_MNT_RDONLY);
    check(v!=NULL,"open applied Windows");
    report_detail("Building Boot Configuration Data (BCD) from BCD-Template");
    Blob hive=read_ntfs(v,"/Windows/System32/config/BCD-Template",true);
    Blob bcd=make_bcd(l,tmp,hive); free(hive.data);
    report_detail("Reading %s and %s",
                  l->gpt?"bootmgfw.efi":"bootmgr",
                  l->gpt?"winload.efi":"winload.exe");
    Blob mgr=read_ntfs(v,l->gpt?"/Windows/Boot/EFI/bootmgfw.efi":"/Windows/Boot/PCAT/bootmgr",true);
    Blob loader=read_ntfs(v,l->gpt?"/Windows/System32/winload.efi":"/Windows/System32/winload.exe",true);
    check_pe(loader,arch,"winload architecture");
    free(loader.data);
    Blob exe={0};
    if (!l->gpt) {
        exe=read_ntfs(v,"/Windows/System32/bootsect.exe",false);
        if (!exe.data && *iso_bootsect) exe=local_file(iso_bootsect);
        check(exe.data!=NULL,"BIOS requires bootsect.exe in Windows/System32 or ISO boot/");
    } else {
        check_pe(mgr,arch,"EFI boot manager architecture");
    }
    const char *extras[]={"Resources/bootres.dll","Fonts/wgl4_boot.ttf","Fonts/segoe_slboot.ttf",
        "Fonts/segoen_slboot.ttf","Fonts/segmono_boot.ttf","Fonts/chs_boot.ttf","Fonts/msyh_boot.ttf"};
    Blob files[sizeof(extras)/sizeof(*extras)];
    char path[256];
    for (size_t i=0;i<sizeof(files)/sizeof(*files);i++) {
        snprintf(path,sizeof(path),"/Windows/Boot/%s",extras[i]);
        files[i]=read_ntfs(v,path,false);
    }
    check(!ntfs_umount(v,0),"close Windows");
    FATFS fs;
    if (l->gpt) {
        select_partition(l->esp);
        report_detail("Formatting FAT32 EFI System Partition and installing %s",
                      arch?"BOOTX64.EFI":"BOOTIA32.EFI");
        fat32(l->esp,&fs);
        fat_file("EFI/Microsoft/Boot/bootmgfw.efi",mgr);
        fat_file(arch?"EFI/Boot/BOOTX64.EFI":"EFI/Boot/BOOTIA32.EFI",mgr);
        fat_file("EFI/Microsoft/Boot/BCD",bcd);
    } else {
        v=ntfs_mount("@partition",0);
        check(v!=NULL,"reopen Windows for boot files");
        report_detail("Writing BIOS bootmgr and Boot/BCD");
        write_ntfs(v,"bootmgr",mgr); write_ntfs(v,"Boot/BCD",bcd);
    }
    for (size_t i=0;i<sizeof(files)/sizeof(*files);i++) if (files[i].data) {
        snprintf(path,sizeof(path),"%s/%s",l->gpt?"EFI/Microsoft/Boot":"Boot",extras[i]);
        report_detail("Installing %s",path);
        if (l->gpt) fat_file(path,files[i]); else write_ntfs(v,path,files[i]);
        free(files[i].data);
    }
    if (l->gpt) check(f_mount(NULL,"",0)==FR_OK,"unmount ESP");
    else {
        check(!ntfs_umount(v,0),"close Windows boot files");
        report_detail("Writing NT60 MBR and NTFS BOOTMGR boot record");
        bios_code(l,exe); free(exe.data);
    }
    free(bcd.data); free(mgr.data);
}
