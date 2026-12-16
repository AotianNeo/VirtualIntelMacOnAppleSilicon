// SPDX-License-Identifier: GPL-3.0-or-later
#include "disk.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <locale.h>
#include <mach-o/dyld.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <wimlib.h>

extern char **environ;
static char dir[PATH_MAX],stage[PATH_MAX],sockpath[PATH_MAX],hive[PATH_MAX];
static char mountpoint[PATH_MAX], source[PATH_MAX], sect[PATH_MAX];
static bool mounted;
static pid_t server,owner;
static volatile sig_atomic_t cancelled;
static void cancel(int sig) { cancelled=sig; }
void fail(const char *fmt,...)
{
    va_list args;
    va_start(args,fmt); fprintf(stderr,"vim-deploy: "); vfprintf(stderr,fmt,args);
    va_end(args); fputc('\n',stderr); exit(1);
}
void check(int ok,const char *what)
{
    if (!ok) fail("%s (%s)",what,errno?strerror(errno):"check failed");
}
static void path(char *dest,const char *base,const char *leaf)
{
    int n=snprintf(dest,PATH_MAX,"%s/%s",base,leaf);
    check(n>0 && n<PATH_MAX,"path length");
}
static int wait_for(pid_t child)
{
    int status; pid_t r;
    do { r=waitpid(child,&status,0); } while (r<0 && errno==EINTR);
    return r==child && WIFEXITED(status) && WEXITSTATUS(status)==0;
}
static pid_t launch(char **args)
{
    pid_t p;
    int e=posix_spawn(&p,args[0],NULL,NULL,args,environ);
    if (e) fail("start %s: %s",args[0],strerror(e));
    return p;
}
static void run(char **args)
{
    if (!wait_for(launch(args))) fail("%s returned failure",args[0]);
}
static void cleanup(void)
{
    // A formatter subprocess may call exit(). Only its parent owns the
    // server, mount and unpublished output.
    if (getpid()!=owner) return;
    if (server>0) { kill(server,SIGTERM); wait_for(server); }
    if (*stage) unlink(stage);
    if (*sockpath) unlink(sockpath);
    if (*hive) unlink(hive);
    if (mounted) {
        char *args[]={"/usr/bin/hdiutil","detach","-quiet",mountpoint,NULL};
        pid_t p;
        if (posix_spawn(&p,args[0],NULL,NULL,args,environ) || !wait_for(p))
            fprintf(stderr,"ISO still mounted at %s\n",mountpoint);
    }
    if (*mountpoint) rmdir(mountpoint);
    if (*dir) rmdir(dir);
}
static bool regular(const char *p)
{
    struct stat s;
    return !lstat(p,&s) && S_ISREG(s.st_mode);
}
static bool from_iso(char *dst,const char *rel)
{
    char file[PATH_MAX],resolved[PATH_MAX];
    path(file,mountpoint,rel);
    if (!realpath(file,resolved) || strncmp(resolved,mountpoint,strlen(mountpoint)) ||
        resolved[strlen(mountpoint)]!='/' || !regular(resolved)) return false;
    strlcpy(dst,resolved,PATH_MAX);
    return true;
}
static void media(const char *file)
{
    check(realpath(file,source) && regular(source),"source image");
    const char *ext=strrchr(source,'.');
    if (!ext || strcasecmp(ext,".iso")) return;
    path(mountpoint,dir,"media");
    check(!mkdir(mountpoint,0700),"mount directory");
    run((char *[]){"/usr/bin/hdiutil","attach","-readonly","-nobrowse","-noautoopen",
                   "-quiet","-mountpoint",mountpoint,source,NULL});
    mounted=true;
    if (!from_iso(source,"sources/install.wim") && !from_iso(source,"sources/install.esd"))
        fail("ISO requires sources/install.wim or sources/install.esd");
    from_iso(sect,"boot/bootsect.exe");
}
static void wcheck(int r)
{
    if (r) fail("wimlib: %s (%d)",wimlib_get_error_string(r),r);
}
static const char *prop(WIMStruct *w,int i,const char *name)
{
    const char *value=wimlib_get_image_property(w,i,name);
    return value?value:"";
}
static unsigned number(const char *s,const char *label,unsigned limit)
{
    char *end=NULL;
    unsigned long n=strtoul(s,&end,10);
    if (!*s || *end || n>limit) fail("bad %s: %s",label,s);
    return n;
}
static int inspect(const struct wimlib_dir_entry *e,void *ctx)
{
    (void)ctx;
    if (e->attributes&WIMLIB_FILE_ATTRIBUTE_ENCRYPTED)
        fail("unsupported encrypted NTFS file: %s",e->full_path);
    if (e->filename && (!strcmp(e->filename,"..") || !strcmp(e->filename,".") ||
        strpbrk(e->filename,"/\\:"))) fail("unsafe entry %s",e->full_path);
    return 0;
}
// stdout carries bounded, line-oriented events. Diagnostics stay on stderr.
// The --list protocol is separate and never receives deployment events.
static void report(const char *phase,uint64_t completed,uint64_t total)
{
    printf("VIMDEPLOY %s %llu %llu\n",phase,(unsigned long long)completed,
           (unsigned long long)total);
    fflush(stdout);
}
static enum wimlib_progress_status progress(enum wimlib_progress_msg m,
        union wimlib_progress_info *p,void *ctx)
{
    (void)ctx;
    static int last=-1;
    static bool metadata_reported;
    if (m==WIMLIB_PROGRESS_MSG_EXTRACT_STREAMS && p->extract.total_bytes) {
        int percent=(int)(100.0*p->extract.completed_bytes/p->extract.total_bytes);
        if (percent>last) {
            if (last<0 || percent/5!=last/5) fprintf(stderr,"NTFS %d%%\n",percent);
            last=percent;
            report("extract",p->extract.completed_bytes,p->extract.total_bytes);
        }
    } else if (m==WIMLIB_PROGRESS_MSG_EXTRACT_METADATA && !metadata_reported) {
        report("metadata",0,0);
        metadata_reported=true;
    }
    return cancelled?WIMLIB_PROGRESS_STATUS_ABORT:WIMLIB_PROGRESS_STATUS_CONTINUE;
}
int main(int argc,char **argv)
{
    if (!(argc==3 && !strcmp(argv[1],"--list")) && argc!=6)
        fail("usage: vim-deploy --list IMAGE | IMAGE INDEX bios|uefi32|uefi64 GiB NEW.qcow2");
    umask(077); setlocale(LC_ALL,"");
    signal(SIGPIPE,SIG_IGN);
    signal(SIGINT,cancel); signal(SIGTERM,cancel);
    char tmp[]="/private/tmp/vim-deploy.XXXXXX";
    check(mkdtemp(tmp)!=NULL,"private directory");
    strlcpy(dir,tmp,sizeof(dir)); owner=getpid(); atexit(cleanup);
    path(sockpath,dir,"nbd"); path(hive,dir,"BCD");
    media(argc==3?argv[2]:argv[1]);
    wcheck(wimlib_global_init(WIMLIB_INIT_FLAG_ASSUME_UTF8));
    wimlib_set_print_errors(true);
    WIMStruct *w=NULL;
    wcheck(wimlib_open_wim(source,argc==3?0:WIMLIB_OPEN_FLAG_CHECK_INTEGRITY,&w));
    struct wimlib_wim_info info;
    wcheck(wimlib_get_wim_info(w,&info));
    if (argc==3) {
        for (unsigned i=1;i<=info.image_count;i++) {
            const char *keys[]={"WINDOWS/ARCH","WINDOWS/VERSION/MAJOR","WINDOWS/VERSION/MINOR",
                                "WINDOWS/VERSION/BUILD","NAME"};
            printf("%u",i);
            for (int k=0;k<5;k++) {
                putchar('\t');
                const char *v=prop(w,i,keys[k]);
                for (size_t j=0;v[j] && j<512;j++) putchar((unsigned char)v[j]<32?' ':v[j]);
            }
            putchar('\n');
        }
        wimlib_free(w); return 0;
    }
    int index=number(argv[2],"index",info.image_count);
    check(index>0,"index");
    int major=number(prop(w,index,"WINDOWS/VERSION/MAJOR"),"NT major",10);
    int minor=number(prop(w,index,"WINDOWS/VERSION/MINOR"),"NT minor",99);
    int arch=number(prop(w,index,"WINDOWS/ARCH"),"architecture",9);
    if (!firmware_supported(major,minor,arch,argv[3]))
        fail("unsupported image or firmware mismatch (NT %d.%d, arch %d, %s)",
             major,minor,arch,argv[3]);
    bool gpt=strcmp(argv[3],"bios")!=0;
    uint64_t bytes=number(argv[4],"disk GiB",2048)*(1ULL<<30);
    Layout l=plan(bytes,gpt,major);
    const char *size=prop(w,index,"TOTALBYTES");
    if (*size && strtoull(size,NULL,10)>l.windows.bytes-256*MiB) fail("insufficient Windows partition");
    wcheck(wimlib_iterate_dir_tree(w,index,"/",WIMLIB_ITERATE_DIR_TREE_FLAG_RECURSIVE |
            WIMLIB_ITERATE_DIR_TREE_FLAG_RESOURCES_NEEDED,inspect,NULL));
    struct stat st;
    if (!lstat(argv[5],&st) || errno!=ENOENT) fail("destination must be new");
    const char *ext=strrchr(argv[5],'.');
    if (!ext || (strcasecmp(ext,".qcow2") && strcasecmp(ext,".raw"))) fail("use .qcow2 or .raw");
    char *format=strcasecmp(ext,".raw")?"qcow2":"raw";
    char tool[PATH_MAX],nbd[PATH_MAX],self[PATH_MAX],bin[PATH_MAX],sz[32];
    uint32_t cap=sizeof(self);
    check(!_NSGetExecutablePath(self,&cap) && realpath(self,bin),"helper path");
    *strrchr(bin,'/')=0;
    path(tool,bin,"qemu-img"); path(nbd,bin,"qemu-nbd");
    snprintf(sz,sizeof(sz),"%llu",(unsigned long long)bytes);
    char candidate[PATH_MAX];
    check(snprintf(candidate,sizeof(candidate),"%s.tmp.XXXXXX",argv[5])<(int)sizeof(candidate),"output path");
    int fd=mkstemp(candidate);
    check(fd>=0,"stage disk"); close(fd);
    strlcpy(stage,candidate,sizeof(stage));
    printf("VIMARCH %s\n",arch?"x64":"x86");
    report("partition",0,0);
    run((char *[]){tool,"create","-q","-f",format,stage,sz,NULL});
    server=launch((char *[]){nbd,"--socket",sockpath,"--format",format,"--cache=writeback",stage,NULL});
    nbd_open(sockpath,bytes);
    fprintf(stderr,"NT %d.%d %s %s, Windows start LBA %llu\n",major,minor,
        arch?"x64":"x86",argv[3],(unsigned long long)(l.windows.start/512));
    write_layout(&l,NULL);
    format_ntfs(l.windows,"Windows");
    select_partition(l.windows);
    report("structure",0,0);
    wimlib_register_progress_function(w,progress,NULL);
    wcheck(wimlib_extract_image(w,index,"@partition",WIMLIB_EXTRACT_FLAG_NTFS |
        WIMLIB_EXTRACT_FLAG_STRICT_ACLS | WIMLIB_EXTRACT_FLAG_STRICT_SHORT_NAMES |
        WIMLIB_EXTRACT_FLAG_STRICT_TIMESTAMPS));
    wimlib_free(w);
    report("boot",0,0);
    install_boot(&l,arch,hive,sect);
    report("verify",0,0);
    verify_layout(&l);
    nbd_close();
    int success=wait_for(server); server=0;
    check(success,"qemu-nbd close");
    if (!strcmp(format,"qcow2")) run((char *[]){tool,"check","-q","-f",format,stage,NULL});
    if (cancelled) fail("cancelled");
    check(!renamex_np(stage,argv[5],RENAME_EXCL),"publish new disk");
    stage[0]=0;
    fprintf(stderr,"Created %s\n",argv[5]);
    return 0;
}
