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
#include <time.h>
#include <unistd.h>
#include <wimlib.h>

extern char **environ;
static char dir[PATH_MAX],stage[PATH_MAX],sockpath[PATH_MAX],hive[PATH_MAX];
static char mountpoint[PATH_MAX], source[PATH_MAX], sect[PATH_MAX];
static NT5Image nt5_images[4];
static int nt5_count;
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
    if (from_iso(source,"sources/install.wim") || from_iso(source,"sources/install.esd")) {
        from_iso(sect,"boot/bootsect.exe");
        return;
    }
    nt5_count=nt5_probe_iso(mountpoint,nt5_images);
    if (!nt5_count)
        fail("ISO requires sources/install.wim, sources/install.esd, or an XP/2003 I386/AMD64 setup layout");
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
enum { kSampleCap = 4096 };
static char *wim_samples[kSampleCap];
static size_t wim_sample_count;
static uint64_t wim_entry_count;

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static int inspect(const struct wimlib_dir_entry *e,void *ctx)
{
    (void)ctx;
    if (e->attributes&WIMLIB_FILE_ATTRIBUTE_ENCRYPTED)
        fail("unsupported encrypted NTFS file: %s",e->full_path);
    if (e->filename && (!strcmp(e->filename,"..") || !strcmp(e->filename,".") ||
        strpbrk(e->filename,"/\\:"))) fail("unsafe entry %s",e->full_path);
    wim_entry_count++;
    if (e->full_path && e->full_path[0] && strcmp(e->full_path, "/") != 0) {
        // Reservoir sample (deterministic LCG) so the scrolling log showcases paths
        // across all directories (System32, Program Files, Drivers, WinSxS, etc.).
        static uint64_t rng = 0x9e3779b97f4a7c15ULL;
        if (wim_sample_count < kSampleCap) {
            wim_samples[wim_sample_count++] = strdup(e->full_path);
        } else {
            rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
            uint64_t slot = (rng >> 16) % wim_entry_count;
            if (slot < kSampleCap) {
                free(wim_samples[slot]);
                wim_samples[slot] = strdup(e->full_path);
            }
        }
    }
    return 0;
}
// stdout carries bounded, line-oriented events. Diagnostics stay on stderr.
// The --list protocol is separate and never receives deployment events.
void report_progress(const char *phase,uint64_t completed,uint64_t total)
{
    printf("VIMDEPLOY %s %llu %llu\n",phase,(unsigned long long)completed,
           (unsigned long long)total);
    fflush(stdout);
}
void report_detail(const char *fmt,...)
{
    char buf[256];
    va_list args;
    va_start(args,fmt);
    vsnprintf(buf,sizeof(buf),fmt,args);
    va_end(args);
    for (char *p=buf;*p;p++) {
        if ((unsigned char)*p<32) *p=' ';
    }
    printf("VIMDETAIL %s\n",buf);
    fflush(stdout);
}
static const char *sample_path_for(uint64_t done, uint64_t total)
{
    if (!wim_sample_count) return "";
    size_t idx = 0;
    if (total > 0) {
        double frac = (double)done / (double)total;
        if (frac < 0.0) frac = 0.0;
        if (frac >= 1.0) idx = wim_sample_count - 1;
        else idx = (size_t)(frac * (double)(wim_sample_count - 1));
    }
    return wim_samples[idx] ? wim_samples[idx] : "";
}
static enum wimlib_progress_status progress(enum wimlib_progress_msg m,
        union wimlib_progress_info *p,void *ctx)
{
    (void)ctx;
    static int last_pct = -1;
    static uint64_t last_emit_ms = 0;
    static uint64_t last_detail_ms = 0;
    static bool metadata_started = false;
    uint64_t t = now_ms();

    if (m == WIMLIB_PROGRESS_MSG_EXTRACT_FILE_STRUCTURE && p->extract.end_file_count) {
        if (t - last_detail_ms >= 65 || p->extract.current_file_count >= p->extract.end_file_count) {
            last_detail_ms = t;
            report_progress("structure", p->extract.current_file_count, p->extract.end_file_count);
            const char *sp = sample_path_for(p->extract.current_file_count, p->extract.end_file_count);
            report_detail("Creating layout (%llu/%llu) %s",
                          (unsigned long long)p->extract.current_file_count,
                          (unsigned long long)p->extract.end_file_count, sp);
        }
    } else if (m == WIMLIB_PROGRESS_MSG_EXTRACT_STREAMS && p->extract.total_bytes) {
        int percent = (int)(100.0 * (double)p->extract.completed_bytes / (double)p->extract.total_bytes);
        if (percent > last_pct || t - last_emit_ms >= 150 ||
            p->extract.completed_bytes >= p->extract.total_bytes) {
            if (percent > last_pct) {
                if (last_pct < 0 || percent / 5 != last_pct / 5)
                    fprintf(stderr, "NTFS %d%%\n", percent);
                last_pct = percent;
            }
            last_emit_ms = t;
            report_progress("extract", p->extract.completed_bytes, p->extract.total_bytes);
        }
        if (t - last_detail_ms >= 65 || p->extract.completed_bytes >= p->extract.total_bytes) {
            last_detail_ms = t;
            const char *sp = sample_path_for(p->extract.completed_bytes, p->extract.total_bytes);
            report_detail("Extracting [%llu/%llu] %s",
                          (unsigned long long)p->extract.completed_streams,
                          (unsigned long long)p->extract.total_streams, sp);
        }
    } else if (m == WIMLIB_PROGRESS_MSG_EXTRACT_METADATA) {
        if (!metadata_started || t - last_detail_ms >= 65 ||
            (p->extract.end_file_count && p->extract.current_file_count >= p->extract.end_file_count)) {
            metadata_started = true;
            last_detail_ms = t;
            report_progress("metadata", p->extract.current_file_count, p->extract.end_file_count);
            if (p->extract.end_file_count) {
                const char *sp = sample_path_for(p->extract.current_file_count, p->extract.end_file_count);
                report_detail("Applying ACLs & timestamps (%llu/%llu) %s",
                              (unsigned long long)p->extract.current_file_count,
                              (unsigned long long)p->extract.end_file_count, sp);
            } else {
                report_detail("Applying NTFS security descriptors and timestamps");
            }
        }
    }
    return cancelled?WIMLIB_PROGRESS_STATUS_ABORT:WIMLIB_PROGRESS_STATUS_CONTINUE;
}
int main(int argc,char **argv)
{
    bool cache_source=false;
    bool list_only=false;
    unsigned cpu_count=2;
    const char *oem_driver_dir=NULL;
    const char *pos[6]={0};
    int npos=0;
    for (int i=1;i<argc;i++) {
        if (!strcmp(argv[i],"--cache-source")) {
            cache_source=true;
        } else if (!strcmp(argv[i],"--list")) {
            list_only=true;
        } else if (!strcmp(argv[i],"--cpus")) {
            if (i+1>=argc) fail("--cpus requires a count");
            cpu_count=number(argv[++i],"cpu count",64);
            if (cpu_count==0) cpu_count=1;
        } else if (!strcmp(argv[i],"--oem-driver")) {
            if (i+1>=argc) fail("--oem-driver requires a directory");
            oem_driver_dir=argv[++i];
        } else if (argv[i][0]=='-' && argv[i][1]=='-') {
            fail("unknown option: %s",argv[i]);
        } else if (npos<6) {
            pos[npos++]=argv[i];
        } else {
            fail("too many arguments");
        }
    }
    if (list_only) {
        if (npos!=1 || cache_source || oem_driver_dir)
            fail("usage: vim-deploy --list IMAGE");
    } else if (npos!=5) {
        fail("usage: vim-deploy --list IMAGE | IMAGE INDEX bios|uefi32|uefi64 GiB NEW.qcow2 [--cpus N] [--cache-source] [--oem-driver DIR]");
    }
    const char *image_arg=pos[0];
    const char *index_arg=list_only?NULL:pos[1];
    const char *mode_arg=list_only?NULL:pos[2];
    const char *gib_arg=list_only?NULL:pos[3];
    const char *out_arg=list_only?NULL:pos[4];
    umask(077);
    setlocale(LC_ALL,"");
    // GUI apps launched by Finder/LaunchServices omit LANG/LC_CTYPE, leaving "C"
    // locale where ntfs_mbstoucs rejects non-ASCII UTF-8 filenames (CJK/European ISOs).
    const char *ct=setlocale(LC_CTYPE,NULL);
    if (!ct || !strcmp(ct,"C") || !strcmp(ct,"POSIX")) {
        if (!setlocale(LC_CTYPE,"UTF-8")) setlocale(LC_CTYPE,"en_US.UTF-8");
    }
    signal(SIGPIPE,SIG_IGN);
    signal(SIGINT,cancel); signal(SIGTERM,cancel);
    char tmp[]="/private/tmp/vim-deploy.XXXXXX";
    check(mkdtemp(tmp)!=NULL,"private directory");
    strlcpy(dir,tmp,sizeof(dir)); owner=getpid(); atexit(cleanup);
    path(sockpath,dir,"nbd"); path(hive,dir,"BCD");
    media(image_arg);
    if (nt5_count>0) {
        if (list_only) {
            for (int i=0;i<nt5_count;i++) {
                const NT5Image *im=&nt5_images[i];
                printf("%d\t%d\t%d\t%d\t%d\t",im->index,im->arch,im->major,im->minor,im->build);
                for (size_t j=0;im->name[j] && j<512;j++)
                    putchar((unsigned char)im->name[j]<32?' ':im->name[j]);
                putchar('\n');
            }
            return 0;
        }
        int index=number(index_arg,"index",(unsigned)nt5_count);
        check(index>0,"index");
        const NT5Image *im=&nt5_images[index-1];
        if (!firmware_supported(im->major,im->minor,im->arch,mode_arg))
            fail("unsupported image or firmware mismatch (NT %d.%d, arch %d, %s)",
                 im->major,im->minor,im->arch,mode_arg);
        uint64_t bytes=number(gib_arg,"disk GiB",2048)*(1ULL<<30);
        Layout l=plan(bytes,false,im->major);
        uint64_t need=nt5_estimate_bytes(mountpoint,im,cache_source);
        if (need*3>l.windows.bytes-256*MiB) fail("insufficient Windows partition");
        struct stat st;
        if (!lstat(out_arg,&st) || errno!=ENOENT) fail("destination must be new");
        const char *ext=strrchr(out_arg,'.');
        if (!ext || (strcasecmp(ext,".qcow2") && strcasecmp(ext,".raw"))) fail("use .qcow2 or .raw");
        char *format=strcasecmp(ext,".raw")?"qcow2":"raw";
        char tool[PATH_MAX],nbd[PATH_MAX],self[PATH_MAX],bin[PATH_MAX],sz[32];
        uint32_t cap=sizeof(self);
        check(!_NSGetExecutablePath(self,&cap) && realpath(self,bin),"helper path");
        *strrchr(bin,'/')=0;
        path(tool,bin,"qemu-img"); path(nbd,bin,"qemu-nbd");
        snprintf(sz,sizeof(sz),"%llu",(unsigned long long)bytes);
        char candidate[PATH_MAX];
        check(snprintf(candidate,sizeof(candidate),"%s.tmp.XXXXXX",out_arg)<(int)sizeof(candidate),"output path");
        int fd=mkstemp(candidate);
        check(fd>=0,"stage disk"); close(fd);
        strlcpy(stage,candidate,sizeof(stage));
        printf("VIMARCH %s\n",im->arch?"x64":"x86");
        if (!cache_source) printf("VIMMOUNTISO 1\n");
        fflush(stdout);
        report_progress("partition",0,0);
        report_detail("Allocating %s GiB %s virtual disk (%s)",gib_arg,format,im->name);
        run((char *[]){tool,"create","-q","-f",format,stage,sz,NULL});
        server=launch((char *[]){nbd,"--socket",sockpath,"--format",format,"--cache=writeback",stage,NULL});
        nbd_open(sockpath,bytes);
        fprintf(stderr,"NT %d.%d.%d %s %s (%s, %s), Windows start LBA %llu\n",
                im->major,im->minor,im->build,im->arch?"x64":"x86",mode_arg,
                im->arch_dir,cache_source?"cached $WIN_NT$.~LS":"mounted ISO",
                (unsigned long long)(l.windows.start/512));
        report_detail("Writing MBR partition table (Windows NTFS at LBA %llu)",
                      (unsigned long long)(l.windows.start/512));
        write_layout(&l,NULL);
        uint8_t ntfs_minor=(im->major==5 && im->minor==0)?0:1;
        report_detail("Formatting NTFS 3.%u Windows volume (4 KiB clusters)",ntfs_minor);
        format_ntfs_version(l.windows,"Windows",ntfs_minor);
        char win_dir[64]="WINDOWS";
        nt5_deploy_iso(&l,mountpoint,im,dir,cache_source,cpu_count,oem_driver_dir,
                       win_dir,sizeof(win_dir),&cancelled);
        report_progress("verify",0,0);
        verify_layout(&l);
        nt5_verify_disk(&l,im,cache_source,win_dir);
        nbd_close();
        int success=wait_for(server); server=0;
        check(success,"qemu-nbd close");
        if (!strcmp(format,"qcow2")) {
            report_detail("Checking QCOW2 image integrity");
            run((char *[]){tool,"check","-q","-f",format,stage,NULL});
        }
        if (cancelled) fail("cancelled");
        check(!renamex_np(stage,out_arg,RENAME_EXCL),"publish new disk");
        stage[0]=0;
        report_detail("Deployment complete - ready for Windows GUI Setup");
        fprintf(stderr,"Created %s\n",out_arg);
        return 0;
    }
    wcheck(wimlib_global_init(WIMLIB_INIT_FLAG_ASSUME_UTF8));
    wimlib_set_print_errors(true);
    WIMStruct *w=NULL;
    wcheck(wimlib_open_wim(source,list_only?0:WIMLIB_OPEN_FLAG_CHECK_INTEGRITY,&w));
    struct wimlib_wim_info info;
    wcheck(wimlib_get_wim_info(w,&info));
    if (list_only) {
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
    int index=number(index_arg,"index",info.image_count);
    check(index>0,"index");
    int major=number(prop(w,index,"WINDOWS/VERSION/MAJOR"),"NT major",10);
    int minor=number(prop(w,index,"WINDOWS/VERSION/MINOR"),"NT minor",99);
    int arch=number(prop(w,index,"WINDOWS/ARCH"),"architecture",9);
    if (!firmware_supported(major,minor,arch,mode_arg))
        fail("unsupported image or firmware mismatch (NT %d.%d, arch %d, %s)",
             major,minor,arch,mode_arg);
    bool gpt=strcmp(mode_arg,"bios")!=0;
    uint64_t bytes=number(gib_arg,"disk GiB",2048)*(1ULL<<30);
    Layout l=plan(bytes,gpt,major);
    const char *size=prop(w,index,"TOTALBYTES");
    if (*size && strtoull(size,NULL,10)>l.windows.bytes-256*MiB) fail("insufficient Windows partition");
    wcheck(wimlib_iterate_dir_tree(w,index,"/",WIMLIB_ITERATE_DIR_TREE_FLAG_RECURSIVE |
            WIMLIB_ITERATE_DIR_TREE_FLAG_RESOURCES_NEEDED,inspect,NULL));
    struct stat st;
    if (!lstat(out_arg,&st) || errno!=ENOENT) fail("destination must be new");
    const char *ext=strrchr(out_arg,'.');
    if (!ext || (strcasecmp(ext,".qcow2") && strcasecmp(ext,".raw"))) fail("use .qcow2 or .raw");
    char *format=strcasecmp(ext,".raw")?"qcow2":"raw";
    char tool[PATH_MAX],nbd[PATH_MAX],self[PATH_MAX],bin[PATH_MAX],sz[32];
    uint32_t cap=sizeof(self);
    check(!_NSGetExecutablePath(self,&cap) && realpath(self,bin),"helper path");
    *strrchr(bin,'/')=0;
    path(tool,bin,"qemu-img"); path(nbd,bin,"qemu-nbd");
    snprintf(sz,sizeof(sz),"%llu",(unsigned long long)bytes);
    char candidate[PATH_MAX];
    check(snprintf(candidate,sizeof(candidate),"%s.tmp.XXXXXX",out_arg)<(int)sizeof(candidate),"output path");
    int fd=mkstemp(candidate);
    check(fd>=0,"stage disk"); close(fd);
    strlcpy(stage,candidate,sizeof(stage));
    printf("VIMARCH %s\n",arch?"x64":"x86");
    report_progress("partition",0,0);
    report_detail("Allocating %s GiB %s disk (%llu entries in WIM image %d)",
                  gib_arg,format,(unsigned long long)wim_entry_count,index);
    run((char *[]){tool,"create","-q","-f",format,stage,sz,NULL});
    server=launch((char *[]){nbd,"--socket",sockpath,"--format",format,"--cache=writeback",stage,NULL});
    nbd_open(sockpath,bytes);
    fprintf(stderr,"NT %d.%d %s %s, Windows start LBA %llu\n",major,minor,
        arch?"x64":"x86",mode_arg,(unsigned long long)(l.windows.start/512));
    report_detail("Writing %s partition table (Windows at LBA %llu)",
                  gpt?"GPT/ESP":"MBR",(unsigned long long)(l.windows.start/512));
    write_layout(&l,NULL);
    report_detail("Formatting NTFS 3.1 Windows volume (4 KiB clusters)");
    format_ntfs(l.windows,"Windows");
    select_partition(l.windows);
    report_progress("structure",0,0);
    report_detail("Preparing NTFS file tree structure");
    wimlib_register_progress_function(w,progress,NULL);
    wcheck(wimlib_extract_image(w,index,"@partition",WIMLIB_EXTRACT_FLAG_NTFS |
        WIMLIB_EXTRACT_FLAG_STRICT_ACLS | WIMLIB_EXTRACT_FLAG_STRICT_SHORT_NAMES |
        WIMLIB_EXTRACT_FLAG_STRICT_TIMESTAMPS));
    wimlib_free(w);
    for (size_t i=0;i<wim_sample_count;i++) free(wim_samples[i]);
    report_progress("boot",0,0);
    install_boot(&l,arch,hive,sect);
    report_progress("verify",0,0);
    report_detail("Verifying %s partition headers and NTFS volume",gpt?"GPT":"MBR");
    verify_layout(&l);
    nbd_close();
    int success=wait_for(server); server=0;
    check(success,"qemu-nbd close");
    if (!strcmp(format,"qcow2")) {
        report_detail("Checking QCOW2 image integrity");
        run((char *[]){tool,"check","-q","-f",format,stage,NULL});
    }
    if (cancelled) fail("cancelled");
    check(!renamex_np(stage,out_arg,RENAME_EXCL),"publish new disk");
    stage[0]=0;
    report_detail("Deployment complete - ready for Windows boot");
    fprintf(stderr,"Created %s\n",out_arg);
    return 0;
}
