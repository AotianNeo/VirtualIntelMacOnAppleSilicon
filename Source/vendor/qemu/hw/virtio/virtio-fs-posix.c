/*
 * In-process VirtIO-FS POSIX / macOS APFS FUSE 7.31+ backend
 *
 * Copyright (c) 2026 Virtual Aero Glass Contributors
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or
 * (at your option) any later version.  See the COPYING file in the
 * top-level directory.
 */

#include "qemu/osdep.h"
#include "standard-headers/linux/fuse.h"
#include "qemu/iov.h"
#include "qemu/queue.h"
#include "qemu/thread.h"

#define VIRTIO_FS_POSIX_ONLY
#include "hw/virtio/virtio-fs.h"

#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

#ifdef __APPLE__
#include <sys/attr.h>
#include <sys/mount.h>
#include <sys/vnode.h>
#include <stdio.h> /* renameatx_np */
#endif

/* =========================================================================
 * Explicit Linux FUSE Wire Constants (NEVER mix with Darwin host constants)
 * ========================================================================= */

#define VFS_LINUX_EPERM         1
#define VFS_LINUX_ENOENT        2
#define VFS_LINUX_ESRCH         3
#define VFS_LINUX_EINTR         4
#define VFS_LINUX_EIO           5
#define VFS_LINUX_ENXIO         6
#define VFS_LINUX_E2BIG         7
#define VFS_LINUX_ENOEXEC       8
#define VFS_LINUX_EBADF         9
#define VFS_LINUX_ECHILD        10
#define VFS_LINUX_EAGAIN        11
#define VFS_LINUX_ENOMEM        12
#define VFS_LINUX_EACCES        13
#define VFS_LINUX_EFAULT        14
#define VFS_LINUX_ENOTBLK       15
#define VFS_LINUX_EBUSY         16
#define VFS_LINUX_EEXIST        17
#define VFS_LINUX_EXDEV         18
#define VFS_LINUX_ENODEV        19
#define VFS_LINUX_ENOTDIR       20
#define VFS_LINUX_EISDIR        21
#define VFS_LINUX_EINVAL        22
#define VFS_LINUX_ENFILE        23
#define VFS_LINUX_EMFILE        24
#define VFS_LINUX_ENOTTY        25
#define VFS_LINUX_ETXTBSY       26
#define VFS_LINUX_EFBIG         27
#define VFS_LINUX_ENOSPC        28
#define VFS_LINUX_ESPIPE        29
#define VFS_LINUX_EROFS         30
#define VFS_LINUX_EMLINK        31
#define VFS_LINUX_EPIPE         32
#define VFS_LINUX_EDOM          33
#define VFS_LINUX_ERANGE        34
#define VFS_LINUX_EDEADLK       35
#define VFS_LINUX_ENAMETOOLONG  36
#define VFS_LINUX_ENOLCK        37
#define VFS_LINUX_ENOSYS        38
#define VFS_LINUX_ENOTEMPTY     39
#define VFS_LINUX_ELOOP         40
#define VFS_LINUX_ENOMSG        42
#define VFS_LINUX_EIDRM         43
#define VFS_LINUX_ENODATA       61
#define VFS_LINUX_ETIME         62
#define VFS_LINUX_ENOSR         63
#define VFS_LINUX_EREMOTE       66
#define VFS_LINUX_ENOLINK       67
#define VFS_LINUX_EPROTO        71
#define VFS_LINUX_EMULTIHOP     72
#define VFS_LINUX_EBADMSG       74
#define VFS_LINUX_EOVERFLOW     75
#define VFS_LINUX_EILSEQ        84
#define VFS_LINUX_EOPNOTSUPP    95
#define VFS_LINUX_EADDRINUSE    98
#define VFS_LINUX_ECONNABORTED  103
#define VFS_LINUX_ECONNRESET    104
#define VFS_LINUX_ENOBUFS       105
#define VFS_LINUX_ETIMEDOUT     110
#define VFS_LINUX_ECONNREFUSED  111
#define VFS_LINUX_EHOSTDOWN     112
#define VFS_LINUX_EHOSTUNREACH  113
#define VFS_LINUX_EALREADY      114
#define VFS_LINUX_EINPROGRESS   115
#define VFS_LINUX_ESTALE        116
#define VFS_LINUX_EDQUOT        122
#define VFS_LINUX_ECANCELED     125
#define VFS_LINUX_EOWNERDEAD    130
#define VFS_LINUX_ENOTRECOVERABLE 131

/* Linux open(2) wire flags */
#define VFS_LINUX_O_ACCMODE     00000003U
#define VFS_LINUX_O_RDONLY      00000000U
#define VFS_LINUX_O_WRONLY      00000001U
#define VFS_LINUX_O_RDWR        00000002U
#define VFS_LINUX_O_CREAT       00000100U /* 0x40 */
#define VFS_LINUX_O_EXCL        00000200U /* 0x80 */
#define VFS_LINUX_O_NOCTTY      00000400U /* 0x100 */
#define VFS_LINUX_O_TRUNC       00001000U /* 0x200 */
#define VFS_LINUX_O_APPEND      00002000U /* 0x400 -- MUST BE STRIPPED! */
#define VFS_LINUX_O_NONBLOCK    00004000U /* 0x800 */
#define VFS_LINUX_O_DSYNC       00010000U /* 0x1000 */
#define VFS_LINUX_O_DIRECT      00040000U /* 0x4000 */
#define VFS_LINUX_O_DIRECTORY   00200000U /* 0x10000 */
#define VFS_LINUX_O_NOFOLLOW    00400000U /* 0x20000 */
#define VFS_LINUX_O_SYNC        04010000U /* 0x101000 */

/* Linux renameat2(2) flags */
#define VFS_LINUX_RENAME_NOREPLACE (1U << 0)
#define VFS_LINUX_RENAME_EXCHANGE  (1U << 1)
#define VFS_LINUX_RENAME_WHITEOUT  (1U << 2)

/* Linux fallocate(2) mode flags */
#define VFS_LINUX_FALLOC_FL_KEEP_SIZE  0x01U
#define VFS_LINUX_FALLOC_FL_PUNCH_HOLE 0x02U
#define VFS_LINUX_FALLOC_FL_ZERO_RANGE 0x10U

/* Linux lseek(2) whence values */
#define VFS_LINUX_SEEK_SET  0U
#define VFS_LINUX_SEEK_CUR  1U
#define VFS_LINUX_SEEK_END  2U
#define VFS_LINUX_SEEK_DATA 3U
#define VFS_LINUX_SEEK_HOLE 4U

/* Sharding & hash constants */
#define VFS_SESSION_STRIPES  16
#define VFS_INODE_SHARDS     64
#define VFS_INODE_BUCKETS    256
#define VFS_HANDLE_SHARDS    16
#define VFS_HANDLE_BUCKETS   128
#define VFS_MAX_ANCESTOR_DEPTH 256
#define VFS_BULK_BUF_SIZE    (64 * 1024)
#define VFS_MAX_IOV_CHUNK    1024

#ifdef __APPLE__
#define VFS_ANCHOR_FLAGS      (O_EVTONLY | O_NOFOLLOW | O_CLOEXEC)
#define VFS_ANCHOR_SYMLINK_FLAGS (O_SYMLINK | O_EVTONLY | O_CLOEXEC)
#else
#ifndef O_PATH
#define O_PATH 0
#endif
#define VFS_ANCHOR_FLAGS      (O_PATH | O_NOFOLLOW | O_CLOEXEC)
#define VFS_ANCHOR_SYMLINK_FLAGS (O_PATH | O_NOFOLLOW | O_CLOEXEC)
#endif

int64_t virtio_fs_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static inline int64_t vfs_now_ns(void)
{
    return virtio_fs_now_ns();
}

int32_t virtio_fs_darwin_errno_to_linux(int host_errno)
{
    if (host_errno <= 0) {
        return 0;
    }
    switch (host_errno) {
    case EPERM:        return VFS_LINUX_EPERM;
    case ENOENT:       return VFS_LINUX_ENOENT;
    case ESRCH:        return VFS_LINUX_ESRCH;
    case EINTR:        return VFS_LINUX_EINTR;
    case EIO:          return VFS_LINUX_EIO;
    case ENXIO:        return VFS_LINUX_ENXIO;
    case E2BIG:        return VFS_LINUX_E2BIG;
    case ENOEXEC:      return VFS_LINUX_ENOEXEC;
    case EBADF:        return VFS_LINUX_EBADF;
    case ECHILD:       return VFS_LINUX_ECHILD;
    case EAGAIN:       return VFS_LINUX_EAGAIN;
#if defined(EWOULDBLOCK) && (EWOULDBLOCK != EAGAIN)
    case EWOULDBLOCK:  return VFS_LINUX_EAGAIN;
#endif
    case ENOMEM:       return VFS_LINUX_ENOMEM;
    case EACCES:       return VFS_LINUX_EACCES;
    case EFAULT:       return VFS_LINUX_EFAULT;
#ifdef ENOTBLK
    case ENOTBLK:      return VFS_LINUX_ENOTBLK;
#endif
    case EBUSY:        return VFS_LINUX_EBUSY;
    case EEXIST:       return VFS_LINUX_EEXIST;
    case EXDEV:        return VFS_LINUX_EXDEV;
    case ENODEV:       return VFS_LINUX_ENODEV;
    case ENOTDIR:      return VFS_LINUX_ENOTDIR;
    case EISDIR:       return VFS_LINUX_EISDIR;
    case EINVAL:       return VFS_LINUX_EINVAL;
    case ENFILE:       return VFS_LINUX_ENFILE;
    case EMFILE:       return VFS_LINUX_EMFILE;
    case ENOTTY:       return VFS_LINUX_ENOTTY;
    case ETXTBSY:      return VFS_LINUX_ETXTBSY;
    case EFBIG:        return VFS_LINUX_EFBIG;
    case ENOSPC:       return VFS_LINUX_ENOSPC;
    case ESPIPE:       return VFS_LINUX_ESPIPE;
    case EROFS:        return VFS_LINUX_EROFS;
    case EMLINK:       return VFS_LINUX_EMLINK;
    case EPIPE:        return VFS_LINUX_EPIPE;
    case EDOM:         return VFS_LINUX_EDOM;
    case ERANGE:       return VFS_LINUX_ERANGE;
    case EDEADLK:      return VFS_LINUX_EDEADLK;
    case ENAMETOOLONG: return VFS_LINUX_ENAMETOOLONG;
    case ENOLCK:       return VFS_LINUX_ENOLCK;
    case ENOSYS:       return VFS_LINUX_ENOSYS;
    case ENOTEMPTY:    return VFS_LINUX_ENOTEMPTY;
    case ELOOP:        return VFS_LINUX_ELOOP;
    case ENOMSG:       return VFS_LINUX_ENOMSG;
    case EIDRM:        return VFS_LINUX_EIDRM;
#ifdef ENODATA
    case ENODATA:      return VFS_LINUX_ENODATA;
#endif
#if defined(ENOATTR) && (!defined(ENODATA) || ENOATTR != ENODATA)
    case ENOATTR:      return VFS_LINUX_ENODATA;
#endif
#ifdef ETIME
    case ETIME:        return VFS_LINUX_ETIME;
#endif
#ifdef ENOSR
    case ENOSR:        return VFS_LINUX_ENOSR;
#endif
#ifdef EREMOTE
    case EREMOTE:      return VFS_LINUX_EREMOTE;
#endif
#ifdef ENOLINK
    case ENOLINK:      return VFS_LINUX_ENOLINK;
#endif
    case EPROTO:       return VFS_LINUX_EPROTO;
#ifdef EMULTIHOP
    case EMULTIHOP:    return VFS_LINUX_EMULTIHOP;
#endif
    case EBADMSG:      return VFS_LINUX_EBADMSG;
    case EOVERFLOW:    return VFS_LINUX_EOVERFLOW;
    case EILSEQ:       return VFS_LINUX_EILSEQ;
    case EOPNOTSUPP:   return VFS_LINUX_EOPNOTSUPP;
#if defined(ENOTSUP) && (ENOTSUP != EOPNOTSUPP)
    case ENOTSUP:      return VFS_LINUX_EOPNOTSUPP;
#endif
    case EADDRINUSE:   return VFS_LINUX_EADDRINUSE;
    case ECONNABORTED: return VFS_LINUX_ECONNABORTED;
    case ECONNRESET:   return VFS_LINUX_ECONNRESET;
    case ENOBUFS:      return VFS_LINUX_ENOBUFS;
    case ETIMEDOUT:    return VFS_LINUX_ETIMEDOUT;
    case ECONNREFUSED: return VFS_LINUX_ECONNREFUSED;
#ifdef EHOSTDOWN
    case EHOSTDOWN:    return VFS_LINUX_EHOSTDOWN;
#endif
    case EHOSTUNREACH: return VFS_LINUX_EHOSTUNREACH;
    case EALREADY:     return VFS_LINUX_EALREADY;
    case EINPROGRESS:  return VFS_LINUX_EINPROGRESS;
    case ESTALE:       return VFS_LINUX_ESTALE;
    case EDQUOT:       return VFS_LINUX_EDQUOT;
    case ECANCELED:    return VFS_LINUX_ECANCELED;
#ifdef EOWNERDEAD
    case EOWNERDEAD:   return VFS_LINUX_EOWNERDEAD;
#endif
#ifdef ENOTRECOVERABLE
    case ENOTRECOVERABLE: return VFS_LINUX_ENOTRECOVERABLE;
#endif
    default:           return VFS_LINUX_EIO;
    }
}

int virtio_fs_linux_oflags_to_darwin(uint32_t linux_flags,
                                     bool *out_wants_write)
{
    uint32_t acc = linux_flags & VFS_LINUX_O_ACCMODE;
    int darwin_flags = 0;
    bool wants_write = false;

    switch (acc) {
    case VFS_LINUX_O_WRONLY:
        darwin_flags = O_WRONLY;
        wants_write = true;
        break;
    case VFS_LINUX_O_RDWR:
        darwin_flags = O_RDWR;
        wants_write = true;
        break;
    case VFS_LINUX_O_RDONLY:
    default:
        darwin_flags = O_RDONLY;
        break;
    }

    if (linux_flags & VFS_LINUX_O_CREAT) {
        darwin_flags |= O_CREAT;
        wants_write = true;
    }
    if (linux_flags & VFS_LINUX_O_EXCL) {
        darwin_flags |= O_EXCL;
    }
    if (linux_flags & VFS_LINUX_O_TRUNC) {
        darwin_flags |= O_TRUNC;
        wants_write = true;
    }
    /*
     * CRITICAL: ALWAYS strip VFS_LINUX_O_APPEND (0x400), VFS_LINUX_O_NONBLOCK,
     * and VFS_LINUX_O_DIRECT. On Darwin 0x400 is O_TRUNC, and Darwin pwritev()
     * ignores explicit offsets on O_APPEND descriptors.
     */
    if ((linux_flags & VFS_LINUX_O_SYNC) == VFS_LINUX_O_SYNC) {
        darwin_flags |= O_SYNC;
    } else if (linux_flags & VFS_LINUX_O_DSYNC) {
#ifdef O_DSYNC
        darwin_flags |= O_DSYNC;
#else
        darwin_flags |= O_SYNC;
#endif
    }
    if (linux_flags & VFS_LINUX_O_DIRECTORY) {
        darwin_flags |= O_DIRECTORY;
    }

    /* Always enforce sandbox confinement flags. */
    darwin_flags |= O_NOFOLLOW | O_NOCTTY | O_CLOEXEC;

    if (out_wants_write) {
        *out_wants_write = wants_write;
    }
    return darwin_flags;
}

const char *virtio_fs_opcode_name(uint32_t opcode)
{
    switch (opcode) {
    case FUSE_LOOKUP:       return "LOOKUP";
    case FUSE_FORGET:       return "FORGET";
    case FUSE_GETATTR:      return "GETATTR";
    case FUSE_SETATTR:      return "SETATTR";
    case FUSE_READLINK:     return "READLINK";
    case FUSE_SYMLINK:      return "SYMLINK";
    case FUSE_MKNOD:        return "MKNOD";
    case FUSE_MKDIR:        return "MKDIR";
    case FUSE_UNLINK:       return "UNLINK";
    case FUSE_RMDIR:        return "RMDIR";
    case FUSE_RENAME:       return "RENAME";
    case FUSE_LINK:         return "LINK";
    case FUSE_OPEN:         return "OPEN";
    case FUSE_READ:         return "READ";
    case FUSE_WRITE:        return "WRITE";
    case FUSE_STATFS:       return "STATFS";
    case FUSE_RELEASE:      return "RELEASE";
    case FUSE_FSYNC:        return "FSYNC";
    case FUSE_SETXATTR:     return "SETXATTR";
    case FUSE_GETXATTR:     return "GETXATTR";
    case FUSE_LISTXATTR:    return "LISTXATTR";
    case FUSE_REMOVEXATTR:  return "REMOVEXATTR";
    case FUSE_FLUSH:        return "FLUSH";
    case FUSE_INIT:         return "INIT";
    case FUSE_OPENDIR:      return "OPENDIR";
    case FUSE_READDIR:      return "READDIR";
    case FUSE_RELEASEDIR:   return "RELEASEDIR";
    case FUSE_FSYNCDIR:     return "FSYNCDIR";
    case FUSE_ACCESS:       return "ACCESS";
    case FUSE_CREATE:       return "CREATE";
    case FUSE_INTERRUPT:    return "INTERRUPT";
    case FUSE_DESTROY:      return "DESTROY";
    case FUSE_BATCH_FORGET: return "BATCH_FORGET";
    case FUSE_FALLOCATE:    return "FALLOCATE";
    case FUSE_READDIRPLUS:  return "READDIRPLUS";
    case FUSE_RENAME2:      return "RENAME2";
    case FUSE_LSEEK:        return "LSEEK";
    case FUSE_SYNCFS:       return "SYNCFS";
    default:                return "UNKNOWN";
    }
}

/* =========================================================================
 * PUA Mapping (Host-only, O(1) per char) & NFC Normalization
 * ========================================================================= */

static inline bool vfs_is_win_illegal_ascii(unsigned char ch)
{
    if (ch >= 0x01 && ch <= 0x1F) {
        return true;
    }
    switch (ch) {
    case '"':
    case '*':
    case ':':
    case '<':
    case '>':
    case '?':
    case '\\':
    case '|':
        return true;
    default:
        return false;
    }
}

char *virtio_fs_pua_guest_to_host(const char *guest_name,
                                  size_t len,
                                  bool is_create,
                                  int32_t *linux_err)
{
    size_t i;
    bool has_pua = false;
    char *out;
    size_t o = 0;

    if (linux_err) {
        *linux_err = 0;
    }
    if (!guest_name || len == 0 || len > NAME_MAX * 3) {
        if (linux_err) {
            *linux_err = (len == 0) ? VFS_LINUX_EINVAL : VFS_LINUX_ENAMETOOLONG;
        }
        return NULL;
    }

    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)guest_name[i];
        if (c == '\0' || c == '/') {
            if (linux_err) {
                *linux_err = VFS_LINUX_EINVAL;
            }
            return NULL;
        }
        if (is_create && vfs_is_win_illegal_ascii(c)) {
            if (linux_err) {
                *linux_err = VFS_LINUX_EINVAL;
            }
            return NULL;
        }
        if (c == 0xEF && i + 2 < len) {
            unsigned char b1 = (unsigned char)guest_name[i + 1];
            unsigned char b2 = (unsigned char)guest_name[i + 2];
            if ((b1 == 0x80 || b1 == 0x81) && (b2 & 0xC0) == 0x80) {
                unsigned char decoded = (unsigned char)(((b1 & 0x01) << 6) | (b2 & 0x3F));
                if (vfs_is_win_illegal_ascii(decoded)) {
                    has_pua = true;
                }
            }
        }
    }

    if ((len == 1 && guest_name[0] == '.') ||
        (len == 2 && guest_name[0] == '.' && guest_name[1] == '.')) {
        if (linux_err) {
            *linux_err = VFS_LINUX_EINVAL;
        }
        return NULL;
    }

    if (!has_pua) {
        if (len > NAME_MAX) {
            if (linux_err) {
                *linux_err = VFS_LINUX_ENAMETOOLONG;
            }
            return NULL;
        }
        out = g_malloc(len + 1);
        memcpy(out, guest_name, len);
        out[len] = '\0';
        return out;
    }

    out = g_malloc(len + 1);
    for (i = 0; i < len; ) {
        unsigned char c = (unsigned char)guest_name[i];
        if (c == 0xEF && i + 2 < len) {
            unsigned char b1 = (unsigned char)guest_name[i + 1];
            unsigned char b2 = (unsigned char)guest_name[i + 2];
            if ((b1 == 0x80 || b1 == 0x81) && (b2 & 0xC0) == 0x80) {
                unsigned char decoded = (unsigned char)(((b1 & 0x01) << 6) | (b2 & 0x3F));
                /* Strictly allow only Windows-illegal ASCII; NEVER '\0' or '/' */
                if (vfs_is_win_illegal_ascii(decoded)) {
                    out[o++] = (char)decoded;
                    i += 3;
                    continue;
                }
            }
        }
        out[o++] = (char)c;
        i++;
    }
    out[o] = '\0';

    if (o == 0 || o > NAME_MAX ||
        (o == 1 && out[0] == '.') ||
        (o == 2 && out[0] == '.' && out[1] == '.')) {
        g_free(out);
        if (linux_err) {
            *linux_err = (o > NAME_MAX) ? VFS_LINUX_ENAMETOOLONG : VFS_LINUX_EINVAL;
        }
        return NULL;
    }
    return out;
}

char *virtio_fs_pua_host_to_guest(const char *host_name,
                                  size_t len,
                                  size_t *out_len)
{
    size_t i;
    bool has_non_ascii = false;
    size_t extra = 0;
    const char *src = host_name;
    size_t src_len = len;
    g_autofree char *nfc = NULL;
    char *out;
    size_t o = 0;

    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)host_name[i];
        if (c >= 0x80) {
            has_non_ascii = true;
        } else if (vfs_is_win_illegal_ascii(c)) {
            extra += 2; /* 1 byte -> 3 bytes UTF-8 U+F000|ch */
        }
    }

    if (!has_non_ascii && extra == 0) {
        out = g_malloc(len + 1);
        memcpy(out, host_name, len);
        out[len] = '\0';
        if (out_len) {
            *out_len = len;
        }
        return out;
    }

    if (has_non_ascii && g_utf8_validate(host_name, (gssize)len, NULL)) {
        nfc = g_utf8_normalize(host_name, (gssize)len, G_NORMALIZE_NFC);
        if (nfc) {
            src = nfc;
            src_len = strlen(nfc);
            extra = 0;
            for (i = 0; i < src_len; i++) {
                if (vfs_is_win_illegal_ascii((unsigned char)src[i])) {
                    extra += 2;
                }
            }
        }
    }

    out = g_malloc(src_len + extra + 1);
    for (i = 0; i < src_len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (vfs_is_win_illegal_ascii(c)) {
            out[o++] = (char)0xEF;
            out[o++] = (char)(0x80 | (c >> 6));
            out[o++] = (char)(0x80 | (c & 0x3F));
        } else {
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
    if (out_len) {
        *out_len = o;
    }
    return out;
}

/* =========================================================================
 * Core Data Structures
 *
 * Strict Global Lock Order (NEVER invert):
 *   shares_rwlock -> inode->lock (parent before child, or ascending nodeid)
 *                 -> inode_shard[64].lock -> dev_ino_shard[64].lock
 *                 -> handle_shard[16].lock -> fd_lru_lock
 * ========================================================================= */

typedef struct VirtIOFSShareSlot VirtIOFSShareSlot;
typedef struct VirtIOFSInode VirtIOFSInode;
typedef struct VirtIOFSHandle VirtIOFSHandle;
typedef struct VirtIOFSDirHandle VirtIOFSDirHandle;

struct VirtIOFSShareSlot {
    gint refcount;
    uint32_t slot_id;
    char *name;
    char *host_path;
    dev_t root_dev;
    ino_t root_ino;
    bool read_only;
    bool case_sensitive;
    bool is_local;
    uint64_t root_nodeid;
    VirtIOFSInode *root_inode;

    bool revoked; /* read via qatomic_read */
    int64_t revoked_deadline_ns;

    QemuMutex slot_handles_lock;
    QLIST_HEAD(, VirtIOFSHandle) open_handles;
    QLIST_HEAD(, VirtIOFSDirHandle) open_dir_handles;
    uint32_t open_handle_count;

    QLIST_ENTRY(VirtIOFSShareSlot) revoked_next;
};

struct VirtIOFSInode {
    gint refcount;
    uint64_t nodeid;
    uint64_t generation;
    VirtIOFSShareSlot *slot; /* owns ref */
    dev_t dev;
    ino_t ino;
    mode_t file_type; /* S_IFREG / S_IFDIR / S_IFLNK */
    bool is_share_root;

    int64_t nlookup; /* atomic */

    QemuMutex lock;
    uint64_t parent_nodeid;
    char *name;        /* host filename within parent_nodeid */
    int anchor_fd;     /* -1 if evicted or 000-perm fallback */
    uint32_t fd_pins;  /* > 0 => non-evictable & cannot close(anchor_fd) */
    bool close_on_unpin;
    bool unlinked;
    uint32_t open_handles;
    QLIST_HEAD(, VirtIOFSHandle) handles;

    /* Protected by inode_shard[nodeid & 63].lock */
    VirtIOFSInode *next_id;
    bool in_id_table;

    /* Protected by dev_ino_shard[hash & 63].lock */
    VirtIOFSInode *next_dev_ino;
    bool in_dev_ino_table;

    /* Protected by fd_lru_lock */
    QTAILQ_ENTRY(VirtIOFSInode) t1_lru_entry;
    bool in_t1_lru;
};

struct VirtIOFSHandle {
    gint refcount;
    uint64_t fh;
    VirtIOFSInode *inode;     /* owns ref */
    VirtIOFSShareSlot *slot;  /* owns ref */

    pthread_rwlock_t fd_rwlock;
    int fd;
    int reopen_darwin_flags;
    bool opened_for_write;
    bool unlinked_pin;
    bool force_closed;

    /* Protected by fd_lru_lock */
    QTAILQ_ENTRY(VirtIOFSHandle) t2_lru_entry;
    bool in_t2_lru;
    bool fd_counted;

    /* Protected by inode->lock */
    QLIST_ENTRY(VirtIOFSHandle) inode_entry;
    bool in_inode_list;

    /* Protected by slot->slot_handles_lock */
    QLIST_ENTRY(VirtIOFSHandle) slot_entry;
    bool in_slot_list;

    /* Protected by handle_shard[fh & 15].lock */
    VirtIOFSHandle *next_fh;
};

typedef struct VirtIOFSDirEntry {
    uint64_t cookie;      /* 1-based monotonic offset */
    char *host_name;      /* host component name (NULL for "." / "..") */
    char *guest_name;     /* PUA + NFC guest name */
    uint32_t guest_namelen;
    uint32_t d_type;      /* DT_REG / DT_DIR / DT_LNK */
    dev_t dev;
    ino_t ino;
    struct fuse_attr attr;
    bool is_dot;
    bool is_dotdot;
    bool is_share_entry;
    uint64_t share_root_nodeid;
    uint64_t share_root_generation;
} VirtIOFSDirEntry;

struct VirtIOFSDirHandle {
    gint refcount;
    uint64_t fh;
    bool is_virtual_root;
    VirtIOFSInode *inode;    /* NULL for virtual root */
    VirtIOFSShareSlot *slot; /* NULL for virtual root */

    QemuMutex lock;
    VirtIOFSDirEntry *entries;
    size_t count;
    bool snapshot_valid;
    bool force_closed;

    /* Protected by slot->slot_handles_lock */
    QLIST_ENTRY(VirtIOFSDirHandle) slot_entry;
    bool in_slot_list;

    /* Protected by dir_handle_shard[fh & 15].lock */
    VirtIOFSDirHandle *next_dh;
};

typedef struct VirtIOFSInodeShard {
    QemuMutex lock;
    VirtIOFSInode *buckets[VFS_INODE_BUCKETS];
} VirtIOFSInodeShard;

typedef struct VirtIOFSHandleShard {
    QemuMutex lock;
    VirtIOFSHandle *buckets[VFS_HANDLE_BUCKETS];
} VirtIOFSHandleShard;

typedef struct VirtIOFSDirHandleShard {
    QemuMutex lock;
    VirtIOFSDirHandle *buckets[VFS_HANDLE_BUCKETS];
} VirtIOFSDirHandleShard;

typedef struct VirtIOFSOpStatsRaw {
    uint64_t count;
    uint64_t errors;
    uint64_t bytes;
    uint64_t total_ns;
    uint64_t max_ns;
} VirtIOFSOpStatsRaw;

/*
 * Cache-line-isolated session rwlock stripe (256B = 2 Apple Silicon L1 lines;
 * avoids over-alignment UB with g_new0 while eliminating false sharing).
 */
typedef union VirtIOFSSessionStripe {
    pthread_rwlock_t lock;
    uint8_t pad[256];
} VirtIOFSSessionStripe;

struct VirtIOFSPosix {
    uint32_t max_write;
    int64_t revoked_grace_ns;

    /* FUSE session state (session_rwlocks[] is strictly outermost lock) */
    VirtIOFSSessionStripe session_rwlocks[VFS_SESSION_STRIPES];
    uint32_t session_wrlock_active;
    QemuMutex init_lock;
    bool fuse_initialized;
    uint32_t negotiated_minor;
    uint32_t negotiated_max_write;

    /* Shares table */
    pthread_rwlock_t shares_rwlock;
    VirtIOFSShareSlot **active_shares;
    size_t active_share_count;
    uint64_t shares_generation;
    uint32_t next_slot_id;
    bool all_shares_local;
    QLIST_HEAD(, VirtIOFSShareSlot) revoked_shares;

    /* Monotonic IDs */
    uint64_t next_nodeid;
    uint64_t next_generation;
    uint64_t next_fh;
    uint64_t next_dh;

    /* 64-shard inode tables */
    VirtIOFSInodeShard id_shards[VFS_INODE_SHARDS];
    VirtIOFSInodeShard dev_ino_shards[VFS_INODE_SHARDS];

    /* 16-shard handle tables */
    VirtIOFSHandleShard handle_shards[VFS_HANDLE_SHARDS];
    VirtIOFSDirHandleShard dir_shards[VFS_HANDLE_SHARDS];

    /* 2-tier FD LRU */
    QemuMutex fd_lru_lock;
    uint64_t tier1_fd_limit;
    uint64_t tier1_fd_count;
    QTAILQ_HEAD(, VirtIOFSInode) tier1_lru;

    uint64_t tier2_fd_limit;
    uint64_t tier2_fd_count;
    QTAILQ_HEAD(, VirtIOFSHandle) tier2_lru;

    /* Lock-free atomic telemetry counters */
    uint64_t inflight_reqs;
    uint64_t max_inflight_reqs;
    uint64_t active_inodes;
    uint64_t active_handles;
    uint64_t active_dir_handles;
    uint64_t tier1_fd_hits;
    uint64_t tier1_fd_misses;
    uint64_t tier1_fd_evictions;
    uint64_t tier2_fd_hits;
    uint64_t tier2_fd_misses;
    uint64_t tier2_fd_evictions;
    uint64_t latency_buckets[VIRTIO_FS_LATENCY_BUCKETS];
    VirtIOFSOpStatsRaw op_stats[VIRTIO_FS_OPCODE_STATS_MAX];
};

/* =========================================================================
 * Hash & Refcount Helpers
 * ========================================================================= */

static inline uint32_t vfs_thread_stripe(void)
{
    static __thread uint32_t tls_stripe = UINT32_MAX;
    static uint32_t next_stripe;

    if (unlikely(tls_stripe == UINT32_MAX)) {
        tls_stripe = qatomic_fetch_inc(&next_stripe) & (VFS_SESSION_STRIPES - 1);
    }
    return tls_stripe;
}

static inline void vfs_session_rdlock(VirtIOFSPosix *fs, uint32_t *out_stripe)
{
    uint32_t s = vfs_thread_stripe();
    pthread_rwlock_rdlock(&fs->session_rwlocks[s].lock);
    *out_stripe = s;
}

static inline void vfs_session_rdunlock(VirtIOFSPosix *fs, uint32_t stripe)
{
    pthread_rwlock_unlock(&fs->session_rwlocks[stripe].lock);
}

static void vfs_session_wrlock(VirtIOFSPosix *fs)
{
    size_t i;
    qatomic_inc(&fs->session_wrlock_active);
    for (i = 0; i < VFS_SESSION_STRIPES; i++) {
        pthread_rwlock_wrlock(&fs->session_rwlocks[i].lock);
    }
}

static void vfs_session_wrunlock(VirtIOFSPosix *fs)
{
    size_t i;
    for (i = VFS_SESSION_STRIPES; i > 0; i--) {
        pthread_rwlock_unlock(&fs->session_rwlocks[i - 1].lock);
    }
    qatomic_dec(&fs->session_wrlock_active);
}

/* Must be called with fs->fd_lru_lock held; atomic writes keep lock-free readers TSan-clean. */
static inline void vfs_tier1_count_inc(VirtIOFSPosix *fs)
{
    qatomic_set(&fs->tier1_fd_count, qatomic_read(&fs->tier1_fd_count) + 1);
}

static inline void vfs_tier1_count_dec(VirtIOFSPosix *fs)
{
    uint64_t cur = qatomic_read(&fs->tier1_fd_count);
    if (cur > 0) {
        qatomic_set(&fs->tier1_fd_count, cur - 1);
    }
}

static inline void vfs_tier2_count_inc(VirtIOFSPosix *fs)
{
    qatomic_set(&fs->tier2_fd_count, qatomic_read(&fs->tier2_fd_count) + 1);
}

static inline void vfs_tier2_count_dec(VirtIOFSPosix *fs)
{
    uint64_t cur = qatomic_read(&fs->tier2_fd_count);
    if (cur > 0) {
        qatomic_set(&fs->tier2_fd_count, cur - 1);
    }
}

static inline uint64_t vfs_hash_u64(uint64_t x)
{
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return x;
}

static inline uint64_t vfs_hash_dev_ino(uint32_t slot_id, dev_t dev, ino_t ino)
{
    uint64_t h = vfs_hash_u64((uint64_t)ino);
    h ^= vfs_hash_u64(((uint64_t)slot_id << 32) | (uint32_t)dev);
    return h;
}

static VirtIOFSShareSlot *vfs_slot_ref(VirtIOFSShareSlot *slot)
{
    if (slot) {
        g_atomic_int_inc(&slot->refcount);
    }
    return slot;
}

static void vfs_slot_unref(VirtIOFSShareSlot *slot)
{
    if (slot && g_atomic_int_dec_and_test(&slot->refcount)) {
        qemu_mutex_destroy(&slot->slot_handles_lock);
        g_free(slot->name);
        g_free(slot->host_path);
        g_free(slot);
    }
}

static VirtIOFSInode *vfs_inode_ref(VirtIOFSInode *inode);

static VirtIOFSInode *vfs_slot_ref_root_inode(VirtIOFSShareSlot *slot)
{
    VirtIOFSInode *ri;

    if (!slot) {
        return NULL;
    }
    qemu_mutex_lock(&slot->slot_handles_lock);
    ri = slot->root_inode ? vfs_inode_ref(slot->root_inode) : NULL;
    qemu_mutex_unlock(&slot->slot_handles_lock);
    return ri;
}

static VirtIOFSInode *vfs_slot_steal_root_inode(VirtIOFSShareSlot *slot)
{
    VirtIOFSInode *ri;

    qemu_mutex_lock(&slot->slot_handles_lock);
    ri = slot->root_inode;
    slot->root_inode = NULL;
    qemu_mutex_unlock(&slot->slot_handles_lock);
    return ri;
}

static void vfs_clear_nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0 && (fl & O_NONBLOCK)) {
        (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    }
}

static VirtIOFSInode *vfs_inode_ref(VirtIOFSInode *inode)
{
    if (inode) {
        g_atomic_int_inc(&inode->refcount);
    }
    return inode;
}

static void vfs_inode_unref(VirtIOFSPosix *fs, VirtIOFSInode *inode)
{
    if (!inode) {
        return;
    }
    if (g_atomic_int_dec_and_test(&inode->refcount)) {
        int close_fd = -1;

        /*
         * Unlink from tier1_lru under inode->lock -> fd_lru_lock BEFORE
         * closing anchor_fd or destroying inode->lock so no concurrent
         * tier1_lru scanner can observe a dying inode.
         */
        qemu_mutex_lock(&inode->lock);
        qemu_mutex_lock(&fs->fd_lru_lock);
        if (inode->in_t1_lru) {
            QTAILQ_REMOVE(&fs->tier1_lru, inode, t1_lru_entry);
            inode->in_t1_lru = false;
            vfs_tier1_count_dec(fs);
        }
        if (inode->anchor_fd >= 0) {
            close_fd = inode->anchor_fd;
            inode->anchor_fd = -1;
        }
        qemu_mutex_unlock(&fs->fd_lru_lock);
        qemu_mutex_unlock(&inode->lock);

        if (close_fd >= 0) {
            close(close_fd);
        }
        qemu_mutex_destroy(&inode->lock);
        g_free(inode->name);
        vfs_slot_unref(inode->slot);
        g_free(inode);
        qatomic_dec(&fs->active_inodes);
    }
}

static VirtIOFSHandle *vfs_handle_ref(VirtIOFSHandle *h)
{
    if (h) {
        g_atomic_int_inc(&h->refcount);
    }
    return h;
}

static void vfs_handle_unref(VirtIOFSPosix *fs, VirtIOFSHandle *h)
{
    if (!h) {
        return;
    }
    if (g_atomic_int_dec_and_test(&h->refcount)) {
        int close_fd = -1;

        /*
         * Unlink from tier2_lru under fd_rwlock(wr) -> fd_lru_lock BEFORE
         * closing fd or destroying fd_rwlock so no concurrent tier2_lru
         * scanner can observe a dying handle.
         */
        pthread_rwlock_wrlock(&h->fd_rwlock);
        qemu_mutex_lock(&fs->fd_lru_lock);
        if (h->in_t2_lru) {
            QTAILQ_REMOVE(&fs->tier2_lru, h, t2_lru_entry);
            h->in_t2_lru = false;
        }
        if (h->fd >= 0) {
            close_fd = h->fd;
            h->fd = -1;
        }
        if (h->fd_counted) {
            h->fd_counted = false;
            vfs_tier2_count_dec(fs);
        }
        qemu_mutex_unlock(&fs->fd_lru_lock);
        pthread_rwlock_unlock(&h->fd_rwlock);

        if (close_fd >= 0) {
            close(close_fd);
        }
        pthread_rwlock_destroy(&h->fd_rwlock);
        vfs_inode_unref(fs, h->inode);
        vfs_slot_unref(h->slot);
        g_free(h);
        qatomic_dec(&fs->active_handles);
    }
}

static void vfs_dir_entries_free(VirtIOFSDirEntry *entries, size_t count)
{
    size_t i;
    if (!entries) {
        return;
    }
    for (i = 0; i < count; i++) {
        g_free(entries[i].host_name);
        g_free(entries[i].guest_name);
    }
    g_free(entries);
}

static VirtIOFSDirHandle *vfs_dir_handle_ref(VirtIOFSDirHandle *dh)
{
    if (dh) {
        g_atomic_int_inc(&dh->refcount);
    }
    return dh;
}

static void vfs_dir_handle_unref(VirtIOFSPosix *fs, VirtIOFSDirHandle *dh)
{
    if (!dh) {
        return;
    }
    if (g_atomic_int_dec_and_test(&dh->refcount)) {
        vfs_dir_entries_free(dh->entries, dh->count);
        qemu_mutex_destroy(&dh->lock);
        if (dh->inode) {
            vfs_inode_unref(fs, dh->inode);
        }
        if (dh->slot) {
            vfs_slot_unref(dh->slot);
        }
        g_free(dh);
        qatomic_dec(&fs->active_dir_handles);
    }
}

/* =========================================================================
 * Stat -> fuse_attr Conversion
 * ========================================================================= */

static void vfs_stat_to_fuse_attr(const struct stat *st, uint64_t ino_override,
                                  struct fuse_attr *attr)
{
    memset(attr, 0, sizeof(*attr));
    attr->ino = ino_override ? ino_override : (uint64_t)st->st_ino;
    attr->size = (uint64_t)st->st_size;
    attr->blocks = (uint64_t)st->st_blocks;
#ifdef __APPLE__
    attr->atime = (uint64_t)st->st_atimespec.tv_sec;
    attr->atimensec = (uint32_t)st->st_atimespec.tv_nsec;
    attr->mtime = (uint64_t)st->st_mtimespec.tv_sec;
    attr->mtimensec = (uint32_t)st->st_mtimespec.tv_nsec;
    attr->ctime = (uint64_t)st->st_ctimespec.tv_sec;
    attr->ctimensec = (uint32_t)st->st_ctimespec.tv_nsec;
#else
    attr->atime = (uint64_t)st->st_atim.tv_sec;
    attr->atimensec = (uint32_t)st->st_atim.tv_nsec;
    attr->mtime = (uint64_t)st->st_mtim.tv_sec;
    attr->mtimensec = (uint32_t)st->st_mtim.tv_nsec;
    attr->ctime = (uint64_t)st->st_ctim.tv_sec;
    attr->ctimensec = (uint32_t)st->st_ctim.tv_nsec;
#endif
    attr->mode = (uint32_t)st->st_mode;
    attr->nlink = (uint32_t)st->st_nlink;
    attr->uid = (uint32_t)st->st_uid;
    attr->gid = (uint32_t)st->st_gid;
    attr->rdev = (uint32_t)st->st_rdev;
    attr->blksize = st->st_blksize ? (uint32_t)st->st_blksize : 4096U;
}

static void vfs_fill_virtual_root_attr(VirtIOFSPosix *fs,
                                       struct fuse_attr *attr)
{
    size_t nshares;

    pthread_rwlock_rdlock(&fs->shares_rwlock);
    nshares = fs->active_share_count;
    pthread_rwlock_unlock(&fs->shares_rwlock);

    memset(attr, 0, sizeof(*attr));
    attr->ino = FUSE_ROOT_ID;
    attr->mode = S_IFDIR | 0555;
    attr->nlink = (uint32_t)(2 + nshares);
    attr->blksize = 4096;
}

static inline bool vfs_mode_is_supported_type(mode_t mode)
{
    return S_ISREG(mode) || S_ISDIR(mode) || S_ISLNK(mode);
}

static inline uint32_t vfs_mode_to_dtype(mode_t mode)
{
    if (S_ISDIR(mode)) {
        return DT_DIR;
    }
    if (S_ISLNK(mode)) {
        return DT_LNK;
    }
    return DT_REG;
}

/* =========================================================================
 * Sharded Inode Table & 2-Tier FD LRU Management
 * ========================================================================= */

static VirtIOFSInode *vfs_inode_get(VirtIOFSPosix *fs, uint64_t nodeid)
{
    uint32_t sidx = (uint32_t)(nodeid & (VFS_INODE_SHARDS - 1));
    uint32_t bidx = (uint32_t)(vfs_hash_u64(nodeid) & (VFS_INODE_BUCKETS - 1));
    VirtIOFSInodeShard *shard = &fs->id_shards[sidx];
    VirtIOFSInode *cur;

    qemu_mutex_lock(&shard->lock);
    for (cur = shard->buckets[bidx]; cur != NULL; cur = cur->next_id) {
        if (cur->nodeid == nodeid) {
            vfs_inode_ref(cur);
            break;
        }
    }
    qemu_mutex_unlock(&shard->lock);
    return cur;
}

static void vfs_inode_remove_from_dev_ino(VirtIOFSPosix *fs,
                                          VirtIOFSInode *inode)
{
    uint64_t h = vfs_hash_dev_ino(inode->slot->slot_id, inode->dev, inode->ino);
    uint32_t sidx = (uint32_t)(h & (VFS_INODE_SHARDS - 1));
    uint32_t bidx = (uint32_t)((h >> 6) & (VFS_INODE_BUCKETS - 1));
    VirtIOFSInodeShard *shard = &fs->dev_ino_shards[sidx];
    VirtIOFSInode **pp;

    qemu_mutex_lock(&shard->lock);
    if (inode->in_dev_ino_table) {
        for (pp = &shard->buckets[bidx]; *pp != NULL; pp = &(*pp)->next_dev_ino) {
            if (*pp == inode) {
                *pp = inode->next_dev_ino;
                inode->next_dev_ino = NULL;
                inode->in_dev_ino_table = false;
                break;
            }
        }
    }
    qemu_mutex_unlock(&shard->lock);
}

static void vfs_inode_try_reclaim(VirtIOFSPosix *fs, VirtIOFSInode *inode)
{
    bool should_remove = false;
    bool removed_from_id = false;
    uint32_t sidx;
    uint32_t bidx;
    uint64_t dh;
    uint32_t d_sidx;
    uint32_t d_bidx;
    VirtIOFSInodeShard *shard;
    VirtIOFSInodeShard *dshard;
    VirtIOFSInode **pp;

    if (inode->is_share_root) {
        return;
    }

    qemu_mutex_lock(&inode->lock);
    if (qatomic_read(&inode->nlookup) <= 0 && inode->open_handles == 0) {
        should_remove = true;
    }
    qemu_mutex_unlock(&inode->lock);

    if (!should_remove) {
        return;
    }

    sidx = (uint32_t)(inode->nodeid & (VFS_INODE_SHARDS - 1));
    bidx = (uint32_t)(vfs_hash_u64(inode->nodeid) & (VFS_INODE_BUCKETS - 1));
    shard = &fs->id_shards[sidx];

    dh = vfs_hash_dev_ino(inode->slot->slot_id, inode->dev, inode->ino);
    d_sidx = (uint32_t)(dh & (VFS_INODE_SHARDS - 1));
    d_bidx = (uint32_t)((dh >> 6) & (VFS_INODE_BUCKETS - 1));
    dshard = &fs->dev_ino_shards[d_sidx];

    /*
     * Lock order: inode->lock -> id_shard -> dev_ino_shard.
     * Re-check nlookup/open_handles while holding dev_ino_shard->lock so
     * concurrent vfs_inode_lookup_or_create() cannot bump nlookup on an
     * inode that has already been removed from id_shard.
     */
    qemu_mutex_lock(&inode->lock);
    qemu_mutex_lock(&shard->lock);
    qemu_mutex_lock(&dshard->lock);
    if (qatomic_read(&inode->nlookup) <= 0 && inode->open_handles == 0) {
        if (inode->in_id_table) {
            for (pp = &shard->buckets[bidx]; *pp != NULL; pp = &(*pp)->next_id) {
                if (*pp == inode) {
                    *pp = inode->next_id;
                    inode->next_id = NULL;
                    inode->in_id_table = false;
                    removed_from_id = true;
                    break;
                }
            }
        }
        if (inode->in_dev_ino_table) {
            for (pp = &dshard->buckets[d_bidx]; *pp != NULL;
                 pp = &(*pp)->next_dev_ino) {
                if (*pp == inode) {
                    *pp = inode->next_dev_ino;
                    inode->next_dev_ino = NULL;
                    inode->in_dev_ino_table = false;
                    break;
                }
            }
        }
    }
    qemu_mutex_unlock(&dshard->lock);
    qemu_mutex_unlock(&shard->lock);
    qemu_mutex_unlock(&inode->lock);

    if (removed_from_id) {
        /* Drop table's ownership ref */
        vfs_inode_unref(fs, inode);
    }
}

/*
 * Evict cold Tier-1 anchor FDs until tier1_fd_count <= target_limit.
 * Scans from LRU tail (coldest anchors first). Never holds fd_lru_lock
 * across close() or blocking inode->lock acquisition (uses trylock to
 * respect global lock order inode->lock -> fd_lru_lock).
 */
static void vfs_tier1_evict_to(VirtIOFSPosix *fs, uint64_t target_limit)
{
    int fds_to_close[32];
    int nclose = 0;

    /* Lock-free fast check: avoid global fd_lru_lock when well below limit */
    if (likely(qatomic_read(&fs->tier1_fd_count) <= target_limit)) {
        return;
    }

    for (;;) {
        VirtIOFSInode *cand = NULL;
        VirtIOFSInode *next = NULL;
        int scans = 0;
        bool evicted_any = false;

        nclose = 0;
        qemu_mutex_lock(&fs->fd_lru_lock);
        if (qatomic_read(&fs->tier1_fd_count) <= target_limit) {
            qemu_mutex_unlock(&fs->fd_lru_lock);
            break;
        }

        QTAILQ_FOREACH_REVERSE_SAFE(cand, &fs->tier1_lru, t1_lru_entry, next) {
            if (qatomic_read(&fs->tier1_fd_count) <= target_limit || nclose >= 32) {
                break;
            }
            if (++scans > 256) {
                break;
            }
            /* Reverse of normal lock order -> MUST use trylock! */
            if (qemu_mutex_trylock(&cand->lock) != 0) {
                continue;
            }
            if (!cand->is_share_root &&
                cand->anchor_fd >= 0 &&
                cand->fd_pins == 0 &&
                !cand->unlinked) {
                fds_to_close[nclose++] = cand->anchor_fd;
                cand->anchor_fd = -1;
                QTAILQ_REMOVE(&fs->tier1_lru, cand, t1_lru_entry);
                cand->in_t1_lru = false;
                vfs_tier1_count_dec(fs);
                qatomic_inc(&fs->tier1_fd_evictions);
                evicted_any = true;
            }
            qemu_mutex_unlock(&cand->lock);
        }
        qemu_mutex_unlock(&fs->fd_lru_lock);

        for (int i = 0; i < nclose; i++) {
            close(fds_to_close[i]);
        }
        if (!evicted_any) {
            break;
        }
    }
}

static void vfs_tier1_register(VirtIOFSPosix *fs, VirtIOFSInode *inode,
                               bool evict_now)
{
    if (inode->is_share_root) {
        return;
    }
    qemu_mutex_lock(&fs->fd_lru_lock);
    if (!inode->in_t1_lru) {
        QTAILQ_INSERT_HEAD(&fs->tier1_lru, inode, t1_lru_entry);
        inode->in_t1_lru = true;
        vfs_tier1_count_inc(fs);
    } else {
        QTAILQ_REMOVE(&fs->tier1_lru, inode, t1_lru_entry);
        QTAILQ_INSERT_HEAD(&fs->tier1_lru, inode, t1_lru_entry);
    }
    qemu_mutex_unlock(&fs->fd_lru_lock);
    if (evict_now) {
        vfs_tier1_evict_to(fs, fs->tier1_fd_limit);
    }
}

static void vfs_tier1_touch_lazy(VirtIOFSPosix *fs, VirtIOFSInode *inode)
{
    if (inode->is_share_root) {
        return;
    }
    /* Skip global fd_lru_lock entirely while well below eviction pressure */
    if (likely(qatomic_read(&fs->tier1_fd_count) <= fs->tier1_fd_limit / 2)) {
        return;
    }
    /* Avoid global fd_lru_lock contention when already near LRU head */
    if (qemu_mutex_trylock(&fs->fd_lru_lock) == 0) {
        if (inode->in_t1_lru && QTAILQ_FIRST(&fs->tier1_lru) != inode) {
            QTAILQ_REMOVE(&fs->tier1_lru, inode, t1_lru_entry);
            QTAILQ_INSERT_HEAD(&fs->tier1_lru, inode, t1_lru_entry);
        }
        qemu_mutex_unlock(&fs->fd_lru_lock);
    }
}

/*
 * Evict cold Tier-2 open handle FDs until tier2_fd_count <= target_limit.
 * Uses pthread_rwlock_trywrlock() so active concurrent reads never stall,
 * and checks fstat(fd).st_nlink == 0 so unlinked open files are NEVER evicted.
 */
static void vfs_tier2_evict_to(VirtIOFSPosix *fs, uint64_t target_limit)
{
    int fds_to_close[32];
    int nclose = 0;

    /* Lock-free fast check: avoid global fd_lru_lock when well below limit */
    if (likely(qatomic_read(&fs->tier2_fd_count) <= target_limit)) {
        return;
    }

    for (;;) {
        VirtIOFSHandle *cand = NULL;
        VirtIOFSHandle *next = NULL;
        int scans = 0;
        bool evicted_any = false;

        nclose = 0;
        qemu_mutex_lock(&fs->fd_lru_lock);
        if (qatomic_read(&fs->tier2_fd_count) <= target_limit) {
            qemu_mutex_unlock(&fs->fd_lru_lock);
            break;
        }

        /* Scan from LRU tail (coldest handles first) */
        QTAILQ_FOREACH_REVERSE_SAFE(cand, &fs->tier2_lru, t2_lru_entry, next) {
            if (qatomic_read(&fs->tier2_fd_count) <= target_limit || nclose >= 32) {
                break;
            }
            if (++scans > 256) {
                break;
            }
            if (pthread_rwlock_trywrlock(&cand->fd_rwlock) != 0) {
                continue;
            }
            if (cand->fd >= 0 && !cand->unlinked_pin && !cand->force_closed) {
                struct stat st;
                if (fstat(cand->fd, &st) == 0 &&
                    (st.st_nlink == 0 ||
                     (cand->opened_for_write && (st.st_mode & 0200) == 0))) {
                    /*
                     * Pin permanently until FUSE_RELEASE: unlinked open files
                     * cannot be reopened by path, and writable handles whose
                     * mode became read-only (Windows FILE_ATTRIBUTE_READONLY)
                     * would hit EACCES on lazy reopen.
                     */
                    cand->unlinked_pin = true;
                    QTAILQ_REMOVE(&fs->tier2_lru, cand, t2_lru_entry);
                    cand->in_t2_lru = false;
                } else {
                    fds_to_close[nclose++] = cand->fd;
                    cand->fd = -1;
                    QTAILQ_REMOVE(&fs->tier2_lru, cand, t2_lru_entry);
                    cand->in_t2_lru = false;
                    if (cand->fd_counted) {
                        cand->fd_counted = false;
                        vfs_tier2_count_dec(fs);
                    }
                    qatomic_inc(&fs->tier2_fd_evictions);
                    evicted_any = true;
                }
            }
            pthread_rwlock_unlock(&cand->fd_rwlock);
        }
        qemu_mutex_unlock(&fs->fd_lru_lock);

        for (int i = 0; i < nclose; i++) {
            close(fds_to_close[i]);
        }
        if (!evicted_any) {
            break;
        }
    }
}

static void vfs_tier2_evict_if_needed(VirtIOFSPosix *fs)
{
    vfs_tier2_evict_to(fs, fs->tier2_fd_limit);
}

static void vfs_tier2_reserve_slot(VirtIOFSPosix *fs)
{
    if (fs->tier2_fd_limit > 1) {
        vfs_tier2_evict_to(fs, fs->tier2_fd_limit - 1);
    }
}

static void vfs_tier2_register(VirtIOFSPosix *fs, VirtIOFSHandle *h,
                               bool evict_now)
{
    qemu_mutex_lock(&fs->fd_lru_lock);
    if (!h->in_t2_lru && !h->unlinked_pin) {
        QTAILQ_INSERT_HEAD(&fs->tier2_lru, h, t2_lru_entry);
        h->in_t2_lru = true;
    } else if (h->in_t2_lru) {
        QTAILQ_REMOVE(&fs->tier2_lru, h, t2_lru_entry);
        QTAILQ_INSERT_HEAD(&fs->tier2_lru, h, t2_lru_entry);
    }
    if (!h->fd_counted) {
        h->fd_counted = true;
        vfs_tier2_count_inc(fs);
    }
    qemu_mutex_unlock(&fs->fd_lru_lock);
    if (evict_now) {
        vfs_tier2_evict_if_needed(fs);
    }
}

static void vfs_tier2_touch_lazy(VirtIOFSPosix *fs, VirtIOFSHandle *h)
{
    /* Skip global fd_lru_lock entirely while well below eviction pressure */
    if (likely(qatomic_read(&fs->tier2_fd_count) <= fs->tier2_fd_limit / 2)) {
        return;
    }
    if (qemu_mutex_trylock(&fs->fd_lru_lock) == 0) {
        if (h->in_t2_lru && QTAILQ_FIRST(&fs->tier2_lru) != h) {
            QTAILQ_REMOVE(&fs->tier2_lru, h, t2_lru_entry);
            QTAILQ_INSERT_HEAD(&fs->tier2_lru, h, t2_lru_entry);
        }
        qemu_mutex_unlock(&fs->fd_lru_lock);
    }
}

/*
 * Pin an inode's Tier-1 anchor_fd (incrementing fd_pins so it cannot be
 * closed/evicted until vfs_inode_unpin_anchor() is called).
 *
 * If evicted, drops inode->lock, collects ancestor chain up to the nearest
 * live anchor (guaranteed to hit pinned share root), and reopens strictly
 * top-down with (st_dev, st_ino) ABA verification.
 *
 * Returns 0 on success with *fd_out >= 0, or -LINUX_E* on error.
 * If anchor_fd cannot be opened due to 000 perms (-EACCES/-EPERM), returns
 * -LINUX_EACCES so caller may fall back to (parent_fd, name).
 */
static void vfs_inode_unpin_anchor(VirtIOFSPosix *fs, VirtIOFSInode *inode)
{
    int close_fd = -1;

    qemu_mutex_lock(&inode->lock);
    g_assert(inode->fd_pins > 0);
    inode->fd_pins--;
    if (inode->fd_pins == 0 && inode->close_on_unpin && inode->anchor_fd >= 0) {
        close_fd = inode->anchor_fd;
        inode->anchor_fd = -1;
        inode->close_on_unpin = false;
        if (!inode->is_share_root) {
            qemu_mutex_lock(&fs->fd_lru_lock);
            if (inode->in_t1_lru) {
                QTAILQ_REMOVE(&fs->tier1_lru, inode, t1_lru_entry);
                inode->in_t1_lru = false;
                vfs_tier1_count_dec(fs);
            }
            qemu_mutex_unlock(&fs->fd_lru_lock);
        }
    }
    qemu_mutex_unlock(&inode->lock);

    if (close_fd >= 0) {
        close(close_fd);
    }
}

static int vfs_inode_pin_anchor(VirtIOFSPosix *fs, VirtIOFSInode *target,
                                int *fd_out)
{
    VirtIOFSInode *chain[VFS_MAX_ANCESTOR_DEPTH];
    char *names[VFS_MAX_ANCESTOR_DEPTH];
    int depth = 0;
    VirtIOFSInode *base = NULL;
    int base_fd = -1;
    VirtIOFSInode *cur;
    int ret = 0;

    if (qatomic_read(&target->slot->revoked)) {
        return -VFS_LINUX_ESTALE;
    }

    /* Fast path: anchor_fd already open */
    qemu_mutex_lock(&target->lock);
    if (target->anchor_fd >= 0 && !target->close_on_unpin) {
        target->fd_pins++;
        *fd_out = target->anchor_fd;
        qemu_mutex_unlock(&target->lock);
        qatomic_inc(&fs->tier1_fd_hits);
        vfs_tier1_touch_lazy(fs, target);
        return 0;
    }
    if (target->is_share_root || target->unlinked) {
        qemu_mutex_unlock(&target->lock);
        return -VFS_LINUX_ESTALE;
    }
    qemu_mutex_unlock(&target->lock);

    /* Slow path: collect chain upward without holding two inode locks at once */
    qatomic_inc(&fs->tier1_fd_misses);
    cur = vfs_inode_ref(target);
    while (cur != NULL) {
        uint64_t next_parent_id;

        if (qatomic_read(&cur->slot->revoked)) {
            vfs_inode_unref(fs, cur);
            ret = -VFS_LINUX_ESTALE;
            goto cleanup_chain;
        }

        qemu_mutex_lock(&cur->lock);
        if (cur->anchor_fd >= 0 && !cur->close_on_unpin) {
            cur->fd_pins++;
            base = cur; /* transfers ref */
            base_fd = cur->anchor_fd;
            qemu_mutex_unlock(&cur->lock);
            break;
        }
        if (cur->is_share_root || cur->unlinked || !cur->name ||
            cur->parent_nodeid <= FUSE_ROOT_ID ||
            depth >= VFS_MAX_ANCESTOR_DEPTH) {
            qemu_mutex_unlock(&cur->lock);
            vfs_inode_unref(fs, cur);
            ret = -VFS_LINUX_ESTALE;
            goto cleanup_chain;
        }
        chain[depth] = cur; /* transfers ref */
        names[depth] = g_strdup(cur->name);
        next_parent_id = cur->parent_nodeid;
        depth++;
        qemu_mutex_unlock(&cur->lock);

        cur = vfs_inode_get(fs, next_parent_id);
        if (!cur) {
            ret = -VFS_LINUX_ESTALE;
            goto cleanup_chain;
        }
    }

    if (!base) {
        ret = -VFS_LINUX_ESTALE;
        goto cleanup_chain;
    }

    /* Walk strictly top-down from pinned base to target with ABA verification */
    for (int i = depth - 1; i >= 0; i--) {
        VirtIOFSInode *hop = chain[i];
        int oflags = S_ISLNK(hop->file_type) ?
                     VFS_ANCHOR_SYMLINK_FLAGS : VFS_ANCHOR_FLAGS;
        int nfd;
        struct stat st;

        if (qatomic_read(&hop->slot->revoked)) {
            vfs_inode_unpin_anchor(fs, base);
            vfs_inode_unref(fs, base);
            ret = -VFS_LINUX_ESTALE;
            goto cleanup_chain;
        }

        if (fs->tier1_fd_limit > 1) {
            vfs_tier1_evict_to(fs, fs->tier1_fd_limit - 1);
        }
        nfd = openat(base_fd, names[i], oflags);
        if (nfd < 0) {
            int err = errno;
            vfs_inode_unpin_anchor(fs, base);
            vfs_inode_unref(fs, base);
            ret = -virtio_fs_darwin_errno_to_linux(err);
            goto cleanup_chain;
        }
        if (fstat(nfd, &st) != 0 ||
            st.st_dev != hop->dev || st.st_ino != hop->ino) {
            close(nfd);
            vfs_inode_unpin_anchor(fs, base);
            vfs_inode_unref(fs, base);
            ret = -VFS_LINUX_ESTALE;
            goto cleanup_chain;
        }

        /* Release previous base pin before moving to hop */
        vfs_inode_unpin_anchor(fs, base);
        vfs_inode_unref(fs, base);
        base = NULL;

        qemu_mutex_lock(&hop->lock);
        if (qatomic_read(&hop->slot->revoked) || hop->close_on_unpin) {
            qemu_mutex_unlock(&hop->lock);
            close(nfd);
            ret = -VFS_LINUX_ESTALE;
            goto cleanup_chain;
        }
        if (hop->anchor_fd >= 0) {
            /* Another worker raced and already reopened hop */
            close(nfd);
            hop->fd_pins++;
        } else {
            hop->anchor_fd = nfd;
            hop->fd_pins++;
            vfs_tier1_register(fs, hop, false);
        }
        base = vfs_inode_ref(hop);
        base_fd = hop->anchor_fd;
        qemu_mutex_unlock(&hop->lock);
        vfs_tier1_evict_to(fs, fs->tier1_fd_limit);
    }

    *fd_out = base_fd;
    /* Keep target pinned; drop extra ref on base (caller holds target ref) */
    vfs_inode_unref(fs, base);
    ret = 0;

cleanup_chain:
    for (int i = 0; i < depth; i++) {
        g_free(names[i]);
        vfs_inode_unref(fs, chain[i]);
    }
    return ret;
}

/*
 * Lookup or insert an inode for (slot, st->st_dev, st->st_ino).
 * Increments nlookup by 1 and returns a ref'd VirtIOFSInode*.
 * Optionally installs preopened_anchor_fd (>= 0) on newly created inodes.
 */
static VirtIOFSInode *vfs_inode_lookup_or_create(VirtIOFSPosix *fs,
                                                 VirtIOFSShareSlot *slot,
                                                 uint64_t parent_nodeid,
                                                 const char *host_name,
                                                 const struct stat *st,
                                                 int preopened_anchor_fd)
{
    uint64_t h = vfs_hash_dev_ino(slot->slot_id, st->st_dev, st->st_ino);
    uint32_t d_sidx = (uint32_t)(h & (VFS_INODE_SHARDS - 1));
    uint32_t d_bidx = (uint32_t)((h >> 6) & (VFS_INODE_BUCKETS - 1));
    VirtIOFSInodeShard *dshard = &fs->dev_ino_shards[d_sidx];
    VirtIOFSInode *found = NULL;
    VirtIOFSInode *fresh = NULL;
    uint32_t id_sidx;
    uint32_t id_bidx;
    VirtIOFSInodeShard *ishard;

    /* Fast path: check dev_ino_shard first */
    qemu_mutex_lock(&dshard->lock);
    for (found = dshard->buckets[d_bidx]; found != NULL;
         found = found->next_dev_ino) {
        if (found->slot->slot_id == slot->slot_id &&
            found->dev == st->st_dev &&
            found->ino == st->st_ino) {
            vfs_inode_ref(found);
            qatomic_inc(&found->nlookup);
            break;
        }
    }
    qemu_mutex_unlock(&dshard->lock);

    if (found) {
        if (preopened_anchor_fd >= 0) {
            bool installed = false;
            qemu_mutex_lock(&found->lock);
            if (found->anchor_fd < 0 && !found->close_on_unpin &&
                !found->unlinked && !qatomic_read(&slot->revoked)) {
                found->anchor_fd = preopened_anchor_fd;
                vfs_tier1_register(fs, found, false);
                preopened_anchor_fd = -1;
                installed = true;
            }
            qemu_mutex_unlock(&found->lock);
            if (installed) {
                vfs_tier1_evict_to(fs, fs->tier1_fd_limit);
            }
            if (preopened_anchor_fd >= 0) {
                close(preopened_anchor_fd);
            }
        }
        return found;
    }

    /* Allocate fresh inode (keep anchor_fd = -1 until we win publication race) */
    fresh = g_new0(VirtIOFSInode, 1);
    fresh->refcount = 2; /* 1 for table ownership + 1 for caller */
    fresh->nodeid = qatomic_fetch_inc(&fs->next_nodeid);
    fresh->generation = qatomic_fetch_inc(&fs->next_generation);
    fresh->slot = vfs_slot_ref(slot);
    fresh->dev = st->st_dev;
    fresh->ino = st->st_ino;
    fresh->file_type = st->st_mode & S_IFMT;
    fresh->is_share_root = false;
    fresh->nlookup = 1;
    qemu_mutex_init(&fresh->lock);
    fresh->parent_nodeid = parent_nodeid;
    fresh->name = g_strdup(host_name);
    fresh->anchor_fd = -1;
    qatomic_inc(&fs->active_inodes);

    id_sidx = (uint32_t)(fresh->nodeid & (VFS_INODE_SHARDS - 1));
    id_bidx = (uint32_t)(vfs_hash_u64(fresh->nodeid) & (VFS_INODE_BUCKETS - 1));
    ishard = &fs->id_shards[id_sidx];

    /* Lock order: id_shard -> dev_ino_shard */
    qemu_mutex_lock(&ishard->lock);
    qemu_mutex_lock(&dshard->lock);

    /* Re-check for concurrent creation race */
    for (found = dshard->buckets[d_bidx]; found != NULL;
         found = found->next_dev_ino) {
        if (found->slot->slot_id == slot->slot_id &&
            found->dev == st->st_dev &&
            found->ino == st->st_ino) {
            vfs_inode_ref(found);
            qatomic_inc(&found->nlookup);
            break;
        }
    }

    if (!found) {
        fresh->next_id = ishard->buckets[id_bidx];
        ishard->buckets[id_bidx] = fresh;
        fresh->in_id_table = true;

        fresh->next_dev_ino = dshard->buckets[d_bidx];
        dshard->buckets[d_bidx] = fresh;
        fresh->in_dev_ino_table = true;
    }

    qemu_mutex_unlock(&dshard->lock);
    qemu_mutex_unlock(&ishard->lock);

    if (found) {
        /* Lost race: discard fresh (anchor_fd == -1, never touched tier1_lru) */
        vfs_inode_unref(fs, fresh);
        vfs_inode_unref(fs, fresh);
        if (preopened_anchor_fd >= 0) {
            bool installed = false;
            qemu_mutex_lock(&found->lock);
            if (found->anchor_fd < 0 && !found->close_on_unpin &&
                !found->unlinked && !qatomic_read(&slot->revoked)) {
                found->anchor_fd = preopened_anchor_fd;
                vfs_tier1_register(fs, found, false);
                preopened_anchor_fd = -1;
                installed = true;
            }
            qemu_mutex_unlock(&found->lock);
            if (installed) {
                vfs_tier1_evict_to(fs, fs->tier1_fd_limit);
            }
            if (preopened_anchor_fd >= 0) {
                close(preopened_anchor_fd);
            }
        }
        return found;
    }

    if (preopened_anchor_fd >= 0) {
        bool installed = false;
        qemu_mutex_lock(&fresh->lock);
        if (fresh->anchor_fd < 0 && !fresh->close_on_unpin &&
            !fresh->unlinked && !qatomic_read(&slot->revoked)) {
            fresh->anchor_fd = preopened_anchor_fd;
            vfs_tier1_register(fs, fresh, false);
            preopened_anchor_fd = -1;
            installed = true;
        }
        qemu_mutex_unlock(&fresh->lock);
        if (installed) {
            vfs_tier1_evict_to(fs, fs->tier1_fd_limit);
        }
        if (preopened_anchor_fd >= 0) {
            close(preopened_anchor_fd);
        }
    }
    return fresh;
}

/* =========================================================================
 * Sharded Handle & DirHandle Tables + Lazy Tier-2 Handle Reopen
 * ========================================================================= */

static VirtIOFSHandle *vfs_handle_get(VirtIOFSPosix *fs, uint64_t fh)
{
    uint32_t sidx = (uint32_t)(fh & (VFS_HANDLE_SHARDS - 1));
    uint32_t bidx = (uint32_t)(vfs_hash_u64(fh) & (VFS_HANDLE_BUCKETS - 1));
    VirtIOFSHandleShard *shard = &fs->handle_shards[sidx];
    VirtIOFSHandle *cur;

    qemu_mutex_lock(&shard->lock);
    for (cur = shard->buckets[bidx]; cur != NULL; cur = cur->next_fh) {
        if (cur->fh == fh) {
            vfs_handle_ref(cur);
            break;
        }
    }
    qemu_mutex_unlock(&shard->lock);
    return cur;
}

static VirtIOFSHandle *vfs_handle_insert(VirtIOFSPosix *fs,
                                         VirtIOFSInode *inode,
                                         int fd,
                                         int reopen_darwin_flags,
                                         bool opened_for_write)
{
    VirtIOFSHandle *h = g_new0(VirtIOFSHandle, 1);
    uint32_t sidx;
    uint32_t bidx;
    VirtIOFSHandleShard *shard;
    VirtIOFSShareSlot *slot = inode->slot;

    h->refcount = 2; /* 1 for table + 1 for caller */
    h->fh = qatomic_fetch_inc(&fs->next_fh);
    h->inode = vfs_inode_ref(inode);
    h->slot = vfs_slot_ref(slot);
    pthread_rwlock_init(&h->fd_rwlock, NULL);
    h->fd = fd;
    h->reopen_darwin_flags = reopen_darwin_flags;
    h->opened_for_write = opened_for_write;
    qatomic_inc(&fs->active_handles);

    qemu_mutex_lock(&inode->lock);
    inode->open_handles++;
    QLIST_INSERT_HEAD(&inode->handles, h, inode_entry);
    h->in_inode_list = true;
    qemu_mutex_unlock(&inode->lock);

    /*
     * Register in tier2_lru BEFORE publishing to handle_shards / slot list
     * while holding fd_rwlock rdlock so neither LRU eviction nor a concurrent
     * FUSE_RELEASE can observe an unregistered handle or drift tier2_fd_count.
     */
    pthread_rwlock_rdlock(&h->fd_rwlock);
    vfs_tier2_register(fs, h, false);

    sidx = (uint32_t)(h->fh & (VFS_HANDLE_SHARDS - 1));
    bidx = (uint32_t)(vfs_hash_u64(h->fh) & (VFS_HANDLE_BUCKETS - 1));
    shard = &fs->handle_shards[sidx];

    qemu_mutex_lock(&shard->lock);
    h->next_fh = shard->buckets[bidx];
    shard->buckets[bidx] = h;
    qemu_mutex_unlock(&shard->lock);

    qemu_mutex_lock(&slot->slot_handles_lock);
    QLIST_INSERT_HEAD(&slot->open_handles, h, slot_entry);
    h->in_slot_list = true;
    slot->open_handle_count++;
    qemu_mutex_unlock(&slot->slot_handles_lock);

    pthread_rwlock_unlock(&h->fd_rwlock);
    vfs_tier2_evict_if_needed(fs);
    return h;
}

static VirtIOFSHandle *vfs_handle_remove(VirtIOFSPosix *fs, uint64_t fh)
{
    uint32_t sidx = (uint32_t)(fh & (VFS_HANDLE_SHARDS - 1));
    uint32_t bidx = (uint32_t)(vfs_hash_u64(fh) & (VFS_HANDLE_BUCKETS - 1));
    VirtIOFSHandleShard *shard = &fs->handle_shards[sidx];
    VirtIOFSHandle **pp;
    VirtIOFSHandle *removed = NULL;

    qemu_mutex_lock(&shard->lock);
    for (pp = &shard->buckets[bidx]; *pp != NULL; pp = &(*pp)->next_fh) {
        if ((*pp)->fh == fh) {
            removed = *pp;
            *pp = removed->next_fh;
            removed->next_fh = NULL;
            break;
        }
    }
    qemu_mutex_unlock(&shard->lock);
    return removed; /* caller receives table's ref */
}

static void vfs_handle_close_fd(VirtIOFSPosix *fs, VirtIOFSHandle *h,
                                bool mark_force_closed)
{
    int close_fd = -1;

    pthread_rwlock_wrlock(&h->fd_rwlock);
    if (mark_force_closed) {
        h->force_closed = true;
    }
    if (h->fd >= 0) {
        close_fd = h->fd;
        h->fd = -1;
        qemu_mutex_lock(&fs->fd_lru_lock);
        if (h->in_t2_lru) {
            QTAILQ_REMOVE(&fs->tier2_lru, h, t2_lru_entry);
            h->in_t2_lru = false;
        }
        if (h->fd_counted) {
            h->fd_counted = false;
            vfs_tier2_count_dec(fs);
        }
        qemu_mutex_unlock(&fs->fd_lru_lock);
    }
    pthread_rwlock_unlock(&h->fd_rwlock);

    if (close_fd >= 0) {
        close(close_fd);
    }
}

/*
 * Acquire read-lock on h->fd_rwlock with an open valid fd.
 * If evicted from Tier-2 LRU, upgrades to write-lock, lazily reopens via
 * parent anchor + host name + ABA (st_dev, st_ino) verification, then
 * reacquires read-lock.
 *
 * When allow_revoked == true (FLUSH/FSYNC), permits already-open FD on a
 * revoked slot (during 3s drain) without reopening.
 * Caller MUST call pthread_rwlock_unlock(&h->fd_rwlock) on 0 return.
 */
static int vfs_handle_acquire_fd(VirtIOFSPosix *fs, VirtIOFSHandle *h,
                                 bool allow_revoked, int *fd_out)
{
    if (!allow_revoked && qatomic_read(&h->slot->revoked)) {
        return -VFS_LINUX_ESTALE;
    }

    pthread_rwlock_rdlock(&h->fd_rwlock);
    if (h->force_closed) {
        pthread_rwlock_unlock(&h->fd_rwlock);
        return -VFS_LINUX_ESTALE;
    }
    if (h->fd >= 0) {
        *fd_out = h->fd;
        qatomic_inc(&fs->tier2_fd_hits);
        vfs_tier2_touch_lazy(fs, h);
        return 0;
    }
    pthread_rwlock_unlock(&h->fd_rwlock);

    if (qatomic_read(&h->slot->revoked)) {
        return -VFS_LINUX_ESTALE;
    }

    /* Slow path: lazy reopen from parent anchor_fd */
    qatomic_inc(&fs->tier2_fd_misses);

    /* Fetch parent_nodeid and name before locking fd_rwlock */
    VirtIOFSInode *inode = h->inode;
    uint64_t parent_id;
    g_autofree char *name_copy = NULL;
    VirtIOFSInode *parent = NULL;
    int parent_fd = -1;
    int nfd = -1;
    struct stat st;
    int rc;

    qemu_mutex_lock(&inode->lock);
    if (inode->unlinked || !inode->name || inode->parent_nodeid <= FUSE_ROOT_ID) {
        qemu_mutex_unlock(&inode->lock);
        return -VFS_LINUX_ESTALE;
    }
    parent_id = inode->parent_nodeid;
    name_copy = g_strdup(inode->name);
    qemu_mutex_unlock(&inode->lock);

    parent = vfs_inode_get(fs, parent_id);
    if (!parent) {
        return -VFS_LINUX_ESTALE;
    }
    rc = vfs_inode_pin_anchor(fs, parent, &parent_fd);
    if (rc < 0) {
        vfs_inode_unref(fs, parent);
        return rc;
    }

    vfs_tier2_reserve_slot(fs);
    nfd = openat(parent_fd, name_copy, h->reopen_darwin_flags | O_NONBLOCK);
    vfs_inode_unpin_anchor(fs, parent);
    vfs_inode_unref(fs, parent);
    if (nfd < 0) {
        return -virtio_fs_darwin_errno_to_linux(errno);
    }

    if (fstat(nfd, &st) != 0) {
        int err = errno;
        close(nfd);
        return -virtio_fs_darwin_errno_to_linux(err);
    }
    if (!S_ISREG(st.st_mode)) {
        close(nfd);
        return -VFS_LINUX_ENXIO;
    }
    if (st.st_dev != inode->dev || st.st_ino != inode->ino) {
        close(nfd);
        return -VFS_LINUX_ESTALE;
    }
    vfs_clear_nonblock(nfd);

    pthread_rwlock_wrlock(&h->fd_rwlock);
    if (h->force_closed || qatomic_read(&h->slot->revoked)) {
        pthread_rwlock_unlock(&h->fd_rwlock);
        close(nfd);
        return -VFS_LINUX_ESTALE;
    }
    if (h->fd >= 0) {
        close(nfd);
    } else {
        h->fd = nfd;
        vfs_tier2_register(fs, h, false);
    }
    pthread_rwlock_unlock(&h->fd_rwlock);
    vfs_tier2_evict_if_needed(fs);

    /* Re-acquire rdlock and verify still open */
    pthread_rwlock_rdlock(&h->fd_rwlock);
    if (h->force_closed || h->fd < 0) {
        pthread_rwlock_unlock(&h->fd_rwlock);
        return -VFS_LINUX_ESTALE;
    }
    *fd_out = h->fd;
    return 0;
}

static VirtIOFSDirHandle *vfs_dir_handle_get(VirtIOFSPosix *fs, uint64_t fh)
{
    uint32_t sidx = (uint32_t)(fh & (VFS_HANDLE_SHARDS - 1));
    uint32_t bidx = (uint32_t)(vfs_hash_u64(fh) & (VFS_HANDLE_BUCKETS - 1));
    VirtIOFSDirHandleShard *shard = &fs->dir_shards[sidx];
    VirtIOFSDirHandle *cur;

    qemu_mutex_lock(&shard->lock);
    for (cur = shard->buckets[bidx]; cur != NULL; cur = cur->next_dh) {
        if (cur->fh == fh) {
            vfs_dir_handle_ref(cur);
            break;
        }
    }
    qemu_mutex_unlock(&shard->lock);
    return cur;
}

static VirtIOFSDirHandle *vfs_dir_handle_insert(VirtIOFSPosix *fs,
                                                VirtIOFSInode *inode)
{
    VirtIOFSDirHandle *dh = g_new0(VirtIOFSDirHandle, 1);
    uint32_t sidx;
    uint32_t bidx;
    VirtIOFSDirHandleShard *shard;

    dh->refcount = 2; /* 1 for table + 1 for caller */
    dh->fh = qatomic_fetch_inc(&fs->next_dh);
    dh->is_virtual_root = (inode == NULL);
    qemu_mutex_init(&dh->lock);
    qatomic_inc(&fs->active_dir_handles);

    if (inode) {
        dh->inode = vfs_inode_ref(inode);
        dh->slot = vfs_slot_ref(inode->slot);
        qemu_mutex_lock(&inode->lock);
        inode->open_handles++;
        qemu_mutex_unlock(&inode->lock);

        qemu_mutex_lock(&dh->slot->slot_handles_lock);
        QLIST_INSERT_HEAD(&dh->slot->open_dir_handles, dh, slot_entry);
        dh->in_slot_list = true;
        qemu_mutex_unlock(&dh->slot->slot_handles_lock);
    }

    sidx = (uint32_t)(dh->fh & (VFS_HANDLE_SHARDS - 1));
    bidx = (uint32_t)(vfs_hash_u64(dh->fh) & (VFS_HANDLE_BUCKETS - 1));
    shard = &fs->dir_shards[sidx];

    qemu_mutex_lock(&shard->lock);
    dh->next_dh = shard->buckets[bidx];
    shard->buckets[bidx] = dh;
    qemu_mutex_unlock(&shard->lock);

    return dh;
}

static VirtIOFSDirHandle *vfs_dir_handle_remove(VirtIOFSPosix *fs, uint64_t fh)
{
    uint32_t sidx = (uint32_t)(fh & (VFS_HANDLE_SHARDS - 1));
    uint32_t bidx = (uint32_t)(vfs_hash_u64(fh) & (VFS_HANDLE_BUCKETS - 1));
    VirtIOFSDirHandleShard *shard = &fs->dir_shards[sidx];
    VirtIOFSDirHandle **pp;
    VirtIOFSDirHandle *removed = NULL;

    qemu_mutex_lock(&shard->lock);
    for (pp = &shard->buckets[bidx]; *pp != NULL; pp = &(*pp)->next_dh) {
        if ((*pp)->fh == fh) {
            removed = *pp;
            *pp = removed->next_dh;
            removed->next_dh = NULL;
            break;
        }
    }
    qemu_mutex_unlock(&shard->lock);
    return removed;
}

/* =========================================================================
 * Share Management (0 <-> N, rw -> ro, 3s Revoked-Slot Drain)
 * ========================================================================= */

static bool vfs_validate_share_name(const char *name)
{
    size_t i;
    size_t len;

    if (!name || name[0] == '\0') {
        return false;
    }
    len = strlen(name);
    if (len > NAME_MAX ||
        (len == 1 && name[0] == '.') ||
        (len == 2 && name[0] == '.' && name[1] == '.')) {
        return false;
    }
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c == '/' || vfs_is_win_illegal_ascii(c)) {
            return false;
        }
    }
    return true;
}

static void vfs_evict_slot_anchors_and_dirs(VirtIOFSPosix *fs,
                                            VirtIOFSShareSlot *slot)
{
    VirtIOFSInode *ri = vfs_slot_ref_root_inode(slot);

    /* Close share root anchor immediately (or on unpin if an op holds it) */
    if (ri) {
        int close_fd = -1;
        qemu_mutex_lock(&ri->lock);
        if (ri->anchor_fd >= 0) {
            if (ri->fd_pins == 0) {
                close_fd = ri->anchor_fd;
                ri->anchor_fd = -1;
            } else {
                ri->close_on_unpin = true;
            }
        }
        qemu_mutex_unlock(&ri->lock);
        if (close_fd >= 0) {
            close(close_fd);
        }
        vfs_inode_unref(fs, ri);
    }

    /* Close all non-pinned Tier-1 anchor FDs belonging to this revoked slot */
    for (;;) {
        int fds[32];
        int n = 0;
        VirtIOFSInode *cur, *next;

        qemu_mutex_lock(&fs->fd_lru_lock);
        QTAILQ_FOREACH_SAFE(cur, &fs->tier1_lru, t1_lru_entry, next) {
            if (cur->slot != slot) {
                continue;
            }
            if (n >= 32) {
                break;
            }
            if (qemu_mutex_trylock(&cur->lock) == 0) {
                if (cur->anchor_fd >= 0) {
                    if (cur->fd_pins == 0) {
                        fds[n++] = cur->anchor_fd;
                        cur->anchor_fd = -1;
                        QTAILQ_REMOVE(&fs->tier1_lru, cur, t1_lru_entry);
                        cur->in_t1_lru = false;
                        vfs_tier1_count_dec(fs);
                    } else {
                        cur->close_on_unpin = true;
                    }
                }
                qemu_mutex_unlock(&cur->lock);
            }
        }
        qemu_mutex_unlock(&fs->fd_lru_lock);

        for (int i = 0; i < n; i++) {
            close(fds[i]);
        }
        if (n < 32) {
            break;
        }
    }

    /* Mark open dir handles for this slot closed and clear cached entries */
    GPtrArray *dhs = g_ptr_array_new();
    VirtIOFSDirHandle *dh;
    qemu_mutex_lock(&slot->slot_handles_lock);
    QLIST_FOREACH(dh, &slot->open_dir_handles, slot_entry) {
        g_ptr_array_add(dhs, vfs_dir_handle_ref(dh));
    }
    qemu_mutex_unlock(&slot->slot_handles_lock);

    for (guint i = 0; i < dhs->len; i++) {
        dh = g_ptr_array_index(dhs, i);
        qemu_mutex_lock(&dh->lock);
        dh->force_closed = true;
        vfs_dir_entries_free(dh->entries, dh->count);
        dh->entries = NULL;
        dh->count = 0;
        dh->snapshot_valid = false;
        qemu_mutex_unlock(&dh->lock);
        vfs_dir_handle_unref(fs, dh);
    }
    g_ptr_array_unref(dhs);
}

static void vfs_force_close_slot_handles(VirtIOFSPosix *fs,
                                         VirtIOFSShareSlot *slot)
{
    GPtrArray *handles = g_ptr_array_new();
    VirtIOFSHandle *h;
    size_t i;

    qemu_mutex_lock(&slot->slot_handles_lock);
    QLIST_FOREACH(h, &slot->open_handles, slot_entry) {
        g_ptr_array_add(handles, vfs_handle_ref(h));
    }
    qemu_mutex_unlock(&slot->slot_handles_lock);

    for (i = 0; i < handles->len; i++) {
        h = g_ptr_array_index(handles, i);
        vfs_handle_close_fd(fs, h, true);
        vfs_handle_unref(fs, h);
    }
    g_ptr_array_unref(handles);
}

uint32_t virtio_fs_posix_reap_revoked(VirtIOFSPosix *fs, bool force)
{
    int64_t now = vfs_now_ns();
    GPtrArray *expired = g_ptr_array_new();
    uint32_t remaining = 0;
    VirtIOFSShareSlot *slot, *next;
    size_t i;

    pthread_rwlock_wrlock(&fs->shares_rwlock);
    QLIST_FOREACH_SAFE(slot, &fs->revoked_shares, revoked_next, next) {
        uint32_t open_cnt;
        qemu_mutex_lock(&slot->slot_handles_lock);
        open_cnt = slot->open_handle_count;
        qemu_mutex_unlock(&slot->slot_handles_lock);

        if (force || open_cnt == 0 || now >= slot->revoked_deadline_ns) {
            QLIST_REMOVE(slot, revoked_next);
            /* Move list's ref into expired array */
            g_ptr_array_add(expired, slot);
        } else {
            remaining++;
        }
    }
    pthread_rwlock_unlock(&fs->shares_rwlock);

    for (i = 0; i < expired->len; i++) {
        VirtIOFSInode *ri;
        slot = g_ptr_array_index(expired, i);
        vfs_evict_slot_anchors_and_dirs(fs, slot);
        vfs_force_close_slot_handles(fs, slot);
        ri = vfs_slot_steal_root_inode(slot);
        if (ri) {
            uint32_t sidx = (uint32_t)(ri->nodeid & (VFS_INODE_SHARDS - 1));
            uint32_t bidx = (uint32_t)(vfs_hash_u64(ri->nodeid) &
                                       (VFS_INODE_BUCKETS - 1));
            VirtIOFSInodeShard *shard = &fs->id_shards[sidx];
            VirtIOFSInode **pp;
            bool removed = false;

            qemu_mutex_lock(&shard->lock);
            for (pp = &shard->buckets[bidx]; *pp != NULL; pp = &(*pp)->next_id) {
                if (*pp == ri) {
                    *pp = ri->next_id;
                    ri->next_id = NULL;
                    ri->in_id_table = false;
                    removed = true;
                    break;
                }
            }
            qemu_mutex_unlock(&shard->lock);
            vfs_inode_remove_from_dev_ino(fs, ri);
            if (removed) {
                vfs_inode_unref(fs, ri); /* table ref */
            }
            vfs_inode_unref(fs, ri); /* slot->root_inode ref */
        }
        vfs_slot_unref(slot); /* revoked_shares list ref */
    }
    g_ptr_array_unref(expired);
    return remaining;
}

typedef struct PreparedShare {
    char *name;
    char *canon_path;
    int fd;
    struct stat st;
    bool read_only;
    bool case_sensitive;
    bool is_local;
} PreparedShare;

static void vfs_prepared_share_free(PreparedShare *ps)
{
    if (ps->fd >= 0) {
        close(ps->fd);
        ps->fd = -1;
    }
    g_free(ps->name);
    g_free(ps->canon_path);
}

int virtio_fs_posix_update_shares(VirtIOFSPosix *fs,
                                  const VirtIOFSShareSpec *specs,
                                  size_t count,
                                  VirtIOFSUpdateResult *out_res,
                                  char **err_msg)
{
    PreparedShare *prep = NULL;
    VirtIOFSShareSlot **new_slots = NULL;
    GPtrArray *newly_revoked = NULL;
    size_t i, j;
    int64_t now = vfs_now_ns();
    uint32_t pending = 0;

    if (err_msg) {
        *err_msg = NULL;
    }

    if (count > 0) {
        prep = g_new0(PreparedShare, count);
        for (i = 0; i < count; i++) {
            prep[i].fd = -1;
        }
    }

    /* Validate and open new directories OUTSIDE shares_rwlock */
    for (i = 0; i < count; i++) {
        char resolved[PATH_MAX];
        long cs;

        if (!vfs_validate_share_name(specs[i].name)) {
            if (err_msg) {
                *err_msg = g_strdup_printf("Invalid share name '%s'",
                                           specs[i].name ? specs[i].name : "");
            }
            goto fail_prep;
        }
        for (j = 0; j < i; j++) {
            if (g_ascii_strcasecmp(specs[i].name, specs[j].name) == 0) {
                if (err_msg) {
                    *err_msg = g_strdup_printf("Duplicate share name '%s'",
                                               specs[i].name);
                }
                goto fail_prep;
            }
        }
        if (!specs[i].path || !realpath(specs[i].path, resolved)) {
            int err = specs[i].path ? errno : EINVAL;
            if (err_msg) {
                *err_msg = g_strdup_printf("Cannot resolve share path '%s': %s",
                                           specs[i].path ? specs[i].path : "",
                                           g_strerror(err));
            }
            goto fail_prep;
        }
        prep[i].fd = open(resolved, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (prep[i].fd < 0) {
            int err = errno;
            if (err_msg) {
                *err_msg = g_strdup_printf("Cannot open share directory '%s': %s",
                                           resolved, g_strerror(err));
            }
            goto fail_prep;
        }
        if (fstat(prep[i].fd, &prep[i].st) != 0 || !S_ISDIR(prep[i].st.st_mode)) {
            if (err_msg) {
                *err_msg = g_strdup_printf("Share path '%s' is not a directory",
                                           resolved);
            }
            goto fail_prep;
        }
#ifdef _PC_CASE_SENSITIVE
        cs = fpathconf(prep[i].fd, _PC_CASE_SENSITIVE);
        prep[i].case_sensitive = (cs > 0);
#else
        prep[i].case_sensitive = true;
#endif
#ifdef __APPLE__
        {
            struct statfs sfs;
            prep[i].is_local = (fstatfs(prep[i].fd, &sfs) == 0 &&
                                (sfs.f_flags & MNT_LOCAL) != 0);
        }
#else
        prep[i].is_local = true;
#endif
        prep[i].name = g_strdup(specs[i].name);
        prep[i].canon_path = g_strdup(resolved);
        prep[i].read_only = specs[i].read_only;
    }

    if (count > 0) {
        new_slots = g_new0(VirtIOFSShareSlot *, count);
    }
    newly_revoked = g_ptr_array_new();

    pthread_rwlock_wrlock(&fs->shares_rwlock);

    bool *old_matched = fs->active_share_count ?
                        g_new0(bool, fs->active_share_count) : NULL;

    for (i = 0; i < count; i++) {
        VirtIOFSShareSlot *reused = NULL;

        /*
         * Reuse existing slot ONLY if (name, dev, ino, read_only) match
         * identically. Any rw -> ro or ro -> rw change revokes the old slot
         * so stale writable handles cannot bypass read-only enforcement.
         */
        for (j = 0; j < fs->active_share_count; j++) {
            VirtIOFSShareSlot *old = fs->active_shares[j];
            if (!old_matched[j] &&
                strcmp(old->name, prep[i].name) == 0 &&
                old->root_dev == prep[i].st.st_dev &&
                old->root_ino == prep[i].st.st_ino &&
                old->read_only == prep[i].read_only) {
                old_matched[j] = true;
                reused = vfs_slot_ref(old);
                break;
            }
        }

        if (reused) {
            /* Update canonical path text if symlink target name changed */
            g_free(reused->host_path);
            reused->host_path = g_steal_pointer(&prep[i].canon_path);
            new_slots[i] = reused;
        } else {
            VirtIOFSShareSlot *slot = g_new0(VirtIOFSShareSlot, 1);
            VirtIOFSInode *ri = g_new0(VirtIOFSInode, 1);
            uint32_t id_sidx, id_bidx;
            uint64_t dh;
            uint32_t d_sidx, d_bidx;

            slot->refcount = 1; /* active_shares ownership */
            slot->slot_id = ++fs->next_slot_id;
            slot->name = g_steal_pointer(&prep[i].name);
            slot->host_path = g_steal_pointer(&prep[i].canon_path);
            slot->root_dev = prep[i].st.st_dev;
            slot->root_ino = prep[i].st.st_ino;
            slot->read_only = prep[i].read_only;
            slot->case_sensitive = prep[i].case_sensitive;
            slot->is_local = prep[i].is_local;
            qemu_mutex_init(&slot->slot_handles_lock);
            QLIST_INIT(&slot->open_handles);
            QLIST_INIT(&slot->open_dir_handles);

            ri->refcount = 2; /* 1 for id_table + 1 for slot->root_inode */
            ri->nodeid = qatomic_fetch_inc(&fs->next_nodeid);
            ri->generation = qatomic_fetch_inc(&fs->next_generation);
            ri->slot = vfs_slot_ref(slot);
            ri->dev = slot->root_dev;
            ri->ino = slot->root_ino;
            ri->file_type = S_IFDIR;
            ri->is_share_root = true;
            ri->nlookup = 1;
            qemu_mutex_init(&ri->lock);
            ri->parent_nodeid = FUSE_ROOT_ID;
            ri->name = g_strdup(slot->name);
            ri->anchor_fd = prep[i].fd;
            prep[i].fd = -1;
            qatomic_inc(&fs->active_inodes);

            slot->root_nodeid = ri->nodeid;
            slot->root_inode = ri;

            id_sidx = (uint32_t)(ri->nodeid & (VFS_INODE_SHARDS - 1));
            id_bidx = (uint32_t)(vfs_hash_u64(ri->nodeid) &
                                 (VFS_INODE_BUCKETS - 1));
            dh = vfs_hash_dev_ino(slot->slot_id, ri->dev, ri->ino);
            d_sidx = (uint32_t)(dh & (VFS_INODE_SHARDS - 1));
            d_bidx = (uint32_t)((dh >> 6) & (VFS_INODE_BUCKETS - 1));

            qemu_mutex_lock(&fs->id_shards[id_sidx].lock);
            qemu_mutex_lock(&fs->dev_ino_shards[d_sidx].lock);
            ri->next_id = fs->id_shards[id_sidx].buckets[id_bidx];
            fs->id_shards[id_sidx].buckets[id_bidx] = ri;
            ri->in_id_table = true;
            ri->next_dev_ino = fs->dev_ino_shards[d_sidx].buckets[d_bidx];
            fs->dev_ino_shards[d_sidx].buckets[d_bidx] = ri;
            ri->in_dev_ino_table = true;
            qemu_mutex_unlock(&fs->dev_ino_shards[d_sidx].lock);
            qemu_mutex_unlock(&fs->id_shards[id_sidx].lock);

            new_slots[i] = slot;
        }
    }

    /* Revoke unmatched old slots */
    for (j = 0; j < fs->active_share_count; j++) {
        VirtIOFSShareSlot *old = fs->active_shares[j];
        if (!old_matched[j]) {
            qatomic_set(&old->revoked, true);
            old->revoked_deadline_ns = now + fs->revoked_grace_ns;
            /* Transfer active_shares ref to revoked_shares list */
            QLIST_INSERT_HEAD(&fs->revoked_shares, old, revoked_next);
            g_ptr_array_add(newly_revoked, vfs_slot_ref(old));
        } else {
            /* Drop old active_shares array ref (new_slots holds a ref) */
            vfs_slot_unref(old);
        }
    }

    g_free(old_matched);
    g_free(fs->active_shares);
    fs->active_shares = new_slots;
    fs->active_share_count = count;
    fs->shares_generation++;
    {
        bool all_local = true;
        for (i = 0; i < count; i++) {
            if (!new_slots[i]->is_local) {
                all_local = false;
                break;
            }
        }
        qatomic_set(&fs->all_shares_local, all_local);
    }

    if (out_res) {
        out_res->generation = fs->shares_generation;
        out_res->count = (uint32_t)count;
    }

    pthread_rwlock_unlock(&fs->shares_rwlock);

    /* Immediately close anchor FDs & dir handles on revoked slots */
    for (i = 0; i < newly_revoked->len; i++) {
        VirtIOFSShareSlot *old = g_ptr_array_index(newly_revoked, i);
        vfs_evict_slot_anchors_and_dirs(fs, old);
        vfs_slot_unref(old);
    }
    g_ptr_array_unref(newly_revoked);

    /* Immediately reap any revoked slot with 0 open file handles */
    pending = virtio_fs_posix_reap_revoked(fs, false);
    if (out_res) {
        out_res->revoked_pending = pending;
    }

    for (i = 0; i < count; i++) {
        vfs_prepared_share_free(&prep[i]);
    }
    g_free(prep);
    return 0;

fail_prep:
    for (i = 0; i < count; i++) {
        vfs_prepared_share_free(&prep[i]);
    }
    g_free(prep);
    return -EINVAL;
}

VirtIOFSShareSnapshot *virtio_fs_posix_query_shares(VirtIOFSPosix *fs,
                                                    size_t *out_count)
{
    VirtIOFSShareSnapshot *snaps = NULL;
    size_t i;

    pthread_rwlock_rdlock(&fs->shares_rwlock);
    *out_count = fs->active_share_count;
    if (fs->active_share_count > 0) {
        snaps = g_new0(VirtIOFSShareSnapshot, fs->active_share_count);
        for (i = 0; i < fs->active_share_count; i++) {
            VirtIOFSShareSlot *s = fs->active_shares[i];
            snaps[i].name = g_strdup(s->name);
            snaps[i].path = g_strdup(s->host_path);
            snaps[i].read_only = s->read_only;
            snaps[i].case_sensitive = s->case_sensitive;
            snaps[i].slot_id = s->slot_id;
            snaps[i].root_nodeid = s->root_nodeid;
        }
    }
    pthread_rwlock_unlock(&fs->shares_rwlock);
    return snaps;
}

void virtio_fs_posix_free_share_snapshots(VirtIOFSShareSnapshot *snaps,
                                          size_t count)
{
    size_t i;
    if (!snaps) {
        return;
    }
    for (i = 0; i < count; i++) {
        g_free(snaps[i].name);
        g_free(snaps[i].path);
    }
    g_free(snaps);
}

/* =========================================================================
 * Directory Snapshot Builder (macOS getattrlistbulk(2) + POSIX Fallback)
 * ========================================================================= */

static int vfs_build_virtual_root_snapshot(VirtIOFSPosix *fs,
                                           VirtIOFSDirHandle *dh)
{
    VirtIOFSDirEntry *entries = NULL;
    size_t nshares;
    size_t total;
    size_t i;
    size_t out_idx = 0;
    struct fuse_attr root_attr;

    vfs_fill_virtual_root_attr(fs, &root_attr);

    pthread_rwlock_rdlock(&fs->shares_rwlock);
    nshares = fs->active_share_count;
    total = 2 + nshares;
    entries = g_new0(VirtIOFSDirEntry, total);

    /* "." (cookie 1) */
    entries[out_idx].cookie = 1;
    entries[out_idx].guest_name = g_strdup(".");
    entries[out_idx].guest_namelen = 1;
    entries[out_idx].d_type = DT_DIR;
    entries[out_idx].ino = FUSE_ROOT_ID;
    entries[out_idx].attr = root_attr;
    entries[out_idx].is_dot = true;
    out_idx++;

    /* ".." (cookie 2) */
    entries[out_idx].cookie = 2;
    entries[out_idx].guest_name = g_strdup("..");
    entries[out_idx].guest_namelen = 2;
    entries[out_idx].d_type = DT_DIR;
    entries[out_idx].ino = FUSE_ROOT_ID;
    entries[out_idx].attr = root_attr;
    entries[out_idx].is_dotdot = true;
    out_idx++;

    for (i = 0; i < nshares; i++) {
        VirtIOFSShareSlot *s = fs->active_shares[i];
        VirtIOFSInode *ri = vfs_slot_ref_root_inode(s);
        struct stat st;
        int sfd = -1;
        VirtIOFSDirEntry *e = &entries[out_idx];
        size_t glen = 0;

        e->cookie = out_idx + 1;
        e->host_name = g_strdup(s->name);
        e->guest_name = virtio_fs_pua_host_to_guest(s->name, strlen(s->name),
                                                    &glen);
        e->guest_namelen = (uint32_t)glen;
        e->d_type = DT_DIR;
        e->dev = s->root_dev;
        e->ino = s->root_ino;
        e->is_share_entry = true;
        e->share_root_nodeid = s->root_nodeid;
        e->share_root_generation = ri ? ri->generation : 1;

        if (ri && vfs_inode_pin_anchor(fs, ri, &sfd) == 0) {
            if (fstat(sfd, &st) == 0) {
                vfs_stat_to_fuse_attr(&st, s->root_nodeid, &e->attr);
                if (s->read_only) {
                    e->attr.mode &= ~(uint32_t)0222;
                }
            }
            vfs_inode_unpin_anchor(fs, ri);
        } else {
            e->attr.ino = s->root_nodeid;
            e->attr.mode = S_IFDIR | (s->read_only ? 0555U : 0755U);
            e->attr.nlink = 2;
            e->attr.blksize = 4096;
        }
        vfs_inode_unref(fs, ri);
        out_idx++;
    }
    pthread_rwlock_unlock(&fs->shares_rwlock);

    vfs_dir_entries_free(dh->entries, dh->count);
    dh->entries = entries;
    dh->count = out_idx;
    dh->snapshot_valid = true;
    return 0;
}

static void vfs_dir_push_dot_entries(VirtIOFSInode *dir_inode,
                                     const struct stat *dir_st,
                                     GArray *arr)
{
    VirtIOFSDirEntry dot = {};
    VirtIOFSDirEntry dotdot = {};

    dot.cookie = 1;
    dot.guest_name = g_strdup(".");
    dot.guest_namelen = 1;
    dot.d_type = DT_DIR;
    dot.ino = dir_inode->nodeid;
    vfs_stat_to_fuse_attr(dir_st, dir_inode->nodeid, &dot.attr);
    if (dir_inode->slot->read_only) {
        dot.attr.mode &= ~(uint32_t)0222;
    }
    dot.is_dot = true;
    g_array_append_val(arr, dot);

    dotdot.cookie = 2;
    dotdot.guest_name = g_strdup("..");
    dotdot.guest_namelen = 2;
    dotdot.d_type = DT_DIR;
    dotdot.ino = dir_inode->is_share_root ? FUSE_ROOT_ID : dir_inode->parent_nodeid;
    dotdot.attr = dot.attr;
    dotdot.attr.ino = dotdot.ino;
    dotdot.is_dotdot = true;
    g_array_append_val(arr, dotdot);
}

static int vfs_scan_dir_posix_fallback(VirtIOFSInode *dir_inode,
                                       int scan_fd,
                                       GArray *arr)
{
    int dup_fd = dup(scan_fd);
    DIR *dirp;
    struct dirent *de;

    if (dup_fd < 0) {
        return -virtio_fs_darwin_errno_to_linux(errno);
    }
    lseek(dup_fd, 0, SEEK_SET);
    dirp = fdopendir(dup_fd);
    if (!dirp) {
        int err = errno;
        close(dup_fd);
        return -virtio_fs_darwin_errno_to_linux(err);
    }

    while ((de = readdir(dirp)) != NULL) {
        struct stat st;
        VirtIOFSDirEntry ent = {};
        size_t hlen = strlen(de->d_name);
        size_t glen = 0;

        if ((hlen == 1 && de->d_name[0] == '.') ||
            (hlen == 2 && de->d_name[0] == '.' && de->d_name[1] == '.')) {
            continue;
        }
        if (fstatat(scan_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            continue;
        }
        if (!vfs_mode_is_supported_type(st.st_mode)) {
            continue;
        }

        ent.cookie = arr->len + 1;
        ent.host_name = g_strdup(de->d_name);
        ent.guest_name = virtio_fs_pua_host_to_guest(de->d_name, hlen, &glen);
        ent.guest_namelen = (uint32_t)glen;
        ent.d_type = vfs_mode_to_dtype(st.st_mode);
        ent.dev = st.st_dev;
        ent.ino = st.st_ino;
        vfs_stat_to_fuse_attr(&st, 0, &ent.attr);
        if (dir_inode->slot->read_only) {
            ent.attr.mode &= ~(uint32_t)0222;
        }
        g_array_append_val(arr, ent);
    }

    closedir(dirp);
    return 0;
}

#ifdef __APPLE__
static int vfs_scan_dir_darwin_bulk(VirtIOFSInode *dir_inode,
                                    int scan_fd,
                                    dev_t fallback_dev,
                                    uint32_t fallback_blksize,
                                    GArray *arr,
                                    bool *out_fallback)
{
    struct attrlist al;
    g_autofree uint8_t *buf = g_malloc(VFS_BULK_BUF_SIZE);
    *out_fallback = false;

    memset(&al, 0, sizeof(al));
    al.bitmapcount = ATTR_BIT_MAP_COUNT;
    al.commonattr = ATTR_CMN_RETURNED_ATTRS |
                    ATTR_CMN_ERROR |
                    ATTR_CMN_NAME |
                    ATTR_CMN_DEVID |
                    ATTR_CMN_OBJTYPE |
                    ATTR_CMN_MODTIME |
                    ATTR_CMN_CHGTIME |
                    ATTR_CMN_ACCTIME |
                    ATTR_CMN_OWNERID |
                    ATTR_CMN_GRPID |
                    ATTR_CMN_ACCESSMASK |
                    ATTR_CMN_FILEID;
    al.dirattr = ATTR_DIR_LINKCOUNT;
    al.fileattr = ATTR_FILE_LINKCOUNT |
                  ATTR_FILE_ALLOCSIZE |
                  ATTR_FILE_DATALENGTH;

    for (;;) {
        int count = getattrlistbulk(scan_fd, &al, buf, VFS_BULK_BUF_SIZE, 0);
        if (count < 0) {
            int err = errno;
            if (err == EINTR) {
                continue;
            }
            if (err == ENOTSUP || err == EOPNOTSUPP || err == EINVAL) {
                *out_fallback = true;
                return 0;
            }
            return -virtio_fs_darwin_errno_to_linux(err);
        }
        if (count == 0) {
            break;
        }

        uint8_t *entry_ptr = buf;
        uint8_t *buf_end = buf + VFS_BULK_BUF_SIZE;

        for (int idx = 0; idx < count; idx++) {
            uint32_t rec_len = 0;
            uint8_t *entry_end;
            uint8_t *p;
            attribute_set_t ret_attrs = {};
            uint32_t entry_err = 0;
            const char *name_str = NULL;
            size_t name_len = 0;
            dev_t dev = fallback_dev;
            fsobj_type_t obj_type = VNON;
            struct timespec mtime = {}, ctime = {}, atime = {};
            uid_t uid = 0;
            gid_t gid = 0;
            uint32_t accessmask = 0;
            uint64_t fileid = 0;
            uint32_t nlink = 1;
            off_t allocsize = 0;
            off_t datalength = 0;
            mode_t mode = 0;

            if (entry_ptr + sizeof(uint32_t) > buf_end) {
                break;
            }
            memcpy(&rec_len, entry_ptr, sizeof(rec_len));
            if (rec_len < sizeof(uint32_t) + sizeof(attribute_set_t) ||
                entry_ptr + rec_len > buf_end) {
                break;
            }
            entry_end = entry_ptr + rec_len;
            p = entry_ptr + sizeof(uint32_t);
            entry_ptr = entry_end;

            /* 1. ATTR_CMN_RETURNED_ATTRS (always first after rec_len) */
            memcpy(&ret_attrs, p, sizeof(ret_attrs));
            p += sizeof(ret_attrs);

            /* 2. ATTR_CMN_ERROR (always second if present per getattrlistbulk(2)) */
            if (ret_attrs.commonattr & ATTR_CMN_ERROR) {
                if (p + sizeof(uint32_t) > entry_end) {
                    continue;
                }
                memcpy(&entry_err, p, sizeof(entry_err));
                p += sizeof(uint32_t);
            }

            /* 3. ATTR_CMN_NAME */
            if (ret_attrs.commonattr & ATTR_CMN_NAME) {
                attrreference_t nref = {};
                if (p + sizeof(nref) > entry_end) {
                    continue;
                }
                memcpy(&nref, p, sizeof(nref));
                if (nref.attr_dataoffset >= 0 &&
                    p + nref.attr_dataoffset <= entry_end &&
                    nref.attr_length <= (size_t)(entry_end - (p + nref.attr_dataoffset))) {
                    name_str = (const char *)(p + nref.attr_dataoffset);
                    name_len = strnlen(name_str, nref.attr_length);
                }
                p += sizeof(nref);
            }

            if (entry_err != 0 || !name_str || name_len == 0) {
                continue;
            }
            if ((name_len == 1 && name_str[0] == '.') ||
                (name_len == 2 && name_str[0] == '.' && name_str[1] == '.')) {
                continue;
            }

            /* Remaining commonattr fields in strictly ascending bit order */
            if (ret_attrs.commonattr & ATTR_CMN_DEVID) {
                if (p + sizeof(dev_t) > entry_end) {
                    continue;
                }
                memcpy(&dev, p, sizeof(dev_t));
                p += sizeof(dev_t);
            }
            if (ret_attrs.commonattr & ATTR_CMN_OBJTYPE) {
                if (p + sizeof(fsobj_type_t) > entry_end) {
                    continue;
                }
                memcpy(&obj_type, p, sizeof(fsobj_type_t));
                p += sizeof(fsobj_type_t);
            }
            if (ret_attrs.commonattr & ATTR_CMN_MODTIME) {
                if (p + sizeof(struct timespec) > entry_end) {
                    continue;
                }
                memcpy(&mtime, p, sizeof(struct timespec));
                p += sizeof(struct timespec);
            }
            if (ret_attrs.commonattr & ATTR_CMN_CHGTIME) {
                if (p + sizeof(struct timespec) > entry_end) {
                    continue;
                }
                memcpy(&ctime, p, sizeof(struct timespec));
                p += sizeof(struct timespec);
            }
            if (ret_attrs.commonattr & ATTR_CMN_ACCTIME) {
                if (p + sizeof(struct timespec) > entry_end) {
                    continue;
                }
                memcpy(&atime, p, sizeof(struct timespec));
                p += sizeof(struct timespec);
            }
            if (ret_attrs.commonattr & ATTR_CMN_OWNERID) {
                if (p + sizeof(uid_t) > entry_end) {
                    continue;
                }
                memcpy(&uid, p, sizeof(uid_t));
                p += sizeof(uid_t);
            }
            if (ret_attrs.commonattr & ATTR_CMN_GRPID) {
                if (p + sizeof(gid_t) > entry_end) {
                    continue;
                }
                memcpy(&gid, p, sizeof(gid_t));
                p += sizeof(gid_t);
            }
            if (ret_attrs.commonattr & ATTR_CMN_ACCESSMASK) {
                if (p + sizeof(uint32_t) > entry_end) {
                    continue;
                }
                memcpy(&accessmask, p, sizeof(uint32_t));
                p += sizeof(uint32_t);
            }
            if (ret_attrs.commonattr & ATTR_CMN_FILEID) {
                if (p + sizeof(uint64_t) > entry_end) {
                    continue;
                }
                memcpy(&fileid, p, sizeof(uint64_t));
                p += sizeof(uint64_t);
            }

            /* dirattr in ascending bit order (present only for VDIR) */
            if (ret_attrs.dirattr & ATTR_DIR_LINKCOUNT) {
                if (p + sizeof(uint32_t) > entry_end) {
                    continue;
                }
                memcpy(&nlink, p, sizeof(uint32_t));
                p += sizeof(uint32_t);
            }

            /*
             * fileattr in ascending bit order (omitted for VDIR!):
             * ATTR_FILE_LINKCOUNT (0x1) -> ATTR_FILE_ALLOCSIZE (0x4)
             *                           -> ATTR_FILE_DATALENGTH (0x200)
             */
            if (ret_attrs.fileattr & ATTR_FILE_LINKCOUNT) {
                if (p + sizeof(uint32_t) > entry_end) {
                    continue;
                }
                memcpy(&nlink, p, sizeof(uint32_t));
                p += sizeof(uint32_t);
            }
            if (ret_attrs.fileattr & ATTR_FILE_ALLOCSIZE) {
                if (p + sizeof(off_t) > entry_end) {
                    continue;
                }
                memcpy(&allocsize, p, sizeof(off_t));
                p += sizeof(off_t);
            }
            if (ret_attrs.fileattr & ATTR_FILE_DATALENGTH) {
                if (p + sizeof(off_t) > entry_end) {
                    continue;
                }
                memcpy(&datalength, p, sizeof(off_t));
                p += sizeof(off_t);
            }

            switch (obj_type) {
            case VREG:
                mode = S_IFREG | (accessmask & 07777);
                break;
            case VDIR:
                mode = S_IFDIR | (accessmask & 07777);
                if (nlink < 2) {
                    nlink = 2;
                }
                break;
            case VLNK:
                mode = S_IFLNK | (accessmask & 07777);
                break;
            default:
                /* Skip FIFO / device / socket nodes (CVE-2023-2861 hardening) */
                continue;
            }

            if (dir_inode->slot->read_only) {
                mode &= ~(mode_t)0222;
            }

            VirtIOFSDirEntry ent = {};
            size_t glen = 0;

            ent.cookie = arr->len + 1;
            ent.host_name = g_strndup(name_str, name_len);
            ent.guest_name = virtio_fs_pua_host_to_guest(name_str, name_len,
                                                         &glen);
            ent.guest_namelen = (uint32_t)glen;
            ent.d_type = vfs_mode_to_dtype(mode);
            ent.dev = dev;
            ent.ino = (ino_t)fileid;

            ent.attr.ino = fileid;
            ent.attr.size = (obj_type == VDIR) ? 0 : (uint64_t)datalength;
            ent.attr.blocks = (obj_type == VDIR) ? 0 : (uint64_t)(allocsize / 512);
            ent.attr.atime = (uint64_t)atime.tv_sec;
            ent.attr.atimensec = (uint32_t)atime.tv_nsec;
            ent.attr.mtime = (uint64_t)mtime.tv_sec;
            ent.attr.mtimensec = (uint32_t)mtime.tv_nsec;
            ent.attr.ctime = (uint64_t)ctime.tv_sec;
            ent.attr.ctimensec = (uint32_t)ctime.tv_nsec;
            ent.attr.mode = (uint32_t)mode;
            ent.attr.nlink = nlink;
            ent.attr.uid = (uint32_t)uid;
            ent.attr.gid = (uint32_t)gid;
            ent.attr.blksize = fallback_blksize ? fallback_blksize : 4096U;

            g_array_append_val(arr, ent);
        }
    }

    return 0;
}
#endif

static int vfs_build_dir_snapshot(VirtIOFSPosix *fs, VirtIOFSDirHandle *dh)
{
    VirtIOFSInode *dir_inode = dh->inode;
    int anchor_fd = -1;
    int scan_fd = -1;
    struct stat dir_st;
    GArray *arr;
    int rc;

    if (dh->is_virtual_root) {
        return vfs_build_virtual_root_snapshot(fs, dh);
    }

    if (dh->force_closed || qatomic_read(&dh->slot->revoked)) {
        return -VFS_LINUX_ESTALE;
    }

    rc = vfs_inode_pin_anchor(fs, dir_inode, &anchor_fd);
    if (rc < 0) {
        return rc;
    }

    /* Open independent O_RDONLY directory FD so scan never disturbs anchor_fd */
    scan_fd = openat(anchor_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    vfs_inode_unpin_anchor(fs, dir_inode);
    if (scan_fd < 0) {
        return -virtio_fs_darwin_errno_to_linux(errno);
    }

    if (fstat(scan_fd, &dir_st) != 0) {
        int err = errno;
        close(scan_fd);
        return -virtio_fs_darwin_errno_to_linux(err);
    }

    arr = g_array_new(FALSE, TRUE, sizeof(VirtIOFSDirEntry));
    vfs_dir_push_dot_entries(dir_inode, &dir_st, arr);

#ifdef __APPLE__
    {
        bool need_fallback = false;
        rc = vfs_scan_dir_darwin_bulk(dir_inode, scan_fd, dir_st.st_dev,
                                      (uint32_t)dir_st.st_blksize, arr,
                                      &need_fallback);
        if (rc == 0 && need_fallback) {
            /* Reset to just "." and ".." before POSIX fallback */
            for (guint k = 2; k < arr->len; k++) {
                VirtIOFSDirEntry *e = &g_array_index(arr, VirtIOFSDirEntry, k);
                g_free(e->host_name);
                g_free(e->guest_name);
            }
            g_array_set_size(arr, 2);
            rc = vfs_scan_dir_posix_fallback(dir_inode, scan_fd, arr);
        }
    }
#else
    rc = vfs_scan_dir_posix_fallback(dir_inode, scan_fd, arr);
#endif

    close(scan_fd);

    if (rc < 0) {
        size_t len = arr->len;
        VirtIOFSDirEntry *raw = (VirtIOFSDirEntry *)g_array_free(arr, FALSE);
        vfs_dir_entries_free(raw, len);
        return rc;
    }

    vfs_dir_entries_free(dh->entries, dh->count);
    dh->count = arr->len;
    dh->entries = (VirtIOFSDirEntry *)g_array_free(arr, FALSE);
    dh->snapshot_valid = true;
    return 0;
}

/* =========================================================================
 * SG I/O Helpers (Zero-Copy preadv/pwritev Chunked at IOV_MAX)
 * ========================================================================= */

static size_t vfs_write_reply_header(const struct iovec *in_sg,
                                     unsigned int in_num,
                                     uint64_t unique,
                                     int32_t linux_err,
                                     size_t payload_len)
{
    struct fuse_out_header out_hdr;
    size_t total = sizeof(out_hdr) + (linux_err == 0 ? payload_len : 0);

    out_hdr.len = (uint32_t)total;
    out_hdr.error = (linux_err == 0) ? 0 : -abs(linux_err);
    out_hdr.unique = unique;

    if (iov_from_buf(in_sg, in_num, 0, &out_hdr, sizeof(out_hdr)) <
        sizeof(out_hdr)) {
        return 0;
    }
    return total;
}

static size_t vfs_reply_buf(const struct iovec *in_sg, unsigned int in_num,
                            uint64_t unique, const void *buf, size_t len)
{
    if (len > 0) {
        size_t copied = iov_from_buf(in_sg, in_num,
                                     sizeof(struct fuse_out_header), buf, len);
        if (copied < len) {
            return vfs_write_reply_header(in_sg, in_num, unique,
                                          VFS_LINUX_EIO, 0);
        }
    }
    return vfs_write_reply_header(in_sg, in_num, unique, 0, len);
}

static size_t vfs_reply_err(const struct iovec *in_sg, unsigned int in_num,
                            uint64_t unique, int32_t linux_err)
{
    return vfs_write_reply_header(in_sg, in_num, unique, linux_err, 0);
}

static unsigned int vfs_coalesce_iov(struct iovec *iov, unsigned int cnt)
{
    unsigned int out = 0;
    unsigned int i;

    for (i = 0; i < cnt; i++) {
        if (iov[i].iov_len == 0) {
            continue;
        }
        if (out > 0 &&
            (uint8_t *)iov[out - 1].iov_base + iov[out - 1].iov_len ==
            (uint8_t *)iov[i].iov_base &&
            iov[out - 1].iov_len <= SSIZE_MAX - iov[i].iov_len) {
            iov[out - 1].iov_len += iov[i].iov_len;
        } else {
            if (out != i) {
                iov[out] = iov[i];
            }
            out++;
        }
    }
    return out;
}

/*
 * Zero-copy preadv() directly into in_sg starting at byte offset skip_bytes,
 * reading up to req_len bytes at 64-bit file offset.
 */
static ssize_t vfs_preadv_sg(int fd, const struct iovec *sg,
                             unsigned int sg_num, size_t skip_bytes,
                             size_t req_len, uint64_t file_off)
{
    struct iovec chunk[VFS_MAX_IOV_CHUNK];
    size_t total_read = 0;
    size_t sg_off = skip_bytes;

    while (total_read < req_len) {
        size_t rem = req_len - total_read;
        unsigned int cnt = iov_copy(chunk, VFS_MAX_IOV_CHUNK,
                                    sg, sg_num, sg_off, rem);
        ssize_t n;

        cnt = vfs_coalesce_iov(chunk, cnt);
        if (cnt == 0) {
            break;
        }
        do {
            if (cnt == 1) {
                n = pread(fd, chunk[0].iov_base, chunk[0].iov_len,
                          (off_t)(file_off + total_read));
            } else {
                n = preadv(fd, chunk, (int)cnt, (off_t)(file_off + total_read));
            }
        } while (n < 0 && errno == EINTR);

        if (n < 0) {
            if (total_read > 0) {
                break;
            }
            return -virtio_fs_darwin_errno_to_linux(errno);
        }
        if (n == 0) {
            break; /* EOF */
        }
        total_read += (size_t)n;
        sg_off += (size_t)n;
    }

    return (ssize_t)total_read;
}

/*
 * Zero-copy pwritev() directly from out_sg starting at byte offset skip_bytes,
 * writing up to req_len bytes at 64-bit file offset.
 */
static ssize_t vfs_pwritev_sg(int fd, const struct iovec *sg,
                              unsigned int sg_num, size_t skip_bytes,
                              size_t req_len, uint64_t file_off)
{
    struct iovec chunk[VFS_MAX_IOV_CHUNK];
    size_t total_written = 0;
    size_t sg_off = skip_bytes;

    while (total_written < req_len) {
        size_t rem = req_len - total_written;
        unsigned int cnt = iov_copy(chunk, VFS_MAX_IOV_CHUNK,
                                    sg, sg_num, sg_off, rem);
        ssize_t n;

        cnt = vfs_coalesce_iov(chunk, cnt);
        if (cnt == 0) {
            break;
        }
        do {
            if (cnt == 1) {
                n = pwrite(fd, chunk[0].iov_base, chunk[0].iov_len,
                           (off_t)(file_off + total_written));
            } else {
                n = pwritev(fd, chunk, (int)cnt,
                            (off_t)(file_off + total_written));
            }
        } while (n < 0 && errno == EINTR);

        if (n < 0) {
            if (total_written > 0) {
                break;
            }
            return -virtio_fs_darwin_errno_to_linux(errno);
        }
        if (n == 0) {
            break;
        }
        total_written += (size_t)n;
        sg_off += (size_t)n;
    }

    return (ssize_t)total_written;
}

/* =========================================================================
 * Helper: Extract NUL-terminated strings from out_sg
 * ========================================================================= */

static char *vfs_read_cstr_from_sg(const struct iovec *out_sg,
                                   unsigned int out_num,
                                   size_t offset, size_t max_bytes,
                                   size_t *out_len)
{
    size_t avail = iov_size(out_sg, out_num);
    size_t to_read;
    char *buf;
    size_t slen;

    if (offset >= avail) {
        return NULL;
    }
    to_read = MIN(avail - offset, max_bytes);
    if (to_read == 0) {
        return NULL;
    }
    buf = g_malloc(to_read + 1);
    iov_to_buf(out_sg, out_num, offset, buf, to_read);
    buf[to_read] = '\0';
    slen = strlen(buf);
    if (out_len) {
        *out_len = slen;
    }
    return buf;
}

/*
 * Try fstatat(dirfd, name, AT_SYMLINK_NOFOLLOW); on Darwin non-ASCII ENOENT,
 * try NFD normalization once for HFS+/case-sensitive APFS compatibility.
 */
static int vfs_fstatat_nfd_fallback(int dirfd, const char *host_name,
                                    struct stat *st, char **matched_name)
{
    if (fstatat(dirfd, host_name, st, AT_SYMLINK_NOFOLLOW) == 0) {
        return 0;
    }
    int err = errno;
#ifdef __APPLE__
    if (err == ENOENT) {
        bool non_ascii = false;
        for (const unsigned char *p = (const unsigned char *)host_name; *p; p++) {
            if (*p >= 0x80) {
                non_ascii = true;
                break;
            }
        }
        if (non_ascii && g_utf8_validate(host_name, -1, NULL)) {
            char *nfd = g_utf8_normalize(host_name, -1, G_NORMALIZE_NFD);
            if (nfd && strcmp(nfd, host_name) != 0 &&
                fstatat(dirfd, nfd, st, AT_SYMLINK_NOFOLLOW) == 0) {
                if (matched_name) {
                    *matched_name = nfd;
                    return 0;
                }
                g_free(nfd);
                return 0;
            }
            g_free(nfd);
        }
    }
#endif
    return -virtio_fs_darwin_errno_to_linux(err);
}

/* Lookup a share by name under virtual root (case-insensitive for Windows). */
static VirtIOFSShareSlot *vfs_find_share_by_name(VirtIOFSPosix *fs,
                                                 const char *name)
{
    VirtIOFSShareSlot *found = NULL;
    size_t i;

    pthread_rwlock_rdlock(&fs->shares_rwlock);
    for (i = 0; i < fs->active_share_count; i++) {
        if (strcmp(fs->active_shares[i]->name, name) == 0) {
            found = vfs_slot_ref(fs->active_shares[i]);
            break;
        }
    }
    if (!found) {
        for (i = 0; i < fs->active_share_count; i++) {
            if (g_ascii_strcasecmp(fs->active_shares[i]->name, name) == 0) {
                found = vfs_slot_ref(fs->active_shares[i]);
                break;
            }
        }
    }
    pthread_rwlock_unlock(&fs->shares_rwlock);
    return found;
}

/* Mark any cached child inode (matching parent+name or dev+ino) as unlinked */
static void vfs_mark_inode_unlinked_by_stat(VirtIOFSPosix *fs,
                                            VirtIOFSShareSlot *slot,
                                            const struct stat *st)
{
    uint64_t h = vfs_hash_dev_ino(slot->slot_id, st->st_dev, st->st_ino);
    uint32_t d_sidx = (uint32_t)(h & (VFS_INODE_SHARDS - 1));
    uint32_t d_bidx = (uint32_t)((h >> 6) & (VFS_INODE_BUCKETS - 1));
    VirtIOFSInodeShard *dshard = &fs->dev_ino_shards[d_sidx];
    VirtIOFSInode *found = NULL;

    qemu_mutex_lock(&dshard->lock);
    for (found = dshard->buckets[d_bidx]; found != NULL;
         found = found->next_dev_ino) {
        if (found->slot->slot_id == slot->slot_id &&
            found->dev == st->st_dev &&
            found->ino == st->st_ino) {
            vfs_inode_ref(found);
            break;
        }
    }
    qemu_mutex_unlock(&dshard->lock);

    if (found) {
        qemu_mutex_lock(&found->lock);
        found->unlinked = true;
        qemu_mutex_unlock(&found->lock);
        vfs_inode_remove_from_dev_ino(fs, found);
        vfs_inode_unref(fs, found);
    }
}

/* =========================================================================
 * FUSE Opcode Handlers
 * ========================================================================= */

static void vfs_reset_session_locked(VirtIOFSPosix *fs);

static size_t vfs_op_init(VirtIOFSPosix *fs, const struct fuse_in_header *hdr,
                          const struct iovec *out_sg, unsigned int out_num,
                          const struct iovec *in_sg, unsigned int in_num)
{
    struct fuse_init_in in = {};
    struct fuse_init_out out = {};
    uint32_t want_flags;
    uint32_t max_write;

    if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in,
                   offsetof(struct fuse_init_in, flags2)) <
        offsetof(struct fuse_init_in, flags2)) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    /* Caller holds session_rwlock (wrlock): idempotent FUSE_INIT teardown */
    bool was_init;
    qemu_mutex_lock(&fs->init_lock);
    was_init = fs->fuse_initialized;
    qemu_mutex_unlock(&fs->init_lock);
    if (was_init) {
        vfs_reset_session_locked(fs);
    }

    qemu_mutex_lock(&fs->init_lock);
    if (in.major != FUSE_KERNEL_VERSION) {
        out.major = FUSE_KERNEL_VERSION;
        out.minor = 31;
        qemu_mutex_unlock(&fs->init_lock);
        return vfs_reply_buf(in_sg, in_num, hdr->unique, &out, sizeof(out));
    }

    want_flags = FUSE_ASYNC_READ |
                 FUSE_ATOMIC_O_TRUNC |
                 FUSE_BIG_WRITES |
                 FUSE_DONT_MASK |
                 FUSE_AUTO_INVAL_DATA |
                 FUSE_DO_READDIRPLUS |
                 FUSE_READDIRPLUS_AUTO |
                 FUSE_PARALLEL_DIROPS |
                 FUSE_MAX_PAGES;

    max_write = fs->max_write;
    if (max_write < 4096) {
        max_write = VIRTIO_FS_DEFAULT_MAX_WRITE;
    }

    out.major = FUSE_KERNEL_VERSION;
    out.minor = MIN(in.minor, 31U);
    out.max_readahead = in.max_readahead ? MIN(in.max_readahead, max_write) : max_write;
    out.flags = in.flags & want_flags;
    out.max_background = 64;
    out.congestion_threshold = 48;
    out.max_write = max_write;
    out.time_gran = 1;
    out.max_pages = (uint16_t)MIN(max_write / 4096U, 1024U);

    fs->negotiated_minor = out.minor;
    fs->negotiated_max_write = max_write;
    fs->fuse_initialized = true;
    qemu_mutex_unlock(&fs->init_lock);

    return vfs_reply_buf(in_sg, in_num, hdr->unique, &out, sizeof(out));
}

static size_t vfs_op_destroy(VirtIOFSPosix *fs,
                             const struct fuse_in_header *hdr,
                             const struct iovec *in_sg, unsigned int in_num)
{
    /* Caller holds session_rwlock (wrlock) */
    vfs_reset_session_locked(fs);
    return vfs_reply_buf(in_sg, in_num, hdr->unique, NULL, 0);
}

static size_t vfs_op_lookup(VirtIOFSPosix *fs, const struct fuse_in_header *hdr,
                            const struct iovec *out_sg, unsigned int out_num,
                            const struct iovec *in_sg, unsigned int in_num)
{
    size_t raw_len = 0;
    g_autofree char *raw_name = vfs_read_cstr_from_sg(out_sg, out_num,
                                                      sizeof(*hdr),
                                                      NAME_MAX * 3 + 1,
                                                      &raw_len);
    int32_t perr = 0;
    g_autofree char *host_name = NULL;
    struct fuse_entry_out out = {};

    if (!raw_name || raw_len == 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    host_name = virtio_fs_pua_guest_to_host(raw_name, raw_len, false, &perr);
    if (!host_name) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, perr);
    }

    /* Virtual root "/": resolve to ShareSlot root inode (entry_valid=0, attr_valid=0) */
    if (hdr->nodeid == FUSE_ROOT_ID) {
        VirtIOFSShareSlot *slot = vfs_find_share_by_name(fs, host_name);
        VirtIOFSInode *ri = vfs_slot_ref_root_inode(slot);
        struct stat st;
        int sfd = -1;
        int rc;

        if (!slot || !ri) {
            vfs_inode_unref(fs, ri);
            vfs_slot_unref(slot);
            return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOENT);
        }

        rc = vfs_inode_pin_anchor(fs, ri, &sfd);
        if (rc < 0) {
            vfs_inode_unref(fs, ri);
            vfs_slot_unref(slot);
            return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
        }
        if (fstat(sfd, &st) != 0) {
            int err = errno;
            vfs_inode_unpin_anchor(fs, ri);
            vfs_inode_unref(fs, ri);
            vfs_slot_unref(slot);
            return vfs_reply_err(in_sg, in_num, hdr->unique,
                                 virtio_fs_darwin_errno_to_linux(err));
        }
        vfs_inode_unpin_anchor(fs, ri);

        qatomic_inc(&ri->nlookup);
        out.nodeid = ri->nodeid;
        out.generation = ri->generation;
        out.entry_valid = 0;
        out.attr_valid = 0;
        vfs_stat_to_fuse_attr(&st, ri->nodeid, &out.attr);
        if (slot->read_only) {
            out.attr.mode &= ~(uint32_t)0222;
        }
        vfs_inode_unref(fs, ri);
        vfs_slot_unref(slot);
        return vfs_reply_buf(in_sg, in_num, hdr->unique, &out, sizeof(out));
    }

    /* Regular directory lookup */
    VirtIOFSInode *parent = vfs_inode_get(fs, hdr->nodeid);
    int parent_fd = -1;
    struct stat st;
    g_autofree char *matched_nfd = NULL;
    const char *final_name;
    int anchor_fd = -1;
    VirtIOFSInode *child;
    int rc;

    if (!parent) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOENT);
    }
    if (!S_ISDIR(parent->file_type)) {
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOTDIR);
    }
    rc = vfs_inode_pin_anchor(fs, parent, &parent_fd);
    if (rc < 0) {
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }

    rc = vfs_fstatat_nfd_fallback(parent_fd, host_name, &st, &matched_nfd);
    if (rc < 0) {
        vfs_inode_unpin_anchor(fs, parent);
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }
    if (!vfs_mode_is_supported_type(st.st_mode)) {
        vfs_inode_unpin_anchor(fs, parent);
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENXIO);
    }

    final_name = matched_nfd ? matched_nfd : host_name;
    /* Pre-open anchor FD for directories (hot for subsequent lookups); files lazy-open on demand */
    if (S_ISDIR(st.st_mode)) {
        if (fs->tier1_fd_limit > 1) {
            vfs_tier1_evict_to(fs, fs->tier1_fd_limit - 1);
        }
        int afd = openat(parent_fd, final_name, VFS_ANCHOR_FLAGS);
        if (afd >= 0) {
            struct stat ast;
            if (fstat(afd, &ast) == 0 &&
                ast.st_dev == st.st_dev && ast.st_ino == st.st_ino) {
                anchor_fd = afd;
            } else {
                close(afd);
            }
        }
    }
    vfs_inode_unpin_anchor(fs, parent);

    child = vfs_inode_lookup_or_create(fs, parent->slot, parent->nodeid,
                                       final_name, &st, anchor_fd);
    out.nodeid = child->nodeid;
    out.generation = child->generation;
    out.entry_valid = 1;
    out.attr_valid = 1;
    vfs_stat_to_fuse_attr(&st, child->nodeid, &out.attr);
    if (parent->slot->read_only) {
        out.attr.mode &= ~(uint32_t)0222;
    }

    vfs_inode_unref(fs, child);
    vfs_inode_unref(fs, parent);
    return vfs_reply_buf(in_sg, in_num, hdr->unique, &out, sizeof(out));
}

static void vfs_forget_one(VirtIOFSPosix *fs, uint64_t nodeid, uint64_t nlookup)
{
    VirtIOFSInode *inode;
    int64_t cur, next;

    if (nodeid <= FUSE_ROOT_ID || nlookup == 0) {
        return;
    }

    inode = vfs_inode_get(fs, nodeid);
    if (!inode) {
        return;
    }

    if (!inode->is_share_root) {
        do {
            cur = qatomic_read(&inode->nlookup);
            next = (cur > (int64_t)nlookup) ? (cur - (int64_t)nlookup) : 0;
        } while (qatomic_cmpxchg(&inode->nlookup, cur, next) != cur);

        if (next == 0) {
            vfs_inode_try_reclaim(fs, inode);
        }
    }

    vfs_inode_unref(fs, inode);
}

static size_t vfs_op_forget(VirtIOFSPosix *fs, const struct fuse_in_header *hdr,
                            const struct iovec *out_sg, unsigned int out_num)
{
    struct fuse_forget_in in = {};
    if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in, sizeof(in)) == sizeof(in)) {
        vfs_forget_one(fs, hdr->nodeid, in.nlookup);
    }
    return 0; /* FUSE_FORGET sends NO reply */
}

static size_t vfs_op_batch_forget(VirtIOFSPosix *fs,
                                  const struct fuse_in_header *hdr,
                                  const struct iovec *out_sg,
                                  unsigned int out_num)
{
    struct fuse_batch_forget_in in = {};
    size_t off = sizeof(*hdr) + sizeof(in);
    uint32_t i;
    uint32_t count;

    if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in, sizeof(in)) < sizeof(in)) {
        return 0;
    }
    count = MIN(in.count, 4096U);
    for (i = 0; i < count; i++) {
        struct fuse_forget_one one = {};
        if (iov_to_buf(out_sg, out_num, off, &one, sizeof(one)) < sizeof(one)) {
            break;
        }
        vfs_forget_one(fs, one.nodeid, one.nlookup);
        off += sizeof(one);
    }
    return 0; /* FUSE_BATCH_FORGET sends NO reply */
}

/* Helper: fstat inode via anchor_fd, open handle fallback (unlinked), or (parent_fd, name) for 000 perms */
static int vfs_stat_inode(VirtIOFSPosix *fs, VirtIOFSInode *inode,
                          struct stat *st)
{
    int afd = -1;
    int rc = vfs_inode_pin_anchor(fs, inode, &afd);

    if (rc == 0) {
        int sres = fstat(afd, st);
        int err = errno;
        vfs_inode_unpin_anchor(fs, inode);
        if (sres != 0) {
            return -virtio_fs_darwin_errno_to_linux(err);
        }
        return 0;
    }

    /*
     * Unlinked-while-open fallback: if anchor_fd cannot be reopened because
     * the path was unlinked (and the share itself is NOT revoked), fstat any
     * live open VirtIOFSHandle still attached to this inode.
     */
    if (rc == -VFS_LINUX_ESTALE && !qatomic_read(&inode->slot->revoked)) {
        VirtIOFSHandle *cands[8];
        size_t ncands = 0;
        VirtIOFSHandle *cur;

        qemu_mutex_lock(&inode->lock);
        QLIST_FOREACH(cur, &inode->handles, inode_entry) {
            if (ncands < G_N_ELEMENTS(cands)) {
                cands[ncands++] = vfs_handle_ref(cur);
            } else {
                break;
            }
        }
        qemu_mutex_unlock(&inode->lock);

        for (size_t k = 0; k < ncands; k++) {
            VirtIOFSHandle *h = cands[k];
            if (!qatomic_read(&h->slot->revoked)) {
                pthread_rwlock_rdlock(&h->fd_rwlock);
                if (!h->force_closed && h->fd >= 0) {
                    if (fstat(h->fd, st) == 0) {
                        pthread_rwlock_unlock(&h->fd_rwlock);
                        for (size_t j = k; j < ncands; j++) {
                            vfs_handle_unref(fs, cands[j]);
                        }
                        return 0;
                    }
                }
                pthread_rwlock_unlock(&h->fd_rwlock);
            }
            vfs_handle_unref(fs, h);
        }
    }

    if (rc == -VFS_LINUX_EACCES || rc == -VFS_LINUX_EPERM) {
        uint64_t parent_id;
        g_autofree char *name_copy = NULL;
        VirtIOFSInode *parent;
        int pfd = -1;

        qemu_mutex_lock(&inode->lock);
        parent_id = inode->parent_nodeid;
        name_copy = g_strdup(inode->name);
        qemu_mutex_unlock(&inode->lock);

        if (!name_copy || parent_id <= FUSE_ROOT_ID) {
            return rc;
        }
        parent = vfs_inode_get(fs, parent_id);
        if (!parent) {
            return -VFS_LINUX_ESTALE;
        }
        rc = vfs_inode_pin_anchor(fs, parent, &pfd);
        if (rc == 0) {
            if (fstatat(pfd, name_copy, st, AT_SYMLINK_NOFOLLOW) != 0) {
                rc = -virtio_fs_darwin_errno_to_linux(errno);
            }
            vfs_inode_unpin_anchor(fs, parent);
        }
        vfs_inode_unref(fs, parent);
        return rc;
    }

    return rc;
}

static size_t vfs_op_getattr(VirtIOFSPosix *fs,
                             const struct fuse_in_header *hdr,
                             const struct iovec *out_sg, unsigned int out_num,
                             const struct iovec *in_sg, unsigned int in_num)
{
    struct fuse_getattr_in in = {};
    struct fuse_attr_out out = {};
    struct stat st;
    int rc = 0;

    if (hdr->nodeid == FUSE_ROOT_ID) {
        out.attr_valid = 0;
        vfs_fill_virtual_root_attr(fs, &out.attr);
        return vfs_reply_buf(in_sg, in_num, hdr->unique, &out, sizeof(out));
    }

    iov_to_buf(out_sg, out_num, sizeof(*hdr), &in, sizeof(in));

    /* Fast path: FUSE_GETATTR_FH with live open handle */
    if ((in.getattr_flags & FUSE_GETATTR_FH) && in.fh != 0) {
        VirtIOFSHandle *h = vfs_handle_get(fs, in.fh);
        if (h) {
            if (qatomic_read(&h->slot->revoked)) {
                vfs_handle_unref(fs, h);
                return vfs_reply_err(in_sg, in_num, hdr->unique,
                                     VFS_LINUX_ESTALE);
            }
            int fd = -1;
            rc = vfs_handle_acquire_fd(fs, h, false, &fd);
            if (rc == 0) {
                if (fstat(fd, &st) != 0) {
                    rc = -virtio_fs_darwin_errno_to_linux(errno);
                }
                pthread_rwlock_unlock(&h->fd_rwlock);
            }
            if (rc == 0) {
                out.attr_valid = h->inode->is_share_root ? 0 : 1;
                vfs_stat_to_fuse_attr(&st, h->inode->nodeid, &out.attr);
                if (h->slot->read_only) {
                    out.attr.mode &= ~(uint32_t)0222;
                }
                vfs_handle_unref(fs, h);
                return vfs_reply_buf(in_sg, in_num, hdr->unique,
                                     &out, sizeof(out));
            }
            vfs_handle_unref(fs, h);
            /*
             * If this handle's FD was evicted before UNLINK (-ESTALE), fall
             * through to vfs_stat_inode() which can fstat via a live sibling
             * handle still open on the same unlinked inode.
             */
            if (rc != -VFS_LINUX_ESTALE) {
                return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
            }
        }
    }

    VirtIOFSInode *inode = vfs_inode_get(fs, hdr->nodeid);
    if (!inode) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOENT);
    }
    if (qatomic_read(&inode->slot->revoked)) {
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ESTALE);
    }

    rc = vfs_stat_inode(fs, inode, &st);
    if (rc < 0) {
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }

    out.attr_valid = inode->is_share_root ? 0 : 1;
    vfs_stat_to_fuse_attr(&st, inode->nodeid, &out.attr);
    if (inode->slot->read_only) {
        out.attr.mode &= ~(uint32_t)0222;
    }
    vfs_inode_unref(fs, inode);
    return vfs_reply_buf(in_sg, in_num, hdr->unique, &out, sizeof(out));
}

static size_t vfs_op_setattr(VirtIOFSPosix *fs,
                             const struct fuse_in_header *hdr,
                             const struct iovec *out_sg, unsigned int out_num,
                             const struct iovec *in_sg, unsigned int in_num)
{
    struct fuse_setattr_in in = {};
    struct fuse_attr_out out = {};
    struct stat st;
    VirtIOFSInode *inode;
    VirtIOFSHandle *h = NULL;
    int fd = -1;
    bool fd_from_handle = false;
    bool fd_from_anchor = false;
    int rc = 0;

    if (hdr->nodeid == FUSE_ROOT_ID) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EROFS);
    }
    if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in, sizeof(in)) < sizeof(in)) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    inode = vfs_inode_get(fs, hdr->nodeid);
    if (!inode) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOENT);
    }
    if (qatomic_read(&inode->slot->revoked)) {
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ESTALE);
    }
    if (inode->slot->read_only) {
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EROFS);
    }

    if ((in.valid & FATTR_FH) && in.fh != 0) {
        h = vfs_handle_get(fs, in.fh);
        if (h) {
            rc = vfs_handle_acquire_fd(fs, h, false, &fd);
            if (rc == 0) {
                fd_from_handle = true;
            } else {
                vfs_handle_unref(fs, h);
                h = NULL;
            }
        }
    }

    /* Handle truncate (FATTR_SIZE) */
    if (in.valid & FATTR_SIZE) {
        if (in.size > (uint64_t)INT64_MAX) {
            rc = -VFS_LINUX_EFBIG;
            goto out;
        }
        if (fd_from_handle && h->opened_for_write) {
            if (ftruncate(fd, (off_t)in.size) != 0) {
                rc = -virtio_fs_darwin_errno_to_linux(errno);
                goto out;
            }
        } else {
            /* Open temporary writable fd via parent + name (O_EVTONLY cannot ftruncate) */
            uint64_t pid;
            g_autofree char *name_copy = NULL;
            VirtIOFSInode *parent;
            int pfd = -1;
            int wfd;

            qemu_mutex_lock(&inode->lock);
            pid = inode->parent_nodeid;
            name_copy = g_strdup(inode->name);
            qemu_mutex_unlock(&inode->lock);

            parent = (pid > FUSE_ROOT_ID && name_copy) ? vfs_inode_get(fs, pid) : NULL;
            if (!parent) {
                rc = -VFS_LINUX_ESTALE;
                goto out;
            }
            rc = vfs_inode_pin_anchor(fs, parent, &pfd);
            if (rc == 0) {
                wfd = openat(pfd, name_copy,
                             O_WRONLY | O_NOFOLLOW | O_NOCTTY | O_CLOEXEC | O_NONBLOCK);
                vfs_inode_unpin_anchor(fs, parent);
                if (wfd < 0) {
                    rc = -virtio_fs_darwin_errno_to_linux(errno);
                } else {
                    struct stat wst;
                    if (fstat(wfd, &wst) != 0) {
                        rc = -virtio_fs_darwin_errno_to_linux(errno);
                    } else if (!S_ISREG(wst.st_mode)) {
                        rc = -VFS_LINUX_ENXIO;
                    } else if (wst.st_dev != inode->dev ||
                               wst.st_ino != inode->ino) {
                        rc = -VFS_LINUX_ESTALE;
                    } else {
                        vfs_clear_nonblock(wfd);
                        if (ftruncate(wfd, (off_t)in.size) != 0) {
                            rc = -virtio_fs_darwin_errno_to_linux(errno);
                        }
                    }
                    close(wfd);
                }
            }
            vfs_inode_unref(fs, parent);
            if (rc < 0) {
                goto out;
            }
        }
    }

    /* Obtain anchor fd if we don't have a handle fd */
    if (!fd_from_handle) {
        rc = vfs_inode_pin_anchor(fs, inode, &fd);
        if (rc == 0) {
            fd_from_anchor = true;
        } else if (rc == -VFS_LINUX_EACCES || rc == -VFS_LINUX_EPERM) {
            /* 000-perm files fall back to (parent_fd, name) for chmod/utimens */
            fd = -1;
            rc = 0;
        } else {
            goto out;
        }
    }

    /* FATTR_MODE */
    if (in.valid & FATTR_MODE) {
        mode_t m = (mode_t)(in.mode & 07777);
        if (fd >= 0 && !S_ISLNK(inode->file_type)) {
            if (fchmod(fd, m) != 0) {
                rc = -virtio_fs_darwin_errno_to_linux(errno);
                goto out;
            }
        } else {
            uint64_t pid;
            g_autofree char *name_copy = NULL;
            VirtIOFSInode *parent;
            int pfd = -1;

            qemu_mutex_lock(&inode->lock);
            pid = inode->parent_nodeid;
            name_copy = g_strdup(inode->name);
            qemu_mutex_unlock(&inode->lock);
            parent = (pid > FUSE_ROOT_ID && name_copy) ? vfs_inode_get(fs, pid) : NULL;
            if (parent) {
                rc = vfs_inode_pin_anchor(fs, parent, &pfd);
                if (rc == 0) {
                    if (fchmodat(pfd, name_copy, m, AT_SYMLINK_NOFOLLOW) != 0) {
                        int err = errno;
                        if (!(S_ISLNK(inode->file_type) &&
                              (err == EOPNOTSUPP || err == ENOTSUP))) {
                            rc = -virtio_fs_darwin_errno_to_linux(err);
                        }
                    }
                    vfs_inode_unpin_anchor(fs, parent);
                }
                vfs_inode_unref(fs, parent);
                if (rc < 0) {
                    goto out;
                }
            }
        }
    }

    /* FATTR_UID / FATTR_GID (best-effort on unprivileged macOS host) */
    if (in.valid & (FATTR_UID | FATTR_GID)) {
        uid_t uid = (in.valid & FATTR_UID) ? (uid_t)in.uid : (uid_t)-1;
        gid_t gid = (in.valid & FATTR_GID) ? (gid_t)in.gid : (gid_t)-1;
        if (fd >= 0) {
            if (fchown(fd, uid, gid) != 0 && errno != EPERM) {
                rc = -virtio_fs_darwin_errno_to_linux(errno);
                goto out;
            }
        }
    }

    /* FATTR_ATIME / FATTR_MTIME */
    if (in.valid & (FATTR_ATIME | FATTR_MTIME | FATTR_ATIME_NOW | FATTR_MTIME_NOW)) {
        struct timespec tv[2];
        if (in.valid & FATTR_ATIME_NOW) {
            tv[0].tv_sec = 0;
            tv[0].tv_nsec = UTIME_NOW;
        } else if (in.valid & FATTR_ATIME) {
            tv[0].tv_sec = (time_t)in.atime;
            tv[0].tv_nsec = (long)in.atimensec;
        } else {
            tv[0].tv_sec = 0;
            tv[0].tv_nsec = UTIME_OMIT;
        }
        if (in.valid & FATTR_MTIME_NOW) {
            tv[1].tv_sec = 0;
            tv[1].tv_nsec = UTIME_NOW;
        } else if (in.valid & FATTR_MTIME) {
            tv[1].tv_sec = (time_t)in.mtime;
            tv[1].tv_nsec = (long)in.mtimensec;
        } else {
            tv[1].tv_sec = 0;
            tv[1].tv_nsec = UTIME_OMIT;
        }

        if (fd >= 0) {
            if (futimens(fd, tv) != 0) {
                rc = -virtio_fs_darwin_errno_to_linux(errno);
                goto out;
            }
        } else {
            uint64_t pid;
            g_autofree char *name_copy = NULL;
            VirtIOFSInode *parent;
            int pfd = -1;

            qemu_mutex_lock(&inode->lock);
            pid = inode->parent_nodeid;
            name_copy = g_strdup(inode->name);
            qemu_mutex_unlock(&inode->lock);
            parent = (pid > FUSE_ROOT_ID && name_copy) ? vfs_inode_get(fs, pid) : NULL;
            if (parent) {
                rc = vfs_inode_pin_anchor(fs, parent, &pfd);
                if (rc == 0) {
                    if (utimensat(pfd, name_copy, tv, AT_SYMLINK_NOFOLLOW) != 0) {
                        rc = -virtio_fs_darwin_errno_to_linux(errno);
                    }
                    vfs_inode_unpin_anchor(fs, parent);
                }
                vfs_inode_unref(fs, parent);
                if (rc < 0) {
                    goto out;
                }
            }
        }
    }

    if (fd >= 0) {
        if (fstat(fd, &st) != 0) {
            rc = -virtio_fs_darwin_errno_to_linux(errno);
            goto out;
        }
    } else {
        rc = vfs_stat_inode(fs, inode, &st);
        if (rc < 0) {
            goto out;
        }
    }

    out.attr_valid = inode->is_share_root ? 0 : 1;
    vfs_stat_to_fuse_attr(&st, inode->nodeid, &out.attr);

out:
    if (fd_from_handle) {
        pthread_rwlock_unlock(&h->fd_rwlock);
        vfs_handle_unref(fs, h);
    } else if (fd_from_anchor) {
        vfs_inode_unpin_anchor(fs, inode);
    }
    vfs_inode_unref(fs, inode);
    if (rc < 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }
    return vfs_reply_buf(in_sg, in_num, hdr->unique, &out, sizeof(out));
}

static size_t vfs_op_readlink(VirtIOFSPosix *fs,
                              const struct fuse_in_header *hdr,
                              const struct iovec *in_sg, unsigned int in_num)
{
    VirtIOFSInode *inode;
    uint64_t parent_id;
    g_autofree char *name_copy = NULL;
    VirtIOFSInode *parent;
    int pfd = -1;
    char linkbuf[PATH_MAX];
    ssize_t n;
    int rc;

    if (hdr->nodeid == FUSE_ROOT_ID) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    inode = vfs_inode_get(fs, hdr->nodeid);
    if (!inode) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOENT);
    }
    if (qatomic_read(&inode->slot->revoked)) {
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ESTALE);
    }
    if (inode->is_share_root || !S_ISLNK(inode->file_type)) {
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    qemu_mutex_lock(&inode->lock);
    parent_id = inode->parent_nodeid;
    name_copy = g_strdup(inode->name);
    qemu_mutex_unlock(&inode->lock);
    vfs_inode_unref(fs, inode);

    parent = (parent_id > FUSE_ROOT_ID && name_copy) ? vfs_inode_get(fs, parent_id) : NULL;
    if (!parent) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ESTALE);
    }
    rc = vfs_inode_pin_anchor(fs, parent, &pfd);
    if (rc < 0) {
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }

    n = readlinkat(pfd, name_copy, linkbuf, sizeof(linkbuf));
    rc = (n < 0) ? -virtio_fs_darwin_errno_to_linux(errno) : 0;
    vfs_inode_unpin_anchor(fs, parent);
    vfs_inode_unref(fs, parent);

    if (rc < 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }
    return vfs_reply_buf(in_sg, in_num, hdr->unique, linkbuf, (size_t)n);
}

static size_t vfs_op_symlink(VirtIOFSPosix *fs,
                             const struct fuse_in_header *hdr,
                             const struct iovec *out_sg, unsigned int out_num,
                             const struct iovec *in_sg, unsigned int in_num)
{
    size_t name_len = 0, target_len = 0;
    g_autofree char *raw_name = vfs_read_cstr_from_sg(out_sg, out_num,
                                                      sizeof(*hdr),
                                                      NAME_MAX * 3 + 1,
                                                      &name_len);
    g_autofree char *target = NULL;
    int32_t perr = 0;
    g_autofree char *host_name = NULL;
    VirtIOFSInode *parent;
    int pfd = -1;
    struct stat st;
    VirtIOFSInode *child;
    struct fuse_entry_out out = {};
    int rc;

    if (hdr->nodeid == FUSE_ROOT_ID) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EROFS);
    }
    if (!raw_name || name_len == 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }
    target = vfs_read_cstr_from_sg(out_sg, out_num,
                                   sizeof(*hdr) + name_len + 1,
                                   PATH_MAX, &target_len);
    if (!target || target_len == 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    host_name = virtio_fs_pua_guest_to_host(raw_name, name_len, true, &perr);
    if (!host_name) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, perr);
    }

    parent = vfs_inode_get(fs, hdr->nodeid);
    if (!parent) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOENT);
    }
    if (qatomic_read(&parent->slot->revoked)) {
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ESTALE);
    }
    if (parent->slot->read_only) {
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EROFS);
    }

    rc = vfs_inode_pin_anchor(fs, parent, &pfd);
    if (rc < 0) {
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }

    if (symlinkat(target, pfd, host_name) != 0) {
        rc = -virtio_fs_darwin_errno_to_linux(errno);
        vfs_inode_unpin_anchor(fs, parent);
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }
    if (fstatat(pfd, host_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        rc = -virtio_fs_darwin_errno_to_linux(errno);
        vfs_inode_unpin_anchor(fs, parent);
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }
    vfs_inode_unpin_anchor(fs, parent);

    child = vfs_inode_lookup_or_create(fs, parent->slot, parent->nodeid,
                                       host_name, &st, -1);
    out.nodeid = child->nodeid;
    out.generation = child->generation;
    out.entry_valid = 1;
    out.attr_valid = 1;
    vfs_stat_to_fuse_attr(&st, child->nodeid, &out.attr);

    vfs_inode_unref(fs, child);
    vfs_inode_unref(fs, parent);
    return vfs_reply_buf(in_sg, in_num, hdr->unique, &out, sizeof(out));
}

static size_t vfs_op_mknod(VirtIOFSPosix *fs, const struct fuse_in_header *hdr,
                           const struct iovec *out_sg, unsigned int out_num,
                           const struct iovec *in_sg, unsigned int in_num)
{
    struct fuse_mknod_in in = {};
    size_t name_len = 0;
    g_autofree char *raw_name = NULL;
    g_autofree char *host_name = NULL;
    int32_t perr = 0;
    VirtIOFSInode *parent;
    int pfd = -1;
    int fd;
    struct stat st;
    VirtIOFSInode *child;
    struct fuse_entry_out out = {};
    int rc;

    if (hdr->nodeid == FUSE_ROOT_ID) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EROFS);
    }
    if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in, sizeof(in)) < sizeof(in)) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }
    /* Block creation of device/FIFO/socket special files (CVE-2023-2861) */
    if (!S_ISREG(in.mode) && (in.mode & S_IFMT) != 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EPERM);
    }

    raw_name = vfs_read_cstr_from_sg(out_sg, out_num, sizeof(*hdr) + sizeof(in),
                                     NAME_MAX * 3 + 1, &name_len);
    if (!raw_name || name_len == 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }
    host_name = virtio_fs_pua_guest_to_host(raw_name, name_len, true, &perr);
    if (!host_name) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, perr);
    }

    parent = vfs_inode_get(fs, hdr->nodeid);
    if (!parent) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOENT);
    }
    if (qatomic_read(&parent->slot->revoked)) {
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ESTALE);
    }
    if (parent->slot->read_only) {
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EROFS);
    }

    rc = vfs_inode_pin_anchor(fs, parent, &pfd);
    if (rc < 0) {
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }

    fd = openat(pfd, host_name,
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_NOCTTY | O_CLOEXEC,
                (mode_t)((in.mode & 07777) & ~(in.umask & 07777)));
    if (fd < 0) {
        rc = -virtio_fs_darwin_errno_to_linux(errno);
        vfs_inode_unpin_anchor(fs, parent);
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }
    if (fstat(fd, &st) != 0) {
        rc = -virtio_fs_darwin_errno_to_linux(errno);
        close(fd);
        vfs_inode_unpin_anchor(fs, parent);
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }
    close(fd);
    vfs_inode_unpin_anchor(fs, parent);

    child = vfs_inode_lookup_or_create(fs, parent->slot, parent->nodeid,
                                       host_name, &st, -1);
    out.nodeid = child->nodeid;
    out.generation = child->generation;
    out.entry_valid = 1;
    out.attr_valid = 1;
    vfs_stat_to_fuse_attr(&st, child->nodeid, &out.attr);

    vfs_inode_unref(fs, child);
    vfs_inode_unref(fs, parent);
    return vfs_reply_buf(in_sg, in_num, hdr->unique, &out, sizeof(out));
}

static size_t vfs_op_mkdir(VirtIOFSPosix *fs, const struct fuse_in_header *hdr,
                           const struct iovec *out_sg, unsigned int out_num,
                           const struct iovec *in_sg, unsigned int in_num)
{
    struct fuse_mkdir_in in = {};
    size_t name_len = 0;
    g_autofree char *raw_name = NULL;
    g_autofree char *host_name = NULL;
    int32_t perr = 0;
    VirtIOFSInode *parent;
    int pfd = -1;
    struct stat st;
    int afd = -1;
    VirtIOFSInode *child;
    struct fuse_entry_out out = {};
    int rc;

    if (hdr->nodeid == FUSE_ROOT_ID) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EROFS);
    }
    if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in, sizeof(in)) < sizeof(in)) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    raw_name = vfs_read_cstr_from_sg(out_sg, out_num, sizeof(*hdr) + sizeof(in),
                                     NAME_MAX * 3 + 1, &name_len);
    if (!raw_name || name_len == 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }
    host_name = virtio_fs_pua_guest_to_host(raw_name, name_len, true, &perr);
    if (!host_name) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, perr);
    }

    parent = vfs_inode_get(fs, hdr->nodeid);
    if (!parent) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOENT);
    }
    if (qatomic_read(&parent->slot->revoked)) {
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ESTALE);
    }
    if (parent->slot->read_only) {
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EROFS);
    }

    rc = vfs_inode_pin_anchor(fs, parent, &pfd);
    if (rc < 0) {
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }

    mode_t mode = (mode_t)(((in.mode & 07777) ? (in.mode & 07777) : 0755) &
                           ~(in.umask & 07777));
    if (mkdirat(pfd, host_name, mode) != 0) {
        rc = -virtio_fs_darwin_errno_to_linux(errno);
        vfs_inode_unpin_anchor(fs, parent);
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }
    if (fstatat(pfd, host_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        rc = -virtio_fs_darwin_errno_to_linux(errno);
        vfs_inode_unpin_anchor(fs, parent);
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }
    afd = openat(pfd, host_name, VFS_ANCHOR_FLAGS);
    if (afd >= 0) {
        struct stat ast;
        if (fstat(afd, &ast) != 0 ||
            ast.st_dev != st.st_dev || ast.st_ino != st.st_ino) {
            close(afd);
            afd = -1;
        }
    }
    vfs_inode_unpin_anchor(fs, parent);

    child = vfs_inode_lookup_or_create(fs, parent->slot, parent->nodeid,
                                       host_name, &st, afd);
    out.nodeid = child->nodeid;
    out.generation = child->generation;
    out.entry_valid = 1;
    out.attr_valid = 1;
    vfs_stat_to_fuse_attr(&st, child->nodeid, &out.attr);

    vfs_inode_unref(fs, child);
    vfs_inode_unref(fs, parent);
    return vfs_reply_buf(in_sg, in_num, hdr->unique, &out, sizeof(out));
}

static size_t vfs_op_unlink_or_rmdir(VirtIOFSPosix *fs,
                                     const struct fuse_in_header *hdr,
                                     const struct iovec *out_sg,
                                     unsigned int out_num,
                                     const struct iovec *in_sg,
                                     unsigned int in_num,
                                     bool is_rmdir)
{
    size_t name_len = 0;
    g_autofree char *raw_name = vfs_read_cstr_from_sg(out_sg, out_num,
                                                      sizeof(*hdr),
                                                      NAME_MAX * 3 + 1,
                                                      &name_len);
    int32_t perr = 0;
    g_autofree char *host_name = NULL;
    VirtIOFSInode *parent;
    int pfd = -1;
    struct stat st;
    bool had_stat = false;
    int rc;

    if (hdr->nodeid == FUSE_ROOT_ID) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EROFS);
    }
    if (!raw_name || name_len == 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }
    host_name = virtio_fs_pua_guest_to_host(raw_name, name_len, false, &perr);
    if (!host_name) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, perr);
    }

    parent = vfs_inode_get(fs, hdr->nodeid);
    if (!parent) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOENT);
    }
    if (qatomic_read(&parent->slot->revoked)) {
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ESTALE);
    }
    if (parent->slot->read_only) {
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EROFS);
    }

    rc = vfs_inode_pin_anchor(fs, parent, &pfd);
    if (rc < 0) {
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }

    if (fstatat(pfd, host_name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        had_stat = true;
    }

    if (unlinkat(pfd, host_name, is_rmdir ? AT_REMOVEDIR : 0) != 0) {
        rc = -virtio_fs_darwin_errno_to_linux(errno);
        vfs_inode_unpin_anchor(fs, parent);
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }
    vfs_inode_unpin_anchor(fs, parent);

    if (had_stat && (is_rmdir || st.st_nlink <= 1)) {
        vfs_mark_inode_unlinked_by_stat(fs, parent->slot, &st);
    }

    vfs_inode_unref(fs, parent);
    return vfs_reply_buf(in_sg, in_num, hdr->unique, NULL, 0);
}

static void vfs_update_inode_location(VirtIOFSPosix *fs,
                                      VirtIOFSShareSlot *slot,
                                      const struct stat *st,
                                      uint64_t new_parent_id,
                                      const char *new_host_name)
{
    uint64_t h = vfs_hash_dev_ino(slot->slot_id, st->st_dev, st->st_ino);
    uint32_t d_sidx = (uint32_t)(h & (VFS_INODE_SHARDS - 1));
    uint32_t d_bidx = (uint32_t)((h >> 6) & (VFS_INODE_BUCKETS - 1));
    VirtIOFSInodeShard *dshard = &fs->dev_ino_shards[d_sidx];
    VirtIOFSInode *found = NULL;

    qemu_mutex_lock(&dshard->lock);
    for (found = dshard->buckets[d_bidx]; found != NULL;
         found = found->next_dev_ino) {
        if (found->slot->slot_id == slot->slot_id &&
            found->dev == st->st_dev &&
            found->ino == st->st_ino) {
            vfs_inode_ref(found);
            break;
        }
    }
    qemu_mutex_unlock(&dshard->lock);

    if (found) {
        qemu_mutex_lock(&found->lock);
        found->parent_nodeid = new_parent_id;
        g_free(found->name);
        found->name = g_strdup(new_host_name);
        qemu_mutex_unlock(&found->lock);
        vfs_inode_unref(fs, found);
    }
}

static size_t vfs_op_rename(VirtIOFSPosix *fs,
                            const struct fuse_in_header *hdr,
                            const struct iovec *out_sg, unsigned int out_num,
                            const struct iovec *in_sg, unsigned int in_num,
                            bool is_rename2)
{
    uint64_t newdir_id = 0;
    uint32_t flags = 0;
    size_t arg_size;
    size_t old_len = 0, new_len = 0;
    g_autofree char *raw_old = NULL;
    g_autofree char *raw_new = NULL;
    g_autofree char *old_host = NULL;
    g_autofree char *new_host = NULL;
    int32_t perr = 0;
    VirtIOFSInode *old_dir = NULL;
    VirtIOFSInode *new_dir = NULL;
    int old_fd = -1, new_fd = -1;
    struct stat old_st, dst_st;
    bool had_old = false, had_dst = false;
    int rc = 0;

    if (is_rename2) {
        struct fuse_rename2_in in2 = {};
        arg_size = sizeof(in2);
        if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in2, sizeof(in2)) <
            sizeof(in2)) {
            return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
        }
        newdir_id = in2.newdir;
        flags = in2.flags;
    } else {
        struct fuse_rename_in in1 = {};
        arg_size = sizeof(in1);
        if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in1, sizeof(in1)) <
            sizeof(in1)) {
            return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
        }
        newdir_id = in1.newdir;
    }

    /* Validate RENAME2 flags */
    if (flags & ~(VFS_LINUX_RENAME_NOREPLACE | VFS_LINUX_RENAME_EXCHANGE)) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }
    if ((flags & VFS_LINUX_RENAME_NOREPLACE) &&
        (flags & VFS_LINUX_RENAME_EXCHANGE)) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    if (hdr->nodeid == FUSE_ROOT_ID || newdir_id == FUSE_ROOT_ID) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EROFS);
    }

    raw_old = vfs_read_cstr_from_sg(out_sg, out_num, sizeof(*hdr) + arg_size,
                                    NAME_MAX * 3 + 1, &old_len);
    if (!raw_old || old_len == 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }
    raw_new = vfs_read_cstr_from_sg(out_sg, out_num,
                                    sizeof(*hdr) + arg_size + old_len + 1,
                                    NAME_MAX * 3 + 1, &new_len);
    if (!raw_new || new_len == 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    old_host = virtio_fs_pua_guest_to_host(raw_old, old_len, false, &perr);
    if (!old_host) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, perr);
    }
    new_host = virtio_fs_pua_guest_to_host(raw_new, new_len, true, &perr);
    if (!new_host) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, perr);
    }

    old_dir = vfs_inode_get(fs, hdr->nodeid);
    if (!old_dir) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOENT);
    }
    new_dir = (newdir_id == hdr->nodeid) ? vfs_inode_ref(old_dir)
                                         : vfs_inode_get(fs, newdir_id);
    if (!new_dir) {
        vfs_inode_unref(fs, old_dir);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOENT);
    }

    if (qatomic_read(&old_dir->slot->revoked) ||
        qatomic_read(&new_dir->slot->revoked)) {
        rc = -VFS_LINUX_ESTALE;
        goto out_unref;
    }
    if (old_dir->slot != new_dir->slot) {
        rc = -VFS_LINUX_EXDEV;
        goto out_unref;
    }
    if (old_dir->slot->read_only) {
        rc = -VFS_LINUX_EROFS;
        goto out_unref;
    }

    /* Pin directories in ascending nodeid order */
    if (old_dir == new_dir) {
        rc = vfs_inode_pin_anchor(fs, old_dir, &old_fd);
        new_fd = old_fd;
    } else if (old_dir->nodeid < new_dir->nodeid) {
        rc = vfs_inode_pin_anchor(fs, old_dir, &old_fd);
        if (rc == 0) {
            rc = vfs_inode_pin_anchor(fs, new_dir, &new_fd);
            if (rc < 0) {
                vfs_inode_unpin_anchor(fs, old_dir);
            }
        }
    } else {
        rc = vfs_inode_pin_anchor(fs, new_dir, &new_fd);
        if (rc == 0) {
            rc = vfs_inode_pin_anchor(fs, old_dir, &old_fd);
            if (rc < 0) {
                vfs_inode_unpin_anchor(fs, new_dir);
            }
        }
    }
    if (rc < 0) {
        goto out_unref;
    }

    had_old = (fstatat(old_fd, old_host, &old_st, AT_SYMLINK_NOFOLLOW) == 0);
    had_dst = (fstatat(new_fd, new_host, &dst_st, AT_SYMLINK_NOFOLLOW) == 0);

    if (flags == 0) {
        if (renameat(old_fd, old_host, new_fd, new_host) != 0) {
            rc = -virtio_fs_darwin_errno_to_linux(errno);
        }
    } else {
#ifdef __APPLE__
        unsigned int dflags = 0;
        if (flags & VFS_LINUX_RENAME_NOREPLACE) {
            dflags |= RENAME_EXCL;
        }
        if (flags & VFS_LINUX_RENAME_EXCHANGE) {
            dflags |= RENAME_SWAP;
        }
        if (renameatx_np(old_fd, old_host, new_fd, new_host, dflags) != 0) {
            rc = -virtio_fs_darwin_errno_to_linux(errno);
        }
#else
        rc = -VFS_LINUX_EOPNOTSUPP;
#endif
    }

    vfs_inode_unpin_anchor(fs, old_dir);
    if (new_dir != old_dir) {
        vfs_inode_unpin_anchor(fs, new_dir);
    }

    if (rc == 0) {
        if (flags & VFS_LINUX_RENAME_EXCHANGE) {
            if (had_old) {
                vfs_update_inode_location(fs, old_dir->slot, &old_st,
                                          new_dir->nodeid, new_host);
            }
            if (had_dst) {
                vfs_update_inode_location(fs, new_dir->slot, &dst_st,
                                          old_dir->nodeid, old_host);
            }
        } else {
            if (had_dst &&
                (!had_old || dst_st.st_dev != old_st.st_dev ||
                 dst_st.st_ino != old_st.st_ino) &&
                (S_ISDIR(dst_st.st_mode) || dst_st.st_nlink <= 1)) {
                vfs_mark_inode_unlinked_by_stat(fs, new_dir->slot, &dst_st);
            }
            if (had_old) {
                vfs_update_inode_location(fs, old_dir->slot, &old_st,
                                          new_dir->nodeid, new_host);
            }
        }
    }

out_unref:
    vfs_inode_unref(fs, new_dir);
    vfs_inode_unref(fs, old_dir);
    if (rc < 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }
    return vfs_reply_buf(in_sg, in_num, hdr->unique, NULL, 0);
}

static size_t vfs_op_link(VirtIOFSPosix *fs, const struct fuse_in_header *hdr,
                          const struct iovec *out_sg, unsigned int out_num,
                          const struct iovec *in_sg, unsigned int in_num)
{
    struct fuse_link_in in = {};
    size_t name_len = 0;
    g_autofree char *raw_name = NULL;
    g_autofree char *new_host = NULL;
    int32_t perr = 0;
    VirtIOFSInode *new_dir = NULL;
    VirtIOFSInode *old_inode = NULL;
    VirtIOFSInode *old_parent = NULL;
    uint64_t old_parent_id;
    g_autofree char *old_name = NULL;
    int old_pfd = -1, new_pfd = -1;
    struct stat st;
    struct fuse_entry_out out = {};
    int rc = 0;

    if (hdr->nodeid == FUSE_ROOT_ID) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EROFS);
    }
    if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in, sizeof(in)) < sizeof(in)) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    raw_name = vfs_read_cstr_from_sg(out_sg, out_num, sizeof(*hdr) + sizeof(in),
                                     NAME_MAX * 3 + 1, &name_len);
    if (!raw_name || name_len == 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }
    new_host = virtio_fs_pua_guest_to_host(raw_name, name_len, true, &perr);
    if (!new_host) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, perr);
    }

    new_dir = vfs_inode_get(fs, hdr->nodeid);
    old_inode = vfs_inode_get(fs, in.oldnodeid);
    if (!new_dir || !old_inode) {
        vfs_inode_unref(fs, new_dir);
        vfs_inode_unref(fs, old_inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOENT);
    }
    if (qatomic_read(&new_dir->slot->revoked) ||
        qatomic_read(&old_inode->slot->revoked)) {
        rc = -VFS_LINUX_ESTALE;
        goto out_unref;
    }
    if (new_dir->slot != old_inode->slot) {
        rc = -VFS_LINUX_EXDEV;
        goto out_unref;
    }
    if (new_dir->slot->read_only) {
        rc = -VFS_LINUX_EROFS;
        goto out_unref;
    }
    if (S_ISDIR(old_inode->file_type)) {
        rc = -VFS_LINUX_EPERM;
        goto out_unref;
    }

    bool old_unlinked;
    qemu_mutex_lock(&old_inode->lock);
    old_unlinked = old_inode->unlinked;
    old_parent_id = old_inode->parent_nodeid;
    old_name = g_strdup(old_inode->name);
    qemu_mutex_unlock(&old_inode->lock);

    if (old_unlinked) {
        rc = -VFS_LINUX_ESTALE;
        goto out_unref;
    }

    old_parent = (old_parent_id > FUSE_ROOT_ID && old_name) ?
                 vfs_inode_get(fs, old_parent_id) : NULL;
    if (!old_parent) {
        rc = -VFS_LINUX_ESTALE;
        goto out_unref;
    }

    if (old_parent == new_dir) {
        rc = vfs_inode_pin_anchor(fs, old_parent, &old_pfd);
        new_pfd = old_pfd;
    } else if (old_parent->nodeid < new_dir->nodeid) {
        rc = vfs_inode_pin_anchor(fs, old_parent, &old_pfd);
        if (rc == 0) {
            rc = vfs_inode_pin_anchor(fs, new_dir, &new_pfd);
            if (rc < 0) {
                vfs_inode_unpin_anchor(fs, old_parent);
            }
        }
    } else {
        rc = vfs_inode_pin_anchor(fs, new_dir, &new_pfd);
        if (rc == 0) {
            rc = vfs_inode_pin_anchor(fs, old_parent, &old_pfd);
            if (rc < 0) {
                vfs_inode_unpin_anchor(fs, new_dir);
            }
        }
    }
    if (rc < 0) {
        goto out_unref;
    }

    {
        struct stat ost;
        if (fstatat(old_pfd, old_name, &ost, AT_SYMLINK_NOFOLLOW) != 0) {
            rc = -virtio_fs_darwin_errno_to_linux(errno);
        } else if (ost.st_dev != old_inode->dev || ost.st_ino != old_inode->ino) {
            rc = -VFS_LINUX_ESTALE;
        } else if (linkat(old_pfd, old_name, new_pfd, new_host, 0) != 0) {
            rc = -virtio_fs_darwin_errno_to_linux(errno);
        } else if (fstatat(new_pfd, new_host, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            rc = -virtio_fs_darwin_errno_to_linux(errno);
        }
    }

    vfs_inode_unpin_anchor(fs, old_parent);
    if (new_dir != old_parent) {
        vfs_inode_unpin_anchor(fs, new_dir);
    }

    if (rc == 0) {
        qatomic_inc(&old_inode->nlookup);
        out.nodeid = old_inode->nodeid;
        out.generation = old_inode->generation;
        out.entry_valid = 1;
        out.attr_valid = 1;
        vfs_stat_to_fuse_attr(&st, old_inode->nodeid, &out.attr);
    }

out_unref:
    vfs_inode_unref(fs, old_parent);
    vfs_inode_unref(fs, old_inode);
    vfs_inode_unref(fs, new_dir);
    if (rc < 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }
    return vfs_reply_buf(in_sg, in_num, hdr->unique, &out, sizeof(out));
}

static size_t vfs_op_open(VirtIOFSPosix *fs, const struct fuse_in_header *hdr,
                          const struct iovec *out_sg, unsigned int out_num,
                          const struct iovec *in_sg, unsigned int in_num)
{
    struct fuse_open_in in = {};
    struct fuse_open_out out = {};
    bool wants_write = false;
    bool want_trunc = false;
    int darwin_flags;
    int open_flags;
    bool inode_unlinked = false;
    VirtIOFSInode *inode;
    VirtIOFSInode *parent = NULL;
    uint64_t parent_id;
    g_autofree char *name_copy = NULL;
    int pfd = -1;
    int fd;
    struct stat st;
    VirtIOFSHandle *h;
    int rc;

    if (hdr->nodeid == FUSE_ROOT_ID) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EISDIR);
    }
    if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in, sizeof(in)) < sizeof(in)) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    inode = vfs_inode_get(fs, hdr->nodeid);
    if (!inode) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOENT);
    }
    if (qatomic_read(&inode->slot->revoked)) {
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ESTALE);
    }
    if (S_ISDIR(inode->file_type)) {
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EISDIR);
    }
    if (S_ISLNK(inode->file_type)) {
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ELOOP);
    }
    if (!S_ISREG(inode->file_type)) {
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENXIO);
    }

    darwin_flags = virtio_fs_linux_oflags_to_darwin(in.flags, &wants_write);
    /* FUSE_OPEN never creates; strip O_CREAT/O_EXCL */
    darwin_flags &= ~(O_CREAT | O_EXCL);
    want_trunc = (darwin_flags & O_TRUNC) != 0;

    if (wants_write && inode->slot->read_only) {
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EROFS);
    }

    qemu_mutex_lock(&inode->lock);
    inode_unlinked = inode->unlinked;
    parent_id = inode->parent_nodeid;
    name_copy = g_strdup(inode->name);
    qemu_mutex_unlock(&inode->lock);

    if (inode_unlinked) {
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ESTALE);
    }

    parent = (parent_id > FUSE_ROOT_ID && name_copy) ?
             vfs_inode_get(fs, parent_id) : NULL;
    if (!parent) {
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ESTALE);
    }
    rc = vfs_inode_pin_anchor(fs, parent, &pfd);
    if (rc < 0) {
        vfs_inode_unref(fs, parent);
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }

    /* Make room in Tier-2 FD cache before opening */
    vfs_tier2_reserve_slot(fs);

    /*
     * Single-syscall open: skip redundant pre-openat fstatat because
     * open_flags always carries O_NOFOLLOW | O_NOCTTY | O_CLOEXEC | O_NONBLOCK
     * with O_TRUNC stripped. Post-open fstat(fd) authoritatively enforces
     * S_ISREG and (st_dev, st_ino) ABA identity before any ftruncate(fd, 0).
     */
    open_flags = (darwin_flags & ~O_TRUNC) | O_NONBLOCK;
    fd = openat(pfd, name_copy, open_flags);
    vfs_inode_unpin_anchor(fs, parent);
    vfs_inode_unref(fs, parent);
    if (fd < 0) {
        int err = errno;
        int32_t lerr = (err == EOPNOTSUPP
#if defined(ENOTSUP) && (ENOTSUP != EOPNOTSUPP)
                        || err == ENOTSUP
#endif
                        ) ? VFS_LINUX_ENXIO : virtio_fs_darwin_errno_to_linux(err);
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, lerr);
    }

    if (fstat(fd, &st) != 0) {
        int err = virtio_fs_darwin_errno_to_linux(errno);
        close(fd);
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, err);
    }
    if (!S_ISREG(st.st_mode)) {
        int32_t lerr = S_ISDIR(st.st_mode) ? VFS_LINUX_EISDIR : VFS_LINUX_ENXIO;
        close(fd);
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, lerr);
    }
    if (st.st_dev != inode->dev || st.st_ino != inode->ino) {
        close(fd);
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ESTALE);
    }

    vfs_clear_nonblock(fd);

    if (want_trunc && ftruncate(fd, 0) != 0) {
        int err = virtio_fs_darwin_errno_to_linux(errno);
        close(fd);
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, err);
    }

    h = vfs_handle_insert(fs, inode, fd,
                          darwin_flags & ~(O_CREAT | O_EXCL | O_TRUNC | O_NONBLOCK),
                          wants_write);
    out.fh = h->fh;
    out.open_flags = 0;

    vfs_handle_unref(fs, h);
    vfs_inode_unref(fs, inode);
    return vfs_reply_buf(in_sg, in_num, hdr->unique, &out, sizeof(out));
}

static size_t vfs_op_create(VirtIOFSPosix *fs,
                            const struct fuse_in_header *hdr,
                            const struct iovec *out_sg, unsigned int out_num,
                            const struct iovec *in_sg, unsigned int in_num)
{
    struct fuse_create_in in = {};
    size_t name_len = 0;
    g_autofree char *raw_name = NULL;
    g_autofree char *host_name = NULL;
    int32_t perr = 0;
    bool wants_write = false;
    int darwin_flags;
    VirtIOFSInode *parent;
    int pfd = -1;
    int fd;
    struct stat st;
    VirtIOFSInode *child;
    VirtIOFSHandle *h;
    struct {
        struct fuse_entry_out entry;
        struct fuse_open_out open;
    } out = {};
    int rc;

    if (hdr->nodeid == FUSE_ROOT_ID) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EROFS);
    }
    if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in, sizeof(in)) < sizeof(in)) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    raw_name = vfs_read_cstr_from_sg(out_sg, out_num, sizeof(*hdr) + sizeof(in),
                                     NAME_MAX * 3 + 1, &name_len);
    if (!raw_name || name_len == 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }
    host_name = virtio_fs_pua_guest_to_host(raw_name, name_len, true, &perr);
    if (!host_name) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, perr);
    }

    parent = vfs_inode_get(fs, hdr->nodeid);
    if (!parent) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOENT);
    }
    if (qatomic_read(&parent->slot->revoked)) {
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ESTALE);
    }
    if (parent->slot->read_only) {
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EROFS);
    }

    darwin_flags = virtio_fs_linux_oflags_to_darwin(in.flags | VFS_LINUX_O_CREAT,
                                                    &wants_write);

    rc = vfs_inode_pin_anchor(fs, parent, &pfd);
    if (rc < 0) {
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }

    vfs_tier2_reserve_slot(fs);

    mode_t mode = (mode_t)(((in.mode & 07777) ? (in.mode & 07777) : 0644) &
                           ~(in.umask & 07777));
    /* Pass O_NONBLOCK so non-O_EXCL create on an existing host FIFO never hangs */
    fd = openat(pfd, host_name, darwin_flags | O_NONBLOCK, mode);
    vfs_inode_unpin_anchor(fs, parent);
    if (fd < 0) {
        rc = -virtio_fs_darwin_errno_to_linux(errno);
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }

    if (fstat(fd, &st) != 0) {
        int err = virtio_fs_darwin_errno_to_linux(errno);
        close(fd);
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, err);
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        vfs_inode_unref(fs, parent);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENXIO);
    }
    vfs_clear_nonblock(fd);

    child = vfs_inode_lookup_or_create(fs, parent->slot, parent->nodeid,
                                       host_name, &st, -1);
    h = vfs_handle_insert(fs, child, fd,
                          darwin_flags & ~(O_CREAT | O_EXCL | O_TRUNC | O_NONBLOCK),
                          wants_write);

    out.entry.nodeid = child->nodeid;
    out.entry.generation = child->generation;
    out.entry.entry_valid = 1;
    out.entry.attr_valid = 1;
    vfs_stat_to_fuse_attr(&st, child->nodeid, &out.entry.attr);
    out.open.fh = h->fh;
    out.open.open_flags = 0;

    vfs_handle_unref(fs, h);
    vfs_inode_unref(fs, child);
    vfs_inode_unref(fs, parent);
    return vfs_reply_buf(in_sg, in_num, hdr->unique, &out, sizeof(out));
}

static size_t vfs_op_read(VirtIOFSPosix *fs, const struct fuse_in_header *hdr,
                          const struct iovec *out_sg, unsigned int out_num,
                          const struct iovec *in_sg, unsigned int in_num,
                          uint64_t *bytes_io)
{
    struct fuse_read_in in = {};
    VirtIOFSHandle *h;
    int fd = -1;
    ssize_t n;
    int rc;
    size_t max_payload;
    size_t req_len;

    if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in, sizeof(in)) < sizeof(in)) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }
    if (in.offset > (uint64_t)INT64_MAX ||
        in.size > (uint64_t)INT64_MAX - in.offset) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    h = vfs_handle_get(fs, in.fh);
    if (!h) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EBADF);
    }

    rc = vfs_handle_acquire_fd(fs, h, false, &fd);
    if (rc < 0) {
        vfs_handle_unref(fs, h);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }

    max_payload = iov_size(in_sg, in_num);
    if (max_payload < sizeof(struct fuse_out_header)) {
        pthread_rwlock_unlock(&h->fd_rwlock);
        vfs_handle_unref(fs, h);
        return 0;
    }
    max_payload -= sizeof(struct fuse_out_header);
    req_len = MIN((size_t)in.size, max_payload);

    n = vfs_preadv_sg(fd, in_sg, in_num, sizeof(struct fuse_out_header),
                      req_len, in.offset);
    pthread_rwlock_unlock(&h->fd_rwlock);
    vfs_handle_unref(fs, h);

    if (n < 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, (int32_t)(-n));
    }
    if (bytes_io) {
        *bytes_io = (uint64_t)n;
    }
    return vfs_write_reply_header(in_sg, in_num, hdr->unique, 0, (size_t)n);
}

static size_t vfs_op_write(VirtIOFSPosix *fs, const struct fuse_in_header *hdr,
                           const struct iovec *out_sg, unsigned int out_num,
                           const struct iovec *in_sg, unsigned int in_num,
                           uint64_t *bytes_io)
{
    struct fuse_write_in in = {};
    struct fuse_write_out out = {};
    VirtIOFSHandle *h;
    int fd = -1;
    ssize_t n;
    int rc;
    size_t avail_payload;

    if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in, sizeof(in)) < sizeof(in)) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }
    if (in.offset > (uint64_t)INT64_MAX ||
        in.size > (uint64_t)INT64_MAX - in.offset) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    avail_payload = iov_size(out_sg, out_num);
    if (avail_payload < sizeof(*hdr) + sizeof(in) + in.size) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    h = vfs_handle_get(fs, in.fh);
    if (!h) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EBADF);
    }
    if (qatomic_read(&h->slot->revoked)) {
        vfs_handle_unref(fs, h);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ESTALE);
    }
    /* Authoritative live read_only re-check on every write */
    if (h->slot->read_only) {
        vfs_handle_unref(fs, h);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EROFS);
    }
    if (!h->opened_for_write) {
        vfs_handle_unref(fs, h);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EBADF);
    }

    rc = vfs_handle_acquire_fd(fs, h, false, &fd);
    if (rc < 0) {
        vfs_handle_unref(fs, h);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }

    n = vfs_pwritev_sg(fd, out_sg, out_num, sizeof(*hdr) + sizeof(in),
                       in.size, in.offset);
    pthread_rwlock_unlock(&h->fd_rwlock);
    vfs_handle_unref(fs, h);

    if (n < 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, (int32_t)(-n));
    }
    if (bytes_io) {
        *bytes_io = (uint64_t)n;
    }
    out.size = (uint32_t)n;
    return vfs_reply_buf(in_sg, in_num, hdr->unique, &out, sizeof(out));
}

static size_t vfs_op_flush(VirtIOFSPosix *fs, const struct fuse_in_header *hdr,
                           const struct iovec *out_sg, unsigned int out_num,
                           const struct iovec *in_sg, unsigned int in_num)
{
    struct fuse_flush_in in = {};
    VirtIOFSHandle *h;

    if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in, sizeof(in)) < sizeof(in)) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }
    h = vfs_handle_get(fs, in.fh);
    if (!h) {
        /* Permitted to succeed or EBADF; return 0 cleanly on already-closed handle */
        return vfs_reply_buf(in_sg, in_num, hdr->unique, NULL, 0);
    }
    vfs_handle_unref(fs, h);
    return vfs_reply_buf(in_sg, in_num, hdr->unique, NULL, 0);
}

static size_t vfs_op_release(VirtIOFSPosix *fs,
                             const struct fuse_in_header *hdr,
                             const struct iovec *out_sg, unsigned int out_num,
                             const struct iovec *in_sg, unsigned int in_num)
{
    struct fuse_release_in in = {};
    VirtIOFSHandle *h;
    VirtIOFSInode *inode;
    VirtIOFSShareSlot *slot;

    if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in, sizeof(in)) < sizeof(in)) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    /* Always permitted, even on revoked slots during 3s drain */
    h = vfs_handle_remove(fs, in.fh);
    if (!h) {
        return vfs_reply_buf(in_sg, in_num, hdr->unique, NULL, 0);
    }

    inode = vfs_inode_ref(h->inode);
    slot = vfs_slot_ref(h->slot);

    vfs_handle_close_fd(fs, h, true);

    qemu_mutex_lock(&slot->slot_handles_lock);
    if (h->in_slot_list) {
        QLIST_REMOVE(h, slot_entry);
        h->in_slot_list = false;
        if (slot->open_handle_count > 0) {
            slot->open_handle_count--;
        }
    }
    qemu_mutex_unlock(&slot->slot_handles_lock);

    qemu_mutex_lock(&inode->lock);
    if (h->in_inode_list) {
        QLIST_REMOVE(h, inode_entry);
        h->in_inode_list = false;
    }
    if (inode->open_handles > 0) {
        inode->open_handles--;
    }
    qemu_mutex_unlock(&inode->lock);

    vfs_handle_unref(fs, h); /* table ref */
    vfs_inode_try_reclaim(fs, inode);
    vfs_inode_unref(fs, inode);
    vfs_slot_unref(slot);

    return vfs_reply_buf(in_sg, in_num, hdr->unique, NULL, 0);
}

static size_t vfs_op_fsync(VirtIOFSPosix *fs, const struct fuse_in_header *hdr,
                           const struct iovec *out_sg, unsigned int out_num,
                           const struct iovec *in_sg, unsigned int in_num,
                           bool is_dir)
{
    struct fuse_fsync_in in = {};
    int rc = 0;

    if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in, sizeof(in)) < sizeof(in)) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    if (is_dir) {
        if (hdr->nodeid == FUSE_ROOT_ID) {
            return vfs_reply_buf(in_sg, in_num, hdr->unique, NULL, 0);
        }
        VirtIOFSInode *inode = vfs_inode_get(fs, hdr->nodeid);
        if (!inode) {
            return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOENT);
        }
        if (qatomic_read(&inode->slot->revoked)) {
            vfs_inode_unref(fs, inode);
            return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ESTALE);
        }
        if (!S_ISDIR(inode->file_type)) {
            vfs_inode_unref(fs, inode);
            return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOTDIR);
        }
        int afd = -1;
        rc = vfs_inode_pin_anchor(fs, inode, &afd);
        if (rc == 0) {
            int sfd = openat(afd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            vfs_inode_unpin_anchor(fs, inode);
            if (sfd < 0) {
                rc = -virtio_fs_darwin_errno_to_linux(errno);
            } else {
#ifdef F_BARRIERFSYNC
                if (fcntl(sfd, F_BARRIERFSYNC) != 0) {
                    int err = errno;
                    if (err == ENOTSUP || err == EOPNOTSUPP || err == EINVAL) {
                        if (fsync(sfd) != 0) {
                            rc = -virtio_fs_darwin_errno_to_linux(errno);
                        }
                    } else {
                        rc = -virtio_fs_darwin_errno_to_linux(err);
                    }
                }
#else
                if (fsync(sfd) != 0) {
                    rc = -virtio_fs_darwin_errno_to_linux(errno);
                }
#endif
                close(sfd);
            }
        }
        vfs_inode_unref(fs, inode);
        if (rc < 0) {
            return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
        }
        return vfs_reply_buf(in_sg, in_num, hdr->unique, NULL, 0);
    }

    VirtIOFSHandle *h = vfs_handle_get(fs, in.fh);
    if (!h) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EBADF);
    }

    int fd = -1;
    rc = vfs_handle_acquire_fd(fs, h, true /* allow during 3s drain */, &fd);
    if (rc == 0) {
#ifdef F_BARRIERFSYNC
        if (fcntl(fd, F_BARRIERFSYNC) != 0) {
            int err = errno;
            if (err == ENOTSUP || err == EOPNOTSUPP || err == EINVAL) {
                if (fsync(fd) != 0) {
                    rc = -virtio_fs_darwin_errno_to_linux(errno);
                }
            } else {
                rc = -virtio_fs_darwin_errno_to_linux(err);
            }
        }
#else
        if (fsync(fd) != 0) {
            rc = -virtio_fs_darwin_errno_to_linux(errno);
        }
#endif
        pthread_rwlock_unlock(&h->fd_rwlock);
    }
    vfs_handle_unref(fs, h);

    if (rc < 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }
    return vfs_reply_buf(in_sg, in_num, hdr->unique, NULL, 0);
}

static size_t vfs_op_statfs(VirtIOFSPosix *fs,
                            const struct fuse_in_header *hdr,
                            const struct iovec *in_sg, unsigned int in_num)
{
    struct fuse_statfs_out out = {};
    struct statvfs sv;

    if (hdr->nodeid == FUSE_ROOT_ID) {
        uint64_t total_blocks = 0, free_blocks = 0, avail_blocks = 0;
        uint64_t total_files = 0, free_files = 0;
        uint32_t bsize = 4096;
        uint32_t namelen = NAME_MAX;
        unsigned long seen_fsids[64];
        size_t nseen = 0;
        size_t i;

        GPtrArray *roots = g_ptr_array_new();
        pthread_rwlock_rdlock(&fs->shares_rwlock);
        for (i = 0; i < fs->active_share_count; i++) {
            VirtIOFSInode *ri = vfs_slot_ref_root_inode(fs->active_shares[i]);
            if (ri) {
                g_ptr_array_add(roots, ri);
            }
        }
        pthread_rwlock_unlock(&fs->shares_rwlock);

        for (i = 0; i < roots->len; i++) {
            VirtIOFSInode *ri = g_ptr_array_index(roots, i);
            int sfd = -1;
            if (vfs_inode_pin_anchor(fs, ri, &sfd) == 0) {
                if (fstatvfs(sfd, &sv) == 0) {
                    bool dup_fsid = false;
                    for (size_t k = 0; k < nseen; k++) {
                        if (seen_fsids[k] == sv.f_fsid) {
                            dup_fsid = true;
                            break;
                        }
                    }
                    if (!dup_fsid) {
                        uint64_t frsize = sv.f_frsize ? sv.f_frsize :
                                          (sv.f_bsize ? sv.f_bsize : 4096);
                        if (nseen < 64) {
                            seen_fsids[nseen++] = sv.f_fsid;
                        }
                        total_blocks += (sv.f_blocks * frsize) / bsize;
                        free_blocks  += (sv.f_bfree * frsize) / bsize;
                        avail_blocks += (sv.f_bavail * frsize) / bsize;
                        total_files  += sv.f_files;
                        free_files   += sv.f_ffree;
                    }
                }
                vfs_inode_unpin_anchor(fs, ri);
            }
            vfs_inode_unref(fs, ri);
        }
        g_ptr_array_unref(roots);

        out.st.bsize = bsize;
        out.st.frsize = bsize;
        out.st.blocks = total_blocks ? total_blocks : 256;
        out.st.bfree = free_blocks;
        out.st.bavail = avail_blocks;
        out.st.files = total_files ? total_files : 1024;
        out.st.ffree = free_files;
        out.st.namelen = namelen;
        return vfs_reply_buf(in_sg, in_num, hdr->unique, &out, sizeof(out));
    }

    VirtIOFSInode *inode = vfs_inode_get(fs, hdr->nodeid);
    if (!inode) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOENT);
    }
    int afd = -1;
    int rc = vfs_inode_pin_anchor(fs, inode, &afd);
    if (rc < 0) {
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }
    if (fstatvfs(afd, &sv) != 0) {
        rc = -virtio_fs_darwin_errno_to_linux(errno);
        vfs_inode_unpin_anchor(fs, inode);
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }
    vfs_inode_unpin_anchor(fs, inode);
    vfs_inode_unref(fs, inode);

    out.st.blocks = sv.f_blocks;
    out.st.bfree = sv.f_bfree;
    out.st.bavail = sv.f_bavail;
    out.st.files = sv.f_files;
    out.st.ffree = sv.f_ffree;
    out.st.bsize = sv.f_bsize ? (uint32_t)sv.f_bsize : 4096U;
    out.st.frsize = sv.f_frsize ? (uint32_t)sv.f_frsize : out.st.bsize;
    out.st.namelen = sv.f_namemax ? (uint32_t)sv.f_namemax : NAME_MAX;
    return vfs_reply_buf(in_sg, in_num, hdr->unique, &out, sizeof(out));
}

static size_t vfs_op_opendir(VirtIOFSPosix *fs,
                             const struct fuse_in_header *hdr,
                             const struct iovec *in_sg, unsigned int in_num)
{
    struct fuse_open_out out = {};
    VirtIOFSDirHandle *dh;

    if (hdr->nodeid == FUSE_ROOT_ID) {
        dh = vfs_dir_handle_insert(fs, NULL);
        out.fh = dh->fh;
        out.open_flags = 0;
        vfs_dir_handle_unref(fs, dh);
        return vfs_reply_buf(in_sg, in_num, hdr->unique, &out, sizeof(out));
    }

    VirtIOFSInode *inode = vfs_inode_get(fs, hdr->nodeid);
    if (!inode) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOENT);
    }
    if (qatomic_read(&inode->slot->revoked)) {
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ESTALE);
    }
    if (!S_ISDIR(inode->file_type)) {
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOTDIR);
    }

    dh = vfs_dir_handle_insert(fs, inode);
    out.fh = dh->fh;
    out.open_flags = 0;
    vfs_dir_handle_unref(fs, dh);
    vfs_inode_unref(fs, inode);
    return vfs_reply_buf(in_sg, in_num, hdr->unique, &out, sizeof(out));
}

static size_t vfs_op_readdir(VirtIOFSPosix *fs,
                             const struct fuse_in_header *hdr,
                             const struct iovec *out_sg, unsigned int out_num,
                             const struct iovec *in_sg, unsigned int in_num,
                             bool is_plus)
{
    struct fuse_read_in in = {};
    VirtIOFSDirHandle *dh;
    size_t max_out;
    g_autofree uint8_t *buf = NULL;
    size_t pos = 0;
    size_t idx;
    int rc = 0;

    if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in, sizeof(in)) < sizeof(in)) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    max_out = iov_size(in_sg, in_num);
    if (max_out < sizeof(struct fuse_out_header)) {
        return 0;
    }
    max_out -= sizeof(struct fuse_out_header);
    max_out = MIN(max_out, (size_t)in.size);

    dh = vfs_dir_handle_get(fs, in.fh);
    if (!dh) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EBADF);
    }

    qemu_mutex_lock(&dh->lock);
    if (dh->force_closed || (!dh->is_virtual_root && qatomic_read(&dh->slot->revoked))) {
        qemu_mutex_unlock(&dh->lock);
        vfs_dir_handle_unref(fs, dh);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ESTALE);
    }

    /* Rebuild monotonic 1-based snapshot on offset == 0 or first read */
    if (!dh->snapshot_valid || in.offset == 0) {
        rc = vfs_build_dir_snapshot(fs, dh);
        if (rc < 0) {
            qemu_mutex_unlock(&dh->lock);
            vfs_dir_handle_unref(fs, dh);
            return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
        }
    }

    if (in.offset >= dh->count || max_out == 0) {
        qemu_mutex_unlock(&dh->lock);
        vfs_dir_handle_unref(fs, dh);
        return vfs_reply_buf(in_sg, in_num, hdr->unique, NULL, 0);
    }

    buf = g_malloc0(max_out);

    for (idx = (size_t)in.offset; idx < dh->count; idx++) {
        const VirtIOFSDirEntry *e = &dh->entries[idx];

        if (!is_plus) {
            size_t rec_len = FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET + e->guest_namelen);
            if (pos + rec_len > max_out) {
                break;
            }
            struct fuse_dirent *de = (struct fuse_dirent *)(buf + pos);
            de->ino = e->attr.ino;
            de->off = e->cookie;
            de->namelen = e->guest_namelen;
            de->type = e->d_type;
            memcpy(de->name, e->guest_name, e->guest_namelen);
            pos += rec_len;
        } else {
            size_t rec_len = FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET_DIRENTPLUS +
                                               e->guest_namelen);
            /*
             * CRITICAL: Check buffer space BEFORE creating/bumping inode nlookup!
             * Guarantees zero nlookup leaks across READDIRPLUS pagination.
             */
            if (pos + rec_len > max_out) {
                break;
            }

            struct fuse_direntplus *dep = (struct fuse_direntplus *)(buf + pos);
            memset(&dep->entry_out, 0, sizeof(dep->entry_out));
            dep->dirent.off = e->cookie;
            dep->dirent.namelen = e->guest_namelen;
            dep->dirent.type = e->d_type;
            memcpy(dep->dirent.name, e->guest_name, e->guest_namelen);

            if (e->is_dot || e->is_dotdot) {
                /* Per FUSE READDIRPLUS spec: nodeid=0 for "."/"..", never nlookup++ */
                dep->entry_out.nodeid = 0;
                dep->entry_out.attr = e->attr;
                dep->dirent.ino = e->attr.ino;
            } else if (e->is_share_entry) {
                /* Top-level share entry under virtual root: entry_valid=0, attr_valid=0 */
                VirtIOFSInode *sroot = vfs_inode_get(fs, e->share_root_nodeid);
                if (!sroot || qatomic_read(&sroot->slot->revoked)) {
                    vfs_inode_unref(fs, sroot);
                    continue;
                }
                qatomic_inc(&sroot->nlookup);
                dep->entry_out.nodeid = sroot->nodeid;
                dep->entry_out.generation = sroot->generation;
                dep->entry_out.entry_valid = 0;
                dep->entry_out.attr_valid = 0;
                dep->entry_out.attr = e->attr;
                dep->entry_out.attr.ino = sroot->nodeid;
                dep->dirent.ino = sroot->nodeid;
                vfs_inode_unref(fs, sroot);
            } else {
                struct stat st = {};
                VirtIOFSInode *child;

                st.st_dev = e->dev;
                st.st_ino = e->ino;
                st.st_mode = (mode_t)e->attr.mode;
                child = vfs_inode_lookup_or_create(fs, dh->slot, dh->inode->nodeid,
                                                   e->host_name, &st, -1);
                dep->entry_out.nodeid = child->nodeid;
                dep->entry_out.generation = child->generation;
                dep->entry_out.entry_valid = 1;
                dep->entry_out.attr_valid = 1;
                dep->entry_out.attr = e->attr;
                dep->entry_out.attr.ino = child->nodeid;
                dep->dirent.ino = child->nodeid;
                vfs_inode_unref(fs, child);
            }
            pos += rec_len;
        }
    }

    qemu_mutex_unlock(&dh->lock);
    vfs_dir_handle_unref(fs, dh);
    return vfs_reply_buf(in_sg, in_num, hdr->unique, buf, pos);
}

static size_t vfs_op_releasedir(VirtIOFSPosix *fs,
                                const struct fuse_in_header *hdr,
                                const struct iovec *out_sg,
                                unsigned int out_num,
                                const struct iovec *in_sg,
                                unsigned int in_num)
{
    struct fuse_release_in in = {};
    VirtIOFSDirHandle *dh;

    if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in, sizeof(in)) < sizeof(in)) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    /* Always permitted, even on revoked slots */
    dh = vfs_dir_handle_remove(fs, in.fh);
    if (!dh) {
        return vfs_reply_buf(in_sg, in_num, hdr->unique, NULL, 0);
    }

    if (dh->slot) {
        qemu_mutex_lock(&dh->slot->slot_handles_lock);
        if (dh->in_slot_list) {
            QLIST_REMOVE(dh, slot_entry);
            dh->in_slot_list = false;
        }
        qemu_mutex_unlock(&dh->slot->slot_handles_lock);
    }

    if (dh->inode) {
        VirtIOFSInode *inode = vfs_inode_ref(dh->inode);
        qemu_mutex_lock(&inode->lock);
        if (inode->open_handles > 0) {
            inode->open_handles--;
        }
        qemu_mutex_unlock(&inode->lock);
        vfs_dir_handle_unref(fs, dh); /* table ref */
        vfs_inode_try_reclaim(fs, inode);
        vfs_inode_unref(fs, inode);
    } else {
        vfs_dir_handle_unref(fs, dh);
    }

    return vfs_reply_buf(in_sg, in_num, hdr->unique, NULL, 0);
}

static size_t vfs_op_access(VirtIOFSPosix *fs, const struct fuse_in_header *hdr,
                            const struct iovec *out_sg, unsigned int out_num,
                            const struct iovec *in_sg, unsigned int in_num)
{
    struct fuse_access_in in = {};

    if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in, sizeof(in)) < sizeof(in)) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    if (hdr->nodeid == FUSE_ROOT_ID) {
        if (in.mask & W_OK) {
            return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EROFS);
        }
        return vfs_reply_buf(in_sg, in_num, hdr->unique, NULL, 0);
    }

    VirtIOFSInode *inode = vfs_inode_get(fs, hdr->nodeid);
    if (!inode) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ENOENT);
    }
    if (qatomic_read(&inode->slot->revoked)) {
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ESTALE);
    }
    if ((in.mask & W_OK) && inode->slot->read_only) {
        vfs_inode_unref(fs, inode);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EROFS);
    }

    struct stat st;
    int rc = vfs_stat_inode(fs, inode, &st);
    vfs_inode_unref(fs, inode);
    if (rc < 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }
    return vfs_reply_buf(in_sg, in_num, hdr->unique, NULL, 0);
}

static size_t vfs_op_fallocate(VirtIOFSPosix *fs,
                               const struct fuse_in_header *hdr,
                               const struct iovec *out_sg, unsigned int out_num,
                               const struct iovec *in_sg, unsigned int in_num)
{
    struct fuse_fallocate_in in = {};
    VirtIOFSHandle *h;
    int fd = -1;
    int rc = 0;

    if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in, sizeof(in)) < sizeof(in)) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }
    if (in.length == 0 || in.offset > (uint64_t)INT64_MAX ||
        in.length > (uint64_t)INT64_MAX - in.offset) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    h = vfs_handle_get(fs, in.fh);
    if (!h) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EBADF);
    }
    if (qatomic_read(&h->slot->revoked)) {
        vfs_handle_unref(fs, h);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_ESTALE);
    }
    if (h->slot->read_only) {
        vfs_handle_unref(fs, h);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EROFS);
    }
    if (!h->opened_for_write) {
        vfs_handle_unref(fs, h);
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EBADF);
    }

    rc = vfs_handle_acquire_fd(fs, h, false, &fd);
    if (rc < 0) {
        vfs_handle_unref(fs, h);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }

    uint32_t mode = in.mode;
    bool keep_size = (mode & VFS_LINUX_FALLOC_FL_KEEP_SIZE) != 0;
    bool punch_hole = (mode & VFS_LINUX_FALLOC_FL_PUNCH_HOLE) != 0;
    bool zero_range = (mode & VFS_LINUX_FALLOC_FL_ZERO_RANGE) != 0;

    if (mode & ~(VFS_LINUX_FALLOC_FL_KEEP_SIZE |
                 VFS_LINUX_FALLOC_FL_PUNCH_HOLE |
                 VFS_LINUX_FALLOC_FL_ZERO_RANGE)) {
        rc = -VFS_LINUX_EOPNOTSUPP;
    } else if (punch_hole) {
        if (!keep_size) {
            rc = -VFS_LINUX_EOPNOTSUPP;
        } else {
            struct stat st;
            if (fstat(fd, &st) != 0) {
                rc = -virtio_fs_darwin_errno_to_linux(errno);
            } else {
                uint64_t file_size = (st.st_size > 0) ? (uint64_t)st.st_size : 0;
                /*
                 * FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE MUST NEVER extend
                 * EOF. Clamp to current file_size for both F_PUNCHHOLE and the
                 * zero-fill fallback (APFS F_PUNCHHOLE returns EINVAL on
                 * unaligned ranges).
                 */
                if (in.offset < file_size) {
                    uint64_t punch_len = MIN(in.length, file_size - in.offset);
                    bool need_zero_fallback = true;
#ifdef F_PUNCHHOLE
                    struct fpunchhole fp = {
                        .fp_flags = 0,
                        .reserved = 0,
                        .fp_offset = (off_t)in.offset,
                        .fp_length = (off_t)punch_len,
                    };
                    if (fcntl(fd, F_PUNCHHOLE, &fp) == 0) {
                        need_zero_fallback = false;
                    } else {
                        int err = errno;
                        if (err != ENOTSUP && err != EOPNOTSUPP && err != EINVAL) {
                            rc = -virtio_fs_darwin_errno_to_linux(err);
                            need_zero_fallback = false;
                        }
                    }
#endif
                    if (need_zero_fallback) {
                        static const uint8_t zbuf[65536];
                        uint64_t done = 0;
                        while (done < punch_len) {
                            size_t step = (size_t)MIN((uint64_t)sizeof(zbuf),
                                                      punch_len - done);
                            ssize_t w = pwrite(fd, zbuf, step,
                                               (off_t)(in.offset + done));
                            if (w < 0) {
                                if (errno == EINTR) {
                                    continue;
                                }
                                rc = -virtio_fs_darwin_errno_to_linux(errno);
                                break;
                            }
                            if (w == 0) {
                                break;
                            }
                            done += (uint64_t)w;
                        }
                    }
                }
            }
        }
    } else if (zero_range) {
        static const uint8_t zbuf[65536];
        struct stat st;
        uint64_t end = in.offset + in.length;
        uint64_t done = 0;

        if (fstat(fd, &st) != 0) {
            rc = -virtio_fs_darwin_errno_to_linux(errno);
        } else {
            uint64_t file_size = (st.st_size > 0) ? (uint64_t)st.st_size : 0;
            uint64_t limit = keep_size ? MIN(end, file_size) : end;
            while (in.offset + done < limit) {
                size_t step = (size_t)MIN((uint64_t)sizeof(zbuf),
                                          limit - (in.offset + done));
                ssize_t w = pwrite(fd, zbuf, step, (off_t)(in.offset + done));
                if (w < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    rc = -virtio_fs_darwin_errno_to_linux(errno);
                    break;
                }
                if (w == 0) {
                    break;
                }
                done += (uint64_t)w;
            }
        }
    } else {
        /* Standard allocation (mode == 0 or FALLOC_FL_KEEP_SIZE) */
        struct stat st;
        uint64_t end = in.offset + in.length;

        if (fstat(fd, &st) != 0) {
            rc = -virtio_fs_darwin_errno_to_linux(errno);
        } else {
#ifdef F_PREALLOCATE
            if (end > (uint64_t)st.st_size) {
                fstore_t fst = {
                    .fst_flags = F_ALLOCATECONTIG,
                    .fst_posmode = F_PEOFPOSMODE,
                    .fst_offset = 0,
                    .fst_length = (off_t)(end - (uint64_t)st.st_size),
                    .fst_bytesalloc = 0,
                };
                if (fcntl(fd, F_PREALLOCATE, &fst) != 0) {
                    fst.fst_flags = F_ALLOCATEALL;
                    if (fcntl(fd, F_PREALLOCATE, &fst) != 0) {
                        int err = errno;
                        /* Ignore ENOTSUP on filesystems without preallocate */
                        if (err != ENOTSUP && err != EOPNOTSUPP && err != EINVAL) {
                            rc = -virtio_fs_darwin_errno_to_linux(err);
                        }
                    }
                }
            }
#endif
            if (rc == 0 && !keep_size && end > (uint64_t)st.st_size) {
                if (ftruncate(fd, (off_t)end) != 0) {
                    rc = -virtio_fs_darwin_errno_to_linux(errno);
                }
            }
        }
    }

    pthread_rwlock_unlock(&h->fd_rwlock);
    vfs_handle_unref(fs, h);

    if (rc < 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }
    return vfs_reply_buf(in_sg, in_num, hdr->unique, NULL, 0);
}

static size_t vfs_op_lseek(VirtIOFSPosix *fs, const struct fuse_in_header *hdr,
                           const struct iovec *out_sg, unsigned int out_num,
                           const struct iovec *in_sg, unsigned int in_num)
{
    struct fuse_lseek_in in = {};
    struct fuse_lseek_out out = {};
    VirtIOFSHandle *h;
    int fd = -1;
    int whence;
    off_t res;
    int rc;

    if (iov_to_buf(out_sg, out_num, sizeof(*hdr), &in, sizeof(in)) < sizeof(in)) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }
    if (in.offset > (uint64_t)INT64_MAX) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    switch (in.whence) {
    case VFS_LINUX_SEEK_SET:  whence = SEEK_SET;  break;
    case VFS_LINUX_SEEK_CUR:  whence = SEEK_CUR;  break;
    case VFS_LINUX_SEEK_END:  whence = SEEK_END;  break;
#ifdef SEEK_DATA
    case VFS_LINUX_SEEK_DATA: whence = SEEK_DATA; break;
#endif
#ifdef SEEK_HOLE
    case VFS_LINUX_SEEK_HOLE: whence = SEEK_HOLE; break;
#endif
    default:
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EINVAL);
    }

    h = vfs_handle_get(fs, in.fh);
    if (!h) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, VFS_LINUX_EBADF);
    }

    rc = vfs_handle_acquire_fd(fs, h, false, &fd);
    if (rc < 0) {
        vfs_handle_unref(fs, h);
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }

    res = lseek(fd, (off_t)in.offset, whence);
    rc = (res < 0) ? -virtio_fs_darwin_errno_to_linux(errno) : 0;
    pthread_rwlock_unlock(&h->fd_rwlock);
    vfs_handle_unref(fs, h);

    if (rc < 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, -rc);
    }
    out.offset = (uint64_t)res;
    return vfs_reply_buf(in_sg, in_num, hdr->unique, &out, sizeof(out));
}

static size_t vfs_op_syncfs(VirtIOFSPosix *fs,
                            const struct fuse_in_header *hdr,
                            const struct iovec *in_sg, unsigned int in_num)
{
    GPtrArray *roots = g_ptr_array_new();
    int first_err = 0;
    size_t i;

    /*
     * Barrier-sync only the active share roots instead of calling host-wide
     * sync(), which would flush every unrelated volume on macOS.
     */
    pthread_rwlock_rdlock(&fs->shares_rwlock);
    for (i = 0; i < fs->active_share_count; i++) {
        VirtIOFSInode *ri = vfs_slot_ref_root_inode(fs->active_shares[i]);
        if (ri) {
            g_ptr_array_add(roots, ri);
        }
    }
    pthread_rwlock_unlock(&fs->shares_rwlock);

    for (i = 0; i < roots->len; i++) {
        VirtIOFSInode *ri = g_ptr_array_index(roots, i);
        int afd = -1;
        if (vfs_inode_pin_anchor(fs, ri, &afd) == 0) {
            int sfd = openat(afd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            vfs_inode_unpin_anchor(fs, ri);
            if (sfd >= 0) {
#ifdef F_BARRIERFSYNC
                if (fcntl(sfd, F_BARRIERFSYNC) != 0) {
                    int err = errno;
                    if (err == ENOTSUP || err == EOPNOTSUPP || err == EINVAL) {
                        if (fsync(sfd) != 0 && first_err == 0) {
                            first_err = -virtio_fs_darwin_errno_to_linux(errno);
                        }
                    } else if (first_err == 0) {
                        first_err = -virtio_fs_darwin_errno_to_linux(err);
                    }
                }
#else
                if (fsync(sfd) != 0 && first_err == 0) {
                    first_err = -virtio_fs_darwin_errno_to_linux(errno);
                }
#endif
                close(sfd);
            }
        }
        vfs_inode_unref(fs, ri);
    }
    g_ptr_array_unref(roots);

    if (first_err < 0) {
        return vfs_reply_err(in_sg, in_num, hdr->unique, -first_err);
    }
    return vfs_reply_buf(in_sg, in_num, hdr->unique, NULL, 0);
}

/* =========================================================================
 * Per-Stage Pipeline Latency Histogram (Lock-Free 24-Bucket p99)
 * ========================================================================= */

static const uint64_t vfs_stage_bucket_upper_ns[VIRTIO_FS_STAGE_BUCKETS - 1] = {
    1000ULL,      /*  0: <1us */
    2000ULL,      /*  1: <2us */
    4000ULL,      /*  2: <4us */
    8000ULL,      /*  3: <8us */
    12000ULL,     /*  4: <12us */
    16000ULL,     /*  5: <16us */
    24000ULL,     /*  6: <24us */
    32000ULL,     /*  7: <32us */
    48000ULL,     /*  8: <48us */
    64000ULL,     /*  9: <64us */
    96000ULL,     /* 10: <96us */
    128000ULL,    /* 11: <128us */
    192000ULL,    /* 12: <192us */
    256000ULL,    /* 13: <256us */
    384000ULL,    /* 14: <384us */
    512000ULL,    /* 15: <512us */
    768000ULL,    /* 16: <768us */
    1000000ULL,   /* 17: <1ms */
    2000000ULL,   /* 18: <2ms */
    4000000ULL,   /* 19: <4ms */
    8000000ULL,   /* 20: <8ms */
    16000000ULL,  /* 21: <16ms */
    32000000ULL,  /* 22: <32ms */
};

void virtio_fs_stage_record(VirtIOFSStageStat *st, int64_t elapsed_ns)
{
    uint64_t ns = (elapsed_ns > 0) ? (uint64_t)elapsed_ns : 0ULL;
    uint32_t b;
    uint64_t cur_max;

    for (b = 0; b < VIRTIO_FS_STAGE_BUCKETS - 1; b++) {
        if (ns < vfs_stage_bucket_upper_ns[b]) {
            break;
        }
    }

    qatomic_inc(&st->count);
    qatomic_add(&st->total_ns, ns);
    qatomic_inc(&st->buckets[b]);

    cur_max = qatomic_read(&st->max_ns);
    while (ns > cur_max) {
        if (qatomic_cmpxchg(&st->max_ns, cur_max, ns) == cur_max) {
            break;
        }
        cur_max = qatomic_read(&st->max_ns);
    }
}

void virtio_fs_stage_snapshot(VirtIOFSStageStat *st,
                              VirtIOFSStageSummary *out,
                              bool reset)
{
    uint64_t count, total_ns, max_ns;
    uint64_t buckets[VIRTIO_FS_STAGE_BUCKETS];
    uint64_t b_total = 0;
    size_t i;

    memset(out, 0, sizeof(*out));
    if (reset) {
        count = qatomic_xchg(&st->count, 0);
        total_ns = qatomic_xchg(&st->total_ns, 0);
        max_ns = qatomic_xchg(&st->max_ns, 0);
        for (i = 0; i < VIRTIO_FS_STAGE_BUCKETS; i++) {
            buckets[i] = qatomic_xchg(&st->buckets[i], 0);
            b_total += buckets[i];
        }
    } else {
        count = qatomic_read(&st->count);
        total_ns = qatomic_read(&st->total_ns);
        max_ns = qatomic_read(&st->max_ns);
        for (i = 0; i < VIRTIO_FS_STAGE_BUCKETS; i++) {
            buckets[i] = qatomic_read(&st->buckets[i]);
            b_total += buckets[i];
        }
    }

    out->count = count;
    if (count == 0 || b_total == 0) {
        return;
    }

    out->avg_us = ((double)total_ns / (double)count) / 1000.0;
    out->max_us = (double)max_ns / 1000.0;

    uint64_t target = (b_total * 99ULL + 99ULL) / 100ULL;
    uint64_t cum = 0;
    uint64_t p99_ns = max_ns;
    for (i = 0; i < VIRTIO_FS_STAGE_BUCKETS; i++) {
        cum += buckets[i];
        if (cum >= target) {
            if (i < VIRTIO_FS_STAGE_BUCKETS - 1) {
                p99_ns = MIN(vfs_stage_bucket_upper_ns[i], max_ns);
            } else {
                p99_ns = max_ns;
            }
            break;
        }
    }
    out->p99_us = (double)p99_ns / 1000.0;
}

static bool vfs_handle_ready_for_inline_rw(VirtIOFSPosix *fs, uint64_t fh,
                                           bool is_write)
{
    VirtIOFSHandle *h = vfs_handle_get(fs, fh);
    bool ok = false;

    if (!h) {
        return false;
    }
    if (qatomic_read(&h->slot->revoked)) {
        vfs_handle_unref(fs, h);
        return false;
    }
    if (is_write) {
        int sync_flags = O_SYNC;
#ifdef O_DSYNC
        sync_flags |= O_DSYNC;
#endif
        if (h->reopen_darwin_flags & sync_flags) {
            vfs_handle_unref(fs, h);
            return false;
        }
    }
    /* Non-blocking check: only inline when Tier-2 FD is already hot in memory */
    if (pthread_rwlock_tryrdlock(&h->fd_rwlock) == 0) {
        ok = (!h->force_closed && h->fd >= 0);
        pthread_rwlock_unlock(&h->fd_rwlock);
    }
    vfs_handle_unref(fs, h);
    return ok;
}

bool virtio_fs_posix_is_fast_inline(VirtIOFSPosix *fs,
                                    const struct iovec *out_sg,
                                    unsigned int out_num,
                                    bool vq_idle,
                                    bool allow_inline_rw,
                                    bool *out_is_rw)
{
    struct fuse_in_header hdr = {};

    if (out_is_rw) {
        *out_is_rw = false;
    }
    if (!fs || unlikely(qatomic_read(&fs->session_wrlock_active) > 0)) {
        return false;
    }
    if (iov_to_buf(out_sg, out_num, 0, &hdr, sizeof(hdr)) < sizeof(hdr)) {
        return false;
    }

    switch (hdr.opcode) {
    /* Pure-memory zero-disk-block ops: always faster inline than thread hops */
    case FUSE_OPENDIR:
    case FUSE_RELEASEDIR:
    case FUSE_FLUSH:
    case FUSE_INTERRUPT:
    case FUSE_FORGET:
        return true;

    case FUSE_BATCH_FORGET: {
        struct fuse_batch_forget_in in = {};
        if (iov_to_buf(out_sg, out_num, sizeof(hdr), &in, sizeof(in)) <
            sizeof(in)) {
            return false;
        }
        return in.count <= 64;
    }

    case FUSE_GETATTR:
        if (hdr.nodeid == FUSE_ROOT_ID) {
            return true;
        }
        return vq_idle && qatomic_read(&fs->all_shares_local);

    case FUSE_LOOKUP:
        return vq_idle && qatomic_read(&fs->all_shares_local);

    case FUSE_READ: {
        struct fuse_read_in in = {};
        if (!vq_idle || !allow_inline_rw || !qatomic_read(&fs->all_shares_local)) {
            return false;
        }
        if (iov_to_buf(out_sg, out_num, sizeof(hdr), &in, sizeof(in)) <
            sizeof(in)) {
            return false;
        }
        if (in.size > VIRTIO_FS_INLINE_RW_MAX_BYTES) {
            return false;
        }
        if (!vfs_handle_ready_for_inline_rw(fs, in.fh, false)) {
            return false;
        }
        if (out_is_rw) {
            *out_is_rw = true;
        }
        return true;
    }

    case FUSE_WRITE: {
        struct fuse_write_in in = {};
        if (!vq_idle || !allow_inline_rw || !qatomic_read(&fs->all_shares_local)) {
            return false;
        }
        if (iov_to_buf(out_sg, out_num, sizeof(hdr), &in, sizeof(in)) <
            sizeof(in)) {
            return false;
        }
        if (in.size > VIRTIO_FS_INLINE_RW_MAX_BYTES) {
            return false;
        }
        if (!vfs_handle_ready_for_inline_rw(fs, in.fh, true)) {
            return false;
        }
        if (out_is_rw) {
            *out_is_rw = true;
        }
        return true;
    }

    default:
        return false;
    }
}

/* =========================================================================
 * Dedicated Fixed-Size Worker Pool (Intrusive Queue + Bounded Adaptive Spin)
 * ========================================================================= */

struct VirtIOFSWorkerPool {
    QemuThread *threads;
    uint32_t num_threads;
    uint32_t max_spinners;
    int64_t spin_budget_ns;
    VirtIOFSWorkFn work_fn;
    void *opaque;
    VirtIOFSThreadHook on_thread_start;
    VirtIOFSThreadHook on_thread_exit;

    QemuMutex lock;
    QemuCond cond;
    VirtIOFSWorkNode *head;
    VirtIOFSWorkNode *tail;
    uint32_t queued;          /* atomic queue depth */
    uint32_t waiters;         /* threads sleeping in qemu_cond_wait (under lock) */
    uint32_t active_spinners; /* atomic count of currently spinning workers */
    bool stopping;            /* atomic + under lock */
};

static inline void vfs_cpu_pause(void)
{
#if defined(__aarch64__)
    __asm__ __volatile__("yield" ::: "memory");
#elif defined(__x86_64__) || defined(__i386__)
    __asm__ __volatile__("pause" ::: "memory");
#else
    barrier();
#endif
}

static void *virtio_fs_pool_worker_main(void *arg)
{
    VirtIOFSWorkerPool *pool = arg;
    bool had_work = false;

    if (pool->on_thread_start) {
        pool->on_thread_start();
    }

    qemu_mutex_lock(&pool->lock);
    for (;;) {
        VirtIOFSWorkNode *node = pool->head;
        if (node) {
            pool->head = node->next;
            if (!pool->head) {
                pool->tail = NULL;
            }
            node->next = NULL;
            qatomic_dec(&pool->queued);
            qemu_mutex_unlock(&pool->lock);

            pool->work_fn(node, pool->opaque);
            had_work = true;

            qemu_mutex_lock(&pool->lock);
            continue;
        }

        if (qatomic_read(&pool->stopping)) {
            break;
        }

        /*
         * Bounded adaptive spin: at most max_spinners recently-active workers
         * poll pool->queued for spin_budget_ns before sleeping on condvar.
         * Decrements active_spinners strictly BEFORE re-acquiring pool->lock
         * and re-checking pool->head, guaranteeing zero lost wakeups and 0%
         * steady-state idle CPU.
         */
        if (had_work && pool->max_spinners > 0 && pool->spin_budget_ns > 0) {
            uint32_t cur = qatomic_read(&pool->active_spinners);
            bool claimed = false;
            while (cur < pool->max_spinners) {
                if (qatomic_cmpxchg(&pool->active_spinners, cur, cur + 1) == cur) {
                    claimed = true;
                    break;
                }
                cur = qatomic_read(&pool->active_spinners);
            }
            if (claimed) {
                int64_t deadline;
                qemu_mutex_unlock(&pool->lock);

                deadline = virtio_fs_now_ns() + pool->spin_budget_ns;
                while (qatomic_read(&pool->queued) == 0 &&
                       !qatomic_read(&pool->stopping)) {
                    for (int k = 0; k < 32; k++) {
                        vfs_cpu_pause();
                        if (qatomic_read(&pool->queued) != 0) {
                            break;
                        }
                    }
                    if (qatomic_read(&pool->queued) != 0 ||
                        virtio_fs_now_ns() >= deadline) {
                        break;
                    }
                }

                qatomic_dec(&pool->active_spinners);
                had_work = false;
                qemu_mutex_lock(&pool->lock);
                continue;
            }
        }

        had_work = false;
        pool->waiters++;
        qemu_cond_wait(&pool->cond, &pool->lock);
        pool->waiters--;
    }
    qemu_mutex_unlock(&pool->lock);

    if (pool->on_thread_exit) {
        pool->on_thread_exit();
    }
    return NULL;
}

VirtIOFSWorkerPool *virtio_fs_pool_new(const char *name_prefix,
                                       uint32_t num_threads,
                                       uint32_t max_spinners,
                                       int64_t spin_budget_ns,
                                       VirtIOFSWorkFn work_fn,
                                       void *opaque,
                                       VirtIOFSThreadHook on_thread_start,
                                       VirtIOFSThreadHook on_thread_exit)
{
    VirtIOFSWorkerPool *pool;
    uint32_t i;

    g_assert(num_threads > 0);
    g_assert(work_fn != NULL);

    pool = g_new0(VirtIOFSWorkerPool, 1);
    pool->num_threads = num_threads;
    pool->max_spinners = MIN(max_spinners, num_threads);
    pool->spin_budget_ns = spin_budget_ns;
    pool->work_fn = work_fn;
    pool->opaque = opaque;
    pool->on_thread_start = on_thread_start;
    pool->on_thread_exit = on_thread_exit;
    qemu_mutex_init(&pool->lock);
    qemu_cond_init(&pool->cond);

    pool->threads = g_new0(QemuThread, num_threads);
    for (i = 0; i < num_threads; i++) {
        char tname[32];
        snprintf(tname, sizeof(tname), "%s-%u",
                 name_prefix ? name_prefix : "vfs-w", i);
        qemu_thread_create(&pool->threads[i], tname,
                           virtio_fs_pool_worker_main, pool,
                           QEMU_THREAD_JOINABLE);
    }
    return pool;
}

void virtio_fs_pool_push(VirtIOFSWorkerPool *pool, VirtIOFSWorkNode *node)
{
    uint32_t qdepth, spinners;

    node->next = NULL;

    qemu_mutex_lock(&pool->lock);
    if (pool->tail) {
        pool->tail->next = node;
    } else {
        pool->head = node;
    }
    pool->tail = node;
    qdepth = qatomic_fetch_inc(&pool->queued) + 1;
    spinners = qatomic_load_acquire(&pool->active_spinners);
    if (pool->waiters > 0 && qdepth > spinners) {
        qemu_cond_signal(&pool->cond);
    }
    qemu_mutex_unlock(&pool->lock);
}

void virtio_fs_pool_free(VirtIOFSWorkerPool *pool)
{
    uint32_t i;

    if (!pool) {
        return;
    }

    qemu_mutex_lock(&pool->lock);
    qatomic_set(&pool->stopping, true);
    qemu_cond_broadcast(&pool->cond);
    qemu_mutex_unlock(&pool->lock);

    for (i = 0; i < pool->num_threads; i++) {
        qemu_thread_join(&pool->threads[i]);
    }

    g_free(pool->threads);
    qemu_cond_destroy(&pool->cond);
    qemu_mutex_destroy(&pool->lock);
    g_free(pool);
}

/* =========================================================================
 * Request Dispatcher + Zero-Lock Atomic Telemetry
 * ========================================================================= */

static void vfs_record_stats(VirtIOFSPosix *fs, uint32_t opcode,
                             int64_t elapsed_ns, uint64_t bytes_io,
                             bool is_error)
{
    uint32_t bucket;

    if (elapsed_ns < 0) {
        elapsed_ns = 0;
    }

    if (elapsed_ns < 50000LL) {
        bucket = 0; /* <50us */
    } else if (elapsed_ns < 200000LL) {
        bucket = 1; /* <200us */
    } else if (elapsed_ns < 1000000LL) {
        bucket = 2; /* <1ms */
    } else if (elapsed_ns < 5000000LL) {
        bucket = 3; /* <5ms */
    } else if (elapsed_ns < 20000000LL) {
        bucket = 4; /* <20ms */
    } else {
        bucket = 5; /* >=20ms */
    }
    qatomic_inc(&fs->latency_buckets[bucket]);

    if (opcode < VIRTIO_FS_OPCODE_STATS_MAX) {
        VirtIOFSOpStatsRaw *s = &fs->op_stats[opcode];
        uint64_t cur_max;

        qatomic_inc(&s->count);
        if (is_error) {
            qatomic_inc(&s->errors);
        }
        if (bytes_io > 0) {
            qatomic_add(&s->bytes, bytes_io);
        }
        qatomic_add(&s->total_ns, (uint64_t)elapsed_ns);

        cur_max = qatomic_read(&s->max_ns);
        while ((uint64_t)elapsed_ns > cur_max) {
            if (qatomic_cmpxchg(&s->max_ns, cur_max, (uint64_t)elapsed_ns) ==
                cur_max) {
                break;
            }
            cur_max = qatomic_read(&s->max_ns);
        }
    }
}

size_t virtio_fs_posix_handle_req(VirtIOFSPosix *fs,
                                  const struct iovec *out_sg,
                                  unsigned int out_num,
                                  const struct iovec *in_sg,
                                  unsigned int in_num)
{
    struct fuse_in_header hdr = {};
    int64_t t0 = vfs_now_ns();
    uint64_t bytes_io = 0;
    size_t written = 0;
    uint64_t cur_inflight, prev_max;
    bool is_error = false;

    if (iov_to_buf(out_sg, out_num, 0, &hdr, sizeof(hdr)) < sizeof(hdr)) {
        return 0;
    }

    cur_inflight = qatomic_fetch_inc(&fs->inflight_reqs) + 1;
    prev_max = qatomic_read(&fs->max_inflight_reqs);
    while (cur_inflight > prev_max) {
        if (qatomic_cmpxchg(&fs->max_inflight_reqs, prev_max, cur_inflight) ==
            prev_max) {
            break;
        }
        prev_max = qatomic_read(&fs->max_inflight_reqs);
    }

    bool session_write = (hdr.opcode == FUSE_INIT ||
                          hdr.opcode == FUSE_DESTROY);
    uint32_t session_stripe = 0;
    if (session_write) {
        vfs_session_wrlock(fs);
    } else {
        vfs_session_rdlock(fs, &session_stripe);
    }

    switch (hdr.opcode) {
    case FUSE_INIT:
        written = vfs_op_init(fs, &hdr, out_sg, out_num, in_sg, in_num);
        break;
    case FUSE_DESTROY:
        written = vfs_op_destroy(fs, &hdr, in_sg, in_num);
        break;
    case FUSE_LOOKUP:
        written = vfs_op_lookup(fs, &hdr, out_sg, out_num, in_sg, in_num);
        break;
    case FUSE_FORGET:
        written = vfs_op_forget(fs, &hdr, out_sg, out_num);
        break;
    case FUSE_BATCH_FORGET:
        written = vfs_op_batch_forget(fs, &hdr, out_sg, out_num);
        break;
    case FUSE_GETATTR:
        written = vfs_op_getattr(fs, &hdr, out_sg, out_num, in_sg, in_num);
        break;
    case FUSE_SETATTR:
        written = vfs_op_setattr(fs, &hdr, out_sg, out_num, in_sg, in_num);
        break;
    case FUSE_READLINK:
        written = vfs_op_readlink(fs, &hdr, in_sg, in_num);
        break;
    case FUSE_SYMLINK:
        written = vfs_op_symlink(fs, &hdr, out_sg, out_num, in_sg, in_num);
        break;
    case FUSE_MKNOD:
        written = vfs_op_mknod(fs, &hdr, out_sg, out_num, in_sg, in_num);
        break;
    case FUSE_MKDIR:
        written = vfs_op_mkdir(fs, &hdr, out_sg, out_num, in_sg, in_num);
        break;
    case FUSE_UNLINK:
        written = vfs_op_unlink_or_rmdir(fs, &hdr, out_sg, out_num,
                                         in_sg, in_num, false);
        break;
    case FUSE_RMDIR:
        written = vfs_op_unlink_or_rmdir(fs, &hdr, out_sg, out_num,
                                         in_sg, in_num, true);
        break;
    case FUSE_RENAME:
        written = vfs_op_rename(fs, &hdr, out_sg, out_num,
                                in_sg, in_num, false);
        break;
    case FUSE_RENAME2:
        written = vfs_op_rename(fs, &hdr, out_sg, out_num,
                                in_sg, in_num, true);
        break;
    case FUSE_LINK:
        written = vfs_op_link(fs, &hdr, out_sg, out_num, in_sg, in_num);
        break;
    case FUSE_OPEN:
        written = vfs_op_open(fs, &hdr, out_sg, out_num, in_sg, in_num);
        break;
    case FUSE_CREATE:
        written = vfs_op_create(fs, &hdr, out_sg, out_num, in_sg, in_num);
        break;
    case FUSE_READ:
        written = vfs_op_read(fs, &hdr, out_sg, out_num,
                              in_sg, in_num, &bytes_io);
        break;
    case FUSE_WRITE:
        written = vfs_op_write(fs, &hdr, out_sg, out_num,
                               in_sg, in_num, &bytes_io);
        break;
    case FUSE_FLUSH:
        written = vfs_op_flush(fs, &hdr, out_sg, out_num, in_sg, in_num);
        break;
    case FUSE_RELEASE:
        written = vfs_op_release(fs, &hdr, out_sg, out_num, in_sg, in_num);
        break;
    case FUSE_FSYNC:
        written = vfs_op_fsync(fs, &hdr, out_sg, out_num, in_sg, in_num, false);
        break;
    case FUSE_FSYNCDIR:
        written = vfs_op_fsync(fs, &hdr, out_sg, out_num, in_sg, in_num, true);
        break;
    case FUSE_STATFS:
        written = vfs_op_statfs(fs, &hdr, in_sg, in_num);
        break;
    case FUSE_OPENDIR:
        written = vfs_op_opendir(fs, &hdr, in_sg, in_num);
        break;
    case FUSE_READDIR:
        written = vfs_op_readdir(fs, &hdr, out_sg, out_num,
                                 in_sg, in_num, false);
        break;
    case FUSE_READDIRPLUS:
        written = vfs_op_readdir(fs, &hdr, out_sg, out_num,
                                 in_sg, in_num, true);
        break;
    case FUSE_RELEASEDIR:
        written = vfs_op_releasedir(fs, &hdr, out_sg, out_num, in_sg, in_num);
        break;
    case FUSE_ACCESS:
        written = vfs_op_access(fs, &hdr, out_sg, out_num, in_sg, in_num);
        break;
    case FUSE_INTERRUPT:
        written = vfs_reply_buf(in_sg, in_num, hdr.unique, NULL, 0);
        break;
    case FUSE_FALLOCATE:
        written = vfs_op_fallocate(fs, &hdr, out_sg, out_num, in_sg, in_num);
        break;
    case FUSE_LSEEK:
        written = vfs_op_lseek(fs, &hdr, out_sg, out_num, in_sg, in_num);
        break;
    case FUSE_SYNCFS:
        written = vfs_op_syncfs(fs, &hdr, in_sg, in_num);
        break;
    default:
        written = vfs_reply_err(in_sg, in_num, hdr.unique, VFS_LINUX_ENOSYS);
        break;
    }

    if (session_write) {
        vfs_session_wrunlock(fs);
    } else {
        vfs_session_rdunlock(fs, session_stripe);
    }

    if (written >= sizeof(struct fuse_out_header)) {
        struct fuse_out_header out_hdr = {};
        if (iov_to_buf(in_sg, in_num, 0, &out_hdr, sizeof(out_hdr)) ==
            sizeof(out_hdr) && out_hdr.error != 0) {
            is_error = true;
        }
    }

    qatomic_dec(&fs->inflight_reqs);
    vfs_record_stats(fs, hdr.opcode, vfs_now_ns() - t0, bytes_io, is_error);
    return written;
}

/* =========================================================================
 * Session Reset, Lifecycle & Stats Snapshot
 * ========================================================================= */

static void vfs_reset_session_locked(VirtIOFSPosix *fs)
{
    size_t s, b;

    /* 1. Close and remove all open file handles */
    for (s = 0; s < VFS_HANDLE_SHARDS; s++) {
        VirtIOFSHandleShard *shard = &fs->handle_shards[s];
        GPtrArray *list = g_ptr_array_new();

        qemu_mutex_lock(&shard->lock);
        for (b = 0; b < VFS_HANDLE_BUCKETS; b++) {
            VirtIOFSHandle *h = shard->buckets[b];
            shard->buckets[b] = NULL;
            while (h != NULL) {
                VirtIOFSHandle *next = h->next_fh;
                h->next_fh = NULL;
                g_ptr_array_add(list, h);
                h = next;
            }
        }
        qemu_mutex_unlock(&shard->lock);

        for (size_t i = 0; i < list->len; i++) {
            VirtIOFSHandle *h = g_ptr_array_index(list, i);
            vfs_handle_close_fd(fs, h, true);
            qemu_mutex_lock(&h->slot->slot_handles_lock);
            if (h->in_slot_list) {
                QLIST_REMOVE(h, slot_entry);
                h->in_slot_list = false;
                if (h->slot->open_handle_count > 0) {
                    h->slot->open_handle_count--;
                }
            }
            qemu_mutex_unlock(&h->slot->slot_handles_lock);

            qemu_mutex_lock(&h->inode->lock);
            if (h->in_inode_list) {
                QLIST_REMOVE(h, inode_entry);
                h->in_inode_list = false;
            }
            if (h->inode->open_handles > 0) {
                h->inode->open_handles--;
            }
            qemu_mutex_unlock(&h->inode->lock);
            vfs_handle_unref(fs, h);
        }
        g_ptr_array_unref(list);
    }

    /* 2. Close and remove all open dir handles */
    for (s = 0; s < VFS_HANDLE_SHARDS; s++) {
        VirtIOFSDirHandleShard *shard = &fs->dir_shards[s];
        GPtrArray *list = g_ptr_array_new();

        qemu_mutex_lock(&shard->lock);
        for (b = 0; b < VFS_HANDLE_BUCKETS; b++) {
            VirtIOFSDirHandle *dh = shard->buckets[b];
            shard->buckets[b] = NULL;
            while (dh != NULL) {
                VirtIOFSDirHandle *next = dh->next_dh;
                dh->next_dh = NULL;
                g_ptr_array_add(list, dh);
                dh = next;
            }
        }
        qemu_mutex_unlock(&shard->lock);

        for (size_t i = 0; i < list->len; i++) {
            VirtIOFSDirHandle *dh = g_ptr_array_index(list, i);
            if (dh->slot) {
                qemu_mutex_lock(&dh->slot->slot_handles_lock);
                if (dh->in_slot_list) {
                    QLIST_REMOVE(dh, slot_entry);
                    dh->in_slot_list = false;
                }
                qemu_mutex_unlock(&dh->slot->slot_handles_lock);
            }
            if (dh->inode) {
                qemu_mutex_lock(&dh->inode->lock);
                if (dh->inode->open_handles > 0) {
                    dh->inode->open_handles--;
                }
                qemu_mutex_unlock(&dh->inode->lock);
            }
            vfs_dir_handle_unref(fs, dh);
        }
        g_ptr_array_unref(list);
    }

    /* 3. Evict all non-share-root inodes while preserving active ShareSlots */
    for (s = 0; s < VFS_INODE_SHARDS; s++) {
        VirtIOFSInodeShard *shard = &fs->id_shards[s];
        GPtrArray *drop = g_ptr_array_new();

        qemu_mutex_lock(&shard->lock);
        for (b = 0; b < VFS_INODE_BUCKETS; b++) {
            VirtIOFSInode **pp = &shard->buckets[b];
            while (*pp != NULL) {
                VirtIOFSInode *cur = *pp;
                if (cur->is_share_root && !qatomic_read(&cur->slot->revoked)) {
                    qatomic_set(&cur->nlookup, 1);
                    pp = &cur->next_id;
                } else {
                    *pp = cur->next_id;
                    cur->next_id = NULL;
                    cur->in_id_table = false;
                    g_ptr_array_add(drop, cur);
                }
            }
        }
        qemu_mutex_unlock(&shard->lock);

        for (size_t i = 0; i < drop->len; i++) {
            VirtIOFSInode *cur = g_ptr_array_index(drop, i);
            vfs_inode_remove_from_dev_ino(fs, cur);
            vfs_inode_unref(fs, cur);
        }
        g_ptr_array_unref(drop);
    }

    /* 4. Force-reap any revoked share slots immediately */
    virtio_fs_posix_reap_revoked(fs, true);

    qemu_mutex_lock(&fs->init_lock);
    fs->fuse_initialized = false;
    qemu_mutex_unlock(&fs->init_lock);
}

void virtio_fs_posix_reset_session(VirtIOFSPosix *fs)
{
    vfs_session_wrlock(fs);
    vfs_reset_session_locked(fs);
    vfs_session_wrunlock(fs);
}

void virtio_fs_posix_get_stats(VirtIOFSPosix *fs,
                               VirtIOFSStatsSnapshot *out,
                               bool reset)
{
    size_t i;

    memset(out, 0, sizeof(*out));

    pthread_rwlock_rdlock(&fs->shares_rwlock);
    out->generation = fs->shares_generation;
    pthread_rwlock_unlock(&fs->shares_rwlock);

    qemu_mutex_lock(&fs->init_lock);
    out->fuse_initialized = fs->fuse_initialized;
    qemu_mutex_unlock(&fs->init_lock);

    out->inflight_reqs = qatomic_read(&fs->inflight_reqs);
    out->max_inflight_reqs = reset ?
        qatomic_xchg(&fs->max_inflight_reqs, out->inflight_reqs) :
        qatomic_read(&fs->max_inflight_reqs);

    out->active_inodes = qatomic_read(&fs->active_inodes);
    out->active_handles = qatomic_read(&fs->active_handles);
    out->active_dir_handles = qatomic_read(&fs->active_dir_handles);

    qemu_mutex_lock(&fs->fd_lru_lock);
    out->tier1_fd_count = qatomic_read(&fs->tier1_fd_count);
    out->tier1_fd_limit = fs->tier1_fd_limit;
    out->tier2_fd_count = qatomic_read(&fs->tier2_fd_count);
    out->tier2_fd_limit = fs->tier2_fd_limit;
    qemu_mutex_unlock(&fs->fd_lru_lock);

    if (reset) {
        out->tier1_fd_hits = qatomic_xchg(&fs->tier1_fd_hits, 0);
        out->tier1_fd_misses = qatomic_xchg(&fs->tier1_fd_misses, 0);
        out->tier1_fd_evictions = qatomic_xchg(&fs->tier1_fd_evictions, 0);
        out->tier2_fd_hits = qatomic_xchg(&fs->tier2_fd_hits, 0);
        out->tier2_fd_misses = qatomic_xchg(&fs->tier2_fd_misses, 0);
        out->tier2_fd_evictions = qatomic_xchg(&fs->tier2_fd_evictions, 0);
        for (i = 0; i < VIRTIO_FS_LATENCY_BUCKETS; i++) {
            out->latency_buckets[i] = qatomic_xchg(&fs->latency_buckets[i], 0);
        }
        for (i = 0; i < VIRTIO_FS_OPCODE_STATS_MAX; i++) {
            out->opcodes[i].opcode = (uint32_t)i;
            out->opcodes[i].name = virtio_fs_opcode_name((uint32_t)i);
            out->opcodes[i].count = qatomic_xchg(&fs->op_stats[i].count, 0);
            out->opcodes[i].errors = qatomic_xchg(&fs->op_stats[i].errors, 0);
            out->opcodes[i].bytes = qatomic_xchg(&fs->op_stats[i].bytes, 0);
            out->opcodes[i].total_ns = qatomic_xchg(&fs->op_stats[i].total_ns, 0);
            out->opcodes[i].max_ns = qatomic_xchg(&fs->op_stats[i].max_ns, 0);
        }
    } else {
        out->tier1_fd_hits = qatomic_read(&fs->tier1_fd_hits);
        out->tier1_fd_misses = qatomic_read(&fs->tier1_fd_misses);
        out->tier1_fd_evictions = qatomic_read(&fs->tier1_fd_evictions);
        out->tier2_fd_hits = qatomic_read(&fs->tier2_fd_hits);
        out->tier2_fd_misses = qatomic_read(&fs->tier2_fd_misses);
        out->tier2_fd_evictions = qatomic_read(&fs->tier2_fd_evictions);
        for (i = 0; i < VIRTIO_FS_LATENCY_BUCKETS; i++) {
            out->latency_buckets[i] = qatomic_read(&fs->latency_buckets[i]);
        }
        for (i = 0; i < VIRTIO_FS_OPCODE_STATS_MAX; i++) {
            out->opcodes[i].opcode = (uint32_t)i;
            out->opcodes[i].name = virtio_fs_opcode_name((uint32_t)i);
            out->opcodes[i].count = qatomic_read(&fs->op_stats[i].count);
            out->opcodes[i].errors = qatomic_read(&fs->op_stats[i].errors);
            out->opcodes[i].bytes = qatomic_read(&fs->op_stats[i].bytes);
            out->opcodes[i].total_ns = qatomic_read(&fs->op_stats[i].total_ns);
            out->opcodes[i].max_ns = qatomic_read(&fs->op_stats[i].max_ns);
        }
    }
}

VirtIOFSPosix *virtio_fs_posix_new(const VirtIOFSPosixConfig *cfg)
{
    VirtIOFSPosix *fs = g_new0(VirtIOFSPosix, 1);
    uint64_t avail_fds = 0;
    size_t i;

    fs->max_write = (cfg && cfg->max_write) ? cfg->max_write
                                            : VIRTIO_FS_DEFAULT_MAX_WRITE;
    fs->revoked_grace_ns = (cfg && cfg->revoked_grace_ms > 0) ?
                           (cfg->revoked_grace_ms * 1000000LL) :
                           (VIRTIO_FS_REVOKED_GRACE_MS * 1000000LL);

    if (cfg && cfg->fd_budget_override > 0) {
        avail_fds = cfg->fd_budget_override;
    } else {
        struct rlimit rl = {};
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
            if (rl.rlim_cur > 512) {
                avail_fds = rl.rlim_cur - 512;
            } else if (rl.rlim_cur > 64) {
                avail_fds = rl.rlim_cur - 48;
            } else {
                avail_fds = 16;
            }
        } else {
            avail_fds = 8192;
        }
    }
    if (avail_fds < 16) {
        avail_fds = 16;
    }

    fs->tier1_fd_limit = MIN(2048ULL, MAX(4ULL, avail_fds / 3));
    fs->tier2_fd_limit = MAX(8ULL, avail_fds - fs->tier1_fd_limit);

    QEMU_BUILD_BUG_ON(sizeof(pthread_rwlock_t) > sizeof(VirtIOFSSessionStripe));
    for (i = 0; i < VFS_SESSION_STRIPES; i++) {
        pthread_rwlock_init(&fs->session_rwlocks[i].lock, NULL);
    }
    fs->all_shares_local = true;
    qemu_mutex_init(&fs->init_lock);
    pthread_rwlock_init(&fs->shares_rwlock, NULL);
    QLIST_INIT(&fs->revoked_shares);
    fs->next_nodeid = FUSE_ROOT_ID + 1;
    fs->next_generation = 1;
    fs->next_fh = 1;
    fs->next_dh = 1;

    for (i = 0; i < VFS_INODE_SHARDS; i++) {
        qemu_mutex_init(&fs->id_shards[i].lock);
        qemu_mutex_init(&fs->dev_ino_shards[i].lock);
    }
    for (i = 0; i < VFS_HANDLE_SHARDS; i++) {
        qemu_mutex_init(&fs->handle_shards[i].lock);
        qemu_mutex_init(&fs->dir_shards[i].lock);
    }

    qemu_mutex_init(&fs->fd_lru_lock);
    QTAILQ_INIT(&fs->tier1_lru);
    QTAILQ_INIT(&fs->tier2_lru);
    return fs;
}

void virtio_fs_posix_free(VirtIOFSPosix *fs)
{
    size_t i;

    if (!fs) {
        return;
    }

    /* Revoke all active shares cleanly and close every handle & inode */
    virtio_fs_posix_update_shares(fs, NULL, 0, NULL, NULL);
    virtio_fs_posix_reset_session(fs);
    virtio_fs_posix_reap_revoked(fs, true);

    qemu_mutex_destroy(&fs->fd_lru_lock);
    for (i = 0; i < VFS_HANDLE_SHARDS; i++) {
        qemu_mutex_destroy(&fs->dir_shards[i].lock);
        qemu_mutex_destroy(&fs->handle_shards[i].lock);
    }
    for (i = 0; i < VFS_INODE_SHARDS; i++) {
        qemu_mutex_destroy(&fs->dev_ino_shards[i].lock);
        qemu_mutex_destroy(&fs->id_shards[i].lock);
    }
    g_free(fs->active_shares);
    pthread_rwlock_destroy(&fs->shares_rwlock);
    qemu_mutex_destroy(&fs->init_lock);
    for (i = 0; i < VFS_SESSION_STRIPES; i++) {
        pthread_rwlock_destroy(&fs->session_rwlocks[i].lock);
    }
    g_free(fs);
}
