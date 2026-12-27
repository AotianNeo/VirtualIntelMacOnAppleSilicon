/*
 * Unit & stress tests for in-process VirtIO-FS POSIX / macOS APFS backend
 *
 * Copyright (c) 2026 Virtual Aero Glass Contributors
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "standard-headers/linux/fuse.h"
#include "qemu/iov.h"

#define VIRTIO_FS_POSIX_ONLY
#include "hw/virtio/virtio-fs.h"

#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

/* Linux wire constants mirrored for explicit assertions */
#define L_EPERM         1
#define L_ENOENT        2
#define L_ENXIO         6
#define L_EBADF         9
#define L_EAGAIN        11
#define L_EEXIST        17
#define L_EXDEV         18
#define L_ENOTDIR       20
#define L_EISDIR        21
#define L_EINVAL        22
#define L_EMFILE        24
#define L_EROFS         30
#define L_EDEADLK       35
#define L_ENAMETOOLONG  36
#define L_ENOSYS        38
#define L_ENOTEMPTY     39
#define L_ELOOP         40
#define L_ENODATA       61
#define L_EOPNOTSUPP    95
#define L_ESTALE        116
#define L_EDQUOT        122
#define L_ECANCELED     125

#define L_O_RDONLY      00000000U
#define L_O_WRONLY      00000001U
#define L_O_RDWR        00000002U
#define L_O_CREAT       00000100U
#define L_O_EXCL        00000200U
#define L_O_TRUNC       00001000U
#define L_O_APPEND      00002000U
#define L_O_DIRECT      00040000U
#define L_O_DIRECTORY   00200000U
#define L_O_SYNC        04010000U

#define L_RENAME_NOREPLACE 1U
#define L_RENAME_EXCHANGE  2U
#define L_RENAME_WHITEOUT  4U

#define L_FALLOC_FL_KEEP_SIZE  0x01U
#define L_FALLOC_FL_PUNCH_HOLE 0x02U
#define L_FALLOC_FL_ZERO_RANGE 0x10U

static uint64_t g_unique = 1;

static int count_open_fds(void)
{
    DIR *d = opendir("/dev/fd");
    int cnt = 0;
    struct dirent *de;

    if (!d) {
        return -1;
    }
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') {
            cnt++;
        }
    }
    closedir(d);
    return cnt;
}

static void rm_rf(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) {
        return;
    }
    if (S_ISDIR(st.st_mode)) {
        chmod(path, 0755);
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 ||
                    strcmp(de->d_name, "..") == 0) {
                    continue;
                }
                g_autofree char *sub = g_build_filename(path, de->d_name, NULL);
                rm_rf(sub);
            }
            closedir(d);
        }
        rmdir(path);
    } else {
        chmod(path, 0644);
        unlink(path);
    }
}

static char *make_tmpdir(void)
{
    char *tmpl = g_strdup("/tmp/test-virtiofs-XXXXXX");
    char *dir = mkdtemp(tmpl);
    g_assert_nonnull(dir);
    return dir;
}

/* Generic FUSE request helper */
static int32_t do_fuse_req_iov(VirtIOFSPosix *fs, uint32_t opcode,
                               uint64_t nodeid,
                               const struct iovec *extra_out, unsigned int extra_out_num,
                               const struct iovec *extra_in, unsigned int extra_in_num,
                               size_t *out_payload_len)
{
    struct fuse_in_header in_hdr = {
        .opcode = opcode,
        .unique = qatomic_fetch_inc(&g_unique),
        .nodeid = nodeid,
        .uid = getuid(),
        .gid = getgid(),
        .pid = (uint32_t)getpid(),
    };
    struct fuse_out_header out_hdr = {};
    struct iovec out_sg[8];
    struct iovec in_sg[8];
    size_t total_in = sizeof(in_hdr);
    size_t written;

    g_assert_cmpuint(extra_out_num, <, 7);
    g_assert_cmpuint(extra_in_num, <, 7);

    out_sg[0].iov_base = &in_hdr;
    out_sg[0].iov_len = sizeof(in_hdr);
    for (unsigned int i = 0; i < extra_out_num; i++) {
        out_sg[i + 1] = extra_out[i];
        total_in += extra_out[i].iov_len;
    }
    in_hdr.len = (uint32_t)total_in;

    in_sg[0].iov_base = &out_hdr;
    in_sg[0].iov_len = sizeof(out_hdr);
    for (unsigned int i = 0; i < extra_in_num; i++) {
        in_sg[i + 1] = extra_in[i];
    }

    written = virtio_fs_posix_handle_req(fs, out_sg, 1 + extra_out_num,
                                         in_sg, 1 + extra_in_num);
    if (opcode == FUSE_FORGET || opcode == FUSE_BATCH_FORGET) {
        g_assert_cmpuint(written, ==, 0);
        if (out_payload_len) {
            *out_payload_len = 0;
        }
        return 0;
    }

    g_assert_cmpuint(written, >=, sizeof(out_hdr));
    g_assert_cmpuint(out_hdr.unique, ==, in_hdr.unique);
    g_assert_cmpuint(out_hdr.len, ==, written);
    if (out_payload_len) {
        *out_payload_len = written - sizeof(out_hdr);
    }
    return out_hdr.error;
}

static int32_t do_fuse_req(VirtIOFSPosix *fs, uint32_t opcode, uint64_t nodeid,
                           const void *req_body, size_t req_len,
                           void *rep_body, size_t rep_cap,
                           size_t *out_rep_len)
{
    struct iovec o = { .iov_base = (void *)req_body, .iov_len = req_len };
    struct iovec i = { .iov_base = rep_body, .iov_len = rep_cap };
    return do_fuse_req_iov(fs, opcode, nodeid,
                           req_len ? &o : NULL, req_len ? 1 : 0,
                           rep_cap ? &i : NULL, rep_cap ? 1 : 0,
                           out_rep_len);
}

static void fuse_init_session(VirtIOFSPosix *fs, struct fuse_init_out *out)
{
    struct fuse_init_in in = {
        .major = FUSE_KERNEL_VERSION,
        .minor = 31,
        .max_readahead = 1024 * 1024,
        .flags = FUSE_ASYNC_READ | FUSE_BIG_WRITES | FUSE_ATOMIC_O_TRUNC |
                 FUSE_DONT_MASK | FUSE_AUTO_INVAL_DATA | FUSE_DO_READDIRPLUS |
                 FUSE_READDIRPLUS_AUTO | FUSE_PARALLEL_DIROPS | FUSE_MAX_PAGES,
    };
    struct fuse_init_out local_out = {};
    size_t rlen = 0;
    int32_t err = do_fuse_req(fs, FUSE_INIT, 0, &in, sizeof(in),
                              &local_out, sizeof(local_out), &rlen);
    g_assert_cmpint(err, ==, 0);
    g_assert_cmpuint(local_out.major, ==, 7);
    g_assert_cmpuint(local_out.minor, ==, 31);
    g_assert_cmpuint(local_out.max_write, ==, 1024 * 1024);
    g_assert_cmpuint(local_out.max_pages, ==, 256);
    if (out) {
        *out = local_out;
    }
}

static int32_t fuse_lookup(VirtIOFSPosix *fs, uint64_t parent, const char *name,
                           struct fuse_entry_out *out)
{
    return do_fuse_req(fs, FUSE_LOOKUP, parent, name, strlen(name) + 1,
                       out, sizeof(*out), NULL);
}

static int32_t fuse_create(VirtIOFSPosix *fs, uint64_t parent, const char *name,
                           uint32_t flags, uint32_t mode,
                           struct fuse_entry_out *eout,
                           struct fuse_open_out *oout)
{
    struct fuse_create_in in = { .flags = flags, .mode = mode };
    struct iovec o[2] = {
        { .iov_base = &in, .iov_len = sizeof(in) },
        { .iov_base = (void *)name, .iov_len = strlen(name) + 1 },
    };
    struct {
        struct fuse_entry_out e;
        struct fuse_open_out o;
    } rep = {};
    struct iovec iv = { .iov_base = &rep, .iov_len = sizeof(rep) };
    int32_t err = do_fuse_req_iov(fs, FUSE_CREATE, parent, o, 2, &iv, 1, NULL);
    if (err == 0) {
        if (eout) {
            *eout = rep.e;
        }
        if (oout) {
            *oout = rep.o;
        }
    }
    return err;
}

static int32_t fuse_open(VirtIOFSPosix *fs, uint64_t nodeid, uint32_t flags,
                         struct fuse_open_out *oout)
{
    struct fuse_open_in in = { .flags = flags };
    return do_fuse_req(fs, FUSE_OPEN, nodeid, &in, sizeof(in),
                       oout, sizeof(*oout), NULL);
}

static int32_t fuse_release(VirtIOFSPosix *fs, uint64_t nodeid, uint64_t fh)
{
    struct fuse_release_in in = { .fh = fh };
    return do_fuse_req(fs, FUSE_RELEASE, nodeid, &in, sizeof(in), NULL, 0, NULL);
}

static int32_t fuse_write(VirtIOFSPosix *fs, uint64_t nodeid, uint64_t fh,
                          uint64_t off, const void *data, uint32_t len,
                          uint32_t *written_out)
{
    struct fuse_write_in in = { .fh = fh, .offset = off, .size = len };
    struct fuse_write_out out = {};
    struct iovec o[2] = {
        { .iov_base = &in, .iov_len = sizeof(in) },
        { .iov_base = (void *)data, .iov_len = len },
    };
    struct iovec iv = { .iov_base = &out, .iov_len = sizeof(out) };
    int32_t err = do_fuse_req_iov(fs, FUSE_WRITE, nodeid, o, 2, &iv, 1, NULL);
    if (err == 0 && written_out) {
        *written_out = out.size;
    }
    return err;
}

static int32_t fuse_read(VirtIOFSPosix *fs, uint64_t nodeid, uint64_t fh,
                         uint64_t off, void *buf, uint32_t len,
                         size_t *read_out)
{
    struct fuse_read_in in = { .fh = fh, .offset = off, .size = len };
    return do_fuse_req(fs, FUSE_READ, nodeid, &in, sizeof(in),
                       buf, len, read_out);
}

static void fuse_forget(VirtIOFSPosix *fs, uint64_t nodeid, uint64_t nlookup)
{
    struct fuse_forget_in in = { .nlookup = nlookup };
    do_fuse_req(fs, FUSE_FORGET, nodeid, &in, sizeof(in), NULL, 0, NULL);
}

/* =========================================================================
 * Test 1: Darwin -> Linux Errno & Linux O_* -> Darwin O_* Translation
 * ========================================================================= */
static void test_errno_and_oflags(void)
{
    bool wants_write = false;
    int df;

    /* Exhaustive critical Darwin vs Linux errno divergences */
    g_assert_cmpint(virtio_fs_darwin_errno_to_linux(EPERM), ==, L_EPERM);
    g_assert_cmpint(virtio_fs_darwin_errno_to_linux(ENOENT), ==, L_ENOENT);
    g_assert_cmpint(virtio_fs_darwin_errno_to_linux(ENXIO), ==, L_ENXIO);
    g_assert_cmpint(virtio_fs_darwin_errno_to_linux(EAGAIN), ==, L_EAGAIN);
    g_assert_cmpint(virtio_fs_darwin_errno_to_linux(EWOULDBLOCK), ==, L_EAGAIN);
    g_assert_cmpint(virtio_fs_darwin_errno_to_linux(EDEADLK), ==, L_EDEADLK);
    g_assert_cmpint(virtio_fs_darwin_errno_to_linux(ENAMETOOLONG), ==, L_ENAMETOOLONG);
    g_assert_cmpint(virtio_fs_darwin_errno_to_linux(ENOSYS), ==, L_ENOSYS);
    g_assert_cmpint(virtio_fs_darwin_errno_to_linux(ENOTEMPTY), ==, L_ENOTEMPTY);
    g_assert_cmpint(virtio_fs_darwin_errno_to_linux(ELOOP), ==, L_ELOOP);
#ifdef ENOATTR
    g_assert_cmpint(virtio_fs_darwin_errno_to_linux(ENOATTR), ==, L_ENODATA);
#endif
    g_assert_cmpint(virtio_fs_darwin_errno_to_linux(EOPNOTSUPP), ==, L_EOPNOTSUPP);
    g_assert_cmpint(virtio_fs_darwin_errno_to_linux(ENOTSUP), ==, L_EOPNOTSUPP);
    g_assert_cmpint(virtio_fs_darwin_errno_to_linux(ESTALE), ==, L_ESTALE);
    g_assert_cmpint(virtio_fs_darwin_errno_to_linux(EDQUOT), ==, L_EDQUOT);
    g_assert_cmpint(virtio_fs_darwin_errno_to_linux(ECANCELED), ==, L_ECANCELED);
    g_assert_cmpint(virtio_fs_darwin_errno_to_linux(EROFS), ==, L_EROFS);
    g_assert_cmpint(virtio_fs_darwin_errno_to_linux(EXDEV), ==, L_EXDEV);
    g_assert_cmpint(virtio_fs_darwin_errno_to_linux(EMFILE), ==, L_EMFILE);

    /* Linux O_APPEND (0x400) MUST NOT map to Darwin O_TRUNC (0x400) or O_APPEND! */
    df = virtio_fs_linux_oflags_to_darwin(L_O_RDWR | L_O_APPEND, &wants_write);
    g_assert_true(wants_write);
    g_assert_cmpint(df & O_ACCMODE, ==, O_RDWR);
    g_assert_cmpint(df & O_TRUNC, ==, 0);
    g_assert_cmpint(df & O_APPEND, ==, 0);
    g_assert_cmpint(df & (O_NOFOLLOW | O_NOCTTY | O_CLOEXEC), ==,
                    (O_NOFOLLOW | O_NOCTTY | O_CLOEXEC));

    /* Linux O_CREAT|O_EXCL|O_TRUNC */
    df = virtio_fs_linux_oflags_to_darwin(L_O_WRONLY | L_O_CREAT | L_O_EXCL | L_O_TRUNC,
                                          &wants_write);
    g_assert_true(wants_write);
    g_assert_cmpint(df & O_ACCMODE, ==, O_WRONLY);
    g_assert_cmpint(df & (O_CREAT | O_EXCL | O_TRUNC), ==,
                    (O_CREAT | O_EXCL | O_TRUNC));

    /* Linux O_RDONLY + O_DIRECT + O_DIRECTORY */
    df = virtio_fs_linux_oflags_to_darwin(L_O_RDONLY | L_O_DIRECT | L_O_DIRECTORY,
                                          &wants_write);
    g_assert_false(wants_write);
    g_assert_cmpint(df & O_ACCMODE, ==, O_RDONLY);
    g_assert_cmpint(df & O_DIRECTORY, ==, O_DIRECTORY);

    /* Real end-to-end check: O_RDWR | L_O_APPEND must NOT truncate and must honor offset=0 */
    g_autofree char *tmp = make_tmpdir();
    g_autofree char *fpath = g_build_filename(tmp, "append.bin", NULL);
    g_assert_true(g_file_set_contents(fpath, "ABCDEFGH", 8, NULL));

    VirtIOFSPosix *fs = virtio_fs_posix_new(NULL);
    VirtIOFSShareSpec sp = { .name = "s", .path = tmp, .read_only = false };
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, &sp, 1, NULL, NULL), ==, 0);
    fuse_init_session(fs, NULL);

    struct fuse_entry_out sroot = {}, ent = {};
    struct fuse_open_out op = {};
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "s", &sroot), ==, 0);
    g_assert_cmpint(fuse_lookup(fs, sroot.nodeid, "append.bin", &ent), ==, 0);
    g_assert_cmpint(fuse_open(fs, ent.nodeid, L_O_RDWR | L_O_APPEND, &op), ==, 0);

    char rbuf[16] = {};
    size_t rlen = 0;
    g_assert_cmpint(fuse_read(fs, ent.nodeid, op.fh, 0, rbuf, 8, &rlen), ==, 0);
    g_assert_cmpuint(rlen, ==, 8);
    g_assert_cmpstr(rbuf, ==, "ABCDEFGH");

    uint32_t wlen = 0;
    g_assert_cmpint(fuse_write(fs, ent.nodeid, op.fh, 0, "ZZ", 2, &wlen), ==, 0);
    g_assert_cmpuint(wlen, ==, 2);
    memset(rbuf, 0, sizeof(rbuf));
    g_assert_cmpint(fuse_read(fs, ent.nodeid, op.fh, 0, rbuf, 16, &rlen), ==, 0);
    g_assert_cmpuint(rlen, ==, 8);
    g_assert_cmpstr(rbuf, ==, "ZZCDEFGH");

    g_assert_cmpint(fuse_release(fs, ent.nodeid, op.fh), ==, 0);
    fuse_forget(fs, ent.nodeid, 1);
    virtio_fs_posix_free(fs);
    rm_rf(tmp);
}

/* =========================================================================
 * Test 2: PUA Illegal-Char Mapping, Security Smuggle Guard & NFC Normalization
 * ========================================================================= */
static void test_pua_and_nfc(void)
{
    int32_t err = 0;
    size_t glen = 0;

    /* Round-trip every Windows-illegal ASCII character */
    const char *host_weird = "a:b*c?d<e>f|g\"h\\i\x01z";
    g_autofree char *guest = virtio_fs_pua_host_to_guest(host_weird,
                                                         strlen(host_weird),
                                                         &glen);
    g_assert_nonnull(guest);
    g_assert_cmpuint(glen, ==, strlen(guest));
    /* Must contain zero raw illegal ASCII chars */
    for (size_t i = 0; i < glen; i++) {
        unsigned char c = (unsigned char)guest[i];
        g_assert_true(c >= 0x20 && c != ':' && c != '*' && c != '?' &&
                      c != '<' && c != '>' && c != '|' && c != '"' && c != '\\');
    }
    g_autofree char *back = virtio_fs_pua_guest_to_host(guest, glen, false, &err);
    g_assert_nonnull(back);
    g_assert_cmpint(err, ==, 0);
    g_assert_cmpstr(back, ==, host_weird);

    /* Reject raw illegal chars on creation */
    g_assert_null(virtio_fs_pua_guest_to_host("bad:name", 8, true, &err));
    g_assert_cmpint(err, ==, L_EINVAL);
    g_assert_null(virtio_fs_pua_guest_to_host("bad*name", 8, true, &err));
    g_assert_cmpint(err, ==, L_EINVAL);
    g_assert_null(virtio_fs_pua_guest_to_host("..", 2, false, &err));
    g_assert_cmpint(err, ==, L_EINVAL);
    g_assert_null(virtio_fs_pua_guest_to_host("a/b", 3, false, &err));
    g_assert_cmpint(err, ==, L_EINVAL);

    /* Security guard: PUA U+F02F (0xEF 0x80 0xAF) MUST NOT decode to '/'! */
    const char pua_slash[] = { 'a', (char)0xEF, (char)0x80, (char)0xAF, 'b', '\0' };
    g_autofree char *safe = virtio_fs_pua_guest_to_host(pua_slash, 5, false, &err);
    g_assert_nonnull(safe);
    g_assert_null(strchr(safe, '/'));

    /* NFC normalization of NFD "café" (e + U+0301 -> U+00E9) */
    const char nfd_cafe[] = { 'c', 'a', 'f', 'e', (char)0xCC, (char)0x81, '\0' };
    const char nfc_cafe[] = { 'c', 'a', 'f', (char)0xC3, (char)0xA9, '\0' };
    g_autofree char *norm = virtio_fs_pua_host_to_guest(nfd_cafe, 6, &glen);
    g_assert_cmpstr(norm, ==, nfc_cafe);

    /* End-to-end host colon file + NFD file visible & readable via FUSE */
    g_autofree char *tmp = make_tmpdir();
    g_autofree char *p1 = g_build_filename(tmp, "time:12:30.txt", NULL);
    g_autofree char *p2 = g_build_filename(tmp, nfd_cafe, NULL);
    g_assert_true(g_file_set_contents(p1, "pua-ok", 6, NULL));
    g_assert_true(g_file_set_contents(p2, "nfc-ok", 6, NULL));

    VirtIOFSPosix *fs = virtio_fs_posix_new(NULL);
    VirtIOFSShareSpec sp = { .name = "s", .path = tmp, .read_only = false };
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, &sp, 1, NULL, NULL), ==, 0);
    fuse_init_session(fs, NULL);

    struct fuse_entry_out sroot = {}, ent = {};
    struct fuse_open_out op = {};
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "s", &sroot), ==, 0);

    /* Reject raw illegal name on FUSE_CREATE */
    g_assert_cmpint(fuse_create(fs, sroot.nodeid, "bad:file", L_O_RDWR | L_O_CREAT,
                                0644, &ent, &op), ==, -L_EINVAL);

    /* Lookup PUA-encoded host colon file and read it */
    g_autofree char *gcolon = virtio_fs_pua_host_to_guest("time:12:30.txt", 14, NULL);
    g_assert_cmpint(fuse_lookup(fs, sroot.nodeid, gcolon, &ent), ==, 0);
    g_assert_cmpint(fuse_open(fs, ent.nodeid, L_O_RDONLY, &op), ==, 0);
    char buf[16] = {};
    size_t rlen = 0;
    g_assert_cmpint(fuse_read(fs, ent.nodeid, op.fh, 0, buf, 6, &rlen), ==, 0);
    g_assert_cmpstr(buf, ==, "pua-ok");
    g_assert_cmpint(fuse_release(fs, ent.nodeid, op.fh), ==, 0);
    fuse_forget(fs, ent.nodeid, 1);

    /* Lookup NFC name for NFD host file */
    g_assert_cmpint(fuse_lookup(fs, sroot.nodeid, nfc_cafe, &ent), ==, 0);
    g_assert_cmpint(fuse_open(fs, ent.nodeid, L_O_RDONLY, &op), ==, 0);
    memset(buf, 0, sizeof(buf));
    g_assert_cmpint(fuse_read(fs, ent.nodeid, op.fh, 0, buf, 6, &rlen), ==, 0);
    g_assert_cmpstr(buf, ==, "nfc-ok");
    g_assert_cmpint(fuse_release(fs, ent.nodeid, op.fh), ==, 0);
    fuse_forget(fs, ent.nodeid, 1);

    virtio_fs_posix_free(fs);
    rm_rf(tmp);
}

/* =========================================================================
 * Test 3: >4 GiB Zero-Copy Scatter-Gather I/O, FALLOCATE & LSEEK
 * ========================================================================= */
static void test_large_4gib_fallocate_lseek(void)
{
    g_autofree char *tmp = make_tmpdir();
    VirtIOFSPosix *fs = virtio_fs_posix_new(NULL);
    VirtIOFSShareSpec sp = { .name = "big", .path = tmp, .read_only = false };
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, &sp, 1, NULL, NULL), ==, 0);
    fuse_init_session(fs, NULL);

    struct fuse_entry_out sroot = {}, ent = {};
    struct fuse_open_out op = {};
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "big", &sroot), ==, 0);
    g_assert_cmpint(fuse_create(fs, sroot.nodeid, "sparse5g.bin",
                                L_O_RDWR | L_O_CREAT | L_O_EXCL, 0644,
                                &ent, &op), ==, 0);

    const uint64_t off_5g = (5ULL << 30) + 4096ULL;
    const char payload[] = "FIVE_GIB_BOUNDARY_MARKER_OK_1234";
    uint32_t wlen = 0;

    g_assert_cmpint(fuse_write(fs, ent.nodeid, op.fh, off_5g,
                               payload, sizeof(payload), &wlen), ==, 0);
    g_assert_cmpuint(wlen, ==, sizeof(payload));

    /* Verify GETATTR reports >5 GiB size */
    struct fuse_getattr_in gin = { .getattr_flags = FUSE_GETATTR_FH, .fh = op.fh };
    struct fuse_attr_out gout = {};
    g_assert_cmpint(do_fuse_req(fs, FUSE_GETATTR, ent.nodeid,
                                &gin, sizeof(gin), &gout, sizeof(gout), NULL), ==, 0);
    g_assert_cmpuint(gout.attr.size, ==, off_5g + sizeof(payload));

    /* Multi-segment SG zero-copy READ across 3 disjoint buffers */
    struct fuse_read_in rin = { .fh = op.fh, .offset = off_5g, .size = sizeof(payload) };
    char seg1[10] = {}, seg2[12] = {}, seg3[16] = {};
    struct iovec o = { .iov_base = &rin, .iov_len = sizeof(rin) };
    struct iovec iv[3] = {
        { .iov_base = seg1, .iov_len = 10 },
        { .iov_base = seg2, .iov_len = 12 },
        { .iov_base = seg3, .iov_len = sizeof(payload) - 22 },
    };
    size_t rlen = 0;
    g_assert_cmpint(do_fuse_req_iov(fs, FUSE_READ, ent.nodeid,
                                    &o, 1, iv, 3, &rlen), ==, 0);
    g_assert_cmpuint(rlen, ==, sizeof(payload));
    char joined[64] = {};
    memcpy(joined, seg1, 10);
    memcpy(joined + 10, seg2, 12);
    memcpy(joined + 22, seg3, sizeof(payload) - 22);
    g_assert_cmpstr(joined, ==, payload);

    /* FUSE_LSEEK SEEK_DATA / SEEK_HOLE across >4 GiB sparse file */
    struct fuse_lseek_in lin = { .fh = op.fh, .offset = 0, .whence = 3 /* SEEK_DATA */ };
    struct fuse_lseek_out lout = {};
    g_assert_cmpint(do_fuse_req(fs, FUSE_LSEEK, ent.nodeid,
                                &lin, sizeof(lin), &lout, sizeof(lout), NULL), ==, 0);
    g_assert_cmpuint(lout.offset, <=, off_5g);
    g_assert_cmpuint(lout.offset, >=, (5ULL << 30));

    lin.offset = off_5g;
    lin.whence = 4; /* SEEK_HOLE */
    g_assert_cmpint(do_fuse_req(fs, FUSE_LSEEK, ent.nodeid,
                                &lin, sizeof(lin), &lout, sizeof(lout), NULL), ==, 0);
    g_assert_cmpuint(lout.offset, >=, off_5g + sizeof(payload));

    /* FUSE_FALLOCATE: extend, keep_size, punch_hole */
    struct fuse_entry_out ent2 = {};
    struct fuse_open_out op2 = {};
    g_assert_cmpint(fuse_create(fs, sroot.nodeid, "falloc.bin",
                                L_O_RDWR | L_O_CREAT, 0644, &ent2, &op2), ==, 0);
    struct fuse_fallocate_in fin = {
        .fh = op2.fh, .offset = 0, .length = 128 * 1024, .mode = 0,
    };
    g_assert_cmpint(do_fuse_req(fs, FUSE_FALLOCATE, ent2.nodeid,
                                &fin, sizeof(fin), NULL, 0, NULL), ==, 0);

    g_autofree char *pattern = g_malloc(65536);
    memset(pattern, 0x5A, 65536);
    g_assert_cmpint(fuse_write(fs, ent2.nodeid, op2.fh, 0, pattern, 65536, &wlen), ==, 0);

    /* Punch a 16 KiB hole at 16 KiB offset */
    fin.offset = 16384;
    fin.length = 16384;
    fin.mode = L_FALLOC_FL_PUNCH_HOLE | L_FALLOC_FL_KEEP_SIZE;
    g_assert_cmpint(do_fuse_req(fs, FUSE_FALLOCATE, ent2.nodeid,
                                &fin, sizeof(fin), NULL, 0, NULL), ==, 0);

    g_autofree char *check = g_malloc(16384);
    g_assert_cmpint(fuse_read(fs, ent2.nodeid, op2.fh, 16384, check, 16384, &rlen), ==, 0);
    g_assert_cmpuint(rlen, ==, 16384);
    for (size_t i = 0; i < 16384; i++) {
        g_assert_cmpuint((uint8_t)check[i], ==, 0);
    }

    g_assert_cmpint(fuse_release(fs, ent2.nodeid, op2.fh), ==, 0);
    g_assert_cmpint(fuse_release(fs, ent.nodeid, op.fh), ==, 0);
    fuse_forget(fs, ent2.nodeid, 1);
    fuse_forget(fs, ent.nodeid, 1);
    virtio_fs_posix_free(fs);
    rm_rf(tmp);
}

/* =========================================================================
 * Test 4: 5,000-File READDIRPLUS Pagination & Zero nlookup Leak (VMPal #140)
 * ========================================================================= */
static void test_readdirplus_5000_no_leak(void)
{
    const int NFILES = 5000;
    g_autofree char *tmp = make_tmpdir();
    g_autofree char *bigdir = g_build_filename(tmp, "dir5k", NULL);
    g_assert_cmpint(mkdir(bigdir, 0755), ==, 0);

    for (int i = 0; i < NFILES; i++) {
        g_autofree char *p = g_strdup_printf("%s/file_%05d.dat", bigdir, i);
        int fd = open(p, O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
        g_assert_cmpint(fd, >=, 0);
        if (i % 500 == 0) {
            g_assert_cmpint(write(fd, "hello", 5), ==, 5);
        }
        close(fd);
    }
    g_autofree char *sub = g_build_filename(bigdir, "subdir_a", NULL);
    g_assert_cmpint(mkdir(sub, 0755), ==, 0);

    VirtIOFSPosix *fs = virtio_fs_posix_new(NULL);
    VirtIOFSShareSpec sp = { .name = "s", .path = tmp, .read_only = false };
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, &sp, 1, NULL, NULL), ==, 0);
    fuse_init_session(fs, NULL);

    struct fuse_entry_out sroot = {}, dent = {};
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "s", &sroot), ==, 0);
    g_assert_cmpint(fuse_lookup(fs, sroot.nodeid, "dir5k", &dent), ==, 0);

    struct fuse_open_out dop = {};
    g_assert_cmpint(do_fuse_req(fs, FUSE_OPENDIR, dent.nodeid, NULL, 0,
                                &dop, sizeof(dop), NULL), ==, 0);

    /* Paginate with 4 KiB buffer to force >100 pages and exact boundary stops */
    uint8_t page[4096];
    uint64_t off = 0;
    GHashTable *seen = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    GArray *forgets = g_array_new(FALSE, FALSE, sizeof(struct fuse_forget_one));
    int dot_count = 0, subdir_count = 0, file_count = 0;

    for (;;) {
        struct fuse_read_in rin = { .fh = dop.fh, .offset = off, .size = sizeof(page) };
        size_t rlen = 0;
        g_assert_cmpint(do_fuse_req(fs, FUSE_READDIRPLUS, dent.nodeid,
                                    &rin, sizeof(rin), page, sizeof(page), &rlen), ==, 0);
        if (rlen == 0) {
            break;
        }
        size_t pos = 0;
        while (pos < rlen) {
            struct fuse_direntplus *dep = (struct fuse_direntplus *)(page + pos);
            size_t rec = FUSE_DIRENTPLUS_SIZE(dep);
            g_assert_cmpuint(pos + rec, <=, rlen);
            g_assert_cmpuint(dep->dirent.off, >, off);
            off = dep->dirent.off;

            g_autofree char *nm = g_strndup(dep->dirent.name, dep->dirent.namelen);
            g_assert_false(g_hash_table_contains(seen, nm));
            g_hash_table_add(seen, g_strdup(nm));

            if (strcmp(nm, ".") == 0 || strcmp(nm, "..") == 0) {
                g_assert_cmpuint(dep->entry_out.nodeid, ==, 0);
                dot_count++;
            } else {
                g_assert_cmpuint(dep->entry_out.nodeid, >, FUSE_ROOT_ID);
                if (strcmp(nm, "subdir_a") == 0) {
                    g_assert_true(S_ISDIR(dep->entry_out.attr.mode));
                    subdir_count++;
                } else {
                    g_assert_true(S_ISREG(dep->entry_out.attr.mode));
                    if (strcmp(nm, "file_00000.dat") == 0) {
                        g_assert_cmpuint(dep->entry_out.attr.size, ==, 5);
                    }
                    file_count++;
                }
                struct fuse_forget_one fo = {
                    .nodeid = dep->entry_out.nodeid,
                    .nlookup = 1,
                };
                g_array_append_val(forgets, fo);
            }
            pos += rec;
        }
    }

    g_assert_cmpint(dot_count, ==, 2);
    g_assert_cmpint(subdir_count, ==, 1);
    g_assert_cmpint(file_count, ==, NFILES);

    /* Batch-forget in chunks of 256 */
    for (guint idx = 0; idx < forgets->len; ) {
        uint32_t batch = MIN(256U, forgets->len - idx);
        struct fuse_batch_forget_in bfin = { .count = batch };
        struct iovec o[2] = {
            { .iov_base = &bfin, .iov_len = sizeof(bfin) },
            { .iov_base = &g_array_index(forgets, struct fuse_forget_one, idx),
              .iov_len = batch * sizeof(struct fuse_forget_one) },
        };
        g_assert_cmpint(do_fuse_req_iov(fs, FUSE_BATCH_FORGET, 0, o, 2,
                                        NULL, 0, NULL), ==, 0);
        idx += batch;
    }

    struct fuse_release_in rel = { .fh = dop.fh };
    g_assert_cmpint(do_fuse_req(fs, FUSE_RELEASEDIR, dent.nodeid,
                                &rel, sizeof(rel), NULL, 0, NULL), ==, 0);
    fuse_forget(fs, dent.nodeid, 1);

    /* Assert ZERO leaked inodes (only share root inode remains!) */
    VirtIOFSStatsSnapshot stats = {};
    virtio_fs_posix_get_stats(fs, &stats, false);
    g_assert_cmpuint(stats.active_inodes, ==, 1);
    g_assert_cmpuint(stats.active_dir_handles, ==, 0);

    g_array_unref(forgets);
    g_hash_table_destroy(seen);
    virtio_fs_posix_free(fs);
    rm_rf(tmp);
}

/* =========================================================================
 * Test 5: rlim_cur=512 Stress with 4,096 Open Handles (0 EMFILE) + Unlinked Pin
 * ========================================================================= */
static void test_fd_lru_4096_under_rlim_512(void)
{
    const int NHANDLES = 4096;
    struct rlimit orig_rl = {}, low_rl = {};
    g_assert_cmpint(getrlimit(RLIMIT_NOFILE, &orig_rl), ==, 0);

    low_rl = orig_rl;
    if (low_rl.rlim_cur > 512) {
        low_rl.rlim_cur = 512;
        g_assert_cmpint(setrlimit(RLIMIT_NOFILE, &low_rl), ==, 0);
    }

    g_autofree char *tmp = make_tmpdir();
    VirtIOFSPosix *fs = virtio_fs_posix_new(NULL);
    VirtIOFSShareSpec sp = { .name = "many", .path = tmp, .read_only = false };
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, &sp, 1, NULL, NULL), ==, 0);
    fuse_init_session(fs, NULL);

    struct fuse_entry_out sroot = {};
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "many", &sroot), ==, 0);

    /* Unlinked-while-open handle that MUST survive LRU eviction */
    struct fuse_entry_out uent = {};
    struct fuse_open_out uop = {};
    uint32_t wlen = 0;
    g_assert_cmpint(fuse_create(fs, sroot.nodeid, "ghost.bin",
                                L_O_RDWR | L_O_CREAT, 0644, &uent, &uop), ==, 0);
    g_assert_cmpint(fuse_write(fs, uent.nodeid, uop.fh, 0, "GHOST_DATA", 10, &wlen), ==, 0);
    g_assert_cmpint(do_fuse_req(fs, FUSE_UNLINK, sroot.nodeid,
                                "ghost.bin", 10, NULL, 0, NULL), ==, 0);

    /* Open 4,096 handles simultaneously under rlim_cur=512 (8x OS limit!) */
    uint64_t *nodeids = g_new0(uint64_t, NHANDLES);
    uint64_t *fhs = g_new0(uint64_t, NHANDLES);
    for (int i = 0; i < NHANDLES; i++) {
        char name[32];
        char data[32];
        struct fuse_entry_out e = {};
        struct fuse_open_out o = {};

        snprintf(name, sizeof(name), "h_%04d.bin", i);
        snprintf(data, sizeof(data), "VAL_%04d", i);
        int32_t err = fuse_create(fs, sroot.nodeid, name,
                                  L_O_RDWR | L_O_CREAT | L_O_EXCL, 0644, &e, &o);
        g_assert_cmpint(err, ==, 0);
        nodeids[i] = e.nodeid;
        fhs[i] = o.fh;
        g_assert_cmpint(fuse_write(fs, e.nodeid, o.fh, 0, data, 8, &wlen), ==, 0);
    }

    /* Read back evicted early handles (#0, #1, #100) + tail (#4095) -> forces lazy reopen */
    int check_idxs[] = { 0, 1, 100, 2048, 4095 };
    for (size_t k = 0; k < G_N_ELEMENTS(check_idxs); k++) {
        int i = check_idxs[k];
        char expected[32], got[32] = {};
        size_t rlen = 0;
        snprintf(expected, sizeof(expected), "VAL_%04d", i);
        g_assert_cmpint(fuse_read(fs, nodeids[i], fhs[i], 0, got, 8, &rlen), ==, 0);
        g_assert_cmpuint(rlen, ==, 8);
        g_assert_cmpstr(got, ==, expected);
    }

    /* Unlinked open handle MUST STILL be readable after 4,096 opens flushed LRU! */
    char gbuf[16] = {};
    size_t glen = 0;
    g_assert_cmpint(fuse_read(fs, uent.nodeid, uop.fh, 0, gbuf, 10, &glen), ==, 0);
    g_assert_cmpstr(gbuf, ==, "GHOST_DATA");

    VirtIOFSStatsSnapshot stats = {};
    virtio_fs_posix_get_stats(fs, &stats, false);
    g_assert_cmpuint(stats.tier2_fd_evictions, >, 3500);
    g_assert_cmpuint(stats.tier2_fd_misses, >, 0);
    g_assert_cmpuint(stats.active_handles, ==, (uint64_t)(NHANDLES + 1));

    g_assert_cmpint(fuse_release(fs, uent.nodeid, uop.fh), ==, 0);
    fuse_forget(fs, uent.nodeid, 1);
    for (int i = 0; i < NHANDLES; i++) {
        g_assert_cmpint(fuse_release(fs, nodeids[i], fhs[i]), ==, 0);
        fuse_forget(fs, nodeids[i], 1);
    }

    virtio_fs_posix_get_stats(fs, &stats, false);
    g_assert_cmpuint(stats.active_handles, ==, 0);
    g_assert_cmpuint(stats.active_inodes, ==, 1);

    g_free(nodeids);
    g_free(fhs);
    virtio_fs_posix_free(fs);
    rm_rf(tmp);

    /* Restore original rlim_cur */
    setrlimit(RLIMIT_NOFILE, &orig_rl);
}

/* =========================================================================
 * Test 6: Symlink Escape, CVE-2023-2861 FIFO Block, 000 Perms & ABA Detection
 * ========================================================================= */
static void test_security_symlink_fifo_perm000_aba(void)
{
    g_autofree char *tmp = make_tmpdir();
    g_autofree char *outside = make_tmpdir();
    g_autofree char *secret = g_build_filename(outside, "secret.txt", NULL);
    g_assert_true(g_file_set_contents(secret, "TOPSECRET", 9, NULL));

    g_autofree char *sym = g_build_filename(tmp, "escape_link", NULL);
    g_assert_cmpint(symlink(secret, sym), ==, 0);

    g_autofree char *fifo = g_build_filename(tmp, "host_fifo", NULL);
    g_assert_cmpint(mkfifo(fifo, 0644), ==, 0);

    g_autofree char *f000 = g_build_filename(tmp, "perm000.txt", NULL);
    g_assert_true(g_file_set_contents(f000, "locked", 6, NULL));
    g_assert_cmpint(chmod(f000, 0), ==, 0);

    /* Use tiny Tier-1 budget to force anchor eviction for ABA test */
    VirtIOFSPosixConfig cfg = { .fd_budget_override = 16 };
    VirtIOFSPosix *fs = virtio_fs_posix_new(&cfg);
    VirtIOFSShareSpec sp = { .name = "sec", .path = tmp, .read_only = false };
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, &sp, 1, NULL, NULL), ==, 0);
    fuse_init_session(fs, NULL);

    struct fuse_entry_out sroot = {}, ent = {};
    struct fuse_open_out op = {};
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "sec", &sroot), ==, 0);

    /* 1. Symlink escape: LOOKUP + READLINK ok, FUSE_OPEN MUST fail -ELOOP */
    g_assert_cmpint(fuse_lookup(fs, sroot.nodeid, "escape_link", &ent), ==, 0);
    g_assert_true(S_ISLNK(ent.attr.mode));
    char lbuf[PATH_MAX] = {};
    size_t llen = 0;
    g_assert_cmpint(do_fuse_req(fs, FUSE_READLINK, ent.nodeid, NULL, 0,
                                lbuf, sizeof(lbuf) - 1, &llen), ==, 0);
    g_assert_cmpstr(lbuf, ==, secret);
    g_assert_cmpint(fuse_open(fs, ent.nodeid, L_O_RDONLY, &op), ==, -L_ELOOP);
    fuse_forget(fs, ent.nodeid, 1);

    /* 2. CVE-2023-2861: FIFO rejected with -ENXIO, MKNOD(S_IFIFO) rejected -EPERM */
    g_assert_cmpint(fuse_lookup(fs, sroot.nodeid, "host_fifo", &ent), ==, -L_ENXIO);
    struct fuse_mknod_in mkin = { .mode = S_IFIFO | 0644 };
    struct iovec mko[2] = {
        { .iov_base = &mkin, .iov_len = sizeof(mkin) },
        { .iov_base = (void *)"newfifo", .iov_len = 8 },
    };
    g_assert_cmpint(do_fuse_req_iov(fs, FUSE_MKNOD, sroot.nodeid, mko, 2,
                                    NULL, 0, NULL), ==, -L_EPERM);

    /* 3. 000-permission file: LOOKUP + GETATTR + SETATTR(chmod 0644) all succeed */
    g_assert_cmpint(fuse_lookup(fs, sroot.nodeid, "perm000.txt", &ent), ==, 0);
    struct fuse_attr_out aout = {};
    struct fuse_getattr_in gin = {};
    g_assert_cmpint(do_fuse_req(fs, FUSE_GETATTR, ent.nodeid,
                                &gin, sizeof(gin), &aout, sizeof(aout), NULL), ==, 0);
    g_assert_cmpuint(aout.attr.mode & 0777, ==, 0);

    struct fuse_setattr_in sin = { .valid = FATTR_MODE, .mode = 0644 };
    g_assert_cmpint(do_fuse_req(fs, FUSE_SETATTR, ent.nodeid,
                                &sin, sizeof(sin), &aout, sizeof(aout), NULL), ==, 0);
    g_assert_cmpuint(aout.attr.mode & 0777, ==, 0644);
    fuse_forget(fs, ent.nodeid, 1);

    /* 4. Host-side rename ABA detection: replaced inode returns -ESTALE */
    g_autofree char *aba = g_build_filename(tmp, "aba.txt", NULL);
    g_assert_true(g_file_set_contents(aba, "old", 3, NULL));
    g_assert_cmpint(fuse_lookup(fs, sroot.nodeid, "aba.txt", &ent), ==, 0);
    /* Replace file on host with a new inode at the same name */
    g_assert_cmpint(unlink(aba), ==, 0);
    g_assert_true(g_file_set_contents(aba, "new_inode", 9, NULL));
    /* GETATTR on old nodeid reopens anchor -> detects (dev,ino) mismatch -> -ESTALE */
    g_assert_cmpint(do_fuse_req(fs, FUSE_GETATTR, ent.nodeid,
                                &gin, sizeof(gin), &aout, sizeof(aout), NULL), ==, -L_ESTALE);
    fuse_forget(fs, ent.nodeid, 1);

    virtio_fs_posix_free(fs);
    rm_rf(tmp);
    rm_rf(outside);
}

/* =========================================================================
 * Test 7: Read-Only Enforcement & Live rw -> ro Revocation
 * ========================================================================= */
static void test_readonly_and_rw_to_ro(void)
{
    g_autofree char *tmp = make_tmpdir();
    g_autofree char *f = g_build_filename(tmp, "doc.txt", NULL);
    g_assert_true(g_file_set_contents(f, "initial", 7, NULL));

    VirtIOFSPosix *fs = virtio_fs_posix_new(NULL);
    VirtIOFSShareSpec ro_sp = { .name = "ro", .path = tmp, .read_only = true };
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, &ro_sp, 1, NULL, NULL), ==, 0);
    fuse_init_session(fs, NULL);

    struct fuse_entry_out sroot = {}, ent = {};
    struct fuse_open_out op = {};
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "ro", &sroot), ==, 0);
    g_assert_cmpint(fuse_lookup(fs, sroot.nodeid, "doc.txt", &ent), ==, 0);

    /* All mutating ops MUST fail with -EROFS */
    g_assert_cmpint(fuse_open(fs, ent.nodeid, L_O_WRONLY, &op), ==, -L_EROFS);
    g_assert_cmpint(fuse_open(fs, ent.nodeid, L_O_RDWR, &op), ==, -L_EROFS);
    g_assert_cmpint(fuse_create(fs, sroot.nodeid, "nope.txt",
                                L_O_RDWR | L_O_CREAT, 0644, NULL, NULL), ==, -L_EROFS);
    g_assert_cmpint(do_fuse_req(fs, FUSE_UNLINK, sroot.nodeid,
                                "doc.txt", 8, NULL, 0, NULL), ==, -L_EROFS);
    struct fuse_setattr_in sin = { .valid = FATTR_SIZE, .size = 0 };
    g_assert_cmpint(do_fuse_req(fs, FUSE_SETATTR, ent.nodeid,
                                &sin, sizeof(sin), NULL, 0, NULL), ==, -L_EROFS);

    /* Read-only open + read succeeds */
    g_assert_cmpint(fuse_open(fs, ent.nodeid, L_O_RDONLY, &op), ==, 0);
    char buf[16] = {};
    size_t rlen = 0;
    g_assert_cmpint(fuse_read(fs, ent.nodeid, op.fh, 0, buf, 7, &rlen), ==, 0);
    g_assert_cmpstr(buf, ==, "initial");
    g_assert_cmpint(fuse_release(fs, ent.nodeid, op.fh), ==, 0);
    fuse_forget(fs, ent.nodeid, 1);

    /* Switch to rw, open writable handle, then flip live rw -> ro */
    VirtIOFSShareSpec rw_sp = { .name = "ro", .path = tmp, .read_only = false };
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, &rw_sp, 1, NULL, NULL), ==, 0);
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "ro", &sroot), ==, 0);
    g_assert_cmpint(fuse_lookup(fs, sroot.nodeid, "doc.txt", &ent), ==, 0);
    g_assert_cmpint(fuse_open(fs, ent.nodeid, L_O_RDWR, &op), ==, 0);
    uint32_t wlen = 0;
    g_assert_cmpint(fuse_write(fs, ent.nodeid, op.fh, 0, "WRITTEN", 7, &wlen), ==, 0);

    /* Flip live rw -> ro: old writable handle MUST be revoked (-ESTALE)! */
    VirtIOFSUpdateResult ures = {};
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, &ro_sp, 1, &ures, NULL), ==, 0);
    g_assert_cmpuint(ures.revoked_pending, ==, 1);
    g_assert_cmpint(fuse_write(fs, ent.nodeid, op.fh, 0, "BYPASS!", 7, &wlen), ==, -L_ESTALE);
    struct fuse_fallocate_in fin = { .fh = op.fh, .offset = 0, .length = 4096 };
    g_assert_cmpint(do_fuse_req(fs, FUSE_FALLOCATE, ent.nodeid,
                                &fin, sizeof(fin), NULL, 0, NULL), ==, -L_ESTALE);

    /* RELEASE still succeeds and drains revoked slot cleanly */
    g_assert_cmpint(fuse_release(fs, ent.nodeid, op.fh), ==, 0);
    g_assert_cmpuint(virtio_fs_posix_reap_revoked(fs, false), ==, 0);

    virtio_fs_posix_free(fs);
    rm_rf(tmp);
}

/* =========================================================================
 * Test 8: 0 <-> N Dynamic Transitions & 3s Revoked-Slot Zero Host FD Leak
 * ========================================================================= */
static void test_dynamic_0_to_n_and_revoked_fd_leak(void)
{
    g_autofree char *tmpA = make_tmpdir();
    g_autofree char *tmpB = make_tmpdir();
    g_autofree char *fA = g_build_filename(tmpA, "a.txt", NULL);
    g_autofree char *fB = g_build_filename(tmpB, "b.txt", NULL);
    g_assert_true(g_file_set_contents(fA, "AAA", 3, NULL));
    g_assert_true(g_file_set_contents(fB, "BBB", 3, NULL));

    int base_fds = count_open_fds();

    /* Short grace window (80ms) to deterministically test forced timeout reap */
    VirtIOFSPosixConfig cfg = { .revoked_grace_ms = 80 };
    VirtIOFSPosix *fs = virtio_fs_posix_new(&cfg);
    fuse_init_session(fs, NULL);

    /* Boot with 0 shares: READDIR(1) returns ONLY "." and ".." */
    struct fuse_open_out dop = {};
    g_assert_cmpint(do_fuse_req(fs, FUSE_OPENDIR, FUSE_ROOT_ID, NULL, 0,
                                &dop, sizeof(dop), NULL), ==, 0);
    uint8_t dbuf[4096];
    struct fuse_read_in drin = { .fh = dop.fh, .offset = 0, .size = sizeof(dbuf) };
    size_t dlen = 0;
    g_assert_cmpint(do_fuse_req(fs, FUSE_READDIR, FUSE_ROOT_ID,
                                &drin, sizeof(drin), dbuf, sizeof(dbuf), &dlen), ==, 0);
    int n_ent = 0;
    for (size_t pos = 0; pos < dlen; ) {
        struct fuse_dirent *de = (struct fuse_dirent *)(dbuf + pos);
        pos += FUSE_DIRENT_SIZE(de);
        n_ent++;
    }
    g_assert_cmpint(n_ent, ==, 2); /* only "." and ".." */
    struct fuse_release_in drel = { .fh = dop.fh };
    g_assert_cmpint(do_fuse_req(fs, FUSE_RELEASEDIR, FUSE_ROOT_ID,
                                &drel, sizeof(drel), NULL, 0, NULL), ==, 0);

    /* 0 -> 2 live */
    VirtIOFSShareSpec two[2] = {
        { .name = "A", .path = tmpA, .read_only = false },
        { .name = "B", .path = tmpB, .read_only = false },
    };
    VirtIOFSUpdateResult ures = {};
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, two, 2, &ures, NULL), ==, 0);
    g_assert_cmpuint(ures.count, ==, 2);

    struct fuse_entry_out rA = {}, rB = {}, eA = {}, eB = {};
    struct fuse_open_out oA = {}, oB = {};
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "A", &rA), ==, 0);
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "B", &rB), ==, 0);
    g_assert_cmpint(fuse_lookup(fs, rA.nodeid, "a.txt", &eA), ==, 0);
    g_assert_cmpint(fuse_lookup(fs, rB.nodeid, "b.txt", &eB), ==, 0);
    g_assert_cmpint(fuse_open(fs, eA.nodeid, L_O_RDONLY, &oA), ==, 0);
    g_assert_cmpint(fuse_open(fs, eB.nodeid, L_O_RDONLY, &oB), ==, 0);

    /* 2 -> 1 live: remove B while A and B both hold open handles */
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, two, 1, &ures, NULL), ==, 0);
    g_assert_cmpuint(ures.count, ==, 1);
    g_assert_cmpuint(ures.revoked_pending, ==, 1);

    /* A stays unbroken; B rejects READ with -ESTALE */
    char buf[8] = {};
    size_t rlen = 0;
    g_assert_cmpint(fuse_read(fs, eA.nodeid, oA.fh, 0, buf, 3, &rlen), ==, 0);
    g_assert_cmpstr(buf, ==, "AAA");
    g_assert_cmpint(fuse_read(fs, eB.nodeid, oB.fh, 0, buf, 3, &rlen), ==, -L_ESTALE);
    /* FLUSH + RELEASE on B succeed during grace window */
    struct fuse_flush_in fl = { .fh = oB.fh };
    g_assert_cmpint(do_fuse_req(fs, FUSE_FLUSH, eB.nodeid,
                                &fl, sizeof(fl), NULL, 0, NULL), ==, 0);
    g_assert_cmpint(fuse_release(fs, eB.nodeid, oB.fh), ==, 0);
    g_assert_cmpuint(virtio_fs_posix_reap_revoked(fs, false), ==, 0);

    /* 1 -> 0 live with ORPHANED handle oA (simulating hung guest never sending RELEASE) */
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, NULL, 0, &ures, NULL), ==, 0);
    g_assert_cmpuint(ures.count, ==, 0);
    g_assert_cmpuint(ures.revoked_pending, ==, 1);

    /* Wait past 80ms grace deadline and reap -> MUST close all host FDs! */
    g_usleep(120000);
    g_assert_cmpuint(virtio_fs_posix_reap_revoked(fs, false), ==, 0);

    int after_reap_fds = count_open_fds();
    if (base_fds >= 0 && after_reap_fds >= 0) {
        g_assert_cmpint(after_reap_fds, ==, base_fds);
    }

    virtio_fs_posix_free(fs);
    rm_rf(tmpA);
    rm_rf(tmpB);
}

/* =========================================================================
 * Test 9: FUSE_DESTROY / Re-FUSE_INIT Idempotency & RENAME2
 * ========================================================================= */
static void test_destroy_reinit_and_rename2(void)
{
    g_autofree char *tmp = make_tmpdir();
    g_autofree char *f1 = g_build_filename(tmp, "one.txt", NULL);
    g_autofree char *f2 = g_build_filename(tmp, "two.txt", NULL);
    g_assert_true(g_file_set_contents(f1, "ONE", 3, NULL));
    g_assert_true(g_file_set_contents(f2, "TWO", 3, NULL));

    VirtIOFSPosix *fs = virtio_fs_posix_new(NULL);
    VirtIOFSShareSpec sp = { .name = "s", .path = tmp, .read_only = false };
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, &sp, 1, NULL, NULL), ==, 0);
    fuse_init_session(fs, NULL);

    struct fuse_entry_out sroot = {}, e1 = {};
    struct fuse_open_out o1 = {};
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "s", &sroot), ==, 0);
    g_assert_cmpint(fuse_lookup(fs, sroot.nodeid, "one.txt", &e1), ==, 0);
    g_assert_cmpint(fuse_open(fs, e1.nodeid, L_O_RDONLY, &o1), ==, 0);

    /* FUSE_DESTROY must clear handles & non-root inodes while keeping ShareSlot */
    g_assert_cmpint(do_fuse_req(fs, FUSE_DESTROY, 0, NULL, 0, NULL, 0, NULL), ==, 0);
    VirtIOFSStatsSnapshot stats = {};
    virtio_fs_posix_get_stats(fs, &stats, false);
    g_assert_false(stats.fuse_initialized);
    g_assert_cmpuint(stats.active_handles, ==, 0);
    g_assert_cmpuint(stats.active_inodes, ==, 1);

    /* Re-FUSE_INIT succeeds and shares remain accessible */
    fuse_init_session(fs, NULL);
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "s", &sroot), ==, 0);
    g_assert_cmpint(fuse_lookup(fs, sroot.nodeid, "one.txt", &e1), ==, 0);
    g_assert_cmpint(fuse_open(fs, e1.nodeid, L_O_RDONLY, &o1), ==, 0);

    /* Bare second FUSE_INIT without FUSE_DESTROY (crash restart) must also clean up */
    fuse_init_session(fs, NULL);
    virtio_fs_posix_get_stats(fs, &stats, false);
    g_assert_true(stats.fuse_initialized);
    g_assert_cmpuint(stats.active_handles, ==, 0);

    /* RENAME2: RENAME_NOREPLACE -> -EEXIST, RENAME_WHITEOUT -> -EINVAL, RENAME_EXCHANGE swaps */
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "s", &sroot), ==, 0);
    struct fuse_rename2_in r2 = { .newdir = sroot.nodeid, .flags = L_RENAME_NOREPLACE };
    struct iovec ro[3] = {
        { .iov_base = &r2, .iov_len = sizeof(r2) },
        { .iov_base = (void *)"one.txt", .iov_len = 8 },
        { .iov_base = (void *)"two.txt", .iov_len = 8 },
    };
    g_assert_cmpint(do_fuse_req_iov(fs, FUSE_RENAME2, sroot.nodeid, ro, 3,
                                    NULL, 0, NULL), ==, -L_EEXIST);

    r2.flags = L_RENAME_WHITEOUT;
    g_assert_cmpint(do_fuse_req_iov(fs, FUSE_RENAME2, sroot.nodeid, ro, 3,
                                    NULL, 0, NULL), ==, -L_EINVAL);

    r2.flags = L_RENAME_EXCHANGE;
    g_assert_cmpint(do_fuse_req_iov(fs, FUSE_RENAME2, sroot.nodeid, ro, 3,
                                    NULL, 0, NULL), ==, 0);

    g_autofree char *c1 = NULL;
    g_autofree char *c2 = NULL;
    g_assert_true(g_file_get_contents(f1, &c1, NULL, NULL));
    g_assert_true(g_file_get_contents(f2, &c2, NULL, NULL));
    g_assert_cmpstr(c1, ==, "TWO");
    g_assert_cmpstr(c2, ==, "ONE");

    virtio_fs_posix_free(fs);
    rm_rf(tmp);
}

/* =========================================================================
 * Test 10: 16-Thread Concurrent .blk Read Stress & Telemetry Verification
 * ========================================================================= */
typedef struct StressCtx {
    VirtIOFSPosix *fs;
    uint64_t nodeids[6];
    uint64_t fhs[6];
    uint32_t tid;
} StressCtx;

static void *stress_worker(void *arg)
{
    StressCtx *ctx = arg;
    uint8_t buf[16384];
    uint32_t seed = 0x12345678U ^ (ctx->tid * 2654435761U);

    for (int iter = 0; iter < 500; iter++) {
        seed = seed * 1664525U + 1013904223U;
        int fidx = (int)(seed % 6);
        uint64_t off = ((seed >> 8) % 64) * 4096ULL;
        size_t rlen = 0;

        int32_t err = fuse_read(ctx->fs, ctx->nodeids[fidx], ctx->fhs[fidx],
                                off, buf, 4096, &rlen);
        g_assert_cmpint(err, ==, 0);
        g_assert_cmpuint(rlen, ==, 4096);
        uint8_t expected = (uint8_t)(0xA0 + fidx);
        g_assert_cmpuint(buf[0], ==, expected);
        g_assert_cmpuint(buf[4095], ==, expected);
    }
    return NULL;
}

static void test_multithread_stress_and_stats(void)
{
    g_autofree char *tmp = make_tmpdir();
    g_autofree uint8_t *block = g_malloc(512 * 1024);

    for (int i = 0; i < 6; i++) {
        g_autofree char *p = g_strdup_printf("%s/asset_%d.blk", tmp, i);
        memset(block, 0xA0 + i, 512 * 1024);
        g_assert_true(g_file_set_contents(p, (const char *)block, 512 * 1024, NULL));
    }

    VirtIOFSPosix *fs = virtio_fs_posix_new(NULL);
    VirtIOFSShareSpec sp = { .name = "games", .path = tmp, .read_only = true };
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, &sp, 1, NULL, NULL), ==, 0);
    fuse_init_session(fs, NULL);

    struct fuse_entry_out sroot = {}, ent = {};
    struct fuse_open_out op = {};
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "games", &sroot), ==, 0);

    StressCtx base = { .fs = fs };
    for (int i = 0; i < 6; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "asset_%d.blk", i);
        g_assert_cmpint(fuse_lookup(fs, sroot.nodeid, nm, &ent), ==, 0);
        g_assert_cmpint(fuse_open(fs, ent.nodeid, L_O_RDONLY, &op), ==, 0);
        base.nodeids[i] = ent.nodeid;
        base.fhs[i] = op.fh;
    }

    /* Reset stats right before timed 16-thread stress */
    VirtIOFSStatsSnapshot stats = {};
    virtio_fs_posix_get_stats(fs, &stats, true);

    pthread_t threads[16];
    StressCtx ctxs[16];
    for (int t = 0; t < 16; t++) {
        ctxs[t] = base;
        ctxs[t].tid = (uint32_t)t;
        g_assert_cmpint(pthread_create(&threads[t], NULL, stress_worker, &ctxs[t]), ==, 0);
    }
    for (int t = 0; t < 16; t++) {
        pthread_join(threads[t], NULL);
    }

    virtio_fs_posix_get_stats(fs, &stats, false);
    g_assert_cmpuint(stats.opcodes[FUSE_READ].count, ==, 16ULL * 500ULL);
    g_assert_cmpuint(stats.opcodes[FUSE_READ].errors, ==, 0);
    g_assert_cmpuint(stats.opcodes[FUSE_READ].bytes, ==, 16ULL * 500ULL * 4096ULL);
    g_assert_cmpuint(stats.inflight_reqs, ==, 0);
    g_assert_cmpuint(stats.tier2_fd_hits, >=, 16ULL * 500ULL);

    for (int i = 0; i < 6; i++) {
        g_assert_cmpint(fuse_release(fs, base.nodeids[i], base.fhs[i]), ==, 0);
        fuse_forget(fs, base.nodeids[i], 1);
    }
    virtio_fs_posix_free(fs);
    rm_rf(tmp);
}

/* =========================================================================
 * Test 11: Concurrent Tier-1/Tier-2 Eviction + Reopen + Live Share Revoke Race
 * ========================================================================= */
typedef struct RaceCtx {
    VirtIOFSPosix *fs;
    uint64_t a_root;
    uint64_t b_root;
    int stop;
    uint32_t tid;
} RaceCtx;

static void *race_worker(void *arg)
{
    RaceCtx *ctx = arg;
    uint32_t seed = 0x9E3779B9U ^ (ctx->tid * 0x85EBCA6BU);
    char buf[64];

    for (int iter = 0; iter < 400 && !qatomic_read(&ctx->stop); iter++) {
        seed = seed * 1664525U + 1013904223U;
        bool use_a = (seed & 1) != 0;
        int d = (int)((seed >> 1) % 8);
        int f = (int)((seed >> 4) % 4);
        char dname[16], fname[16];
        snprintf(dname, sizeof(dname), "sub_%d", d);
        snprintf(fname, sizeof(fname), "f_%d.txt", f);

        struct fuse_entry_out sroot = {}, dent = {}, fent = {};
        struct fuse_open_out op = {};
        int32_t err;

        err = fuse_lookup(ctx->fs, FUSE_ROOT_ID, use_a ? "A" : "B", &sroot);
        if (err != 0) {
            g_assert_false(use_a); /* Share A stays live the entire time! */
            g_assert_true(err == -L_ENOENT || err == -L_ESTALE);
            continue;
        }
        err = fuse_lookup(ctx->fs, sroot.nodeid, dname, &dent);
        if (err != 0) {
            g_assert_false(use_a);
            g_assert_true(err == -L_ENOENT || err == -L_ESTALE);
            continue;
        }
        err = fuse_lookup(ctx->fs, dent.nodeid, fname, &fent);
        if (err != 0) {
            fuse_forget(ctx->fs, dent.nodeid, 1);
            g_assert_false(use_a);
            g_assert_true(err == -L_ENOENT || err == -L_ESTALE);
            continue;
        }
        err = fuse_open(ctx->fs, fent.nodeid, L_O_RDONLY, &op);
        if (err == 0) {
            size_t rlen = 0;
            err = fuse_read(ctx->fs, fent.nodeid, op.fh, 0, buf, 4, &rlen);
            if (use_a) {
                g_assert_cmpint(err, ==, 0);
                g_assert_cmpuint(rlen, ==, 4);
            } else {
                g_assert_true(err == 0 || err == -L_ESTALE);
            }
            g_assert_cmpint(fuse_release(ctx->fs, fent.nodeid, op.fh), ==, 0);
        } else {
            g_assert_false(use_a);
            g_assert_true(err == -L_ENOENT || err == -L_ESTALE);
        }
        fuse_forget(ctx->fs, fent.nodeid, 1);
        fuse_forget(ctx->fs, dent.nodeid, 1);
    }
    return NULL;
}

static void test_concurrent_evict_reopen_and_revoke(void)
{
    g_autofree char *tmpA = make_tmpdir();
    g_autofree char *tmpB = make_tmpdir();

    for (int d = 0; d < 8; d++) {
        g_autofree char *dA = g_strdup_printf("%s/sub_%d", tmpA, d);
        g_autofree char *dB = g_strdup_printf("%s/sub_%d", tmpB, d);
        g_assert_cmpint(mkdir(dA, 0755), ==, 0);
        g_assert_cmpint(mkdir(dB, 0755), ==, 0);
        for (int f = 0; f < 4; f++) {
            g_autofree char *pA = g_strdup_printf("%s/f_%d.txt", dA, f);
            g_autofree char *pB = g_strdup_printf("%s/f_%d.txt", dB, f);
            g_assert_true(g_file_set_contents(pA, "AAAA", 4, NULL));
            g_assert_true(g_file_set_contents(pB, "BBBB", 4, NULL));
        }
    }

    /* Tiny FD budget forces constant Tier-1 + Tier-2 LRU churn across 8 threads */
    VirtIOFSPosixConfig cfg = {
        .fd_budget_override = 18,
        .revoked_grace_ms = 20,
    };
    VirtIOFSPosix *fs = virtio_fs_posix_new(&cfg);
    VirtIOFSShareSpec both[2] = {
        { .name = "A", .path = tmpA, .read_only = false },
        { .name = "B", .path = tmpB, .read_only = false },
    };
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, both, 2, NULL, NULL), ==, 0);
    fuse_init_session(fs, NULL);

    pthread_t threads[8];
    RaceCtx ctxs[8];
    for (int t = 0; t < 8; t++) {
        memset(&ctxs[t], 0, sizeof(ctxs[t]));
        ctxs[t].fs = fs;
        ctxs[t].tid = (uint32_t)t;
        g_assert_cmpint(pthread_create(&threads[t], NULL, race_worker, &ctxs[t]), ==, 0);
    }

    /* Churn share B remove/add/reap live while 8 threads pound both A and B */
    for (int round = 0; round < 10; round++) {
        g_usleep(5000);
        g_assert_cmpint(virtio_fs_posix_update_shares(fs, both, 1, NULL, NULL), ==, 0);
        g_usleep(5000);
        virtio_fs_posix_reap_revoked(fs, false);
        g_assert_cmpint(virtio_fs_posix_update_shares(fs, both, 2, NULL, NULL), ==, 0);
    }

    for (int t = 0; t < 8; t++) {
        pthread_join(threads[t], NULL);
    }

    virtio_fs_posix_reap_revoked(fs, true);
    virtio_fs_posix_free(fs);
    rm_rf(tmpA);
    rm_rf(tmpB);
}

/* =========================================================================
 * Test 12: >IOV_MAX (1,100-segment) SG Chunking & Remaining FUSE Opcodes
 * ========================================================================= */
static void test_iov_max_chunking_and_opcodes(void)
{
    g_autofree char *tmpA = make_tmpdir();
    g_autofree char *tmpB = make_tmpdir();
    VirtIOFSPosix *fs = virtio_fs_posix_new(NULL);
    VirtIOFSShareSpec two[2] = {
        { .name = "A", .path = tmpA, .read_only = false },
        { .name = "B", .path = tmpB, .read_only = true },
    };
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, two, 2, NULL, NULL), ==, 0);
    fuse_init_session(fs, NULL);

    struct fuse_entry_out rA = {}, rB = {}, dir1 = {}, dir2 = {}, f1 = {};
    struct fuse_open_out op = {};
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "A", &rA), ==, 0);
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "B", &rB), ==, 0);

    /* Create file and write/read across 1,100 distinct SG iovecs (> IOV_MAX=1024) */
    g_assert_cmpint(fuse_create(fs, rA.nodeid, "sg1100.bin",
                                L_O_RDWR | L_O_CREAT | L_O_EXCL, 0644,
                                &f1, &op), ==, 0);
    const unsigned int NSEGS = 1100;
    const size_t SEGLEN = 16;
    const size_t TOTAL = NSEGS * SEGLEN;
    g_autofree uint8_t *wdata = g_malloc(TOTAL);
    g_autofree uint8_t *rdata = g_malloc0(TOTAL);
    for (size_t i = 0; i < TOTAL; i++) {
        wdata[i] = (uint8_t)((i * 31 + 7) & 0xFF);
    }

    /* Fragmented FUSE_WRITE with 1,100 data iovecs */
    struct fuse_in_header whdr = {
        .len = (uint32_t)(sizeof(struct fuse_in_header) +
                          sizeof(struct fuse_write_in) + TOTAL),
        .opcode = FUSE_WRITE,
        .unique = qatomic_fetch_inc(&g_unique),
        .nodeid = f1.nodeid,
    };
    struct fuse_write_in win = { .fh = op.fh, .offset = 0, .size = (uint32_t)TOTAL };
    struct fuse_out_header ohdr = {};
    struct fuse_write_out wout = {};
    g_autofree struct iovec *wsg = g_new0(struct iovec, 2 + NSEGS);
    wsg[0].iov_base = &whdr;
    wsg[0].iov_len = sizeof(whdr);
    wsg[1].iov_base = &win;
    wsg[1].iov_len = sizeof(win);
    for (unsigned int i = 0; i < NSEGS; i++) {
        wsg[2 + i].iov_base = wdata + i * SEGLEN;
        wsg[2 + i].iov_len = SEGLEN;
    }
    struct iovec wrep[2] = {
        { .iov_base = &ohdr, .iov_len = sizeof(ohdr) },
        { .iov_base = &wout, .iov_len = sizeof(wout) },
    };
    size_t got = virtio_fs_posix_handle_req(fs, wsg, 2 + NSEGS, wrep, 2);
    g_assert_cmpuint(got, ==, sizeof(ohdr) + sizeof(wout));
    g_assert_cmpint(ohdr.error, ==, 0);
    g_assert_cmpuint(wout.size, ==, TOTAL);

    /* Fragmented FUSE_READ with 1,100 output iovecs */
    struct fuse_in_header rhdr = {
        .len = (uint32_t)(sizeof(struct fuse_in_header) + sizeof(struct fuse_read_in)),
        .opcode = FUSE_READ,
        .unique = qatomic_fetch_inc(&g_unique),
        .nodeid = f1.nodeid,
    };
    struct fuse_read_in rin = { .fh = op.fh, .offset = 0, .size = (uint32_t)TOTAL };
    struct iovec rreq[2] = {
        { .iov_base = &rhdr, .iov_len = sizeof(rhdr) },
        { .iov_base = &rin, .iov_len = sizeof(rin) },
    };
    g_autofree struct iovec *rsg = g_new0(struct iovec, 1 + NSEGS);
    memset(&ohdr, 0, sizeof(ohdr));
    rsg[0].iov_base = &ohdr;
    rsg[0].iov_len = sizeof(ohdr);
    for (unsigned int i = 0; i < NSEGS; i++) {
        rsg[1 + i].iov_base = rdata + i * SEGLEN;
        rsg[1 + i].iov_len = SEGLEN;
    }
    got = virtio_fs_posix_handle_req(fs, rreq, 2, rsg, 1 + NSEGS);
    g_assert_cmpuint(got, ==, sizeof(ohdr) + TOTAL);
    g_assert_cmpint(ohdr.error, ==, 0);
    g_assert_cmpmem(rdata, TOTAL, wdata, TOTAL);

    /* FSYNC, FSYNCDIR, SYNCFS, INTERRUPT, STATFS, ACCESS */
    struct fuse_fsync_in fsin = { .fh = op.fh };
    g_assert_cmpint(do_fuse_req(fs, FUSE_FSYNC, f1.nodeid,
                                &fsin, sizeof(fsin), NULL, 0, NULL), ==, 0);
    g_assert_cmpint(do_fuse_req(fs, FUSE_FSYNCDIR, rA.nodeid,
                                &fsin, sizeof(fsin), NULL, 0, NULL), ==, 0);
    g_assert_cmpint(do_fuse_req(fs, FUSE_SYNCFS, rA.nodeid,
                                NULL, 0, NULL, 0, NULL), ==, 0);
    struct fuse_interrupt_in iin = { .unique = 1 };
    g_assert_cmpint(do_fuse_req(fs, FUSE_INTERRUPT, 0,
                                &iin, sizeof(iin), NULL, 0, NULL), ==, 0);

    struct fuse_statfs_out sfout = {};
    g_assert_cmpint(do_fuse_req(fs, FUSE_STATFS, FUSE_ROOT_ID,
                                NULL, 0, &sfout, sizeof(sfout), NULL), ==, 0);
    g_assert_cmpuint(sfout.st.blocks, >, 0);
    g_assert_cmpint(do_fuse_req(fs, FUSE_STATFS, rA.nodeid,
                                NULL, 0, &sfout, sizeof(sfout), NULL), ==, 0);
    g_assert_cmpuint(sfout.st.bsize, >, 0);

    struct fuse_access_in ain = { .mask = W_OK };
    g_assert_cmpint(do_fuse_req(fs, FUSE_ACCESS, FUSE_ROOT_ID,
                                &ain, sizeof(ain), NULL, 0, NULL), ==, -L_EROFS);
    g_assert_cmpint(do_fuse_req(fs, FUSE_ACCESS, rB.nodeid,
                                &ain, sizeof(ain), NULL, 0, NULL), ==, -L_EROFS);
    g_assert_cmpint(do_fuse_req(fs, FUSE_ACCESS, rA.nodeid,
                                &ain, sizeof(ain), NULL, 0, NULL), ==, 0);

    /* MKDIR, LINK (same share ok, cross-share -EXDEV), SYMLINK, cross-dir RENAME, RMDIR */
    struct fuse_mkdir_in mdin = { .mode = 0755 };
    struct iovec mdo1[2] = {
        { .iov_base = &mdin, .iov_len = sizeof(mdin) },
        { .iov_base = (void *)"d1", .iov_len = 3 },
    };
    struct iovec mdr1 = { .iov_base = &dir1, .iov_len = sizeof(dir1) };
    g_assert_cmpint(do_fuse_req_iov(fs, FUSE_MKDIR, rA.nodeid, mdo1, 2, &mdr1, 1, NULL), ==, 0);
    struct iovec mdo2[2] = {
        { .iov_base = &mdin, .iov_len = sizeof(mdin) },
        { .iov_base = (void *)"d2", .iov_len = 3 },
    };
    struct iovec mdr2 = { .iov_base = &dir2, .iov_len = sizeof(dir2) };
    g_assert_cmpint(do_fuse_req_iov(fs, FUSE_MKDIR, rA.nodeid, mdo2, 2, &mdr2, 1, NULL), ==, 0);

    struct fuse_link_in lkin = { .oldnodeid = f1.nodeid };
    struct iovec lko[2] = {
        { .iov_base = &lkin, .iov_len = sizeof(lkin) },
        { .iov_base = (void *)"hardlink.bin", .iov_len = 13 },
    };
    struct fuse_entry_out lkout = {};
    struct iovec lkr = { .iov_base = &lkout, .iov_len = sizeof(lkout) };
    g_assert_cmpint(do_fuse_req_iov(fs, FUSE_LINK, dir1.nodeid, lko, 2, &lkr, 1, NULL), ==, 0);
    g_assert_cmpuint(lkout.nodeid, ==, f1.nodeid);
    g_assert_cmpint(do_fuse_req_iov(fs, FUSE_LINK, rB.nodeid, lko, 2, &lkr, 1, NULL), ==, -L_EXDEV);

    /* Cross-dir RENAME d1/hardlink.bin -> d2/moved.bin + cross-share -EXDEV */
    struct fuse_rename_in rnin = { .newdir = dir2.nodeid };
    struct iovec rno[3] = {
        { .iov_base = &rnin, .iov_len = sizeof(rnin) },
        { .iov_base = (void *)"hardlink.bin", .iov_len = 13 },
        { .iov_base = (void *)"moved.bin", .iov_len = 10 },
    };
    g_assert_cmpint(do_fuse_req_iov(fs, FUSE_RENAME, dir1.nodeid, rno, 3, NULL, 0, NULL), ==, 0);
    rnin.newdir = rB.nodeid;
    rno[1].iov_base = (void *)"moved.bin";
    rno[1].iov_len = 10;
    g_assert_cmpint(do_fuse_req_iov(fs, FUSE_RENAME, dir2.nodeid, rno, 3, NULL, 0, NULL), ==, -L_EXDEV);

    /* SYMLINK + RMDIR */
    struct iovec symo[2] = {
        { .iov_base = (void *)"mylink", .iov_len = 7 },
        { .iov_base = (void *)"moved.bin", .iov_len = 10 },
    };
    struct fuse_entry_out symout = {};
    struct iovec symr = { .iov_base = &symout, .iov_len = sizeof(symout) };
    g_assert_cmpint(do_fuse_req_iov(fs, FUSE_SYMLINK, dir2.nodeid, symo, 2, &symr, 1, NULL), ==, 0);
    g_assert_true(S_ISLNK(symout.attr.mode));
    g_assert_cmpint(do_fuse_req(fs, FUSE_RMDIR, rA.nodeid, "d1", 3, NULL, 0, NULL), ==, 0);

    /* Unknown opcode returns -ENOSYS (-38 Linux wire errno) */
    g_assert_cmpint(do_fuse_req(fs, 999, FUSE_ROOT_ID, NULL, 0, NULL, 0, NULL), ==, -L_ENOSYS);

    g_assert_cmpint(fuse_release(fs, f1.nodeid, op.fh), ==, 0);
    fuse_forget(fs, symout.nodeid, 1);
    fuse_forget(fs, f1.nodeid, 2);
    fuse_forget(fs, dir1.nodeid, 1);
    fuse_forget(fs, dir2.nodeid, 1);
    virtio_fs_posix_free(fs);
    rm_rf(tmpA);
    rm_rf(tmpB);
}

/* =========================================================================
 * Test 13: Root LOOKUP / STATFS / READDIRPLUS vs update_shares (0 handles)
 * ========================================================================= */
typedef struct RootRaceCtx {
    VirtIOFSPosix *fs;
    int stop;
} RootRaceCtx;

static void *root_lookup_race_worker(void *arg)
{
    RootRaceCtx *ctx = arg;
    struct fuse_entry_out ent = {};
    struct fuse_statfs_out sf = {};
    struct fuse_open_out op = {};
    uint8_t dbuf[4096];

    while (!qatomic_read(&ctx->stop)) {
        int32_t err = fuse_lookup(ctx->fs, FUSE_ROOT_ID, "B", &ent);
        g_assert_true(err == 0 || err == -L_ENOENT || err == -L_ESTALE);

        err = do_fuse_req(ctx->fs, FUSE_STATFS, FUSE_ROOT_ID,
                          NULL, 0, &sf, sizeof(sf), NULL);
        g_assert_cmpint(err, ==, 0);

        if (do_fuse_req(ctx->fs, FUSE_OPENDIR, FUSE_ROOT_ID,
                        NULL, 0, &op, sizeof(op), NULL) == 0) {
            struct fuse_read_in rin = { .fh = op.fh, .offset = 0, .size = sizeof(dbuf) };
            size_t rlen = 0;
            err = do_fuse_req(ctx->fs, FUSE_READDIRPLUS, FUSE_ROOT_ID,
                              &rin, sizeof(rin), dbuf, sizeof(dbuf), &rlen);
            g_assert_cmpint(err, ==, 0);
            struct fuse_release_in rel = { .fh = op.fh };
            g_assert_cmpint(do_fuse_req(ctx->fs, FUSE_RELEASEDIR, FUSE_ROOT_ID,
                                        &rel, sizeof(rel), NULL, 0, NULL), ==, 0);
        }
    }
    return NULL;
}

static void test_root_lookup_vs_update_shares(void)
{
    g_autofree char *tmpA = make_tmpdir();
    g_autofree char *tmpB = make_tmpdir();
    VirtIOFSPosix *fs = virtio_fs_posix_new(NULL);
    VirtIOFSShareSpec both[2] = {
        { .name = "A", .path = tmpA, .read_only = false },
        { .name = "B", .path = tmpB, .read_only = false },
    };

    g_assert_cmpint(virtio_fs_posix_update_shares(fs, both, 2, NULL, NULL), ==, 0);
    fuse_init_session(fs, NULL);

    RootRaceCtx ctx = { .fs = fs, .stop = 0 };
    pthread_t threads[6];
    for (int i = 0; i < 6; i++) {
        g_assert_cmpint(pthread_create(&threads[i], NULL,
                                       root_lookup_race_worker, &ctx), ==, 0);
    }

    /* Toggle B remove/re-add 50 times with ZERO open handles (immediate reap!) */
    for (int round = 0; round < 50; round++) {
        g_assert_cmpint(virtio_fs_posix_update_shares(fs, both, 1, NULL, NULL), ==, 0);
        g_usleep(500);
        g_assert_cmpint(virtio_fs_posix_update_shares(fs, both, 2, NULL, NULL), ==, 0);
        g_usleep(500);
    }

    qatomic_set(&ctx.stop, 1);
    for (int i = 0; i < 6; i++) {
        pthread_join(threads[i], NULL);
    }

    virtio_fs_posix_free(fs);
    rm_rf(tmpA);
    rm_rf(tmpB);
}

/* =========================================================================
 * Test 14: ABA Protection on OPEN(O_TRUNC), SETATTR(SIZE), LINK & FIFO CREATE
 * ========================================================================= */
static void test_aba_and_fifo_create(void)
{
    g_autofree char *tmp = make_tmpdir();
    VirtIOFSPosix *fs = virtio_fs_posix_new(NULL);
    VirtIOFSShareSpec sp = { .name = "A", .path = tmp, .read_only = false };
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, &sp, 1, NULL, NULL), ==, 0);
    fuse_init_session(fs, NULL);

    struct fuse_entry_out rA = {};
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "A", &rA), ==, 0);

    /* 1. FUSE_OPEN(old_nodeid, O_WRONLY|O_TRUNC) after host inode replacement */
    g_autofree char *p1 = g_strdup_printf("%s/open_trunc.txt", tmp);
    g_assert_true(g_file_set_contents(p1, "OLD", 3, NULL));
    struct fuse_entry_out e1 = {};
    g_assert_cmpint(fuse_lookup(fs, rA.nodeid, "open_trunc.txt", &e1), ==, 0);

    const char *keep27 = "NEW-27-BYTES-MUST-STAY-SAFE";
    g_assert_cmpint(unlink(p1), ==, 0);
    g_assert_true(g_file_set_contents(p1, keep27, 27, NULL));

    struct fuse_open_out op = {};
    g_assert_cmpint(fuse_open(fs, e1.nodeid, L_O_WRONLY | L_O_TRUNC, &op),
                    ==, -L_ESTALE);
    g_autofree char *got1 = NULL;
    gsize len1 = 0;
    g_assert_true(g_file_get_contents(p1, &got1, &len1, NULL));
    g_assert_cmpuint(len1, ==, 27);
    g_assert_cmpmem(got1, 27, keep27, 27);
    fuse_forget(fs, e1.nodeid, 1);

    /* 2. FUSE_SETATTR(old_nodeid, FATTR_SIZE=0, no fh) after host replacement */
    g_autofree char *p2 = g_strdup_printf("%s/setattr_sz.txt", tmp);
    g_assert_true(g_file_set_contents(p2, "OLD2", 4, NULL));
    struct fuse_entry_out e2 = {};
    g_assert_cmpint(fuse_lookup(fs, rA.nodeid, "setattr_sz.txt", &e2), ==, 0);

    const char *keep19 = "KEEP-ALL-19-BYTES!!";
    g_assert_cmpint(unlink(p2), ==, 0);
    g_assert_true(g_file_set_contents(p2, keep19, 19, NULL));

    struct fuse_setattr_in sain = { .valid = FATTR_SIZE, .size = 0 };
    struct fuse_attr_out saout = {};
    g_assert_cmpint(do_fuse_req(fs, FUSE_SETATTR, e2.nodeid,
                                &sain, sizeof(sain),
                                &saout, sizeof(saout), NULL), ==, -L_ESTALE);
    g_autofree char *got2 = NULL;
    gsize len2 = 0;
    g_assert_true(g_file_get_contents(p2, &got2, &len2, NULL));
    g_assert_cmpuint(len2, ==, 19);
    g_assert_cmpmem(got2, 19, keep19, 19);
    fuse_forget(fs, e2.nodeid, 1);

    /* 3. FUSE_LINK(old_nodeid) after host replacement MUST fail -ESTALE */
    g_autofree char *p3 = g_strdup_printf("%s/link_src.txt", tmp);
    g_autofree char *p3_dst = g_strdup_printf("%s/link_dst.txt", tmp);
    g_assert_true(g_file_set_contents(p3, "OLD3", 4, NULL));
    struct fuse_entry_out e3 = {};
    g_assert_cmpint(fuse_lookup(fs, rA.nodeid, "link_src.txt", &e3), ==, 0);

    g_assert_cmpint(unlink(p3), ==, 0);
    g_assert_true(g_file_set_contents(p3, "REPLACED-SRC", 12, NULL));

    struct fuse_link_in lkin = { .oldnodeid = e3.nodeid };
    struct iovec lko[2] = {
        { .iov_base = &lkin, .iov_len = sizeof(lkin) },
        { .iov_base = (void *)"link_dst.txt", .iov_len = 13 },
    };
    struct fuse_entry_out lkout = {};
    struct iovec lkr = { .iov_base = &lkout, .iov_len = sizeof(lkout) };
    g_assert_cmpint(do_fuse_req_iov(fs, FUSE_LINK, rA.nodeid, lko, 2, &lkr, 1, NULL),
                    ==, -L_ESTALE);
    g_assert_false(g_file_test(p3_dst, G_FILE_TEST_EXISTS));
    fuse_forget(fs, e3.nodeid, 1);

    /* 4. FUSE_CREATE (without O_EXCL) against existing host FIFO -> -ENXIO, no hang */
    g_autofree char *pfifo = g_strdup_printf("%s/host.fifo", tmp);
    g_assert_cmpint(mkfifo(pfifo, 0644), ==, 0);

    struct fuse_entry_out ef = {};
    g_assert_cmpint(fuse_create(fs, rA.nodeid, "host.fifo",
                                L_O_WRONLY | L_O_CREAT, 0644, &ef, &op),
                    ==, -L_ENXIO);
    g_assert_cmpint(fuse_create(fs, rA.nodeid, "host.fifo",
                                L_O_RDONLY | L_O_CREAT, 0644, &ef, &op),
                    ==, -L_ENXIO);
    g_assert_cmpint(fuse_create(fs, rA.nodeid, "host.fifo",
                                L_O_RDWR | L_O_CREAT, 0644, &ef, &op),
                    ==, -L_ENXIO);

    virtio_fs_posix_free(fs);
    rm_rf(tmp);
}

/* =========================================================================
 * Test 15: Unaligned PUNCH_HOLE|KEEP_SIZE, Session Reset Race, and P2 Fixes
 * ========================================================================= */
typedef struct SessionRaceCtx {
    VirtIOFSPosix *fs;
    int stop;
} SessionRaceCtx;

static void *session_race_worker(void *arg)
{
    SessionRaceCtx *ctx = arg;
    struct fuse_entry_out rA = {}, f1 = {};
    struct fuse_statfs_out sf = {};

    while (!qatomic_read(&ctx->stop)) {
        if (fuse_lookup(ctx->fs, FUSE_ROOT_ID, "A", &rA) == 0) {
            if (fuse_lookup(ctx->fs, rA.nodeid, "probe.txt", &f1) == 0) {
                struct fuse_getattr_in gin = {};
                struct fuse_attr_out gout = {};
                int32_t err = do_fuse_req(ctx->fs, FUSE_GETATTR, f1.nodeid,
                                          &gin, sizeof(gin),
                                          &gout, sizeof(gout), NULL);
                g_assert_true(err == 0 || err == -L_ENOENT || err == -L_ESTALE);
                fuse_forget(ctx->fs, f1.nodeid, 1);
            }
        }
        g_assert_cmpint(do_fuse_req(ctx->fs, FUSE_STATFS, FUSE_ROOT_ID,
                                    NULL, 0, &sf, sizeof(sf), NULL), ==, 0);
    }
    return NULL;
}

static void test_punch_hole_session_race_and_p2(void)
{
    g_autofree char *tmpA = make_tmpdir();
    g_autofree char *tmpRO = make_tmpdir();
    g_autofree char *probe = g_strdup_printf("%s/probe.txt", tmpA);
    g_assert_true(g_file_set_contents(probe, "hello", 5, NULL));

    /* Small FD budget so we can verify chmod-0444 writable handle pinning */
    VirtIOFSPosixConfig cfg = { .fd_budget_override = 16 };
    VirtIOFSPosix *fs = virtio_fs_posix_new(&cfg);
    VirtIOFSShareSpec two[2] = {
        { .name = "A", .path = tmpA, .read_only = false },
        { .name = "RO", .path = tmpRO, .read_only = true },
    };
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, two, 2, NULL, NULL), ==, 0);
    fuse_init_session(fs, NULL);

    struct fuse_entry_out rA = {}, rRO = {};
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "A", &rA), ==, 0);
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "RO", &rRO), ==, 0);

    /* 1. Unaligned FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE never extends EOF */
    struct fuse_entry_out fph = {};
    struct fuse_open_out op = {};
    g_assert_cmpint(fuse_create(fs, rA.nodeid, "punch.bin",
                                L_O_RDWR | L_O_CREAT | L_O_EXCL, 0644,
                                &fph, &op), ==, 0);
    uint8_t fill[1000];
    memset(fill, 0xAB, sizeof(fill));
    uint32_t nw = 0;
    g_assert_cmpint(fuse_write(fs, fph.nodeid, op.fh, 0, fill, 1000, &nw), ==, 0);
    g_assert_cmpuint(nw, ==, 1000);

    struct fuse_fallocate_in fin = {
        .fh = op.fh,
        .offset = 500,
        .length = 1000,
        .mode = L_FALLOC_FL_PUNCH_HOLE | L_FALLOC_FL_KEEP_SIZE,
    };
    g_assert_cmpint(do_fuse_req(fs, FUSE_FALLOCATE, fph.nodeid,
                                &fin, sizeof(fin), NULL, 0, NULL), ==, 0);

    /* Also punch strictly beyond EOF -> must remain a no-op */
    fin.offset = 1200;
    fin.length = 500;
    g_assert_cmpint(do_fuse_req(fs, FUSE_FALLOCATE, fph.nodeid,
                                &fin, sizeof(fin), NULL, 0, NULL), ==, 0);

    struct fuse_getattr_in gin = {};
    struct fuse_attr_out gout = {};
    g_assert_cmpint(do_fuse_req(fs, FUSE_GETATTR, fph.nodeid,
                                &gin, sizeof(gin), &gout, sizeof(gout), NULL), ==, 0);
    g_assert_cmpuint(gout.attr.size, ==, 1000);

    uint8_t rbuf[1000] = {};
    size_t rlen = 0;
    g_assert_cmpint(fuse_read(fs, fph.nodeid, op.fh, 0, rbuf, 1000, &rlen), ==, 0);
    g_assert_cmpuint(rlen, ==, 1000);
    for (int i = 0; i < 500; i++) {
        g_assert_cmpuint(rbuf[i], ==, 0xAB);
    }
    for (int i = 500; i < 1000; i++) {
        g_assert_cmpuint(rbuf[i], ==, 0x00);
    }

    /* 2. FUSE_FSYNCDIR error propagation (nonexistent -> -ENOENT, file -> -ENOTDIR) */
    struct fuse_fsync_in fsin = { .fh = 0 };
    g_assert_cmpint(do_fuse_req(fs, FUSE_FSYNCDIR, 9999999ULL,
                                &fsin, sizeof(fsin), NULL, 0, NULL), ==, -L_ENOENT);
    g_assert_cmpint(do_fuse_req(fs, FUSE_FSYNCDIR, fph.nodeid,
                                &fsin, sizeof(fsin), NULL, 0, NULL), ==, -L_ENOTDIR);

    g_assert_cmpint(fuse_release(fs, fph.nodeid, op.fh), ==, 0);
    fuse_forget(fs, fph.nodeid, 1);

    /* 3. RO share "." / ".." in READDIRPLUS mask 0222 */
    struct fuse_open_out dop = {};
    g_assert_cmpint(do_fuse_req(fs, FUSE_OPENDIR, rRO.nodeid,
                                NULL, 0, &dop, sizeof(dop), NULL), ==, 0);
    uint8_t dbuf[4096];
    struct fuse_read_in drin = { .fh = dop.fh, .offset = 0, .size = sizeof(dbuf) };
    size_t drlen = 0;
    g_assert_cmpint(do_fuse_req(fs, FUSE_READDIRPLUS, rRO.nodeid,
                                &drin, sizeof(drin), dbuf, sizeof(dbuf), &drlen),
                    ==, 0);
    g_assert_cmpuint(drlen, >, 0);
    struct fuse_direntplus *dep = (struct fuse_direntplus *)dbuf;
    g_assert_cmpuint(dep->entry_out.attr.mode & 0222U, ==, 0);
    struct fuse_release_in drel = { .fh = dop.fh };
    g_assert_cmpint(do_fuse_req(fs, FUSE_RELEASEDIR, rRO.nodeid,
                                &drel, sizeof(drel), NULL, 0, NULL), ==, 0);

    /* 4. FUSE_MKDIR & FUSE_CREATE honor umask */
    struct fuse_mkdir_in mdin = { .mode = 0777, .umask = 0027 };
    struct iovec mdo[2] = {
        { .iov_base = &mdin, .iov_len = sizeof(mdin) },
        { .iov_base = (void *)"umdir", .iov_len = 6 },
    };
    struct fuse_entry_out umdir = {};
    struct iovec mdr = { .iov_base = &umdir, .iov_len = sizeof(umdir) };
    g_assert_cmpint(do_fuse_req_iov(fs, FUSE_MKDIR, rA.nodeid, mdo, 2, &mdr, 1, NULL),
                    ==, 0);
    g_assert_cmpuint(umdir.attr.mode & 0027U, ==, 0);
    fuse_forget(fs, umdir.nodeid, 1);

    struct fuse_create_in cin = {
        .flags = L_O_RDWR | L_O_CREAT | L_O_EXCL,
        .mode = 0666,
        .umask = 0022,
    };
    struct iovec co[2] = {
        { .iov_base = &cin, .iov_len = sizeof(cin) },
        { .iov_base = (void *)"umfile.txt", .iov_len = 11 },
    };
    struct {
        struct fuse_entry_out e;
        struct fuse_open_out o;
    } crep = {};
    struct iovec cr = { .iov_base = &crep, .iov_len = sizeof(crep) };
    g_assert_cmpint(do_fuse_req_iov(fs, FUSE_CREATE, rA.nodeid, co, 2, &cr, 1, NULL),
                    ==, 0);
    g_assert_cmpuint(crep.e.attr.mode & 0022U, ==, 0);
    g_assert_cmpint(fuse_release(fs, crep.e.nodeid, crep.o.fh), ==, 0);
    fuse_forget(fs, crep.e.nodeid, 1);

    /* 5. Writable handle whose file becomes chmod 0444 stays pinned across LRU */
    struct fuse_entry_out fro = {};
    struct fuse_open_out opro = {};
    g_assert_cmpint(fuse_create(fs, rA.nodeid, "pin_ro.txt",
                                L_O_RDWR | L_O_CREAT | L_O_EXCL, 0644,
                                &fro, &opro), ==, 0);
    g_autofree char *pro_path = g_strdup_printf("%s/pin_ro.txt", tmpA);
    g_assert_cmpint(chmod(pro_path, 0444), ==, 0);

    /* Open 24 dummy handles to force Tier-2 LRU eviction pass over opro */
    struct fuse_entry_out dum_e[24] = {};
    struct fuse_open_out dum_o[24] = {};
    for (int i = 0; i < 24; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "dum_%d.txt", i);
        g_assert_cmpint(fuse_create(fs, rA.nodeid, nm,
                                    L_O_RDWR | L_O_CREAT | L_O_EXCL, 0644,
                                    &dum_e[i], &dum_o[i]), ==, 0);
    }
    /* opro MUST still be writable with zero EACCES! */
    g_assert_cmpint(fuse_write(fs, fro.nodeid, opro.fh, 0, "STILL-WRITABLE", 14, &nw),
                    ==, 0);
    g_assert_cmpuint(nw, ==, 14);
    for (int i = 0; i < 24; i++) {
        g_assert_cmpint(fuse_release(fs, dum_e[i].nodeid, dum_o[i].fh), ==, 0);
        fuse_forget(fs, dum_e[i].nodeid, 1);
    }
    g_assert_cmpint(fuse_release(fs, fro.nodeid, opro.fh), ==, 0);
    fuse_forget(fs, fro.nodeid, 1);

    /* 6. FUSE_RENAME overwriting an empty directory marks overwritten dir unlinked */
    struct fuse_mkdir_in md2 = { .mode = 0755 };
    struct fuse_entry_out dsrc = {}, ddst = {};
    struct iovec mds[2] = {
        { .iov_base = &md2, .iov_len = sizeof(md2) },
        { .iov_base = (void *)"rsrc", .iov_len = 5 },
    };
    struct iovec mdso = { .iov_base = &dsrc, .iov_len = sizeof(dsrc) };
    g_assert_cmpint(do_fuse_req_iov(fs, FUSE_MKDIR, rA.nodeid, mds, 2, &mdso, 1, NULL),
                    ==, 0);
    mds[1].iov_base = (void *)"rdst";
    struct iovec mddo = { .iov_base = &ddst, .iov_len = sizeof(ddst) };
    g_assert_cmpint(do_fuse_req_iov(fs, FUSE_MKDIR, rA.nodeid, mds, 2, &mddo, 1, NULL),
                    ==, 0);
    struct fuse_rename_in rnin = { .newdir = rA.nodeid };
    struct iovec rno[3] = {
        { .iov_base = &rnin, .iov_len = sizeof(rnin) },
        { .iov_base = (void *)"rsrc", .iov_len = 5 },
        { .iov_base = (void *)"rdst", .iov_len = 5 },
    };
    g_assert_cmpint(do_fuse_req_iov(fs, FUSE_RENAME, rA.nodeid, rno, 3, NULL, 0, NULL),
                    ==, 0);
    /* Overwritten ddst is now unlinked; looking up inside it must not resolve */
    struct fuse_entry_out dummy = {};
    g_assert_cmpint(fuse_lookup(fs, ddst.nodeid, "anything", &dummy), !=, 0);
    fuse_forget(fs, ddst.nodeid, 1);
    fuse_forget(fs, dsrc.nodeid, 1);

    /* 7. Concurrent FUSE_INIT / FUSE_DESTROY vs workers (session_rwlock TSan check) */
    SessionRaceCtx sctx = { .fs = fs, .stop = 0 };
    pthread_t sthreads[4];
    for (int i = 0; i < 4; i++) {
        g_assert_cmpint(pthread_create(&sthreads[i], NULL,
                                       session_race_worker, &sctx), ==, 0);
    }
    for (int round = 0; round < 15; round++) {
        g_usleep(1000);
        g_assert_cmpint(do_fuse_req(fs, FUSE_DESTROY, 0, NULL, 0, NULL, 0, NULL), ==, 0);
        g_usleep(500);
        fuse_init_session(fs, NULL);
    }
    qatomic_set(&sctx.stop, 1);
    for (int i = 0; i < 4; i++) {
        pthread_join(sthreads[i], NULL);
    }

    virtio_fs_posix_free(fs);
    rm_rf(tmpA);
    rm_rf(tmpRO);
}

/* =========================================================================
 * Test 16: Concurrent Dir Lookup Tier-1 & Unlinked-Pin Tier-2 Exact FD Accounting
 * ========================================================================= */
typedef struct DirLookupCtx {
    VirtIOFSPosix *fs;
    uint64_t root_id;
    uint64_t ids[60];
} DirLookupCtx;

static void *dir_lookup_worker(void *arg)
{
    DirLookupCtx *ctx = arg;
    for (int i = 0; i < 60; i++) {
        char nm[32];
        struct fuse_entry_out ent = {};
        snprintf(nm, sizeof(nm), "sub_%02d", i);
        g_assert_cmpint(fuse_lookup(ctx->fs, ctx->root_id, nm, &ent), ==, 0);
        ctx->ids[i] = ent.nodeid;
    }
    return NULL;
}

static void test_exact_tier1_tier2_fd_accounting(void)
{
    g_autofree char *tmp = make_tmpdir();
    for (int i = 0; i < 60; i++) {
        g_autofree char *d = g_strdup_printf("%s/sub_%02d", tmp, i);
        g_assert_cmpint(mkdir(d, 0755), ==, 0);
    }

    /* Large enough budget so none of the 60 dir anchors are evicted */
    VirtIOFSPosixConfig cfg = { .fd_budget_override = 400 };
    VirtIOFSPosix *fs = virtio_fs_posix_new(&cfg);
    VirtIOFSShareSpec sp = { .name = "A", .path = tmp, .read_only = false };
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, &sp, 1, NULL, NULL), ==, 0);
    fuse_init_session(fs, NULL);

    struct fuse_entry_out rA = {};
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "A", &rA), ==, 0);

    /* 8 threads race concurrently to look up the same 60 subdirs */
    pthread_t threads[8];
    DirLookupCtx ctxs[8];
    for (int t = 0; t < 8; t++) {
        memset(&ctxs[t], 0, sizeof(ctxs[t]));
        ctxs[t].fs = fs;
        ctxs[t].root_id = rA.nodeid;
        g_assert_cmpint(pthread_create(&threads[t], NULL,
                                       dir_lookup_worker, &ctxs[t]), ==, 0);
    }
    for (int t = 0; t < 8; t++) {
        pthread_join(threads[t], NULL);
    }

    /* Every thread must agree on nodeids, and tier1_fd_count must be EXACT (60) */
    for (int i = 0; i < 60; i++) {
        for (int t = 1; t < 8; t++) {
            g_assert_cmpuint(ctxs[t].ids[i], ==, ctxs[0].ids[i]);
        }
    }
    VirtIOFSStatsSnapshot st = {};
    virtio_fs_posix_get_stats(fs, &st, false);
    g_assert_cmpuint(st.active_inodes, ==, 61);
    g_assert_cmpuint(st.tier1_fd_count, ==, 60);

    /* Forget all 60 subdirs (nlookup == 8 each) -> tier1_fd_count MUST hit 0 */
    for (int i = 0; i < 60; i++) {
        fuse_forget(fs, ctxs[0].ids[i], 8);
    }
    virtio_fs_posix_get_stats(fs, &st, false);
    g_assert_cmpuint(st.active_inodes, ==, 1);
    g_assert_cmpuint(st.tier1_fd_count, ==, 0);

    /* Also verify Tier-2 exact accounting on unlinked_pin handles! */
    virtio_fs_posix_free(fs);

    VirtIOFSPosixConfig cfg2 = { .fd_budget_override = 16 };
    fs = virtio_fs_posix_new(&cfg2);
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, &sp, 1, NULL, NULL), ==, 0);
    fuse_init_session(fs, NULL);
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "A", &rA), ==, 0);

    struct fuse_entry_out fu = {};
    struct fuse_open_out ou = {};
    g_assert_cmpint(fuse_create(fs, rA.nodeid, "unlinked_acct.bin",
                                L_O_RDWR | L_O_CREAT | L_O_EXCL, 0644,
                                &fu, &ou), ==, 0);
    g_assert_cmpint(do_fuse_req(fs, FUSE_UNLINK, rA.nodeid,
                                "unlinked_acct.bin", 18, NULL, 0, NULL), ==, 0);

    /* Trigger Tier-2 eviction scan so `ou` moves to unlinked_pin (removed from LRU) */
    struct fuse_entry_out de[20] = {};
    struct fuse_open_out doo[20] = {};
    for (int i = 0; i < 20; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "fill_%d.bin", i);
        g_assert_cmpint(fuse_create(fs, rA.nodeid, nm,
                                    L_O_RDWR | L_O_CREAT | L_O_EXCL, 0644,
                                    &de[i], &doo[i]), ==, 0);
    }
    for (int i = 0; i < 20; i++) {
        g_assert_cmpint(fuse_release(fs, de[i].nodeid, doo[i].fh), ==, 0);
        fuse_forget(fs, de[i].nodeid, 1);
    }
    /* `ou` is still open & pinned -> tier2_fd_count MUST be exactly 1! */
    virtio_fs_posix_get_stats(fs, &st, false);
    g_assert_cmpuint(st.tier2_fd_count, ==, 1);

    /* Release `ou` -> tier2_fd_count MUST drop cleanly to 0! */
    g_assert_cmpint(fuse_release(fs, fu.nodeid, ou.fh), ==, 0);
    fuse_forget(fs, fu.nodeid, 1);
    virtio_fs_posix_get_stats(fs, &st, false);
    g_assert_cmpuint(st.tier2_fd_count, ==, 0);

    virtio_fs_posix_free(fs);
    rm_rf(tmp);
}

/* =========================================================================
 * Test 17: Per-Stage Latency Histogram (avg / p99 / max / reset / TSan)
 * ========================================================================= */
static void *stage_stress_worker(void *arg)
{
    VirtIOFSStageStat *st = arg;
    for (int i = 0; i < 1000; i++) {
        virtio_fs_stage_record(st, (i % 100 == 99) ? 50000LL : 3000LL);
    }
    return NULL;
}

static void test_stage_latency_histogram(void)
{
    VirtIOFSStageStat st = {};
    VirtIOFSStageSummary sum = {};

    /* Empty summary -> all zeroes */
    virtio_fs_stage_snapshot(&st, &sum, false);
    g_assert_cmpuint(sum.count, ==, 0);
    g_assert_cmpfloat(sum.avg_us, ==, 0.0);
    g_assert_cmpfloat(sum.p99_us, ==, 0.0);
    g_assert_cmpfloat(sum.max_us, ==, 0.0);

    /* Negative values clamp cleanly to 0 */
    virtio_fs_stage_record(&st, -500);
    virtio_fs_stage_snapshot(&st, &sum, true);
    g_assert_cmpuint(sum.count, ==, 1);
    g_assert_cmpfloat(sum.avg_us, ==, 0.0);
    g_assert_cmpfloat(sum.p99_us, ==, 0.0);
    g_assert_cmpfloat(sum.max_us, ==, 0.0);

    /* 99 samples at 5us + 1 outlier at 40ms (overflow bucket >=32ms) */
    for (int i = 0; i < 99; i++) {
        virtio_fs_stage_record(&st, 5000LL);
    }
    virtio_fs_stage_record(&st, 40000000LL);

    virtio_fs_stage_snapshot(&st, &sum, false);
    g_assert_cmpuint(sum.count, ==, 100);
    g_assert_cmpfloat_with_epsilon(sum.avg_us, 404.95, 0.05);
    /* 99th sample lands in <8us bucket (upper bound 8us) */
    g_assert_cmpfloat_with_epsilon(sum.p99_us, 8.0, 0.01);
    g_assert_cmpfloat_with_epsilon(sum.max_us, 40000.0, 0.01);

    /* Reset clears all counters + buckets */
    virtio_fs_stage_snapshot(&st, &sum, true);
    g_assert_cmpuint(sum.count, ==, 100);
    virtio_fs_stage_snapshot(&st, &sum, false);
    g_assert_cmpuint(sum.count, ==, 0);
    g_assert_cmpfloat(sum.p99_us, ==, 0.0);

    /* p99 clamped to max_ns when max is below bucket upper bound */
    virtio_fs_stage_record(&st, 500LL); /* <1us bucket, max=0.5us */
    virtio_fs_stage_snapshot(&st, &sum, true);
    g_assert_cmpfloat_with_epsilon(sum.max_us, 0.5, 0.01);
    g_assert_cmpfloat_with_epsilon(sum.p99_us, 0.5, 0.01);

    /* Multi-threaded TSan check (8 threads x 1000 records) */
    pthread_t th[8];
    for (int t = 0; t < 8; t++) {
        g_assert_cmpint(pthread_create(&th[t], NULL, stage_stress_worker, &st), ==, 0);
    }
    for (int t = 0; t < 8; t++) {
        pthread_join(th[t], NULL);
    }
    virtio_fs_stage_snapshot(&st, &sum, true);
    g_assert_cmpuint(sum.count, ==, 8000);
    g_assert_cmpfloat_with_epsilon(sum.max_us, 50.0, 0.01);
    g_assert_cmpfloat(sum.p99_us, <=, 50.0);
    g_assert_cmpfloat(sum.p99_us, >=, 4.0);
}

/* =========================================================================
 * Test 18: Inline Fast-Path Classifier Safety & Gating
 * ========================================================================= */
static bool check_inline_op(VirtIOFSPosix *fs, uint32_t opcode,
                            uint64_t nodeid, const void *arg, size_t arg_len,
                            bool vq_idle, bool allow_rw, bool *out_is_rw)
{
    struct fuse_in_header hdr = {
        .len = (uint32_t)(sizeof(hdr) + arg_len),
        .opcode = opcode,
        .unique = 1,
        .nodeid = nodeid,
    };
    struct iovec sg[2] = {
        { .iov_base = &hdr, .iov_len = sizeof(hdr) },
        { .iov_base = (void *)arg, .iov_len = arg_len },
    };
    return virtio_fs_posix_is_fast_inline(fs, sg, arg_len ? 2 : 1,
                                          vq_idle, allow_rw, out_is_rw);
}

static void test_inline_fastpath_classifier(void)
{
    g_autofree char *tmp = make_tmpdir();
    VirtIOFSPosix *fs = virtio_fs_posix_new(NULL);
    VirtIOFSShareSpec sp = { .name = "local", .path = tmp, .read_only = false };
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, &sp, 1, NULL, NULL), ==, 0);
    fuse_init_session(fs, NULL);

    bool is_rw = false;

    /* Pure-memory ops: always inline regardless of vq_idle */
    g_assert_true(check_inline_op(fs, FUSE_OPENDIR, 2, NULL, 0, false, true, &is_rw));
    g_assert_false(is_rw);
    g_assert_true(check_inline_op(fs, FUSE_RELEASEDIR, 2, NULL, 0, false, true, NULL));
    g_assert_true(check_inline_op(fs, FUSE_FLUSH, 2, NULL, 0, false, true, NULL));
    g_assert_true(check_inline_op(fs, FUSE_INTERRUPT, 0, NULL, 0, false, true, NULL));
    g_assert_true(check_inline_op(fs, FUSE_FORGET, 2, NULL, 0, false, true, NULL));
    g_assert_true(check_inline_op(fs, FUSE_GETATTR, FUSE_ROOT_ID, NULL, 0, false, true, NULL));

    /* BATCH_FORGET capped at <= 64 entries for inline */
    struct fuse_batch_forget_in bf_small = { .count = 64 };
    struct fuse_batch_forget_in bf_big = { .count = 65 };
    g_assert_true(check_inline_op(fs, FUSE_BATCH_FORGET, 0, &bf_small, sizeof(bf_small), false, true, NULL));
    g_assert_false(check_inline_op(fs, FUSE_BATCH_FORGET, 0, &bf_big, sizeof(bf_big), true, true, NULL));

    /* Non-root GETATTR and LOOKUP: inline ONLY when vq_idle == true (avoid 32T BQL serialization) */
    g_assert_true(check_inline_op(fs, FUSE_GETATTR, 2, NULL, 0, true, true, NULL));
    g_assert_false(check_inline_op(fs, FUSE_GETATTR, 2, NULL, 0, false, true, NULL));
    g_assert_true(check_inline_op(fs, FUSE_LOOKUP, 2, "a", 2, true, true, NULL));
    g_assert_false(check_inline_op(fs, FUSE_LOOKUP, 2, "a", 2, false, true, NULL));

    /* Small local READ/WRITE (<=64 KiB): inline ONLY when vq_idle && allow_rw && cached FD && !O_SYNC */
    struct fuse_entry_out rA = {}, ent = {}, sent = {};
    struct fuse_open_out op = {}, sop = {};
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "local", &rA), ==, 0);
    g_assert_cmpint(fuse_create(fs, rA.nodeid, "rw.bin",
                                L_O_RDWR | L_O_CREAT | L_O_EXCL, 0644,
                                &ent, &op), ==, 0);
    g_assert_cmpint(fuse_create(fs, rA.nodeid, "sync.bin",
                                L_O_RDWR | L_O_CREAT | L_O_EXCL | L_O_SYNC, 0644,
                                &sent, &sop), ==, 0);

    struct fuse_read_in r4k = { .fh = op.fh, .offset = 0, .size = 4096 };
    struct fuse_read_in r64k = { .fh = op.fh, .offset = 0, .size = 65536 };
    struct fuse_read_in r128k = { .fh = op.fh, .offset = 0, .size = 131072 };
    g_assert_true(check_inline_op(fs, FUSE_READ, ent.nodeid, &r4k, sizeof(r4k), true, true, &is_rw));
    g_assert_true(is_rw);
    g_assert_true(check_inline_op(fs, FUSE_READ, ent.nodeid, &r64k, sizeof(r64k), true, true, &is_rw));
    g_assert_true(is_rw);
    g_assert_false(check_inline_op(fs, FUSE_READ, ent.nodeid, &r128k, sizeof(r128k), true, true, &is_rw));
    g_assert_false(check_inline_op(fs, FUSE_READ, ent.nodeid, &r4k, sizeof(r4k), false, true, &is_rw));
    g_assert_false(check_inline_op(fs, FUSE_READ, ent.nodeid, &r4k, sizeof(r4k), true, false, &is_rw));

    struct fuse_write_in w4k = { .fh = op.fh, .offset = 0, .size = 4096 };
    struct fuse_write_in w128k = { .fh = op.fh, .offset = 0, .size = 131072 };
    struct fuse_write_in wsync = { .fh = sop.fh, .offset = 0, .size = 4096 };
    g_assert_true(check_inline_op(fs, FUSE_WRITE, ent.nodeid, &w4k, sizeof(w4k), true, true, &is_rw));
    g_assert_true(is_rw);
    g_assert_false(check_inline_op(fs, FUSE_WRITE, ent.nodeid, &w128k, sizeof(w128k), true, true, &is_rw));
    g_assert_false(check_inline_op(fs, FUSE_WRITE, ent.nodeid, &w4k, sizeof(w4k), false, true, &is_rw));
    g_assert_false(check_inline_op(fs, FUSE_WRITE, ent.nodeid, &w4k, sizeof(w4k), true, false, &is_rw));
    /* O_SYNC writes MUST NEVER inline under BQL */
    g_assert_false(check_inline_op(fs, FUSE_WRITE, sent.nodeid, &wsync, sizeof(wsync), true, true, &is_rw));

    /* Blocking/disk ops: NEVER inline even when vq_idle == true */
    g_assert_false(check_inline_op(fs, FUSE_OPEN, 2, NULL, 0, true, true, NULL));
    g_assert_false(check_inline_op(fs, FUSE_CREATE, 2, NULL, 0, true, true, NULL));
    g_assert_false(check_inline_op(fs, FUSE_FSYNC, 2, NULL, 0, true, true, NULL));
    g_assert_false(check_inline_op(fs, FUSE_READDIRPLUS, 2, NULL, 0, true, true, NULL));
    g_assert_false(check_inline_op(fs, FUSE_INIT, 0, NULL, 0, true, true, NULL));
    g_assert_false(check_inline_op(fs, FUSE_DESTROY, 0, NULL, 0, true, true, NULL));

    g_assert_cmpint(fuse_release(fs, sent.nodeid, sop.fh), ==, 0);
    g_assert_cmpint(fuse_release(fs, ent.nodeid, op.fh), ==, 0);
    fuse_forget(fs, sent.nodeid, 1);
    fuse_forget(fs, ent.nodeid, 1);
    virtio_fs_posix_free(fs);
    rm_rf(tmp);
}

/* =========================================================================
 * Test 19: Single-Syscall FUSE_OPEN Replacement Safety & Coalesced SG R/W
 * ========================================================================= */
static void test_open_replacement_and_coalesced_sg(void)
{
    g_autofree char *tmp = make_tmpdir();
    VirtIOFSPosix *fs = virtio_fs_posix_new(NULL);
    VirtIOFSShareSpec sp = { .name = "A", .path = tmp, .read_only = false };
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, &sp, 1, NULL, NULL), ==, 0);
    fuse_init_session(fs, NULL);

    struct fuse_entry_out rA = {}, ent = {};
    struct fuse_open_out op = {};
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "A", &rA), ==, 0);

    /* 1. Host replaces regular file with FIFO -> FUSE_OPEN returns -ENXIO without blocking */
    g_autofree char *pf = g_strdup_printf("%s/rep_fifo", tmp);
    g_assert_true(g_file_set_contents(pf, "orig", 4, NULL));
    g_assert_cmpint(fuse_lookup(fs, rA.nodeid, "rep_fifo", &ent), ==, 0);
    g_assert_cmpint(unlink(pf), ==, 0);
    g_assert_cmpint(mkfifo(pf, 0644), ==, 0);
    g_assert_cmpint(fuse_open(fs, ent.nodeid, L_O_RDONLY, &op), ==, -L_ENXIO);
    g_assert_cmpint(fuse_open(fs, ent.nodeid, L_O_WRONLY, &op), ==, -L_ENXIO);
    g_assert_cmpint(fuse_open(fs, ent.nodeid, L_O_RDWR, &op), ==, -L_ENXIO);
    fuse_forget(fs, ent.nodeid, 1);

    /* 2. Host replaces regular file with symlink -> -ELOOP */
    g_autofree char *psym = g_strdup_printf("%s/rep_sym", tmp);
    g_assert_true(g_file_set_contents(psym, "orig", 4, NULL));
    g_assert_cmpint(fuse_lookup(fs, rA.nodeid, "rep_sym", &ent), ==, 0);
    g_assert_cmpint(unlink(psym), ==, 0);
    g_assert_cmpint(symlink("/etc/hosts", psym), ==, 0);
    g_assert_cmpint(fuse_open(fs, ent.nodeid, L_O_RDONLY, &op), ==, -L_ELOOP);
    fuse_forget(fs, ent.nodeid, 1);

    /* 3. Host replaces regular file with directory -> -EISDIR (both RDONLY & WRONLY) */
    g_autofree char *pdir = g_strdup_printf("%s/rep_dir", tmp);
    g_assert_true(g_file_set_contents(pdir, "orig", 4, NULL));
    g_assert_cmpint(fuse_lookup(fs, rA.nodeid, "rep_dir", &ent), ==, 0);
    g_assert_cmpint(unlink(pdir), ==, 0);
    g_assert_cmpint(mkdir(pdir, 0755), ==, 0);
    g_assert_cmpint(fuse_open(fs, ent.nodeid, L_O_RDONLY, &op), ==, -L_EISDIR);
    g_assert_cmpint(fuse_open(fs, ent.nodeid, L_O_WRONLY, &op), ==, -L_EISDIR);
    fuse_forget(fs, ent.nodeid, 1);

    /* 4. Host replaces regular file with Unix domain socket -> -ENXIO */
    g_autofree char *psock = g_strdup_printf("%s/rep_sock", tmp);
    g_assert_true(g_file_set_contents(psock, "orig", 4, NULL));
    g_assert_cmpint(fuse_lookup(fs, rA.nodeid, "rep_sock", &ent), ==, 0);
    g_assert_cmpint(unlink(psock), ==, 0);
    {
        int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
        g_assert_cmpint(sfd, >=, 0);
        struct sockaddr_un sun = {};
        sun.sun_family = AF_UNIX;
        g_assert_cmpuint(strlen(psock), <, sizeof(sun.sun_path));
        strncpy(sun.sun_path, psock, sizeof(sun.sun_path) - 1);
        g_assert_cmpint(bind(sfd, (struct sockaddr *)&sun, sizeof(sun)), ==, 0);
        g_assert_cmpint(fuse_open(fs, ent.nodeid, L_O_RDONLY, &op), ==, -L_ENXIO);
        close(sfd);
    }
    fuse_forget(fs, ent.nodeid, 1);

    /* 5. Coalesced multi-SG (contiguous + non-contiguous + zero-len) WRITE & READ */
    g_assert_cmpint(fuse_create(fs, rA.nodeid, "sg_coalesce.bin",
                                L_O_RDWR | L_O_CREAT | L_O_EXCL, 0644,
                                &ent, &op), ==, 0);

    const size_t total = 16 * 4096;
    g_autofree uint8_t *wbuf = g_malloc(total);
    g_autofree uint8_t *rbuf = g_malloc0(total);
    for (size_t i = 0; i < total; i++) {
        wbuf[i] = (uint8_t)((i * 31 + 7) & 0xFF);
    }

    /* Send 16 contiguous 4 KiB pages + 1 zero-length segment (tests vfs_coalesce_iov -> 1 pwrite!) */
    struct fuse_write_in win = {
        .fh = op.fh,
        .offset = 0,
        .size = (uint32_t)total,
    };
    struct fuse_in_header whdr = {
        .len = (uint32_t)(sizeof(whdr) + sizeof(win) + total),
        .opcode = FUSE_WRITE,
        .unique = g_unique++,
        .nodeid = ent.nodeid,
    };
    struct iovec w_out[19];
    w_out[0].iov_base = &whdr;
    w_out[0].iov_len = sizeof(whdr);
    w_out[1].iov_base = &win;
    w_out[1].iov_len = sizeof(win);
    for (int i = 0; i < 8; i++) {
        w_out[2 + i].iov_base = wbuf + i * 4096;
        w_out[2 + i].iov_len = 4096;
    }
    w_out[10].iov_base = wbuf;
    w_out[10].iov_len = 0; /* zero-length segment */
    for (int i = 8; i < 16; i++) {
        w_out[3 + i].iov_base = wbuf + i * 4096;
        w_out[3 + i].iov_len = 4096;
    }
    struct fuse_out_header w_ohdr = {};
    struct fuse_write_out wout = {};
    struct iovec w_in[2] = {
        { .iov_base = &w_ohdr, .iov_len = sizeof(w_ohdr) },
        { .iov_base = &wout, .iov_len = sizeof(wout) },
    };
    size_t wret = virtio_fs_posix_handle_req(fs, w_out, 19, w_in, 2);
    g_assert_cmpuint(wret, ==, sizeof(w_ohdr) + sizeof(wout));
    g_assert_cmpint(w_ohdr.error, ==, 0);
    g_assert_cmpuint(wout.size, ==, total);

    /* Read back into scattered (reversed-order) 16 x 4 KiB pages (tests multi-iov preadv!) */
    struct fuse_read_in rin = {
        .fh = op.fh,
        .offset = 0,
        .size = (uint32_t)total,
    };
    struct fuse_in_header rhdr = {
        .len = (uint32_t)(sizeof(rhdr) + sizeof(rin)),
        .opcode = FUSE_READ,
        .unique = g_unique++,
        .nodeid = ent.nodeid,
    };
    struct iovec r_out[2] = {
        { .iov_base = &rhdr, .iov_len = sizeof(rhdr) },
        { .iov_base = &rin, .iov_len = sizeof(rin) },
    };
    struct fuse_out_header r_ohdr = {};
    struct iovec r_in[17];
    r_in[0].iov_base = &r_ohdr;
    r_in[0].iov_len = sizeof(r_ohdr);
    for (int i = 0; i < 16; i++) {
        r_in[1 + i].iov_base = rbuf + (15 - i) * 4096;
        r_in[1 + i].iov_len = 4096;
    }
    size_t rret = virtio_fs_posix_handle_req(fs, r_out, 2, r_in, 17);
    g_assert_cmpuint(rret, ==, sizeof(r_ohdr) + total);
    g_assert_cmpint(r_ohdr.error, ==, 0);
    for (int i = 0; i < 16; i++) {
        g_assert_cmpint(memcmp(rbuf + (15 - i) * 4096, wbuf + i * 4096, 4096), ==, 0);
    }

    g_assert_cmpint(fuse_release(fs, ent.nodeid, op.fh), ==, 0);
    fuse_forget(fs, ent.nodeid, 1);
    virtio_fs_posix_free(fs);
    rm_rf(tmp);
}

/* =========================================================================
 * Test 20: FUSE_GETATTR(_FH & nodeid-only) on Unlinked-While-Open Inodes
 * ========================================================================= */
static void test_getattr_unlinked_open_handles(void)
{
    g_autofree char *tmp = make_tmpdir();
    VirtIOFSPosixConfig cfg = { .fd_budget_override = 16 };
    VirtIOFSPosix *fs = virtio_fs_posix_new(&cfg);
    VirtIOFSShareSpec sp = { .name = "A", .path = tmp, .read_only = false };
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, &sp, 1, NULL, NULL), ==, 0);
    fuse_init_session(fs, NULL);

    struct fuse_entry_out rA = {}, ent = {};
    struct fuse_open_out op1 = {}, op2 = {};
    uint32_t wlen = 0;
    g_assert_cmpint(fuse_lookup(fs, FUSE_ROOT_ID, "A", &rA), ==, 0);

    /* Create file with 13 bytes on handle op1 */
    g_assert_cmpint(fuse_create(fs, rA.nodeid, "ghost_attr.bin",
                                L_O_RDWR | L_O_CREAT | L_O_EXCL, 0644,
                                &ent, &op1), ==, 0);
    g_assert_cmpint(fuse_write(fs, ent.nodeid, op1.fh, 0, "UNLINKED_1234", 13, &wlen), ==, 0);
    g_assert_cmpuint(wlen, ==, 13);

    /* Evict op1's FD via Tier-2 pressure BEFORE unlink */
    struct fuse_entry_out fillers[20] = {};
    struct fuse_open_out fops[20] = {};
    for (int i = 0; i < 20; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "ev_%d.bin", i);
        g_assert_cmpint(fuse_create(fs, rA.nodeid, nm,
                                    L_O_RDWR | L_O_CREAT | L_O_EXCL, 0644,
                                    &fillers[i], &fops[i]), ==, 0);
    }
    for (int i = 0; i < 20; i++) {
        g_assert_cmpint(fuse_release(fs, fillers[i].nodeid, fops[i].fh), ==, 0);
        fuse_forget(fs, fillers[i].nodeid, 1);
    }

    /* Confirm evicted handle op1 is rejected by inline R/W classifier */
    struct fuse_read_in r_ev = { .fh = op1.fh, .offset = 0, .size = 4096 };
    g_assert_false(check_inline_op(fs, FUSE_READ, ent.nodeid, &r_ev, sizeof(r_ev),
                                   true, true, NULL));

    /* Open sibling handle op2 (hot FD), THEN unlink the file while both handles stay open */
    g_assert_cmpint(fuse_open(fs, ent.nodeid, L_O_RDONLY, &op2), ==, 0);
    g_assert_cmpint(do_fuse_req(fs, FUSE_UNLINK, rA.nodeid,
                                "ghost_attr.bin", 15, NULL, 0, NULL), ==, 0);

    /* 1. FUSE_GETATTR with live FUSE_GETATTR_FH (op2) -> PASS, size=13, nlink=0 */
    struct fuse_getattr_in gin = { .getattr_flags = FUSE_GETATTR_FH, .fh = op2.fh };
    struct fuse_attr_out gout = {};
    g_assert_cmpint(do_fuse_req(fs, FUSE_GETATTR, ent.nodeid,
                                &gin, sizeof(gin), &gout, sizeof(gout), NULL), ==, 0);
    g_assert_cmpuint(gout.attr.size, ==, 13);
    g_assert_cmpuint(gout.attr.nlink, ==, 0);

    /* 2. FUSE_GETATTR with evicted FUSE_GETATTR_FH (op1) -> falls through to sibling op2, PASS! */
    gin.getattr_flags = FUSE_GETATTR_FH;
    gin.fh = op1.fh;
    memset(&gout, 0, sizeof(gout));
    g_assert_cmpint(do_fuse_req(fs, FUSE_GETATTR, ent.nodeid,
                                &gin, sizeof(gin), &gout, sizeof(gout), NULL), ==, 0);
    g_assert_cmpuint(gout.attr.size, ==, 13);
    g_assert_cmpuint(gout.attr.nlink, ==, 0);

    /* 3. FUSE_GETATTR without FUSE_GETATTR_FH (nodeid-only) -> inode->handles fallback, PASS! */
    gin.getattr_flags = 0;
    gin.fh = 0;
    memset(&gout, 0, sizeof(gout));
    g_assert_cmpint(do_fuse_req(fs, FUSE_GETATTR, ent.nodeid,
                                &gin, sizeof(gin), &gout, sizeof(gout), NULL), ==, 0);
    g_assert_cmpuint(gout.attr.size, ==, 13);
    g_assert_cmpuint(gout.attr.nlink, ==, 0);

    /* 4. Release live op2 -> now only evicted op1 remains -> -ESTALE cleanly */
    g_assert_cmpint(fuse_release(fs, ent.nodeid, op2.fh), ==, 0);
    gin.getattr_flags = 0;
    gin.fh = 0;
    g_assert_cmpint(do_fuse_req(fs, FUSE_GETATTR, ent.nodeid,
                                &gin, sizeof(gin), &gout, sizeof(gout), NULL), ==, -L_ESTALE);
    g_assert_cmpint(fuse_release(fs, ent.nodeid, op1.fh), ==, 0);
    fuse_forget(fs, ent.nodeid, 1);

    /* 5. Revoked share MUST STILL return -ESTALE immediately even with live open handle */
    g_assert_cmpint(fuse_create(fs, rA.nodeid, "revoked_open.bin",
                                L_O_RDWR | L_O_CREAT | L_O_EXCL, 0644,
                                &ent, &op1), ==, 0);
    g_assert_cmpint(virtio_fs_posix_update_shares(fs, NULL, 0, NULL, NULL), ==, 0);
    gin.getattr_flags = FUSE_GETATTR_FH;
    gin.fh = op1.fh;
    g_assert_cmpint(do_fuse_req(fs, FUSE_GETATTR, ent.nodeid,
                                &gin, sizeof(gin), &gout, sizeof(gout), NULL), ==, -L_ESTALE);
    gin.getattr_flags = 0;
    gin.fh = 0;
    g_assert_cmpint(do_fuse_req(fs, FUSE_GETATTR, ent.nodeid,
                                &gin, sizeof(gin), &gout, sizeof(gout), NULL), ==, -L_ESTALE);
    g_assert_cmpint(fuse_release(fs, ent.nodeid, op1.fh), ==, 0);
    fuse_forget(fs, ent.nodeid, 1);

    virtio_fs_posix_free(fs);
    rm_rf(tmp);
}

/* =========================================================================
 * Test 21: Worker Pool + Non-Blocking bql_trylock Direct Completion vs Drain
 * ========================================================================= */
typedef struct PoolTestReq {
    VirtIOFSWorkNode node;
    uint64_t epoch;
    int64_t push_ns;
    QSIMPLEQ_ENTRY(PoolTestReq) next;
} PoolTestReq;

typedef struct PoolTestHarness {
    QemuMutex sim_bql;
    QemuMutex worker_lock;
    QemuCond worker_idle_cond;
    uint32_t workers_active;
    bool resetting;
    uint64_t reset_epoch;

    QemuMutex complete_lock;
    QSIMPLEQ_HEAD(, PoolTestReq) completed_list;

    VirtIOFSWorkerPool *pool;
    uint64_t direct_done;
    uint64_t bh_done;
    uint64_t detached;
    uint64_t thread_starts;
    uint64_t thread_exits;
} PoolTestHarness;

static PoolTestHarness *g_pool_hook_ctx;

static void pool_test_on_start(void)
{
    qatomic_inc(&g_pool_hook_ctx->thread_starts);
}

static void pool_test_on_exit(void)
{
    qatomic_inc(&g_pool_hook_ctx->thread_exits);
}

static void pool_test_worker_finish(PoolTestHarness *h)
{
    uint32_t prev = qatomic_fetch_dec(&h->workers_active);
    g_assert_cmpuint(prev, >, 0);
    smp_mb__after_rmw();
    if (prev == 1 && qatomic_load_acquire(&h->resetting)) {
        qemu_mutex_lock(&h->worker_lock);
        if (qatomic_read(&h->workers_active) == 0 &&
            qatomic_read(&h->resetting)) {
            qemu_cond_broadcast(&h->worker_idle_cond);
        }
        qemu_mutex_unlock(&h->worker_lock);
    }
}

static void pool_test_drain_bql(PoolTestHarness *h)
{
    QSIMPLEQ_HEAD(, PoolTestReq) leftover = QSIMPLEQ_HEAD_INITIALIZER(leftover);
    PoolTestReq *req;

    /* Caller holds h->sim_bql (exact same lock discipline as virtio_fs_drain_queues) */
    qemu_mutex_lock(&h->worker_lock);
    qatomic_set_mb(&h->resetting, true);
    qatomic_set(&h->reset_epoch, h->reset_epoch + 1);
    while (qatomic_read(&h->workers_active) > 0) {
        qemu_cond_wait(&h->worker_idle_cond, &h->worker_lock);
    }
    qemu_mutex_unlock(&h->worker_lock);

    qemu_mutex_lock(&h->complete_lock);
    QSIMPLEQ_CONCAT(&leftover, &h->completed_list);
    qemu_mutex_unlock(&h->complete_lock);

    while ((req = QSIMPLEQ_FIRST(&leftover)) != NULL) {
        QSIMPLEQ_REMOVE_HEAD(&leftover, next);
        qatomic_inc(&h->detached);
        g_free(req);
    }

    qemu_mutex_lock(&h->worker_lock);
    qatomic_set_mb(&h->resetting, false);
    qemu_mutex_unlock(&h->worker_lock);
}

static void pool_test_work_fn(VirtIOFSWorkNode *node, void *opaque)
{
    PoolTestReq *req = container_of(node, PoolTestReq, node);
    PoolTestHarness *h = opaque;
    bool executed = false;

    if (!qatomic_read(&h->resetting) &&
        req->epoch == qatomic_read(&h->reset_epoch)) {
        /* Brief simulated POSIX work */
        executed = true;
    }

    /* Non-blocking trylock mirrors bql_trylock() direct completion */
    if (executed && !qatomic_load_acquire(&h->resetting) &&
        qemu_mutex_trylock(&h->sim_bql) == 0) {
        if (!qatomic_read(&h->resetting)) {
            QSIMPLEQ_HEAD(, PoolTestReq) batch = QSIMPLEQ_HEAD_INITIALIZER(batch);
            PoolTestReq *cur;
            uint64_t cur_epoch = qatomic_read(&h->reset_epoch);

            qemu_mutex_lock(&h->complete_lock);
            QSIMPLEQ_CONCAT(&batch, &h->completed_list);
            qemu_mutex_unlock(&h->complete_lock);
            QSIMPLEQ_INSERT_TAIL(&batch, req, next);

            while ((cur = QSIMPLEQ_FIRST(&batch)) != NULL) {
                QSIMPLEQ_REMOVE_HEAD(&batch, next);
                if (cur->epoch == cur_epoch) {
                    qatomic_inc(&h->direct_done);
                } else {
                    qatomic_inc(&h->detached);
                }
                g_free(cur);
            }
            qemu_mutex_unlock(&h->sim_bql);
            pool_test_worker_finish(h);
            return;
        }
        qemu_mutex_unlock(&h->sim_bql);
    }

    qemu_mutex_lock(&h->complete_lock);
    QSIMPLEQ_INSERT_TAIL(&h->completed_list, req, next);
    qemu_mutex_unlock(&h->complete_lock);
    pool_test_worker_finish(h);
}

static void test_worker_pool_direct_complete_and_drain_stress(void)
{
    PoolTestHarness h = {};
    qemu_mutex_init(&h.sim_bql);
    qemu_mutex_init(&h.worker_lock);
    qemu_cond_init(&h.worker_idle_cond);
    qemu_mutex_init(&h.complete_lock);
    QSIMPLEQ_INIT(&h.completed_list);
    h.reset_epoch = 1;
    g_pool_hook_ctx = &h;

    h.pool = virtio_fs_pool_new("vfs-t", 16, VIRTIO_FS_MAX_SPINNERS,
                                VIRTIO_FS_SPIN_BUDGET_NS,
                                pool_test_work_fn, &h,
                                pool_test_on_start, pool_test_on_exit);

    const uint64_t TOTAL_REQS = 20000;
    uint64_t pushed = 0;

    /* Burst waves interleaved with 40 concurrent drain_queues resets under BQL */
    for (int wave = 0; wave < 40; wave++) {
        qemu_mutex_lock(&h.sim_bql);
        uint64_t epoch = qatomic_read(&h.reset_epoch);
        for (int i = 0; i < 500; i++) {
            PoolTestReq *req = g_new0(PoolTestReq, 1);
            req->epoch = epoch;
            req->push_ns = virtio_fs_now_ns();
            qatomic_inc(&h.workers_active);
            virtio_fs_pool_push(h.pool, &req->node);
            pushed++;
        }
        qemu_mutex_unlock(&h.sim_bql);

        /* Let workers race on direct completion via trylock(sim_bql) */
        if (wave % 2 == 0) {
            g_usleep(100); /* Let bounded spinners transition to cond_wait too */
        }

        /* Drain remaining BH completions + exercise drain_queues under BQL */
        qemu_mutex_lock(&h.sim_bql);
        {
            QSIMPLEQ_HEAD(, PoolTestReq) bh = QSIMPLEQ_HEAD_INITIALIZER(bh);
            PoolTestReq *cur;
            qemu_mutex_lock(&h.complete_lock);
            QSIMPLEQ_CONCAT(&bh, &h.completed_list);
            qemu_mutex_unlock(&h.complete_lock);
            while ((cur = QSIMPLEQ_FIRST(&bh)) != NULL) {
                QSIMPLEQ_REMOVE_HEAD(&bh, next);
                qatomic_inc(&h.bh_done);
                g_free(cur);
            }
        }
        pool_test_drain_bql(&h);
        qemu_mutex_unlock(&h.sim_bql);
    }

    /* Final quiet drain + shutdown verifies 0 lost wakeups, 0 leaks, 16/16 thread hooks */
    qemu_mutex_lock(&h.sim_bql);
    pool_test_drain_bql(&h);
    qemu_mutex_unlock(&h.sim_bql);

    virtio_fs_pool_free(h.pool);

    g_assert_cmpuint(pushed, ==, TOTAL_REQS);
    g_assert_cmpuint(h.direct_done + h.bh_done + h.detached, ==, TOTAL_REQS);
    g_assert_cmpuint(h.direct_done, >, 0);
    g_assert_cmpuint(h.workers_active, ==, 0);
    g_assert_cmpuint(h.thread_starts, ==, 16);
    g_assert_cmpuint(h.thread_exits, ==, 16);

    qemu_mutex_destroy(&h.complete_lock);
    qemu_cond_destroy(&h.worker_idle_cond);
    qemu_mutex_destroy(&h.worker_lock);
    qemu_mutex_destroy(&h.sim_bql);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);

    g_test_add_func("/virtio-fs/errno-oflag-mapping", test_errno_and_oflags);
    g_test_add_func("/virtio-fs/pua-and-nfc", test_pua_and_nfc);
    g_test_add_func("/virtio-fs/large-file-4gib-fallocate-lseek",
                    test_large_4gib_fallocate_lseek);
    g_test_add_func("/virtio-fs/readdirplus-5000-pagination-no-nlookup-leak",
                    test_readdirplus_5000_no_leak);
    g_test_add_func("/virtio-fs/fd-lru-4096-handles-under-rlim-512",
                    test_fd_lru_4096_under_rlim_512);
    g_test_add_func("/virtio-fs/security-symlink-escape-cve-2023-2861-perm000",
                    test_security_symlink_fifo_perm000_aba);
    g_test_add_func("/virtio-fs/readonly-and-rw-to-ro-revocation",
                    test_readonly_and_rw_to_ro);
    g_test_add_func("/virtio-fs/dynamic-0-to-n-and-revoked-3s-zero-fd-leak",
                    test_dynamic_0_to_n_and_revoked_fd_leak);
    g_test_add_func("/virtio-fs/fuse-destroy-reinit-and-rename2",
                    test_destroy_reinit_and_rename2);
    g_test_add_func("/virtio-fs/multithread-concurrent-read-stress-and-stats",
                    test_multithread_stress_and_stats);
    g_test_add_func("/virtio-fs/concurrent-lru-evict-reopen-and-revoke-race",
                    test_concurrent_evict_reopen_and_revoke);
    g_test_add_func("/virtio-fs/iov-max-chunking-and-remaining-opcodes",
                    test_iov_max_chunking_and_opcodes);
    g_test_add_func("/virtio-fs/root-lookup-vs-update-shares-tsan",
                    test_root_lookup_vs_update_shares);
    g_test_add_func("/virtio-fs/aba-open-trunc-setattr-size-link-and-create-fifo",
                    test_aba_and_fifo_create);
    g_test_add_func("/virtio-fs/punch-hole-keep-size-unaligned-and-p2-checks",
                    test_punch_hole_session_race_and_p2);
    g_test_add_func("/virtio-fs/concurrent-dir-lookup-tier1-fd-count-exact",
                    test_exact_tier1_tier2_fd_accounting);
    g_test_add_func("/virtio-fs/stage-latency-histogram-p99-reset-tsan",
                    test_stage_latency_histogram);
    g_test_add_func("/virtio-fs/inline-fastpath-classifier-gating",
                    test_inline_fastpath_classifier);
    g_test_add_func("/virtio-fs/single-syscall-open-replacement-and-coalesced-sg",
                    test_open_replacement_and_coalesced_sg);
    g_test_add_func("/virtio-fs/getattr-unlinked-open-handles-and-revoked-estale",
                    test_getattr_unlinked_open_handles);
    g_test_add_func("/virtio-fs/worker-pool-direct-complete-and-drain-stress",
                    test_worker_pool_direct_complete_and_drain_stress);

    return g_test_run();
}
