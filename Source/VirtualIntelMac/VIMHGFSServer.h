/*
 * VMware HGFS (Host-Guest File System) server over VMPort RPCI ("f ").
 *
 * Self-contained C implementation (pthread + POSIX syscalls, zero QEMU/GLib
 * dependencies) compatible with unmodified VMware Tools vmhgfs.sys
 * (Windows 7 10.3.10+ and Windows 10/11/Server 2022 13.x), exposing
 * configured host folders at \\vmware-host\Shared Folders\<ShareName>.
 */

#ifndef VIM_HGFS_SERVER_H
#define VIM_HGFS_SERVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct VIMHGFSServer VIMHGFSServer;

typedef struct VIMHGFSShareInfo {
    char *name;
    char *host_path;
    bool read_only;
} VIMHGFSShareInfo;

typedef char *(*VIMHGFSNormalizeUTF8Fn)(const char *utf8, void *opaque);

/**
 * Create a new HGFS server instance.
 * Initializes state from VMPORT_HGFS_ENABLED, VMPORT_SHARED_FOLDERS,
 * and VMPORT_HGFS_DEBUG / VMPORT_DEBUG if present in the environment.
 */
VIMHGFSServer *vim_hgfs_create(void);

/**
 * Close active HGFS sessions, file handles, and directory searches on VM reset
 * while preserving configured shares and enabled state.
 */
void vim_hgfs_reset(VIMHGFSServer *hgfs);

/** Release all resources held by the HGFS server. */
void vim_hgfs_destroy(VIMHGFSServer *hgfs);

/**
 * Process one binary HGFS RPCI payload (the bytes immediately following "f ").
 * Returns a newly malloc()'d RPCI reply buffer beginning with "1 " followed by
 * the raw HGFS reply packet, with total length stored in *reply_len.
 * Caller must release the returned buffer with free().
 */
uint8_t *vim_hgfs_handle_request(VIMHGFSServer *hgfs,
                                 const uint8_t *req,
                                 size_t req_len,
                                 size_t *reply_len);

/** Thread-safe share management. */
bool vim_hgfs_add_share(VIMHGFSServer *hgfs,
                        const char *name,
                        const char *host_path,
                        bool read_only,
                        char *errbuf,
                        size_t errsz);

/** Insert a new share without replacing a live name. Optionally enable on success. */
bool vim_hgfs_register_share(VIMHGFSServer *hgfs,
                             const char *name,
                             const char *host_path,
                             bool read_only,
                             bool enable_sharing,
                             char *errbuf,
                             size_t errsz);

bool vim_hgfs_remove_share(VIMHGFSServer *hgfs, const char *name);

bool vim_hgfs_set_share_readonly(VIMHGFSServer *hgfs,
                                 const char *name,
                                 bool read_only);

void vim_hgfs_clear_shares(VIMHGFSServer *hgfs);

void vim_hgfs_set_enabled(VIMHGFSServer *hgfs, bool enabled);
bool vim_hgfs_is_enabled(VIMHGFSServer *hgfs);

size_t vim_hgfs_share_count(VIMHGFSServer *hgfs);

/**
 * Snapshot all configured shares into a newly allocated array.
 * Returns the number of entries written to *out_shares (may be 0 with
 * *out_shares = NULL). Caller must free with vim_hgfs_free_share_list().
 */
size_t vim_hgfs_list_shares(VIMHGFSServer *hgfs, VIMHGFSShareInfo **out_shares);
void vim_hgfs_free_share_list(VIMHGFSShareInfo *shares, size_t count);

void vim_hgfs_set_debug(VIMHGFSServer *hgfs, bool debug);
void vim_hgfs_load_env_shares(VIMHGFSServer *hgfs, const char *spec);

/**
 * Optional callback to normalize UTF-8 filenames to NFC during directory
 * enumeration (e.g. via CFStringNormalize on macOS). Must return a malloc()'d
 * NUL-terminated UTF-8 string, or NULL to fall back to the raw name.
 */
void vim_hgfs_set_utf8_normalizer(VIMHGFSServer *hgfs,
                                  VIMHGFSNormalizeUTF8Fn fn,
                                  void *opaque);

#ifdef __cplusplus
}
#endif

#endif /* VIM_HGFS_SERVER_H */
