/*
 * VMware HGFS (Host-Guest File System) server over VMPort RPCI ("f ").
 *
 * Implements the official VMware HGFS v1/v2/v3/v4 wire protocol compatible
 * with unmodified VMware Tools vmhgfs.sys (Win7 10.3.10+ and Win10/11/2022
 * 13.x), exposing host folders at \\vmware-host\Shared Folders\<ShareName>.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qapi/error.h"
#include "hw/i386/vmport_hgfs.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

/* =========================================================================
 * HGFS Wire Protocol Constants & Packed Structures (open-vm-tools hgfsProto.h)
 * ========================================================================= */

#define HGFS_PAGE_SIZE                  4096u
#define HGFS_HEADER_SIZE_MAX            2048u
#define HGFS_PACKET_MAX                 6144u
#define HGFS_LEGACY_LARGE_IO_MAX        (HGFS_PAGE_SIZE * 15u)
#define HGFS_LEGACY_LARGE_PACKET_MAX    (HGFS_LEGACY_LARGE_IO_MAX + HGFS_HEADER_SIZE_MAX)
#define HGFS_LARGE_IO_MAX               (HGFS_PAGE_SIZE * 127u)
#define HGFS_LARGE_PACKET_MAX           (HGFS_LARGE_IO_MAX + HGFS_HEADER_SIZE_MAX)

#define HGFS_INVALID_HANDLE             ((uint32_t)~0u)
#define HGFS_INVALID_SESSION_ID         (~UINT64_C(0))

#define HGFS_HEADER_VERSION_1           1u
#define HGFS_PACKET_FLAG_REQUEST        (1u << 0)
#define HGFS_PACKET_FLAG_REPLY          (1u << 1)

#define HGFS_OP_CAPFLAG_NOT_SUPPORTED   0u
#define HGFS_OP_CAPFLAG_IS_SUPPORTED    (1u << 0)

#define HGFS_SESSION_MAXPACKETSIZE_VALID (1u << 0)

#define HGFS_FILE_NAME_USE_FILE_DESC    (1u << 0)

#define HGFS_PERM_READ                  4u
#define HGFS_PERM_WRITE                 2u
#define HGFS_PERM_EXEC                  1u

#define HGFS_WRITE_APPEND               1u

/* HgfsOp enum values (must match open-vm-tools hgfsProto.h exactly). */
enum {
    HGFS_OP_OPEN                    = 0,
    HGFS_OP_READ                    = 1,
    HGFS_OP_WRITE                   = 2,
    HGFS_OP_CLOSE                   = 3,
    HGFS_OP_SEARCH_OPEN             = 4,
    HGFS_OP_SEARCH_READ             = 5,
    HGFS_OP_SEARCH_CLOSE            = 6,
    HGFS_OP_GETATTR                 = 7,
    HGFS_OP_SETATTR                 = 8,
    HGFS_OP_CREATE_DIR              = 9,
    HGFS_OP_DELETE_FILE             = 10,
    HGFS_OP_DELETE_DIR              = 11,
    HGFS_OP_RENAME                  = 12,
    HGFS_OP_QUERY_VOLUME_INFO       = 13,

    HGFS_OP_OPEN_V2                 = 14,
    HGFS_OP_GETATTR_V2              = 15,
    HGFS_OP_SETATTR_V2              = 16,
    HGFS_OP_SEARCH_READ_V2          = 17,
    HGFS_OP_CREATE_SYMLINK          = 18,
    HGFS_OP_SERVER_LOCK_CHANGE      = 19,
    HGFS_OP_CREATE_DIR_V2           = 20,
    HGFS_OP_DELETE_FILE_V2          = 21,
    HGFS_OP_DELETE_DIR_V2           = 22,
    HGFS_OP_RENAME_V2               = 23,

    HGFS_OP_OPEN_V3                 = 24,
    HGFS_OP_READ_V3                 = 25,
    HGFS_OP_WRITE_V3                = 26,
    HGFS_OP_CLOSE_V3                = 27,
    HGFS_OP_SEARCH_OPEN_V3          = 28,
    HGFS_OP_SEARCH_READ_V3          = 29,
    HGFS_OP_SEARCH_CLOSE_V3         = 30,
    HGFS_OP_GETATTR_V3              = 31,
    HGFS_OP_SETATTR_V3              = 32,
    HGFS_OP_CREATE_DIR_V3           = 33,
    HGFS_OP_DELETE_FILE_V3          = 34,
    HGFS_OP_DELETE_DIR_V3           = 35,
    HGFS_OP_RENAME_V3               = 36,
    HGFS_OP_QUERY_VOLUME_INFO_V3    = 37,
    HGFS_OP_CREATE_SYMLINK_V3       = 38,
    HGFS_OP_SERVER_LOCK_CHANGE_V3   = 39,
    HGFS_OP_WRITE_WIN32_STREAM_V3   = 40,

    HGFS_OP_CREATE_SESSION_V4       = 41,
    HGFS_OP_DESTROY_SESSION_V4      = 42,
    HGFS_OP_READ_FAST_V4            = 43,
    HGFS_OP_WRITE_FAST_V4           = 44,
    HGFS_OP_SET_WATCH_V4            = 45,
    HGFS_OP_REMOVE_WATCH_V4         = 46,
    HGFS_OP_NOTIFY_V4               = 47,
    HGFS_OP_SEARCH_READ_V4          = 48,
    HGFS_OP_OPEN_V4                 = 49,
    HGFS_OP_ENUMERATE_STREAMS_V4    = 50,
    HGFS_OP_GETATTR_V4              = 51,
    HGFS_OP_SETATTR_V4              = 52,
    HGFS_OP_DELETE_V4               = 53,
    HGFS_OP_LINKMOVE_V4             = 54,
    HGFS_OP_FSCTL_V4                = 55,
    HGFS_OP_ACCESS_CHECK_V4         = 56,
    HGFS_OP_FSYNC_V4                = 57,
    HGFS_OP_QUERY_VOLUME_INFO_V4    = 58,
    HGFS_OP_OPLOCK_ACQUIRE_V4       = 59,
    HGFS_OP_OPLOCK_BREAK_V4         = 60,
    HGFS_OP_LOCK_BYTE_RANGE_V4      = 61,
    HGFS_OP_UNLOCK_BYTE_RANGE_V4    = 62,
    HGFS_OP_QUERY_EAS_V4            = 63,
    HGFS_OP_SET_EAS_V4              = 64,
    HGFS_OP_MAX                     = 65,
    HGFS_OP_NEW_HEADER              = 0xff,
};

enum {
    HGFS_STATUS_SUCCESS                 = 0,
    HGFS_STATUS_NO_SUCH_FILE_OR_DIR     = 1,
    HGFS_STATUS_INVALID_HANDLE          = 2,
    HGFS_STATUS_OPERATION_NOT_PERMITTED = 3,
    HGFS_STATUS_FILE_EXISTS             = 4,
    HGFS_STATUS_NOT_DIRECTORY           = 5,
    HGFS_STATUS_DIR_NOT_EMPTY           = 6,
    HGFS_STATUS_PROTOCOL_ERROR          = 7,
    HGFS_STATUS_ACCESS_DENIED           = 8,
    HGFS_STATUS_INVALID_NAME            = 9,
    HGFS_STATUS_GENERIC_ERROR           = 10,
    HGFS_STATUS_SHARING_VIOLATION       = 11,
    HGFS_STATUS_NO_SPACE                = 12,
    HGFS_STATUS_OPERATION_NOT_SUPPORTED = 13,
    HGFS_STATUS_NAME_TOO_LONG           = 14,
    HGFS_STATUS_INVALID_PARAMETER       = 15,
    HGFS_STATUS_NOT_SAME_DEVICE         = 16,
    HGFS_STATUS_STALE_SESSION           = 17,
    HGFS_STATUS_TOO_MANY_SESSIONS       = 18,
};

enum {
    HGFS_FILE_TYPE_REGULAR      = 0,
    HGFS_FILE_TYPE_DIRECTORY    = 1,
    HGFS_FILE_TYPE_SYMLINK      = 2,
};

enum {
    HGFS_OPEN_MODE_READ_ONLY    = 0,
    HGFS_OPEN_MODE_WRITE_ONLY   = 1,
    HGFS_OPEN_MODE_READ_WRITE   = 2,
    HGFS_OPEN_MODE_ACCMODES     = 3,
};

enum {
    HGFS_OPEN                   = 0,
    HGFS_OPEN_EMPTY             = 1,
    HGFS_OPEN_CREATE            = 2,
    HGFS_OPEN_CREATE_SAFE       = 3,
    HGFS_OPEN_CREATE_EMPTY      = 4,
};

enum {
    HGFS_LOCK_NONE              = 0,
};

enum {
    HGFS_FILE_NAME_DEFAULT_CASE     = 0,
    HGFS_FILE_NAME_CASE_SENSITIVE   = 1,
    HGFS_FILE_NAME_CASE_INSENSITIVE = 2,
};

/* HgfsAttrChanges (V1 setattr) */
#define HGFS_ATTR_V1_SIZE               (1u << 0)
#define HGFS_ATTR_V1_CREATE_TIME        (1u << 1)
#define HGFS_ATTR_V1_ACCESS_TIME        (1u << 2)
#define HGFS_ATTR_V1_WRITE_TIME         (1u << 3)
#define HGFS_ATTR_V1_CHANGE_TIME        (1u << 4)
#define HGFS_ATTR_V1_PERMISSIONS        (1u << 5)
#define HGFS_ATTR_V1_ACCESS_TIME_SET    (1u << 6)
#define HGFS_ATTR_V1_WRITE_TIME_SET     (1u << 7)

/* HgfsAttrHint */
#define HGFS_ATTR_HINT_SET_ACCESS_TIME  (UINT64_C(1) << 0)
#define HGFS_ATTR_HINT_SET_WRITE_TIME   (UINT64_C(1) << 1)
#define HGFS_ATTR_HINT_USE_FILE_DESC    (UINT64_C(1) << 2)

/* HgfsDeleteHint */
#define HGFS_DELETE_HINT_USE_FILE_DESC  (UINT64_C(1) << 0)

/* HgfsRenameHint */
#define HGFS_RENAME_HINT_USE_SRCFILE_DESC       (UINT64_C(1) << 0)
#define HGFS_RENAME_HINT_USE_TARGETFILE_DESC    (UINT64_C(1) << 1)
#define HGFS_RENAME_HINT_NO_REPLACE_EXISTING    (UINT64_C(1) << 2)

/* HgfsAttrFlags */
#define HGFS_ATTR_HIDDEN                (UINT64_C(1) << 0)
#define HGFS_ATTR_SYSTEM                (UINT64_C(1) << 1)
#define HGFS_ATTR_ARCHIVE               (UINT64_C(1) << 2)
#define HGFS_ATTR_READONLY              (UINT64_C(1) << 8)

/* HgfsOpenValid */
#define HGFS_OPEN_VALID_MODE            (UINT64_C(1) << 0)
#define HGFS_OPEN_VALID_FLAGS           (UINT64_C(1) << 1)
#define HGFS_OPEN_VALID_OWNER_PERMS     (UINT64_C(1) << 3)
#define HGFS_OPEN_VALID_GROUP_PERMS     (UINT64_C(1) << 4)
#define HGFS_OPEN_VALID_OTHER_PERMS     (UINT64_C(1) << 5)
#define HGFS_OPEN_VALID_FILE_ATTR       (UINT64_C(1) << 6)
#define HGFS_OPEN_VALID_ALLOCATION_SIZE (UINT64_C(1) << 7)
#define HGFS_OPEN_VALID_DESIRED_ACCESS  (UINT64_C(1) << 8)
#define HGFS_OPEN_VALID_FILE_NAME       (UINT64_C(1) << 11)

/* Win32 ACCESS_MASK DELETE bit & HgfsAccessMode write bits */
#define WIN32_ACCESS_DELETE             0x00010000u
#define HGFS_MODE_GENERIC_WRITE         (1u << 1)
#define HGFS_MODE_WRITE_DATA            (1u << 4)
#define HGFS_MODE_APPEND_DATA           (1u << 5)
#define HGFS_MODE_DELETE                (1u << 6)

/* HgfsAttrValid */
#define HGFS_ATTR_VALID_TYPE            (UINT64_C(1) << 0)
#define HGFS_ATTR_VALID_SIZE            (UINT64_C(1) << 1)
#define HGFS_ATTR_VALID_CREATE_TIME     (UINT64_C(1) << 2)
#define HGFS_ATTR_VALID_ACCESS_TIME     (UINT64_C(1) << 3)
#define HGFS_ATTR_VALID_WRITE_TIME      (UINT64_C(1) << 4)
#define HGFS_ATTR_VALID_CHANGE_TIME     (UINT64_C(1) << 5)
#define HGFS_ATTR_VALID_SPECIAL_PERMS   (UINT64_C(1) << 6)
#define HGFS_ATTR_VALID_OWNER_PERMS     (UINT64_C(1) << 7)
#define HGFS_ATTR_VALID_GROUP_PERMS     (UINT64_C(1) << 8)
#define HGFS_ATTR_VALID_OTHER_PERMS     (UINT64_C(1) << 9)
#define HGFS_ATTR_VALID_FLAGS           (UINT64_C(1) << 10)
#define HGFS_ATTR_VALID_ALLOCATION_SIZE (UINT64_C(1) << 11)
#define HGFS_ATTR_VALID_USERID          (UINT64_C(1) << 12)
#define HGFS_ATTR_VALID_GROUPID         (UINT64_C(1) << 13)
#define HGFS_ATTR_VALID_FILEID          (UINT64_C(1) << 14)
#define HGFS_ATTR_VALID_VOLID           (UINT64_C(1) << 15)
#define HGFS_ATTR_VALID_EFFECTIVE_PERMS (UINT64_C(1) << 17)

/* HgfsCreateDirValid */
#define HGFS_CREATE_DIR_VALID_OWNER_PERMS (UINT64_C(1) << 1)
#define HGFS_CREATE_DIR_VALID_GROUP_PERMS (UINT64_C(1) << 2)
#define HGFS_CREATE_DIR_VALID_OTHER_PERMS (UINT64_C(1) << 3)
#define HGFS_CREATE_DIR_VALID_FILE_NAME   (UINT64_C(1) << 4)

/* Wire structures (little-endian, packed matching #pragma pack(1)) */
typedef struct QEMU_PACKED HgfsRequest {
    uint32_t id;
    uint32_t op;
} HgfsRequest;

typedef struct QEMU_PACKED HgfsReply {
    uint32_t id;
    uint32_t status;
} HgfsReply;

typedef struct QEMU_PACKED HgfsHeader {
    uint8_t  version;
    uint8_t  reserved1[3];
    uint32_t dummy;
    uint32_t packet_size;
    uint32_t header_size;
    uint32_t request_id;
    uint32_t op;
    uint32_t status;
    uint32_t flags;
    uint32_t information;
    uint64_t session_id;
    uint64_t reserved;
} HgfsHeader;

typedef struct QEMU_PACKED HgfsOpCapability {
    uint32_t op;
    uint32_t flags;
} HgfsOpCapability;

typedef struct QEMU_PACKED HgfsRequestCreateSessionV4 {
    uint32_t num_capabilities;
    uint32_t max_packet_size;
    uint32_t flags;
    uint32_t reserved;
    HgfsOpCapability capabilities[1];
} HgfsRequestCreateSessionV4;

typedef struct QEMU_PACKED HgfsReplyCreateSessionV4 {
    uint64_t session_id;
    uint32_t num_capabilities;
    uint32_t max_packet_size;
    uint32_t identity_offset;
    uint32_t flags;
    uint32_t reserved;
    HgfsOpCapability capabilities[1];
} HgfsReplyCreateSessionV4;

typedef struct QEMU_PACKED HgfsReplyDestroySessionV4 {
    uint64_t reserved;
} HgfsReplyDestroySessionV4;

typedef struct QEMU_PACKED HgfsAttr {
    uint32_t type;
    uint64_t size;
    uint64_t creation_time;
    uint64_t access_time;
    uint64_t write_time;
    uint64_t attr_change_time;
    uint8_t  permissions;
} HgfsAttr;

typedef struct QEMU_PACKED HgfsAttrV2 {
    uint64_t mask;
    uint32_t type;
    uint64_t size;
    uint64_t creation_time;
    uint64_t access_time;
    uint64_t write_time;
    uint64_t attr_change_time;
    uint8_t  special_perms;
    uint8_t  owner_perms;
    uint8_t  group_perms;
    uint8_t  other_perms;
    uint64_t flags;
    uint64_t allocation_size;
    uint32_t user_id;
    uint32_t group_id;
    uint64_t host_file_id;
    uint32_t volume_id;
    uint32_t effective_perms;
    uint64_t reserved2;
} HgfsAttrV2;

typedef struct QEMU_PACKED HgfsFileName {
    uint32_t length;
    char     name[1];
} HgfsFileName;

typedef struct QEMU_PACKED HgfsFileNameV3 {
    uint32_t length;
    uint32_t flags;
    uint32_t case_type;
    uint32_t fid;
    char     name[1];
} HgfsFileNameV3;

typedef struct QEMU_PACKED HgfsRequestOpen {
    HgfsRequest  header;
    uint32_t     mode;
    uint32_t     flags;
    uint8_t      permissions;
    HgfsFileName file_name;
} HgfsRequestOpen;

typedef struct QEMU_PACKED HgfsRequestOpenV2 {
    HgfsRequest  header;
    uint64_t     mask;
    uint32_t     mode;
    uint32_t     flags;
    uint8_t      special_perms;
    uint8_t      owner_perms;
    uint8_t      group_perms;
    uint8_t      other_perms;
    uint64_t     attr;
    uint64_t     allocation_size;
    uint32_t     desired_access;
    uint32_t     share_access;
    uint32_t     desired_lock;
    uint64_t     reserved1;
    uint64_t     reserved2;
    HgfsFileName file_name;
} HgfsRequestOpenV2;

typedef struct QEMU_PACKED HgfsRequestOpenV3 {
    uint64_t       mask;
    uint32_t       mode;
    uint32_t       flags;
    uint8_t        special_perms;
    uint8_t        owner_perms;
    uint8_t        group_perms;
    uint8_t        other_perms;
    uint64_t       attr;
    uint64_t       allocation_size;
    uint32_t       desired_access;
    uint32_t       share_access;
    uint32_t       desired_lock;
    uint64_t       reserved1;
    uint64_t       reserved2;
    HgfsFileNameV3 file_name;
} HgfsRequestOpenV3;

typedef struct QEMU_PACKED HgfsReplyOpen {
    HgfsReply header;
    uint32_t  file;
} HgfsReplyOpen;

typedef struct QEMU_PACKED HgfsReplyOpenV2 {
    HgfsReply header;
    uint32_t  file;
    uint32_t  acquired_lock;
} HgfsReplyOpenV2;

typedef struct QEMU_PACKED HgfsReplyOpenV3 {
    uint32_t file;
    uint32_t acquired_lock;
    uint32_t flags;
    uint32_t reserved;
} HgfsReplyOpenV3;

typedef struct QEMU_PACKED HgfsRequestRead {
    HgfsRequest header;
    uint32_t    file;
    uint64_t    offset;
    uint32_t    required_size;
} HgfsRequestRead;

typedef struct QEMU_PACKED HgfsReplyRead {
    HgfsReply header;
    uint32_t  actual_size;
    char      payload[1];
} HgfsReplyRead;

typedef struct QEMU_PACKED HgfsRequestReadV3 {
    uint32_t file;
    uint64_t offset;
    uint32_t required_size;
    uint64_t reserved;
} HgfsRequestReadV3;

typedef struct QEMU_PACKED HgfsReplyReadV3 {
    uint32_t actual_size;
    uint64_t reserved;
    char     payload[1];
} HgfsReplyReadV3;

typedef struct QEMU_PACKED HgfsRequestWrite {
    HgfsRequest header;
    uint32_t    file;
    uint8_t     flags;
    uint64_t    offset;
    uint32_t    required_size;
    char        payload[1];
} HgfsRequestWrite;

typedef struct QEMU_PACKED HgfsReplyWrite {
    HgfsReply header;
    uint32_t  actual_size;
} HgfsReplyWrite;

typedef struct QEMU_PACKED HgfsRequestWriteV3 {
    uint32_t file;
    uint8_t  flags;
    uint64_t offset;
    uint32_t required_size;
    uint64_t reserved;
    char     payload[1];
} HgfsRequestWriteV3;

typedef struct QEMU_PACKED HgfsReplyWriteV3 {
    uint32_t actual_size;
    uint64_t reserved;
} HgfsReplyWriteV3;

typedef struct QEMU_PACKED HgfsRequestClose {
    HgfsRequest header;
    uint32_t    file;
} HgfsRequestClose;

typedef struct QEMU_PACKED HgfsRequestCloseV3 {
    uint32_t file;
    uint64_t reserved;
} HgfsRequestCloseV3;

typedef struct QEMU_PACKED HgfsReplyCloseV3 {
    uint64_t reserved;
} HgfsReplyCloseV3;

typedef struct QEMU_PACKED HgfsRequestSearchOpen {
    HgfsRequest  header;
    HgfsFileName dir_name;
} HgfsRequestSearchOpen;

typedef struct QEMU_PACKED HgfsRequestSearchOpenV3 {
    uint64_t       reserved;
    HgfsFileNameV3 dir_name;
} HgfsRequestSearchOpenV3;

typedef struct QEMU_PACKED HgfsReplySearchOpen {
    HgfsReply header;
    uint32_t  search;
} HgfsReplySearchOpen;

typedef struct QEMU_PACKED HgfsReplySearchOpenV3 {
    uint32_t search;
    uint64_t reserved;
} HgfsReplySearchOpenV3;

typedef struct QEMU_PACKED HgfsRequestSearchRead {
    HgfsRequest header;
    uint32_t    search;
    uint32_t    offset;
} HgfsRequestSearchRead;

typedef struct QEMU_PACKED HgfsRequestSearchReadV3 {
    uint32_t search;
    uint32_t offset;
    uint32_t flags;
    uint64_t reserved;
} HgfsRequestSearchReadV3;

typedef struct QEMU_PACKED HgfsReplySearchRead {
    HgfsReply    header;
    HgfsAttr     attr;
    HgfsFileName file_name;
} HgfsReplySearchRead;

typedef struct QEMU_PACKED HgfsReplySearchReadV2 {
    HgfsReply    header;
    HgfsAttrV2   attr;
    HgfsFileName file_name;
} HgfsReplySearchReadV2;

/*
 * Note: HgfsDirEntry in open-vm-tools hgfsProto.h is NOT #pragma pack(1),
 * so its trailing alignment to 4 bytes makes sizeof == 128 (with file_name.name
 * starting at offset 124).  Explicit pad[3] matches both MSVC and Clang/GCC.
 */
typedef struct QEMU_PACKED HgfsDirEntry {
    uint32_t       next_entry;
    HgfsAttrV2     attr;
    HgfsFileNameV3 file_name;
    uint8_t        pad[3];
} HgfsDirEntry;

typedef struct QEMU_PACKED HgfsReplySearchReadV3 {
    uint64_t count;
    uint64_t reserved;
    char     payload[1];
} HgfsReplySearchReadV3;

typedef struct QEMU_PACKED HgfsRequestSearchClose {
    HgfsRequest header;
    uint32_t    search;
} HgfsRequestSearchClose;

typedef struct QEMU_PACKED HgfsRequestSearchCloseV3 {
    uint32_t search;
    uint64_t reserved;
} HgfsRequestSearchCloseV3;

typedef struct QEMU_PACKED HgfsReplySearchCloseV3 {
    uint64_t reserved;
} HgfsReplySearchCloseV3;

typedef struct QEMU_PACKED HgfsRequestGetattr {
    HgfsRequest  header;
    HgfsFileName file_name;
} HgfsRequestGetattr;

typedef struct QEMU_PACKED HgfsRequestGetattrV2 {
    HgfsRequest  header;
    uint64_t     hints;
    uint32_t     file;
    HgfsFileName file_name;
} HgfsRequestGetattrV2;

typedef struct QEMU_PACKED HgfsRequestGetattrV3 {
    uint64_t       hints;
    uint64_t       reserved;
    HgfsFileNameV3 file_name;
} HgfsRequestGetattrV3;

typedef struct QEMU_PACKED HgfsReplyGetattr {
    HgfsReply header;
    HgfsAttr  attr;
} HgfsReplyGetattr;

typedef struct QEMU_PACKED HgfsReplyGetattrV2 {
    HgfsReply    header;
    HgfsAttrV2   attr;
    HgfsFileName symlink_target;
} HgfsReplyGetattrV2;

typedef struct QEMU_PACKED HgfsReplyGetattrV3 {
    HgfsAttrV2     attr;
    uint64_t       reserved;
    HgfsFileNameV3 symlink_target;
} HgfsReplyGetattrV3;

typedef struct QEMU_PACKED HgfsRequestSetattr {
    HgfsRequest  header;
    uint8_t      update;
    HgfsAttr     attr;
    HgfsFileName file_name;
} HgfsRequestSetattr;

typedef struct QEMU_PACKED HgfsRequestSetattrV2 {
    HgfsRequest  header;
    uint64_t     hints;
    HgfsAttrV2   attr;
    uint32_t     file;
    HgfsFileName file_name;
} HgfsRequestSetattrV2;

typedef struct QEMU_PACKED HgfsRequestSetattrV3 {
    uint64_t       hints;
    HgfsAttrV2     attr;
    uint64_t       reserved;
    HgfsFileNameV3 file_name;
} HgfsRequestSetattrV3;

typedef struct QEMU_PACKED HgfsReplySetattrV3 {
    uint64_t reserved;
} HgfsReplySetattrV3;

typedef struct QEMU_PACKED HgfsRequestCreateDir {
    HgfsRequest  header;
    uint8_t      permissions;
    HgfsFileName file_name;
} HgfsRequestCreateDir;

typedef struct QEMU_PACKED HgfsRequestCreateDirV2 {
    HgfsRequest  header;
    uint64_t     mask;
    uint8_t      special_perms;
    uint8_t      owner_perms;
    uint8_t      group_perms;
    uint8_t      other_perms;
    HgfsFileName file_name;
} HgfsRequestCreateDirV2;

typedef struct QEMU_PACKED HgfsRequestCreateDirV3 {
    uint64_t       mask;
    uint8_t        special_perms;
    uint8_t        owner_perms;
    uint8_t        group_perms;
    uint8_t        other_perms;
    uint64_t       file_attr;
    HgfsFileNameV3 file_name;
} HgfsRequestCreateDirV3;

typedef struct QEMU_PACKED HgfsReplyCreateDirV3 {
    uint64_t reserved;
} HgfsReplyCreateDirV3;

typedef struct QEMU_PACKED HgfsRequestDelete {
    HgfsRequest  header;
    HgfsFileName file_name;
} HgfsRequestDelete;

typedef struct QEMU_PACKED HgfsRequestDeleteV2 {
    HgfsRequest  header;
    uint64_t     hints;
    uint32_t     file;
    HgfsFileName file_name;
} HgfsRequestDeleteV2;

typedef struct QEMU_PACKED HgfsRequestDeleteV3 {
    uint64_t       hints;
    uint64_t       reserved;
    HgfsFileNameV3 file_name;
} HgfsRequestDeleteV3;

typedef struct QEMU_PACKED HgfsReplyDeleteV3 {
    uint64_t reserved;
} HgfsReplyDeleteV3;

typedef struct QEMU_PACKED HgfsRequestRename {
    HgfsRequest  header;
    HgfsFileName old_name;
    HgfsFileName new_name;
} HgfsRequestRename;

typedef struct QEMU_PACKED HgfsRequestRenameV2 {
    HgfsRequest  header;
    uint64_t     hints;
    uint32_t     src_file;
    uint32_t     target_file;
    HgfsFileName old_name;
    HgfsFileName new_name;
} HgfsRequestRenameV2;

typedef struct QEMU_PACKED HgfsRequestRenameV3 {
    uint64_t       hints;
    uint64_t       reserved;
    HgfsFileNameV3 old_name;
    HgfsFileNameV3 new_name;
} HgfsRequestRenameV3;

typedef struct QEMU_PACKED HgfsReplyRenameV3 {
    uint64_t reserved;
} HgfsReplyRenameV3;

typedef struct QEMU_PACKED HgfsRequestQueryVolume {
    HgfsRequest  header;
    HgfsFileName file_name;
} HgfsRequestQueryVolume;

typedef struct QEMU_PACKED HgfsReplyQueryVolume {
    HgfsReply header;
    uint64_t  free_bytes;
    uint64_t  total_bytes;
} HgfsReplyQueryVolume;

typedef struct QEMU_PACKED HgfsRequestQueryVolumeV3 {
    uint64_t       reserved;
    HgfsFileNameV3 file_name;
} HgfsRequestQueryVolumeV3;

typedef struct QEMU_PACKED HgfsReplyQueryVolumeV3 {
    uint64_t free_bytes;
    uint64_t total_bytes;
    uint64_t reserved;
} HgfsReplyQueryVolumeV3;

typedef struct QEMU_PACKED HgfsRequestServerLockChange {
    HgfsRequest header;
    uint32_t    file;
    uint32_t    new_server_lock;
} HgfsRequestServerLockChange;

typedef struct QEMU_PACKED HgfsReplyServerLockChange {
    HgfsReply header;
    uint32_t  server_lock;
} HgfsReplyServerLockChange;

/* Wire-layout sanity assertions against open-vm-tools hgfsProto.h */
QEMU_BUILD_BUG_ON(sizeof(HgfsRequest) != 8);
QEMU_BUILD_BUG_ON(sizeof(HgfsReply) != 8);
QEMU_BUILD_BUG_ON(sizeof(HgfsHeader) != 52);
QEMU_BUILD_BUG_ON(sizeof(HgfsAttr) != 45);
QEMU_BUILD_BUG_ON(sizeof(HgfsAttrV2) != 104);
QEMU_BUILD_BUG_ON(sizeof(HgfsFileName) != 5);
QEMU_BUILD_BUG_ON(sizeof(HgfsFileNameV3) != 17);
QEMU_BUILD_BUG_ON(sizeof(HgfsDirEntry) != 128);
QEMU_BUILD_BUG_ON(sizeof(HgfsReplyReadV3) != 13);
QEMU_BUILD_BUG_ON(sizeof(HgfsRequestWriteV3) != 26);
QEMU_BUILD_BUG_ON(sizeof(HgfsReplySearchReadV3) != 17);
QEMU_BUILD_BUG_ON(sizeof(HgfsReplyGetattrV3) != 129);
QEMU_BUILD_BUG_ON(sizeof(HgfsReplyQueryVolumeV3) != 24);

/* =========================================================================
 * Internal Server State
 * ========================================================================= */

#define HGFS_MAX_SESSIONS       32u
#define HGFS_MAX_OPEN_FILES     1024u
#define HGFS_MAX_SEARCHES       256u
#define HGFS_NT_EPOCH_DIFF_SEC  UINT64_C(11644473600)
#define HGFS_NT_TICKS_PER_SEC   UINT64_C(10000000)

typedef struct HgfsShare {
    char *name;
    char *real_root;
    size_t real_root_len;
    bool read_only;
} HgfsShare;

typedef struct HgfsOpenFile {
    uint32_t handle;
    uint64_t session_id;
    int fd;
    char *host_path;
    char *share_name;
    bool is_dir;
    bool is_share_root;
    bool read_only;
} HgfsOpenFile;

typedef struct HgfsSearchEntry {
    char *utf8_name;       /* NFC-normalized entry name */
    char *host_path;       /* NULL for virtual root "."/".." */
    bool is_virtual_dot;
    bool read_only;
} HgfsSearchEntry;

typedef struct HgfsSearch {
    uint32_t handle;
    uint64_t session_id;
    bool is_virtual_root;
    GArray *entries;       /* array of HgfsSearchEntry */
} HgfsSearch;

typedef struct HgfsSession {
    uint64_t session_id;
    uint32_t max_packet_size;
    bool active;
} HgfsSession;

struct VMPortHgfsState {
    GMutex lock;
    GArray *shares;        /* array of HgfsShare */
    GHashTable *files;     /* uint32_t handle -> HgfsOpenFile* */
    GHashTable *searches;  /* uint32_t handle -> HgfsSearch* */
    HgfsSession sessions[HGFS_MAX_SESSIONS];
    uint64_t next_session_id;
    uint32_t next_file_handle;
    uint32_t next_search_handle;
    bool enabled;
    bool debug;
};

typedef struct HgfsReqCtx {
    VMPortHgfsState *hgfs;
    bool session_enabled;
    uint64_t session_id;
    uint32_t max_packet_size;
    uint32_t req_id;
    uint32_t op;
    const uint8_t *payload;
    size_t payload_size;
} HgfsReqCtx;

typedef enum HgfsPathKind {
    HGFS_PATH_INVALID = 0,
    HGFS_PATH_VIRTUAL_ROOT,
    HGFS_PATH_SHARE_ROOT,
    HGFS_PATH_IN_SHARE,
} HgfsPathKind;

typedef struct HgfsResolvedPath {
    HgfsPathKind kind;
    const HgfsShare *share;
    char *host_path;
} HgfsResolvedPath;

static const HgfsOpCapability hgfs_default_caps[] = {
    { HGFS_OP_OPEN,                  HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_READ,                  HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_WRITE,                 HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_CLOSE,                 HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_SEARCH_OPEN,           HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_SEARCH_READ,           HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_SEARCH_CLOSE,          HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_GETATTR,               HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_SETATTR,               HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_CREATE_DIR,            HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_DELETE_FILE,           HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_DELETE_DIR,            HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_RENAME,                HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_QUERY_VOLUME_INFO,     HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_OPEN_V2,               HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_GETATTR_V2,            HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_SETATTR_V2,            HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_SEARCH_READ_V2,        HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_CREATE_SYMLINK,        HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_SERVER_LOCK_CHANGE,    HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_CREATE_DIR_V2,         HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_DELETE_FILE_V2,        HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_DELETE_DIR_V2,         HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_RENAME_V2,             HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_OPEN_V3,               HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_READ_V3,               HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_WRITE_V3,              HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_CLOSE_V3,              HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_SEARCH_OPEN_V3,        HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_SEARCH_READ_V3,        HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_SEARCH_CLOSE_V3,       HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_GETATTR_V3,            HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_SETATTR_V3,            HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_CREATE_DIR_V3,         HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_DELETE_FILE_V3,        HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_DELETE_DIR_V3,         HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_RENAME_V3,             HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_QUERY_VOLUME_INFO_V3,  HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_CREATE_SYMLINK_V3,     HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_SERVER_LOCK_CHANGE_V3, HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_WRITE_WIN32_STREAM_V3, HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_CREATE_SESSION_V4,     HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_DESTROY_SESSION_V4,    HGFS_OP_CAPFLAG_IS_SUPPORTED },
    { HGFS_OP_READ_FAST_V4,          HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_WRITE_FAST_V4,         HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_SET_WATCH_V4,          HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_REMOVE_WATCH_V4,       HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_NOTIFY_V4,             HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_SEARCH_READ_V4,        HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_OPEN_V4,               HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_ENUMERATE_STREAMS_V4,  HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_GETATTR_V4,            HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_SETATTR_V4,            HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_DELETE_V4,             HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_LINKMOVE_V4,           HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_FSCTL_V4,              HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_ACCESS_CHECK_V4,       HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_FSYNC_V4,              HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_QUERY_VOLUME_INFO_V4,  HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_OPLOCK_ACQUIRE_V4,     HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_OPLOCK_BREAK_V4,       HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_LOCK_BYTE_RANGE_V4,    HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_UNLOCK_BYTE_RANGE_V4,  HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_QUERY_EAS_V4,          HGFS_OP_CAPFLAG_NOT_SUPPORTED },
    { HGFS_OP_SET_EAS_V4,            HGFS_OP_CAPFLAG_NOT_SUPPORTED },
};

/* =========================================================================
 * Helpers: Errors, Timestamps, Attributes, Sandbox Path Resolution
 * ========================================================================= */

static uint32_t hgfs_errno_to_status(int err)
{
    switch (err) {
    case 0:
        return HGFS_STATUS_SUCCESS;
    case ENOENT:
        return HGFS_STATUS_NO_SUCH_FILE_OR_DIR;
    case EBADF:
        return HGFS_STATUS_INVALID_HANDLE;
    case EPERM:
        return HGFS_STATUS_OPERATION_NOT_PERMITTED;
    case EEXIST:
        return HGFS_STATUS_FILE_EXISTS;
    case ENOTDIR:
        return HGFS_STATUS_NOT_DIRECTORY;
    case ENOTEMPTY:
        return HGFS_STATUS_DIR_NOT_EMPTY;
    case EACCES:
    case EROFS:
    case EISDIR:
    case ELOOP:
        return HGFS_STATUS_ACCESS_DENIED;
    case ENOSPC:
    case EDQUOT:
        return HGFS_STATUS_NO_SPACE;
    case ENAMETOOLONG:
        return HGFS_STATUS_NAME_TOO_LONG;
    case EINVAL:
        return HGFS_STATUS_INVALID_PARAMETER;
    case EXDEV:
        return HGFS_STATUS_NOT_SAME_DEVICE;
    case ENOTSUP:
#if defined(EOPNOTSUPP) && (EOPNOTSUPP != ENOTSUP)
    case EOPNOTSUPP:
#endif
        return HGFS_STATUS_OPERATION_NOT_SUPPORTED;
    default:
        return HGFS_STATUS_GENERIC_ERROR;
    }
}

static uint64_t hgfs_timespec_to_nt(struct timespec ts)
{
    if (ts.tv_sec < 0) {
        return 0;
    }
    return ((uint64_t)ts.tv_sec + HGFS_NT_EPOCH_DIFF_SEC) *
               HGFS_NT_TICKS_PER_SEC +
           (uint64_t)(ts.tv_nsec / 100);
}

static bool hgfs_nt_to_timespec(uint64_t nt, struct timespec *out)
{
    uint64_t secs;
    uint64_t rem;

    secs = nt / HGFS_NT_TICKS_PER_SEC;
    rem = nt % HGFS_NT_TICKS_PER_SEC;
    if (secs < HGFS_NT_EPOCH_DIFF_SEC) {
        return false;
    }
    out->tv_sec = (time_t)(secs - HGFS_NT_EPOCH_DIFF_SEC);
    out->tv_nsec = (long)(rem * 100u);
    return true;
}

static uint64_t hgfs_now_nt(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    return hgfs_timespec_to_nt(ts);
}

static uint8_t hgfs_mode_to_rwx(mode_t mode, unsigned shift)
{
    return (uint8_t)((mode >> shift) & 7u);
}

static void hgfs_fill_default_dir_attr_v2(HgfsAttrV2 *attr)
{
    uint64_t now = hgfs_now_nt();

    memset(attr, 0, sizeof(*attr));
    stq_le_p(&attr->mask,
             HGFS_ATTR_VALID_TYPE |
             HGFS_ATTR_VALID_SIZE |
             HGFS_ATTR_VALID_CREATE_TIME |
             HGFS_ATTR_VALID_ACCESS_TIME |
             HGFS_ATTR_VALID_WRITE_TIME |
             HGFS_ATTR_VALID_CHANGE_TIME |
             HGFS_ATTR_VALID_SPECIAL_PERMS |
             HGFS_ATTR_VALID_OWNER_PERMS |
             HGFS_ATTR_VALID_GROUP_PERMS |
             HGFS_ATTR_VALID_OTHER_PERMS |
             HGFS_ATTR_VALID_FLAGS |
             HGFS_ATTR_VALID_ALLOCATION_SIZE |
             HGFS_ATTR_VALID_EFFECTIVE_PERMS);
    stl_le_p(&attr->type, HGFS_FILE_TYPE_DIRECTORY);
    stq_le_p(&attr->size, 4096);
    stq_le_p(&attr->allocation_size, 4096);
    stq_le_p(&attr->creation_time, now);
    stq_le_p(&attr->access_time, now);
    stq_le_p(&attr->write_time, now);
    stq_le_p(&attr->attr_change_time, now);
    attr->special_perms = 0;
    attr->owner_perms = HGFS_PERM_READ | HGFS_PERM_EXEC;
    attr->group_perms = HGFS_PERM_READ | HGFS_PERM_EXEC;
    attr->other_perms = HGFS_PERM_READ | HGFS_PERM_EXEC;
    stq_le_p(&attr->flags, 0);
    stl_le_p(&attr->effective_perms, HGFS_PERM_READ | HGFS_PERM_EXEC);
}

static void hgfs_stat_to_attr_v2(const struct stat *st,
                                 const char *basename_utf8,
                                 bool share_read_only,
                                 HgfsAttrV2 *attr)
{
    uint32_t ftype;
    uint64_t fsize;
    uint64_t alloc_size;
    uint64_t flags = 0;
    uint8_t owner_perms;
    uint8_t group_perms;
    uint8_t other_perms;
    uint8_t special_perms;
    uint32_t eff_perms;
    struct timespec ctime_ts;
    struct timespec atime_ts;
    struct timespec mtime_ts;
    struct timespec btime_ts;

    memset(attr, 0, sizeof(*attr));

    if (S_ISDIR(st->st_mode)) {
        ftype = HGFS_FILE_TYPE_DIRECTORY;
        fsize = 0;
        alloc_size = 0;
    } else if (S_ISLNK(st->st_mode)) {
        ftype = HGFS_FILE_TYPE_SYMLINK;
        fsize = (uint64_t)st->st_size;
        alloc_size = (uint64_t)st->st_blocks * 512u;
    } else {
        ftype = HGFS_FILE_TYPE_REGULAR;
        fsize = (uint64_t)st->st_size;
        alloc_size = (uint64_t)st->st_blocks * 512u;
        if (alloc_size < fsize) {
            alloc_size = (fsize + 4095u) & ~UINT64_C(4095);
        }
    }

#ifdef __APPLE__
    atime_ts = st->st_atimespec;
    mtime_ts = st->st_mtimespec;
    ctime_ts = st->st_ctimespec;
    btime_ts = st->st_birthtimespec;
#else
    atime_ts = st->st_atim;
    mtime_ts = st->st_mtim;
    ctime_ts = st->st_ctim;
    btime_ts = st->st_mtim;
#endif

    owner_perms = hgfs_mode_to_rwx(st->st_mode, 6);
    group_perms = hgfs_mode_to_rwx(st->st_mode, 3);
    other_perms = hgfs_mode_to_rwx(st->st_mode, 0);
    special_perms = hgfs_mode_to_rwx(st->st_mode, 9);

    if (share_read_only) {
        owner_perms &= (uint8_t)~HGFS_PERM_WRITE;
        group_perms &= (uint8_t)~HGFS_PERM_WRITE;
        other_perms &= (uint8_t)~HGFS_PERM_WRITE;
        flags |= HGFS_ATTR_READONLY;
    } else if ((owner_perms & HGFS_PERM_WRITE) == 0 && !S_ISDIR(st->st_mode)) {
        flags |= HGFS_ATTR_READONLY;
    }

    if (basename_utf8 && basename_utf8[0] == '.' &&
        strcmp(basename_utf8, ".") != 0 && strcmp(basename_utf8, "..") != 0) {
        flags |= HGFS_ATTR_HIDDEN;
    }
    if (ftype == HGFS_FILE_TYPE_REGULAR) {
        flags |= HGFS_ATTR_ARCHIVE;
    }

    eff_perms = owner_perms;

    stq_le_p(&attr->mask,
             HGFS_ATTR_VALID_TYPE |
             HGFS_ATTR_VALID_SIZE |
             HGFS_ATTR_VALID_CREATE_TIME |
             HGFS_ATTR_VALID_ACCESS_TIME |
             HGFS_ATTR_VALID_WRITE_TIME |
             HGFS_ATTR_VALID_CHANGE_TIME |
             HGFS_ATTR_VALID_SPECIAL_PERMS |
             HGFS_ATTR_VALID_OWNER_PERMS |
             HGFS_ATTR_VALID_GROUP_PERMS |
             HGFS_ATTR_VALID_OTHER_PERMS |
             HGFS_ATTR_VALID_FLAGS |
             HGFS_ATTR_VALID_ALLOCATION_SIZE |
             HGFS_ATTR_VALID_USERID |
             HGFS_ATTR_VALID_GROUPID |
             HGFS_ATTR_VALID_FILEID |
             HGFS_ATTR_VALID_VOLID |
             HGFS_ATTR_VALID_EFFECTIVE_PERMS);
    stl_le_p(&attr->type, ftype);
    stq_le_p(&attr->size, fsize);
    stq_le_p(&attr->creation_time, hgfs_timespec_to_nt(btime_ts));
    stq_le_p(&attr->access_time, hgfs_timespec_to_nt(atime_ts));
    stq_le_p(&attr->write_time, hgfs_timespec_to_nt(mtime_ts));
    stq_le_p(&attr->attr_change_time, hgfs_timespec_to_nt(ctime_ts));
    attr->special_perms = special_perms;
    attr->owner_perms = owner_perms;
    attr->group_perms = group_perms;
    attr->other_perms = other_perms;
    stq_le_p(&attr->flags, flags);
    stq_le_p(&attr->allocation_size, alloc_size);
    stl_le_p(&attr->user_id, (uint32_t)st->st_uid);
    stl_le_p(&attr->group_id, (uint32_t)st->st_gid);
    stq_le_p(&attr->host_file_id, (uint64_t)st->st_ino);
    stl_le_p(&attr->volume_id, (uint32_t)(st->st_dev ? st->st_dev : 1u));
    stl_le_p(&attr->effective_perms, eff_perms);
}

static void hgfs_attr_v2_to_v1(const HgfsAttrV2 *v2, HgfsAttr *v1)
{
    memset(v1, 0, sizeof(*v1));
    v1->type = v2->type;
    v1->size = v2->size;
    v1->creation_time = v2->creation_time;
    v1->access_time = v2->access_time;
    v1->write_time = v2->write_time;
    v1->attr_change_time = v2->attr_change_time;
    v1->permissions = v2->owner_perms;
}

static void hgfs_file_free(gpointer data)
{
    HgfsOpenFile *f = data;

    if (!f) {
        return;
    }
    if (f->fd >= 0) {
        close(f->fd);
    }
    g_free(f->host_path);
    g_free(f->share_name);
    g_free(f);
}

static void hgfs_search_entry_clear(gpointer data)
{
    HgfsSearchEntry *e = data;

    g_free(e->utf8_name);
    g_free(e->host_path);
}

static void hgfs_search_free(gpointer data)
{
    HgfsSearch *s = data;

    if (!s) {
        return;
    }
    if (s->entries) {
        g_array_free(s->entries, TRUE);
    }
    g_free(s);
}

static void hgfs_share_clear(gpointer data)
{
    HgfsShare *sh = data;

    g_free(sh->name);
    g_free(sh->real_root);
}

static bool hgfs_path_within_root(const char *candidate,
                                  const char *real_root,
                                  size_t root_len)
{
    if (!candidate || !real_root || root_len == 0) {
        return false;
    }
    if (root_len == 1 && real_root[0] == '/') {
        return candidate[0] == '/';
    }
    if (strncmp(candidate, real_root, root_len) != 0) {
        return false;
    }
    return candidate[root_len] == '\0' || candidate[root_len] == '/';
}

static const HgfsShare *hgfs_find_share(const VMPortHgfsState *hgfs,
                                        const char *name,
                                        size_t name_len)
{
    guint i;

    for (i = 0; i < hgfs->shares->len; i++) {
        const HgfsShare *sh = &g_array_index(hgfs->shares, HgfsShare, i);
        if (strlen(sh->name) == name_len &&
            memcmp(sh->name, name, name_len) == 0) {
            return sh;
        }
    }
    for (i = 0; i < hgfs->shares->len; i++) {
        const HgfsShare *sh = &g_array_index(hgfs->shares, HgfsShare, i);
        if (strlen(sh->name) == name_len &&
            g_ascii_strncasecmp(sh->name, name, name_len) == 0) {
            return sh;
        }
    }
    return NULL;
}

static bool hgfs_component_valid(const char *comp, size_t len)
{
    size_t i;

    if (len == 0) {
        return false;
    }
    if ((len == 1 && comp[0] == '.') ||
        (len == 2 && comp[0] == '.' && comp[1] == '.')) {
        return false;
    }
    for (i = 0; i < len; i++) {
        if (comp[i] == '/' || comp[i] == '\\' || comp[i] == '\0') {
            return false;
        }
    }
    return true;
}

/*
 * Resolve an HGFS CPName (NUL-separated UTF-8 path components) inside the
 * configured share sandbox.
 *
 * If allow_missing_leaf is true, the final component need not exist yet, but
 * its parent directory must exist and resolve strictly within share->real_root,
 * and if the leaf already exists as a symlink it must not escape real_root.
 */
static uint32_t hgfs_resolve_cpname(const VMPortHgfsState *hgfs,
                                    const char *cp_name,
                                    size_t cp_len,
                                    bool allow_missing_leaf,
                                    HgfsResolvedPath *out)
{
    size_t pos = 0;
    const HgfsShare *share;
    GPtrArray *comps;
    GString *cur;
    guint i;
    uint32_t status = HGFS_STATUS_SUCCESS;

    memset(out, 0, sizeof(*out));

    /* Trim any trailing NUL separators sent by clients. */
    while (cp_len > 0 && cp_name[cp_len - 1] == '\0') {
        cp_len--;
    }

    if (cp_len == 0) {
        out->kind = HGFS_PATH_VIRTUAL_ROOT;
        return HGFS_STATUS_SUCCESS;
    }

    /* Validate UTF-8 per component and split on NUL. */
    comps = g_ptr_array_new_with_free_func(g_free);
    while (pos < cp_len) {
        size_t start = pos;
        size_t clen;

        while (pos < cp_len && cp_name[pos] != '\0') {
            pos++;
        }
        clen = pos - start;
        if (pos < cp_len && cp_name[pos] == '\0') {
            pos++;
        }

        if (!hgfs_component_valid(cp_name + start, clen) ||
            !g_utf8_validate(cp_name + start, (gssize)clen, NULL)) {
            g_ptr_array_free(comps, TRUE);
            return HGFS_STATUS_ACCESS_DENIED;
        }
        g_ptr_array_add(comps, g_strndup(cp_name + start, clen));
    }

    if (comps->len == 0) {
        g_ptr_array_free(comps, TRUE);
        out->kind = HGFS_PATH_VIRTUAL_ROOT;
        return HGFS_STATUS_SUCCESS;
    }

    if (!hgfs->enabled) {
        g_ptr_array_free(comps, TRUE);
        return HGFS_STATUS_NO_SUCH_FILE_OR_DIR;
    }

    /* Component 0 is the share name. */
    share = hgfs_find_share(hgfs, comps->pdata[0], strlen(comps->pdata[0]));
    if (!share) {
        g_ptr_array_free(comps, TRUE);
        return HGFS_STATUS_NO_SUCH_FILE_OR_DIR;
    }

    if (comps->len == 1) {
        out->kind = HGFS_PATH_SHARE_ROOT;
        out->share = share;
        out->host_path = g_strdup(share->real_root);
        g_ptr_array_free(comps, TRUE);
        return HGFS_STATUS_SUCCESS;
    }

    /* Walk sub-components step by step, verifying symlink containment at every step. */
    cur = g_string_new(share->real_root);
    for (i = 1; i < comps->len; i++) {
        const char *comp = comps->pdata[i];
        bool is_leaf = (i + 1 == comps->len);
        struct stat lst;
        char resolved[PATH_MAX];

        if (cur->len > 0 && cur->str[cur->len - 1] != '/') {
            g_string_append_c(cur, '/');
        }
        g_string_append(cur, comp);

        if (lstat(cur->str, &lst) != 0) {
            if (errno == ENOENT && is_leaf && allow_missing_leaf) {
                /* Parent was already verified inside real_root on previous step. */
                break;
            }
            status = hgfs_errno_to_status(errno);
            g_string_free(cur, TRUE);
            g_ptr_array_free(comps, TRUE);
            return status;
        }

        /* Never allow symlinks (or path components) that escape real_root. */
        if (realpath(cur->str, resolved) == NULL) {
            /* Dangling symlink or unreadable component: deny escape. */
            g_string_free(cur, TRUE);
            g_ptr_array_free(comps, TRUE);
            return S_ISLNK(lst.st_mode) ? HGFS_STATUS_ACCESS_DENIED
                                        : hgfs_errno_to_status(errno);
        }
        if (!hgfs_path_within_root(resolved, share->real_root,
                                   share->real_root_len)) {
            g_string_free(cur, TRUE);
            g_ptr_array_free(comps, TRUE);
            return HGFS_STATUS_ACCESS_DENIED;
        }
    }

    out->kind = HGFS_PATH_IN_SHARE;
    out->share = share;
    out->host_path = g_string_free(cur, FALSE);
    g_ptr_array_free(comps, TRUE);
    return HGFS_STATUS_SUCCESS;
}

static void hgfs_resolved_free(HgfsResolvedPath *rp)
{
    g_clear_pointer(&rp->host_path, g_free);
}

static const char *hgfs_basename_ptr(const char *path)
{
    const char *slash;

    if (!path) {
        return "";
    }
    slash = strrchr(path, '/');
    return slash ? (slash + 1) : path;
}

static HgfsSession *hgfs_find_session(VMPortHgfsState *hgfs,
                                      uint64_t session_id)
{
    size_t i;

    for (i = 0; i < HGFS_MAX_SESSIONS; i++) {
        if (hgfs->sessions[i].active &&
            hgfs->sessions[i].session_id == session_id) {
            return &hgfs->sessions[i];
        }
    }
    return NULL;
}

static HgfsOpenFile *hgfs_find_file(VMPortHgfsState *hgfs, uint32_t handle)
{
    return g_hash_table_lookup(hgfs->files, GUINT_TO_POINTER(handle));
}

static HgfsSearch *hgfs_find_search(VMPortHgfsState *hgfs, uint32_t handle)
{
    return g_hash_table_lookup(hgfs->searches, GUINT_TO_POINTER(handle));
}

static uint32_t hgfs_alloc_file_handle(VMPortHgfsState *hgfs)
{
    uint32_t tries;

    for (tries = 0; tries < HGFS_MAX_OPEN_FILES * 2u; tries++) {
        uint32_t h = hgfs->next_file_handle++;
        if (h == 0 || h == HGFS_INVALID_HANDLE) {
            hgfs->next_file_handle = 1;
            h = hgfs->next_file_handle++;
        }
        if (!g_hash_table_contains(hgfs->files, GUINT_TO_POINTER(h))) {
            return h;
        }
    }
    return HGFS_INVALID_HANDLE;
}

static uint32_t hgfs_alloc_search_handle(VMPortHgfsState *hgfs)
{
    uint32_t tries;

    for (tries = 0; tries < HGFS_MAX_SEARCHES * 2u; tries++) {
        uint32_t h = hgfs->next_search_handle++;
        if (h == 0 || h == HGFS_INVALID_HANDLE) {
            hgfs->next_search_handle = 1;
            h = hgfs->next_search_handle++;
        }
        if (!g_hash_table_contains(hgfs->searches, GUINT_TO_POINTER(h))) {
            return h;
        }
    }
    return HGFS_INVALID_HANDLE;
}

/* =========================================================================
 * Reply Packing Helper ("1 " RPCI prefix + V1/V2/V3/V4 HGFS header + payload)
 * ========================================================================= */

static size_t hgfs_reply_hdr_size(const HgfsReqCtx *ctx)
{
    if (ctx->session_enabled) {
        return sizeof(HgfsHeader);
    }
    if (ctx->op >= HGFS_OP_OPEN_V3 && ctx->op < HGFS_OP_CREATE_SESSION_V4) {
        return sizeof(HgfsReply);
    }
    return 0; /* V1/V2 embeds HgfsReply at start of payload */
}

static uint8_t *hgfs_build_reply(const HgfsReqCtx *ctx,
                                 uint32_t status,
                                 const void *payload,
                                 size_t payload_size,
                                 size_t *reply_len_out)
{
    size_t hdr_size = hgfs_reply_hdr_size(ctx);
    size_t body_size;
    size_t total_len;
    uint8_t *buf;
    uint8_t *pkt;

    if (hdr_size == 0) {
        body_size = MAX(payload_size, sizeof(HgfsReply));
    } else {
        body_size = hdr_size + payload_size;
    }

    total_len = 2 + body_size; /* "1 " + HGFS packet */
    buf = g_malloc0(total_len);
    buf[0] = '1';
    buf[1] = ' ';
    pkt = buf + 2;

    if (ctx->session_enabled) {
        HgfsHeader *hdr = (HgfsHeader *)pkt;
        hdr->version = HGFS_HEADER_VERSION_1;
        stl_le_p(&hdr->dummy, HGFS_OP_NEW_HEADER);
        stl_le_p(&hdr->packet_size, (uint32_t)body_size);
        stl_le_p(&hdr->header_size, (uint32_t)sizeof(HgfsHeader));
        stl_le_p(&hdr->request_id, ctx->req_id);
        stl_le_p(&hdr->op, ctx->op);
        stl_le_p(&hdr->status, status);
        stl_le_p(&hdr->flags, HGFS_PACKET_FLAG_REPLY);
        stl_le_p(&hdr->information, status);
        stq_le_p(&hdr->session_id, ctx->session_id);
        stq_le_p(&hdr->reserved, 0);
        if (payload && payload_size > 0) {
            memcpy(pkt + sizeof(HgfsHeader), payload, payload_size);
        }
    } else if (hdr_size > 0) {
        HgfsReply *rep = (HgfsReply *)pkt;
        stl_le_p(&rep->id, ctx->req_id);
        stl_le_p(&rep->status, status);
        if (payload && payload_size > 0) {
            memcpy(pkt + sizeof(HgfsReply), payload, payload_size);
        }
    } else {
        HgfsReply *rep = (HgfsReply *)pkt;
        if (payload && payload_size > 0) {
            memcpy(pkt, payload, payload_size);
        }
        stl_le_p(&rep->id, ctx->req_id);
        stl_le_p(&rep->status, status);
    }

    *reply_len_out = total_len;
    return buf;
}

static bool hgfs_unpack_name_v1(const HgfsFileName *fn,
                                size_t avail_after_struct,
                                const char **name_out,
                                size_t *len_out)
{
    uint32_t len = ldl_le_p(&fn->length);

    if (len > avail_after_struct) {
        return false;
    }
    *name_out = fn->name;
    *len_out = len;
    return true;
}

static bool hgfs_unpack_name_v3(const HgfsFileNameV3 *fn,
                                size_t avail_after_struct,
                                bool *use_handle_out,
                                uint32_t *fid_out,
                                const char **name_out,
                                size_t *len_out)
{
    uint32_t flags = ldl_le_p(&fn->flags);

    *use_handle_out = false;
    *fid_out = HGFS_INVALID_HANDLE;
    *name_out = NULL;
    *len_out = 0;

    if (flags & HGFS_FILE_NAME_USE_FILE_DESC) {
        *use_handle_out = true;
        *fid_out = ldl_le_p(&fn->fid);
        return true;
    }
    uint32_t len = ldl_le_p(&fn->length);
    if (len > avail_after_struct) {
        return false;
    }
    *name_out = fn->name;
    *len_out = len;
    return true;
}

/* =========================================================================
 * HGFS Operation Handlers
 * ========================================================================= */

static uint8_t *hgfs_op_create_session_v4(HgfsReqCtx *ctx, size_t *reply_len)
{
    const HgfsRequestCreateSessionV4 *req;
    uint32_t req_max_pkt = HGFS_LEGACY_LARGE_PACKET_MAX;
    uint32_t neg_max_pkt;
    size_t i;
    HgfsSession *slot = NULL;
    size_t caps_bytes = sizeof(hgfs_default_caps);
    size_t rep_size;
    HgfsReplyCreateSessionV4 *rep;
    uint8_t *out;

    if (ctx->payload_size < offsetof(HgfsRequestCreateSessionV4, reserved)) {
        return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                reply_len);
    }
    req = (const HgfsRequestCreateSessionV4 *)ctx->payload;
    if (ldl_le_p(&req->flags) & HGFS_SESSION_MAXPACKETSIZE_VALID) {
        req_max_pkt = ldl_le_p(&req->max_packet_size);
    }
    if (req_max_pkt < HGFS_PACKET_MAX) {
        req_max_pkt = HGFS_PACKET_MAX;
    }
    neg_max_pkt = MIN(req_max_pkt, HGFS_LARGE_PACKET_MAX);

    for (i = 0; i < HGFS_MAX_SESSIONS; i++) {
        if (!ctx->hgfs->sessions[i].active) {
            slot = &ctx->hgfs->sessions[i];
            break;
        }
    }
    if (!slot) {
        return hgfs_build_reply(ctx, HGFS_STATUS_TOO_MANY_SESSIONS, NULL, 0,
                                reply_len);
    }

    ctx->hgfs->next_session_id++;
    if (ctx->hgfs->next_session_id == 0 ||
        ctx->hgfs->next_session_id == HGFS_INVALID_SESSION_ID) {
        ctx->hgfs->next_session_id = 1;
    }
    slot->active = true;
    slot->session_id = ctx->hgfs->next_session_id;
    slot->max_packet_size = neg_max_pkt;
    ctx->session_id = slot->session_id;

    rep_size = offsetof(HgfsReplyCreateSessionV4, capabilities) + caps_bytes;
    rep = g_malloc0(rep_size);
    stq_le_p(&rep->session_id, slot->session_id);
    stl_le_p(&rep->num_capabilities, (uint32_t)ARRAY_SIZE(hgfs_default_caps));
    stl_le_p(&rep->max_packet_size, neg_max_pkt);
    stl_le_p(&rep->identity_offset, 0);
    stl_le_p(&rep->flags, HGFS_SESSION_MAXPACKETSIZE_VALID);
    stl_le_p(&rep->reserved, 0);
    for (i = 0; i < ARRAY_SIZE(hgfs_default_caps); i++) {
        stl_le_p(&rep->capabilities[i].op, hgfs_default_caps[i].op);
        stl_le_p(&rep->capabilities[i].flags, hgfs_default_caps[i].flags);
    }

    if (ctx->hgfs->debug) {
        fprintf(stderr, "vmport-hgfs: CREATE_SESSION_V4 id=%" PRIu64
                " maxPkt=%u shares=%u\n",
                slot->session_id, neg_max_pkt, ctx->hgfs->shares->len);
    }

    out = hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, rep, rep_size, reply_len);
    g_free(rep);
    return out;
}

static gboolean hgfs_match_file_session(gpointer key, gpointer val, gpointer ud)
{
    const HgfsOpenFile *f = val;
    uint64_t sid = *(const uint64_t *)ud;
    (void)key;
    return f->session_id == sid;
}

static gboolean hgfs_match_search_session(gpointer key, gpointer val, gpointer ud)
{
    const HgfsSearch *s = val;
    uint64_t sid = *(const uint64_t *)ud;
    (void)key;
    return s->session_id == sid;
}

static uint8_t *hgfs_op_destroy_session_v4(HgfsReqCtx *ctx, size_t *reply_len)
{
    HgfsSession *sess = hgfs_find_session(ctx->hgfs, ctx->session_id);
    HgfsReplyDestroySessionV4 rep = { 0 };

    if (!sess) {
        return hgfs_build_reply(ctx, HGFS_STATUS_STALE_SESSION, NULL, 0,
                                reply_len);
    }

    g_hash_table_foreach_remove(ctx->hgfs->files, hgfs_match_file_session,
                                &ctx->session_id);
    g_hash_table_foreach_remove(ctx->hgfs->searches, hgfs_match_search_session,
                                &ctx->session_id);
    sess->active = false;
    sess->session_id = 0;

    return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                            reply_len);
}

static uint8_t *hgfs_op_open(HgfsReqCtx *ctx, size_t *reply_len)
{
    uint64_t mask = 0;
    uint32_t mode = HGFS_OPEN_MODE_READ_ONLY;
    uint32_t open_flags = HGFS_OPEN;
    uint32_t desired_access = 0;
    uint8_t owner_perms = HGFS_PERM_READ | HGFS_PERM_WRITE;
    uint8_t group_perms = HGFS_PERM_READ;
    uint8_t other_perms = HGFS_PERM_READ;
    const char *cp_name = NULL;
    size_t cp_len = 0;
    HgfsResolvedPath rp;
    uint32_t st_code;
    int posix_mode;
    int posix_flags = O_NONBLOCK | O_NOFOLLOW;
    bool wants_write = false;
    bool wants_create = false;
    bool allow_missing = false;
    struct stat st;
    bool exists = false;
    bool is_dir = false;
    int fd = -1;
    uint32_t handle;
    HgfsOpenFile *of;

    if (ctx->op == HGFS_OP_OPEN_V3) {
        const HgfsRequestOpenV3 *req = (const HgfsRequestOpenV3 *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        mask = ldq_le_p(&req->mask);
        if (!(mask & HGFS_OPEN_VALID_FILE_NAME)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        if (ldl_le_p(&req->file_name.length) > ctx->payload_size - sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        mode = ldl_le_p(&req->mode);
        open_flags = ldl_le_p(&req->flags);
        owner_perms = req->owner_perms;
        group_perms = req->group_perms;
        other_perms = req->other_perms;
        desired_access = ldl_le_p(&req->desired_access);
        cp_name = req->file_name.name;
        cp_len = ldl_le_p(&req->file_name.length);
    } else if (ctx->op == HGFS_OP_OPEN_V2) {
        const HgfsRequestOpenV2 *req = (const HgfsRequestOpenV2 *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        mask = ldq_le_p(&req->mask);
        if (!(mask & HGFS_OPEN_VALID_FILE_NAME) ||
            ldl_le_p(&req->file_name.length) > ctx->payload_size - sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        mode = ldl_le_p(&req->mode);
        open_flags = ldl_le_p(&req->flags);
        owner_perms = req->owner_perms;
        group_perms = req->group_perms;
        other_perms = req->other_perms;
        desired_access = ldl_le_p(&req->desired_access);
        cp_name = req->file_name.name;
        cp_len = ldl_le_p(&req->file_name.length);
    } else {
        const HgfsRequestOpen *req = (const HgfsRequestOpen *)ctx->payload;
        if (ctx->payload_size < sizeof(*req) ||
            ldl_le_p(&req->file_name.length) > ctx->payload_size - sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        mask = HGFS_OPEN_VALID_MODE | HGFS_OPEN_VALID_FLAGS |
               HGFS_OPEN_VALID_OWNER_PERMS | HGFS_OPEN_VALID_FILE_NAME;
        mode = ldl_le_p(&req->mode);
        open_flags = ldl_le_p(&req->flags);
        owner_perms = req->permissions;
        cp_name = req->file_name.name;
        cp_len = ldl_le_p(&req->file_name.length);
    }

    switch (mode & HGFS_OPEN_MODE_ACCMODES) {
    case HGFS_OPEN_MODE_READ_ONLY:
        posix_mode = O_RDONLY;
        break;
    case HGFS_OPEN_MODE_WRITE_ONLY:
        posix_mode = O_WRONLY;
        wants_write = true;
        break;
    case HGFS_OPEN_MODE_READ_WRITE:
        posix_mode = O_RDWR;
        wants_write = true;
        break;
    default:
        return hgfs_build_reply(ctx, HGFS_STATUS_INVALID_PARAMETER, NULL, 0,
                                reply_len);
    }

    switch (open_flags) {
    case HGFS_OPEN:
        break;
    case HGFS_OPEN_EMPTY:
        posix_flags |= O_TRUNC;
        wants_write = true;
        break;
    case HGFS_OPEN_CREATE:
        posix_flags |= O_CREAT;
        wants_write = true;
        wants_create = true;
        allow_missing = true;
        break;
    case HGFS_OPEN_CREATE_SAFE:
        posix_flags |= O_CREAT | O_EXCL;
        wants_write = true;
        wants_create = true;
        allow_missing = true;
        break;
    case HGFS_OPEN_CREATE_EMPTY:
        posix_flags |= O_CREAT | O_TRUNC;
        wants_write = true;
        wants_create = true;
        allow_missing = true;
        break;
    default:
        return hgfs_build_reply(ctx, HGFS_STATUS_INVALID_PARAMETER, NULL, 0,
                                reply_len);
    }

    if ((mask & HGFS_OPEN_VALID_DESIRED_ACCESS) &&
        (desired_access & (WIN32_ACCESS_DELETE | HGFS_MODE_GENERIC_WRITE |
                           HGFS_MODE_WRITE_DATA | HGFS_MODE_APPEND_DATA |
                           HGFS_MODE_DELETE))) {
        wants_write = true;
    }

    st_code = hgfs_resolve_cpname(ctx->hgfs, cp_name, cp_len, allow_missing,
                                  &rp);
    if (st_code != HGFS_STATUS_SUCCESS) {
        return hgfs_build_reply(ctx, st_code, NULL, 0, reply_len);
    }
    if (rp.kind == HGFS_PATH_VIRTUAL_ROOT) {
        hgfs_resolved_free(&rp);
        return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                reply_len);
    }

    exists = (lstat(rp.host_path, &st) == 0);
    if (exists && S_ISDIR(st.st_mode)) {
        is_dir = true;
    }

    /* Enforce :ro share write protection. */
    if (rp.share->read_only && wants_write) {
        uint32_t err_st = HGFS_STATUS_ACCESS_DENIED;
        if (!exists && !wants_create) {
            err_st = HGFS_STATUS_NO_SUCH_FILE_OR_DIR;
        } else if (exists && open_flags == HGFS_OPEN_CREATE_SAFE) {
            err_st = HGFS_STATUS_FILE_EXISTS;
        }
        hgfs_resolved_free(&rp);
        return hgfs_build_reply(ctx, err_st, NULL, 0, reply_len);
    }

    if (is_dir) {
        if (open_flags == HGFS_OPEN_CREATE_SAFE) {
            hgfs_resolved_free(&rp);
            return hgfs_build_reply(ctx, HGFS_STATUS_FILE_EXISTS, NULL, 0,
                                    reply_len);
        }
        if (open_flags == HGFS_OPEN_EMPTY ||
            open_flags == HGFS_OPEN_CREATE_EMPTY) {
            hgfs_resolved_free(&rp);
            return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                    reply_len);
        }
        fd = open(rp.host_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    } else {
        mode_t create_mode = 0644;
        if (mask & HGFS_OPEN_VALID_OWNER_PERMS) {
            create_mode = ((mode_t)(owner_perms & 7u) << 6) |
                          ((mode_t)((mask & HGFS_OPEN_VALID_GROUP_PERMS)
                                        ? (group_perms & 7u) : 4u) << 3) |
                          ((mode_t)((mask & HGFS_OPEN_VALID_OTHER_PERMS)
                                        ? (other_perms & 7u) : 4u));
            /* Ensure owner can always read/write newly created host files. */
            if (wants_create) {
                create_mode |= S_IRUSR;
                if ((owner_perms & HGFS_PERM_WRITE) != 0) {
                    create_mode |= S_IWUSR;
                }
            }
        }
        fd = open(rp.host_path, posix_mode | posix_flags, create_mode);
        if (fd < 0 && errno == EACCES && !rp.share->read_only &&
            (posix_mode == O_RDWR || posix_mode == O_WRONLY) &&
            !wants_create && open_flags == HGFS_OPEN) {
            /*
             * Windows clients occasionally request RW open on a read-only
             * host file merely to clear READONLY via Setattr by handle.
             */
            st_code = hgfs_errno_to_status(errno);
            hgfs_resolved_free(&rp);
            return hgfs_build_reply(ctx, st_code, NULL, 0, reply_len);
        }
    }

    if (fd < 0) {
        st_code = hgfs_errno_to_status(errno);
        hgfs_resolved_free(&rp);
        return hgfs_build_reply(ctx, st_code, NULL, 0, reply_len);
    }

    if (g_hash_table_size(ctx->hgfs->files) >= HGFS_MAX_OPEN_FILES) {
        close(fd);
        hgfs_resolved_free(&rp);
        return hgfs_build_reply(ctx, HGFS_STATUS_GENERIC_ERROR, NULL, 0,
                                reply_len);
    }

    handle = hgfs_alloc_file_handle(ctx->hgfs);
    if (handle == HGFS_INVALID_HANDLE) {
        close(fd);
        hgfs_resolved_free(&rp);
        return hgfs_build_reply(ctx, HGFS_STATUS_GENERIC_ERROR, NULL, 0,
                                reply_len);
    }

    of = g_new0(HgfsOpenFile, 1);
    of->handle = handle;
    of->session_id = ctx->session_id;
    of->fd = fd;
    of->host_path = rp.host_path;
    rp.host_path = NULL;
    of->share_name = g_strdup(rp.share->name);
    of->is_dir = is_dir;
    of->is_share_root = (rp.kind == HGFS_PATH_SHARE_ROOT);
    of->read_only = rp.share->read_only ||
                    ((mode & HGFS_OPEN_MODE_ACCMODES) == HGFS_OPEN_MODE_READ_ONLY &&
                     !wants_write);
    g_hash_table_insert(ctx->hgfs->files, GUINT_TO_POINTER(handle), of);

    if (ctx->op == HGFS_OP_OPEN_V3) {
        HgfsReplyOpenV3 rep = { 0 };
        stl_le_p(&rep.file, handle);
        stl_le_p(&rep.acquired_lock, HGFS_LOCK_NONE);
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    } else if (ctx->op == HGFS_OP_OPEN_V2) {
        HgfsReplyOpenV2 rep = { 0 };
        stl_le_p(&rep.file, handle);
        stl_le_p(&rep.acquired_lock, HGFS_LOCK_NONE);
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    } else {
        HgfsReplyOpen rep = { 0 };
        stl_le_p(&rep.file, handle);
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    }
}

static uint8_t *hgfs_op_read(HgfsReqCtx *ctx, size_t *reply_len)
{
    uint32_t handle;
    uint64_t offset;
    uint32_t req_size;
    HgfsOpenFile *of;
    size_t hdr_overhead;
    size_t max_io;
    size_t to_read;
    ssize_t n;
    uint8_t *out;

    if (ctx->op == HGFS_OP_READ_V3) {
        const HgfsRequestReadV3 *req = (const HgfsRequestReadV3 *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        handle = ldl_le_p(&req->file);
        offset = ldq_le_p(&req->offset);
        req_size = ldl_le_p(&req->required_size);
    } else {
        const HgfsRequestRead *req = (const HgfsRequestRead *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        handle = ldl_le_p(&req->file);
        offset = ldq_le_p(&req->offset);
        req_size = ldl_le_p(&req->required_size);
    }

    of = hgfs_find_file(ctx->hgfs, handle);
    if (!of || of->fd < 0) {
        return hgfs_build_reply(ctx, HGFS_STATUS_INVALID_HANDLE, NULL, 0,
                                reply_len);
    }
    if (of->is_dir) {
        return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                reply_len);
    }

    hdr_overhead = hgfs_reply_hdr_size(ctx) +
                   (ctx->op == HGFS_OP_READ_V3 ? sizeof(HgfsReplyReadV3)
                                               : sizeof(HgfsReplyRead));
    max_io = (ctx->max_packet_size > hdr_overhead)
                 ? (ctx->max_packet_size - hdr_overhead)
                 : HGFS_PAGE_SIZE;
    to_read = MIN((size_t)req_size, max_io);

    if (ctx->op == HGFS_OP_READ_V3) {
        size_t alloc_sz = sizeof(HgfsReplyReadV3) + to_read;
        HgfsReplyReadV3 *rep = g_malloc0(alloc_sz);

        if (to_read > 0) {
            do {
                n = pread(of->fd, rep->payload, to_read, (off_t)offset);
            } while (n < 0 && errno == EINTR);
            if (n < 0) {
                uint32_t err_st = hgfs_errno_to_status(errno);
                g_free(rep);
                return hgfs_build_reply(ctx, err_st, NULL, 0, reply_len);
            }
        } else {
            n = 0;
        }
        stl_le_p(&rep->actual_size, (uint32_t)n);
        stq_le_p(&rep->reserved, 0);
        out = hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, rep,
                               sizeof(*rep) + (size_t)n, reply_len);
        g_free(rep);
        return out;
    } else {
        size_t alloc_sz = sizeof(HgfsReplyRead) + to_read;
        HgfsReplyRead *rep = g_malloc0(alloc_sz);

        if (to_read > 0) {
            do {
                n = pread(of->fd, rep->payload, to_read, (off_t)offset);
            } while (n < 0 && errno == EINTR);
            if (n < 0) {
                uint32_t err_st = hgfs_errno_to_status(errno);
                g_free(rep);
                return hgfs_build_reply(ctx, err_st, NULL, 0, reply_len);
            }
        } else {
            n = 0;
        }
        stl_le_p(&rep->actual_size, (uint32_t)n);
        out = hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, rep,
                               sizeof(*rep) + (size_t)n, reply_len);
        g_free(rep);
        return out;
    }
}

static uint8_t *hgfs_op_write(HgfsReqCtx *ctx, size_t *reply_len)
{
    uint32_t handle;
    uint8_t flags;
    uint64_t offset;
    uint32_t req_size;
    const void *data;
    HgfsOpenFile *of;
    ssize_t n = 0;

    if (ctx->op == HGFS_OP_WRITE_V3) {
        const HgfsRequestWriteV3 *req = (const HgfsRequestWriteV3 *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        handle = ldl_le_p(&req->file);
        flags = req->flags;
        offset = ldq_le_p(&req->offset);
        req_size = ldl_le_p(&req->required_size);
        if (req_size > ctx->payload_size - offsetof(HgfsRequestWriteV3, payload)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        data = req->payload;
    } else {
        const HgfsRequestWrite *req = (const HgfsRequestWrite *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        handle = ldl_le_p(&req->file);
        flags = req->flags;
        offset = ldq_le_p(&req->offset);
        req_size = ldl_le_p(&req->required_size);
        if (req_size > ctx->payload_size - offsetof(HgfsRequestWrite, payload)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        data = req->payload;
    }

    of = hgfs_find_file(ctx->hgfs, handle);
    if (!of || of->fd < 0) {
        return hgfs_build_reply(ctx, HGFS_STATUS_INVALID_HANDLE, NULL, 0,
                                reply_len);
    }
    if (of->read_only || of->is_dir) {
        return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                reply_len);
    }

    if (req_size > 0) {
        if (flags & HGFS_WRITE_APPEND) {
            off_t end_off = lseek(of->fd, 0, SEEK_END);
            if (end_off < 0) {
                return hgfs_build_reply(ctx, hgfs_errno_to_status(errno),
                                        NULL, 0, reply_len);
            }
            offset = (uint64_t)end_off;
        }
        do {
            n = pwrite(of->fd, data, req_size, (off_t)offset);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            return hgfs_build_reply(ctx, hgfs_errno_to_status(errno), NULL, 0,
                                    reply_len);
        }
    }

    if (ctx->op == HGFS_OP_WRITE_V3) {
        HgfsReplyWriteV3 rep = { 0 };
        stl_le_p(&rep.actual_size, (uint32_t)n);
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    } else {
        HgfsReplyWrite rep = { 0 };
        stl_le_p(&rep.actual_size, (uint32_t)n);
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    }
}

static uint8_t *hgfs_op_close(HgfsReqCtx *ctx, size_t *reply_len)
{
    uint32_t handle;

    if (ctx->op == HGFS_OP_CLOSE_V3) {
        const HgfsRequestCloseV3 *req = (const HgfsRequestCloseV3 *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        handle = ldl_le_p(&req->file);
    } else {
        const HgfsRequestClose *req = (const HgfsRequestClose *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        handle = ldl_le_p(&req->file);
    }

    if (!g_hash_table_remove(ctx->hgfs->files, GUINT_TO_POINTER(handle))) {
        return hgfs_build_reply(ctx, HGFS_STATUS_INVALID_HANDLE, NULL, 0,
                                reply_len);
    }

    if (ctx->op == HGFS_OP_CLOSE_V3) {
        HgfsReplyCloseV3 rep = { 0 };
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    }
    return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, NULL, 0, reply_len);
}

static uint8_t *hgfs_op_search_open(HgfsReqCtx *ctx, size_t *reply_len)
{
    const char *cp_name = NULL;
    size_t cp_len = 0;
    HgfsResolvedPath rp;
    uint32_t st_code;
    HgfsSearch *search;
    uint32_t handle;

    if (ctx->op == HGFS_OP_SEARCH_OPEN_V3) {
        const HgfsRequestSearchOpenV3 *req =
            (const HgfsRequestSearchOpenV3 *)ctx->payload;
        bool use_handle = false;
        uint32_t fid = HGFS_INVALID_HANDLE;

        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        if (!hgfs_unpack_name_v3(&req->dir_name,
                                 ctx->payload_size - sizeof(*req),
                                 &use_handle, &fid, &cp_name, &cp_len) ||
            use_handle) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
    } else {
        const HgfsRequestSearchOpen *req =
            (const HgfsRequestSearchOpen *)ctx->payload;
        if (ctx->payload_size < sizeof(*req) ||
            !hgfs_unpack_name_v1(&req->dir_name,
                                 ctx->payload_size - sizeof(*req),
                                 &cp_name, &cp_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
    }

    st_code = hgfs_resolve_cpname(ctx->hgfs, cp_name, cp_len, false, &rp);
    if (st_code != HGFS_STATUS_SUCCESS) {
        return hgfs_build_reply(ctx, st_code, NULL, 0, reply_len);
    }

    if (g_hash_table_size(ctx->hgfs->searches) >= HGFS_MAX_SEARCHES) {
        hgfs_resolved_free(&rp);
        return hgfs_build_reply(ctx, HGFS_STATUS_GENERIC_ERROR, NULL, 0,
                                reply_len);
    }

    search = g_new0(HgfsSearch, 1);
    search->session_id = ctx->session_id;
    search->entries = g_array_new(FALSE, TRUE, sizeof(HgfsSearchEntry));
    g_array_set_clear_func(search->entries, hgfs_search_entry_clear);

    if (rp.kind == HGFS_PATH_VIRTUAL_ROOT) {
        guint i;
        HgfsSearchEntry dot = { .utf8_name = g_strdup("."), .is_virtual_dot = true };
        HgfsSearchEntry dotdot = { .utf8_name = g_strdup(".."), .is_virtual_dot = true };

        search->is_virtual_root = true;
        g_array_append_val(search->entries, dot);
        g_array_append_val(search->entries, dotdot);

        if (ctx->hgfs->enabled) {
            for (i = 0; i < ctx->hgfs->shares->len; i++) {
                const HgfsShare *sh = &g_array_index(ctx->hgfs->shares,
                                                     HgfsShare, i);
                HgfsSearchEntry ent = {
                    .utf8_name = g_strdup(sh->name),
                    .host_path = g_strdup(sh->real_root),
                    .is_virtual_dot = false,
                    .read_only = sh->read_only,
                };
                g_array_append_val(search->entries, ent);
            }
        }
    } else {
        DIR *dir = opendir(rp.host_path);
        struct dirent *de;

        if (!dir) {
            uint32_t err_st = hgfs_errno_to_status(errno);
            hgfs_search_free(search);
            hgfs_resolved_free(&rp);
            return hgfs_build_reply(ctx, err_st, NULL, 0, reply_len);
        }

        /* Emit "." and ".." first, then real entries normalized to UTF-8 NFC. */
        {
            HgfsSearchEntry dot = {
                .utf8_name = g_strdup("."),
                .host_path = g_strdup(rp.host_path),
                .read_only = rp.share->read_only,
            };
            HgfsSearchEntry dotdot = {
                .utf8_name = g_strdup(".."),
                .host_path = g_strdup(rp.host_path),
                .read_only = rp.share->read_only,
            };
            g_array_append_val(search->entries, dot);
            g_array_append_val(search->entries, dotdot);
        }

        while ((de = readdir(dir)) != NULL) {
            char *child_path;
            char resolved[PATH_MAX];
            struct stat lst;
            char *nfc_name;
            HgfsSearchEntry ent;

            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
                continue;
            }
            child_path = g_build_filename(rp.host_path, de->d_name, NULL);

            /* Hide escaping/dangling symlinks so guests cannot traverse outside root. */
            if (lstat(child_path, &lst) == 0 && S_ISLNK(lst.st_mode)) {
                if (realpath(child_path, resolved) == NULL ||
                    !hgfs_path_within_root(resolved, rp.share->real_root,
                                           rp.share->real_root_len)) {
                    g_free(child_path);
                    continue;
                }
            }

            if (g_utf8_validate(de->d_name, -1, NULL)) {
                nfc_name = g_utf8_normalize(de->d_name, -1, G_NORMALIZE_NFC);
            } else {
                nfc_name = g_strdup(de->d_name);
            }

            ent.utf8_name = nfc_name;
            ent.host_path = child_path;
            ent.is_virtual_dot = false;
            ent.read_only = rp.share->read_only;
            g_array_append_val(search->entries, ent);
        }
        closedir(dir);
    }

    hgfs_resolved_free(&rp);

    handle = hgfs_alloc_search_handle(ctx->hgfs);
    if (handle == HGFS_INVALID_HANDLE) {
        hgfs_search_free(search);
        return hgfs_build_reply(ctx, HGFS_STATUS_GENERIC_ERROR, NULL, 0,
                                reply_len);
    }
    search->handle = handle;
    g_hash_table_insert(ctx->hgfs->searches, GUINT_TO_POINTER(handle), search);

    if (ctx->op == HGFS_OP_SEARCH_OPEN_V3) {
        HgfsReplySearchOpenV3 rep = { 0 };
        stl_le_p(&rep.search, handle);
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    } else {
        HgfsReplySearchOpen rep = { 0 };
        stl_le_p(&rep.search, handle);
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    }
}

static uint8_t *hgfs_op_search_read(HgfsReqCtx *ctx, size_t *reply_len)
{
    uint32_t handle;
    uint32_t offset;
    HgfsSearch *search;
    HgfsAttrV2 attr;
    const char *ename = "";
    uint32_t elen = 0;

    if (ctx->op == HGFS_OP_SEARCH_READ_V3) {
        const HgfsRequestSearchReadV3 *req =
            (const HgfsRequestSearchReadV3 *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        handle = ldl_le_p(&req->search);
        offset = ldl_le_p(&req->offset);
    } else {
        const HgfsRequestSearchRead *req =
            (const HgfsRequestSearchRead *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        handle = ldl_le_p(&req->search);
        offset = ldl_le_p(&req->offset);
    }

    search = hgfs_find_search(ctx->hgfs, handle);
    if (!search) {
        return hgfs_build_reply(ctx, HGFS_STATUS_INVALID_HANDLE, NULL, 0,
                                reply_len);
    }

    memset(&attr, 0, sizeof(attr));
    if (offset < search->entries->len) {
        const HgfsSearchEntry *ent =
            &g_array_index(search->entries, HgfsSearchEntry, offset);
        struct stat st;

        ename = ent->utf8_name;
        elen = (uint32_t)strlen(ename);
        if (ent->is_virtual_dot) {
            hgfs_fill_default_dir_attr_v2(&attr);
        } else if (ent->host_path && stat(ent->host_path, &st) == 0) {
            hgfs_stat_to_attr_v2(&st, ename, ent->read_only, &attr);
        } else if (search->is_virtual_root) {
            hgfs_fill_default_dir_attr_v2(&attr);
        } else {
            stq_le_p(&attr.mask, HGFS_ATTR_VALID_TYPE);
            stl_le_p(&attr.type, HGFS_FILE_TYPE_REGULAR);
        }
    }

    if (ctx->op == HGFS_OP_SEARCH_READ_V3) {
        /*
         * Match official open-vm-tools HgfsServerSearchRead (V3):
         * HgfsDirEntry begins at offsetof(HgfsReplySearchReadV3, payload) == 16;
         * payload length is sizeof(HgfsReplySearchReadV3) + sizeof(HgfsDirEntry) + elen,
         * and EOF is signaled by a record with count == 1 and file_name.length == 0.
         */
        size_t rep_size = sizeof(HgfsReplySearchReadV3) + sizeof(HgfsDirEntry) + elen;
        uint8_t *rep_buf = g_malloc0(rep_size);
        HgfsReplySearchReadV3 *rep = (HgfsReplySearchReadV3 *)rep_buf;
        HgfsDirEntry *de = (HgfsDirEntry *)(rep_buf + offsetof(HgfsReplySearchReadV3, payload));
        uint8_t *out;

        stq_le_p(&rep->count, 1);
        stq_le_p(&rep->reserved, 0);
        stl_le_p(&de->next_entry, 0);
        stl_le_p(&de->file_name.length, elen);
        stl_le_p(&de->file_name.flags, 0);
        stl_le_p(&de->file_name.case_type, HGFS_FILE_NAME_DEFAULT_CASE);
        stl_le_p(&de->file_name.fid, 0);
        if (elen > 0) {
            de->attr = attr;
            memcpy(de->file_name.name, ename, elen);
            de->file_name.name[elen] = '\0';
        }
        out = hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, rep_buf, rep_size,
                               reply_len);
        g_free(rep_buf);
        return out;
    } else if (ctx->op == HGFS_OP_SEARCH_READ_V2) {
        size_t rep_size = sizeof(HgfsReplySearchReadV2) + elen;
        HgfsReplySearchReadV2 *rep = g_malloc0(rep_size);
        uint8_t *out;

        stl_le_p(&rep->file_name.length, elen);
        if (elen > 0) {
            rep->attr = attr;
            memcpy(rep->file_name.name, ename, elen);
            rep->file_name.name[elen] = '\0';
        }
        out = hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, rep, rep_size,
                               reply_len);
        g_free(rep);
        return out;
    } else {
        size_t rep_size = sizeof(HgfsReplySearchRead) + elen;
        HgfsReplySearchRead *rep = g_malloc0(rep_size);
        uint8_t *out;

        stl_le_p(&rep->file_name.length, elen);
        if (elen > 0) {
            hgfs_attr_v2_to_v1(&attr, &rep->attr);
            memcpy(rep->file_name.name, ename, elen);
            rep->file_name.name[elen] = '\0';
        }
        out = hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, rep, rep_size,
                               reply_len);
        g_free(rep);
        return out;
    }
}

static uint8_t *hgfs_op_search_close(HgfsReqCtx *ctx, size_t *reply_len)
{
    uint32_t handle;

    if (ctx->op == HGFS_OP_SEARCH_CLOSE_V3) {
        const HgfsRequestSearchCloseV3 *req =
            (const HgfsRequestSearchCloseV3 *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        handle = ldl_le_p(&req->search);
    } else {
        const HgfsRequestSearchClose *req =
            (const HgfsRequestSearchClose *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        handle = ldl_le_p(&req->search);
    }

    if (!g_hash_table_remove(ctx->hgfs->searches, GUINT_TO_POINTER(handle))) {
        return hgfs_build_reply(ctx, HGFS_STATUS_INVALID_HANDLE, NULL, 0,
                                reply_len);
    }

    if (ctx->op == HGFS_OP_SEARCH_CLOSE_V3) {
        HgfsReplySearchCloseV3 rep = { 0 };
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    }
    return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, NULL, 0, reply_len);
}

static uint8_t *hgfs_op_getattr(HgfsReqCtx *ctx, size_t *reply_len)
{
    bool use_handle = false;
    uint32_t fid = HGFS_INVALID_HANDLE;
    const char *cp_name = NULL;
    size_t cp_len = 0;
    HgfsAttrV2 attr;

    if (ctx->op == HGFS_OP_GETATTR_V3) {
        const HgfsRequestGetattrV3 *req =
            (const HgfsRequestGetattrV3 *)ctx->payload;
        uint64_t hints;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        hints = ldq_le_p(&req->hints);
        if (!hgfs_unpack_name_v3(&req->file_name,
                                 ctx->payload_size - sizeof(*req),
                                 &use_handle, &fid, &cp_name, &cp_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        if (hints & HGFS_ATTR_HINT_USE_FILE_DESC) {
            use_handle = true;
            fid = ldl_le_p(&req->file_name.fid);
        }
    } else if (ctx->op == HGFS_OP_GETATTR_V2) {
        const HgfsRequestGetattrV2 *req =
            (const HgfsRequestGetattrV2 *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        if (ldq_le_p(&req->hints) & HGFS_ATTR_HINT_USE_FILE_DESC) {
            use_handle = true;
            fid = ldl_le_p(&req->file);
        } else if (!hgfs_unpack_name_v1(&req->file_name,
                                        ctx->payload_size - sizeof(*req),
                                        &cp_name, &cp_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
    } else {
        const HgfsRequestGetattr *req = (const HgfsRequestGetattr *)ctx->payload;
        if (ctx->payload_size < sizeof(*req) ||
            !hgfs_unpack_name_v1(&req->file_name,
                                 ctx->payload_size - sizeof(*req),
                                 &cp_name, &cp_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
    }

    if (use_handle) {
        HgfsOpenFile *of = hgfs_find_file(ctx->hgfs, fid);
        const HgfsShare *sh;
        struct stat st;

        if (!of || of->fd < 0) {
            return hgfs_build_reply(ctx, HGFS_STATUS_INVALID_HANDLE, NULL, 0,
                                    reply_len);
        }
        if (fstat(of->fd, &st) != 0) {
            return hgfs_build_reply(ctx, hgfs_errno_to_status(errno), NULL, 0,
                                    reply_len);
        }
        sh = hgfs_find_share(ctx->hgfs, of->share_name, strlen(of->share_name));
        hgfs_stat_to_attr_v2(&st, hgfs_basename_ptr(of->host_path),
                             sh ? sh->read_only : of->read_only, &attr);
    } else {
        HgfsResolvedPath rp;
        uint32_t st_code = hgfs_resolve_cpname(ctx->hgfs, cp_name, cp_len,
                                               false, &rp);
        if (st_code != HGFS_STATUS_SUCCESS) {
            return hgfs_build_reply(ctx, st_code, NULL, 0, reply_len);
        }
        if (rp.kind == HGFS_PATH_VIRTUAL_ROOT) {
            hgfs_fill_default_dir_attr_v2(&attr);
        } else {
            struct stat st;
            if (stat(rp.host_path, &st) != 0) {
                uint32_t err_st = hgfs_errno_to_status(errno);
                hgfs_resolved_free(&rp);
                return hgfs_build_reply(ctx, err_st, NULL, 0, reply_len);
            }
            hgfs_stat_to_attr_v2(&st,
                                 rp.kind == HGFS_PATH_SHARE_ROOT
                                     ? rp.share->name
                                     : hgfs_basename_ptr(rp.host_path),
                                 rp.share->read_only, &attr);
        }
        hgfs_resolved_free(&rp);
    }

    if (ctx->op == HGFS_OP_GETATTR_V3) {
        HgfsReplyGetattrV3 rep = { 0 };
        rep.attr = attr;
        stl_le_p(&rep.symlink_target.length, 0);
        stl_le_p(&rep.symlink_target.case_type, HGFS_FILE_NAME_DEFAULT_CASE);
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    } else if (ctx->op == HGFS_OP_GETATTR_V2) {
        HgfsReplyGetattrV2 rep = { 0 };
        rep.attr = attr;
        stl_le_p(&rep.symlink_target.length, 0);
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    } else {
        HgfsReplyGetattr rep = { 0 };
        hgfs_attr_v2_to_v1(&attr, &rep.attr);
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    }
}

static uint8_t *hgfs_op_setattr(HgfsReqCtx *ctx, size_t *reply_len)
{
    bool use_handle = false;
    uint32_t fid = HGFS_INVALID_HANDLE;
    uint64_t hints = 0;
    const char *cp_name = NULL;
    size_t cp_len = 0;
    HgfsAttrV2 attr = { 0 };
    uint64_t mask = 0;
    int fd = -1;
    bool fd_read_only = false;
    char *target_path = NULL;
    bool target_ro = false;
    bool is_virtual_or_share_root = false;

    if (ctx->op == HGFS_OP_SETATTR_V3) {
        const HgfsRequestSetattrV3 *req =
            (const HgfsRequestSetattrV3 *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        hints = ldq_le_p(&req->hints);
        attr = req->attr;
        mask = ldq_le_p(&attr.mask);
        if (!hgfs_unpack_name_v3(&req->file_name,
                                 ctx->payload_size - sizeof(*req),
                                 &use_handle, &fid, &cp_name, &cp_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        if (hints & HGFS_ATTR_HINT_USE_FILE_DESC) {
            use_handle = true;
            fid = ldl_le_p(&req->file_name.fid);
        }
    } else if (ctx->op == HGFS_OP_SETATTR_V2) {
        const HgfsRequestSetattrV2 *req =
            (const HgfsRequestSetattrV2 *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        hints = ldq_le_p(&req->hints);
        attr = req->attr;
        mask = ldq_le_p(&attr.mask);
        if (hints & HGFS_ATTR_HINT_USE_FILE_DESC) {
            use_handle = true;
            fid = ldl_le_p(&req->file);
        } else if (!hgfs_unpack_name_v1(&req->file_name,
                                        ctx->payload_size - sizeof(*req),
                                        &cp_name, &cp_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
    } else {
        const HgfsRequestSetattr *req = (const HgfsRequestSetattr *)ctx->payload;
        uint8_t upd;
        if (ctx->payload_size < sizeof(*req) ||
            !hgfs_unpack_name_v1(&req->file_name,
                                 ctx->payload_size - sizeof(*req),
                                 &cp_name, &cp_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        upd = req->update;
        if (upd & HGFS_ATTR_V1_SIZE) {
            mask |= HGFS_ATTR_VALID_SIZE;
            attr.size = req->attr.size;
        }
        if (upd & HGFS_ATTR_V1_ACCESS_TIME) {
            mask |= HGFS_ATTR_VALID_ACCESS_TIME;
            attr.access_time = req->attr.access_time;
        }
        if (upd & HGFS_ATTR_V1_ACCESS_TIME_SET) {
            hints |= HGFS_ATTR_HINT_SET_ACCESS_TIME;
        }
        if (upd & HGFS_ATTR_V1_WRITE_TIME) {
            mask |= HGFS_ATTR_VALID_WRITE_TIME;
            attr.write_time = req->attr.write_time;
        }
        if (upd & HGFS_ATTR_V1_WRITE_TIME_SET) {
            hints |= HGFS_ATTR_HINT_SET_WRITE_TIME;
        }
        if (upd & HGFS_ATTR_V1_PERMISSIONS) {
            mask |= HGFS_ATTR_VALID_OWNER_PERMS;
            attr.owner_perms = req->attr.permissions;
        }
    }

    if (use_handle) {
        HgfsOpenFile *of = hgfs_find_file(ctx->hgfs, fid);
        const HgfsShare *sh;
        if (!of || of->fd < 0) {
            return hgfs_build_reply(ctx, HGFS_STATUS_INVALID_HANDLE, NULL, 0,
                                    reply_len);
        }
        sh = hgfs_find_share(ctx->hgfs, of->share_name, strlen(of->share_name));
        fd = of->fd;
        fd_read_only = of->read_only;
        target_path = g_strdup(of->host_path);
        /*
         * Windows opens handles with O_RDONLY (FILE_WRITE_ATTRIBUTES) when
         * changing timestamps or ReadOnly flags; only reject if the share
         * itself is read-only (or was removed).
         */
        target_ro = (!sh || sh->read_only);
        is_virtual_or_share_root = of->is_share_root;
    } else {
        HgfsResolvedPath rp;
        uint32_t st_code = hgfs_resolve_cpname(ctx->hgfs, cp_name, cp_len,
                                               false, &rp);
        if (st_code != HGFS_STATUS_SUCCESS) {
            return hgfs_build_reply(ctx, st_code, NULL, 0, reply_len);
        }
        if (rp.kind == HGFS_PATH_VIRTUAL_ROOT) {
            hgfs_resolved_free(&rp);
            return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                    reply_len);
        }
        target_path = rp.host_path;
        target_ro = rp.share->read_only;
        is_virtual_or_share_root = (rp.kind == HGFS_PATH_SHARE_ROOT);
    }

    if (target_ro || is_virtual_or_share_root) {
        g_free(target_path);
        return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                reply_len);
    }

    /* Truncate / resize */
    if (mask & HGFS_ATTR_VALID_SIZE) {
        off_t new_sz = (off_t)ldq_le_p(&attr.size);
        int rc = (fd >= 0 && !fd_read_only)
                     ? ftruncate(fd, new_sz)
                     : truncate(target_path, new_sz);
        if (rc != 0) {
            uint32_t err_st = hgfs_errno_to_status(errno);
            g_free(target_path);
            return hgfs_build_reply(ctx, err_st, NULL, 0, reply_len);
        }
    }

    /* Timestamps */
    if ((mask & (HGFS_ATTR_VALID_ACCESS_TIME | HGFS_ATTR_VALID_WRITE_TIME)) ||
        (hints & (HGFS_ATTR_HINT_SET_ACCESS_TIME | HGFS_ATTR_HINT_SET_WRITE_TIME))) {
        struct timespec times[2];
        times[0].tv_sec = 0;
        times[0].tv_nsec = UTIME_OMIT;
        times[1].tv_sec = 0;
        times[1].tv_nsec = UTIME_OMIT;

        if (mask & HGFS_ATTR_VALID_ACCESS_TIME) {
            uint64_t at = ldq_le_p(&attr.access_time);
            if (at == 0) {
                times[0].tv_nsec = UTIME_NOW;
            } else if (!hgfs_nt_to_timespec(at, &times[0])) {
                times[0].tv_nsec = UTIME_OMIT;
            }
        } else if (hints & HGFS_ATTR_HINT_SET_ACCESS_TIME) {
            times[0].tv_nsec = UTIME_NOW;
        }

        if (mask & HGFS_ATTR_VALID_WRITE_TIME) {
            uint64_t wt = ldq_le_p(&attr.write_time);
            if (wt == 0) {
                times[1].tv_nsec = UTIME_NOW;
            } else if (!hgfs_nt_to_timespec(wt, &times[1])) {
                times[1].tv_nsec = UTIME_OMIT;
            }
        } else if (hints & HGFS_ATTR_HINT_SET_WRITE_TIME) {
            times[1].tv_nsec = UTIME_NOW;
        }

        if (times[0].tv_nsec != UTIME_OMIT || times[1].tv_nsec != UTIME_OMIT) {
            int rc = (fd >= 0)
                         ? futimens(fd, times)
                         : utimensat(AT_FDCWD, target_path, times,
                                     AT_SYMLINK_NOFOLLOW);
            if (rc != 0) {
                uint32_t err_st = hgfs_errno_to_status(errno);
                g_free(target_path);
                return hgfs_build_reply(ctx, err_st, NULL, 0, reply_len);
            }
        }
    }

    /* Permissions / Read-Only flag */
    if (mask & (HGFS_ATTR_VALID_OWNER_PERMS | HGFS_ATTR_VALID_GROUP_PERMS |
                HGFS_ATTR_VALID_OTHER_PERMS | HGFS_ATTR_VALID_FLAGS)) {
        struct stat st;
        int rc = (fd >= 0) ? fstat(fd, &st) : stat(target_path, &st);
        if (rc == 0) {
            mode_t new_mode = st.st_mode & 07777;
            if (mask & HGFS_ATTR_VALID_OWNER_PERMS) {
                new_mode = (new_mode & ~(mode_t)0700) |
                           ((mode_t)(attr.owner_perms & 7u) << 6);
            }
            if (mask & HGFS_ATTR_VALID_GROUP_PERMS) {
                new_mode = (new_mode & ~(mode_t)0070) |
                           ((mode_t)(attr.group_perms & 7u) << 3);
            }
            if (mask & HGFS_ATTR_VALID_OTHER_PERMS) {
                new_mode = (new_mode & ~(mode_t)0007) |
                           (mode_t)(attr.other_perms & 7u);
            }
            if ((mask & HGFS_ATTR_VALID_FLAGS) && !S_ISDIR(st.st_mode)) {
                if (ldq_le_p(&attr.flags) & HGFS_ATTR_READONLY) {
                    new_mode &= ~(mode_t)(S_IWUSR | S_IWGRP | S_IWOTH);
                } else if (!(mask & HGFS_ATTR_VALID_OWNER_PERMS)) {
                    new_mode |= S_IWUSR;
                }
            }
            if (new_mode != (st.st_mode & 07777)) {
                (void)((fd >= 0) ? fchmod(fd, new_mode)
                                 : chmod(target_path, new_mode));
            }
        }
    }

    g_free(target_path);
    if (ctx->op == HGFS_OP_SETATTR_V3) {
        HgfsReplySetattrV3 rep = { 0 };
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    }
    return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, NULL, 0, reply_len);
}

static uint8_t *hgfs_op_create_dir(HgfsReqCtx *ctx, size_t *reply_len)
{
    uint64_t mask = 0;
    uint8_t owner_perms = HGFS_PERM_READ | HGFS_PERM_WRITE | HGFS_PERM_EXEC;
    uint8_t group_perms = HGFS_PERM_READ | HGFS_PERM_EXEC;
    uint8_t other_perms = HGFS_PERM_READ | HGFS_PERM_EXEC;
    const char *cp_name = NULL;
    size_t cp_len = 0;
    HgfsResolvedPath rp;
    uint32_t st_code;
    mode_t mode = 0755;

    if (ctx->op == HGFS_OP_CREATE_DIR_V3) {
        const HgfsRequestCreateDirV3 *req =
            (const HgfsRequestCreateDirV3 *)ctx->payload;
        bool use_handle = false;
        uint32_t fid = HGFS_INVALID_HANDLE;

        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        mask = ldq_le_p(&req->mask);
        owner_perms = req->owner_perms;
        group_perms = req->group_perms;
        other_perms = req->other_perms;
        if (!(mask & HGFS_CREATE_DIR_VALID_FILE_NAME) ||
            !hgfs_unpack_name_v3(&req->file_name,
                                 ctx->payload_size - sizeof(*req),
                                 &use_handle, &fid, &cp_name, &cp_len) ||
            use_handle) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
    } else if (ctx->op == HGFS_OP_CREATE_DIR_V2) {
        const HgfsRequestCreateDirV2 *req =
            (const HgfsRequestCreateDirV2 *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        mask = ldq_le_p(&req->mask);
        owner_perms = req->owner_perms;
        group_perms = req->group_perms;
        other_perms = req->other_perms;
        if (!(mask & HGFS_CREATE_DIR_VALID_FILE_NAME) ||
            !hgfs_unpack_name_v1(&req->file_name,
                                 ctx->payload_size - sizeof(*req),
                                 &cp_name, &cp_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
    } else {
        const HgfsRequestCreateDir *req =
            (const HgfsRequestCreateDir *)ctx->payload;
        if (ctx->payload_size < sizeof(*req) ||
            !hgfs_unpack_name_v1(&req->file_name,
                                 ctx->payload_size - sizeof(*req),
                                 &cp_name, &cp_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        mask = HGFS_CREATE_DIR_VALID_OWNER_PERMS;
        owner_perms = req->permissions;
    }

    st_code = hgfs_resolve_cpname(ctx->hgfs, cp_name, cp_len, true, &rp);
    if (st_code != HGFS_STATUS_SUCCESS) {
        return hgfs_build_reply(ctx, st_code, NULL, 0, reply_len);
    }
    if (rp.kind != HGFS_PATH_IN_SHARE || rp.share->read_only) {
        hgfs_resolved_free(&rp);
        return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                reply_len);
    }

    if (mask & HGFS_CREATE_DIR_VALID_OWNER_PERMS) {
        mode = ((mode_t)(owner_perms & 7u) << 6) |
               ((mode_t)((mask & HGFS_CREATE_DIR_VALID_GROUP_PERMS)
                             ? (group_perms & 7u) : 5u) << 3) |
               ((mode_t)((mask & HGFS_CREATE_DIR_VALID_OTHER_PERMS)
                             ? (other_perms & 7u) : 5u));
        mode |= S_IRWXU; /* keep owner rwx so subsequent guest ops succeed */
    }

    if (mkdir(rp.host_path, mode) != 0) {
        uint32_t err_st = hgfs_errno_to_status(errno);
        hgfs_resolved_free(&rp);
        return hgfs_build_reply(ctx, err_st, NULL, 0, reply_len);
    }
    hgfs_resolved_free(&rp);

    if (ctx->op == HGFS_OP_CREATE_DIR_V3) {
        HgfsReplyCreateDirV3 rep = { 0 };
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    }
    return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, NULL, 0, reply_len);
}

static uint8_t *hgfs_op_delete(HgfsReqCtx *ctx, bool is_dir_op,
                               size_t *reply_len)
{
    bool use_handle = false;
    uint32_t fid = HGFS_INVALID_HANDLE;
    const char *cp_name = NULL;
    size_t cp_len = 0;
    char *target_path = NULL;
    bool target_ro = false;
    bool is_v3 = (ctx->op == HGFS_OP_DELETE_FILE_V3 ||
                  ctx->op == HGFS_OP_DELETE_DIR_V3);
    bool is_v2 = (ctx->op == HGFS_OP_DELETE_FILE_V2 ||
                  ctx->op == HGFS_OP_DELETE_DIR_V2);
    int rc;

    if (is_v3) {
        const HgfsRequestDeleteV3 *req =
            (const HgfsRequestDeleteV3 *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        if (!hgfs_unpack_name_v3(&req->file_name,
                                 ctx->payload_size - sizeof(*req),
                                 &use_handle, &fid, &cp_name, &cp_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        if (ldq_le_p(&req->hints) & HGFS_DELETE_HINT_USE_FILE_DESC) {
            use_handle = true;
            fid = ldl_le_p(&req->file_name.fid);
        }
    } else if (is_v2) {
        const HgfsRequestDeleteV2 *req =
            (const HgfsRequestDeleteV2 *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        if (ldq_le_p(&req->hints) & HGFS_DELETE_HINT_USE_FILE_DESC) {
            use_handle = true;
            fid = ldl_le_p(&req->file);
        } else if (!hgfs_unpack_name_v1(&req->file_name,
                                        ctx->payload_size - sizeof(*req),
                                        &cp_name, &cp_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
    } else {
        const HgfsRequestDelete *req = (const HgfsRequestDelete *)ctx->payload;
        if (ctx->payload_size < sizeof(*req) ||
            !hgfs_unpack_name_v1(&req->file_name,
                                 ctx->payload_size - sizeof(*req),
                                 &cp_name, &cp_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
    }

    if (use_handle) {
        HgfsOpenFile *of = hgfs_find_file(ctx->hgfs, fid);
        const HgfsShare *sh;
        if (!of) {
            return hgfs_build_reply(ctx, HGFS_STATUS_INVALID_HANDLE, NULL, 0,
                                    reply_len);
        }
        if (of->is_share_root) {
            return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                    reply_len);
        }
        sh = hgfs_find_share(ctx->hgfs, of->share_name, strlen(of->share_name));
        target_ro = (!sh || sh->read_only);
        target_path = g_strdup(of->host_path);
    } else {
        HgfsResolvedPath rp;
        uint32_t st_code = hgfs_resolve_cpname(ctx->hgfs, cp_name, cp_len,
                                               false, &rp);
        if (st_code != HGFS_STATUS_SUCCESS) {
            return hgfs_build_reply(ctx, st_code, NULL, 0, reply_len);
        }
        if (rp.kind != HGFS_PATH_IN_SHARE) {
            hgfs_resolved_free(&rp);
            return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                    reply_len);
        }
        target_ro = rp.share->read_only;
        target_path = rp.host_path;
    }

    if (target_ro) {
        g_free(target_path);
        return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                reply_len);
    }

    rc = is_dir_op ? rmdir(target_path) : unlink(target_path);
    if (rc != 0) {
        int saved_errno = errno;
        if (is_dir_op && saved_errno == EEXIST) {
            saved_errno = ENOTEMPTY;
        }
        g_free(target_path);
        return hgfs_build_reply(ctx, hgfs_errno_to_status(saved_errno),
                                NULL, 0, reply_len);
    }

    g_free(target_path);
    if (is_v3) {
        HgfsReplyDeleteV3 rep = { 0 };
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    }
    return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, NULL, 0, reply_len);
}

static void hgfs_update_open_paths_after_rename(VMPortHgfsState *hgfs,
                                                const char *old_path,
                                                const char *new_path)
{
    GHashTableIter iter;
    gpointer key, val;

    g_hash_table_iter_init(&iter, hgfs->files);
    while (g_hash_table_iter_next(&iter, &key, &val)) {
        HgfsOpenFile *of = val;
        if (of->host_path && strcmp(of->host_path, old_path) == 0) {
            g_free(of->host_path);
            of->host_path = g_strdup(new_path);
        }
    }
}

static uint8_t *hgfs_op_rename(HgfsReqCtx *ctx, size_t *reply_len)
{
    uint64_t hints = 0;
    bool src_use_handle = false;
    bool dst_use_handle = false;
    uint32_t src_fid = HGFS_INVALID_HANDLE;
    uint32_t dst_fid = HGFS_INVALID_HANDLE;
    const char *old_cp = NULL;
    size_t old_len = 0;
    const char *new_cp = NULL;
    size_t new_len = 0;
    char *old_path = NULL;
    char *new_path = NULL;
    bool src_ro = false;
    bool dst_ro = false;
    struct stat st;

    if (ctx->op == HGFS_OP_RENAME_V3) {
        const HgfsRequestRenameV3 *req =
            (const HgfsRequestRenameV3 *)ctx->payload;
        size_t extra;
        const HgfsFileNameV3 *new_fn;

        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        extra = ctx->payload_size - sizeof(*req);
        hints = ldq_le_p(&req->hints);

        if (!hgfs_unpack_name_v3(&req->old_name, extra, &src_use_handle,
                                 &src_fid, &old_cp, &old_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        if (src_use_handle) {
            hints |= HGFS_RENAME_HINT_USE_SRCFILE_DESC;
            new_fn = &req->new_name;
        } else {
            new_fn = (const HgfsFileNameV3 *)(req->old_name.name + 1 + old_len);
            extra -= old_len;
        }
        if (!hgfs_unpack_name_v3(new_fn, extra, &dst_use_handle,
                                 &dst_fid, &new_cp, &new_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        if (dst_use_handle) {
            hints |= HGFS_RENAME_HINT_USE_TARGETFILE_DESC;
        }
    } else if (ctx->op == HGFS_OP_RENAME_V2) {
        const HgfsRequestRenameV2 *req =
            (const HgfsRequestRenameV2 *)ctx->payload;
        size_t extra;
        const HgfsFileName *new_fn;

        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        extra = ctx->payload_size - sizeof(*req);
        hints = ldq_le_p(&req->hints);
        src_use_handle = (hints & HGFS_RENAME_HINT_USE_SRCFILE_DESC) != 0;
        dst_use_handle = (hints & HGFS_RENAME_HINT_USE_TARGETFILE_DESC) != 0;

        if (src_use_handle) {
            src_fid = ldl_le_p(&req->src_file);
            new_fn = &req->new_name;
        } else {
            if (!hgfs_unpack_name_v1(&req->old_name, extra, &old_cp, &old_len)) {
                return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL,
                                        0, reply_len);
            }
            new_fn = (const HgfsFileName *)(req->old_name.name + 1 + old_len);
            extra -= old_len;
        }
        if (dst_use_handle) {
            dst_fid = ldl_le_p(&req->target_file);
        } else if (!hgfs_unpack_name_v1(new_fn, extra, &new_cp, &new_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
    } else {
        const HgfsRequestRename *req = (const HgfsRequestRename *)ctx->payload;
        size_t extra;
        const HgfsFileName *new_fn;

        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        extra = ctx->payload_size - sizeof(*req);
        if (!hgfs_unpack_name_v1(&req->old_name, extra, &old_cp, &old_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        new_fn = (const HgfsFileName *)(req->old_name.name + 1 + old_len);
        extra -= old_len;
        if (!hgfs_unpack_name_v1(new_fn, extra, &new_cp, &new_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
    }

    if (src_use_handle) {
        HgfsOpenFile *of = hgfs_find_file(ctx->hgfs, src_fid);
        const HgfsShare *sh;
        if (!of) {
            return hgfs_build_reply(ctx, HGFS_STATUS_INVALID_HANDLE, NULL, 0,
                                    reply_len);
        }
        if (of->is_share_root) {
            return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                    reply_len);
        }
        sh = hgfs_find_share(ctx->hgfs, of->share_name, strlen(of->share_name));
        src_ro = (sh && sh->read_only);
        old_path = g_strdup(of->host_path);
    } else {
        HgfsResolvedPath rp;
        uint32_t st_code = hgfs_resolve_cpname(ctx->hgfs, old_cp, old_len,
                                               false, &rp);
        if (st_code != HGFS_STATUS_SUCCESS) {
            return hgfs_build_reply(ctx, st_code, NULL, 0, reply_len);
        }
        if (rp.kind != HGFS_PATH_IN_SHARE) {
            hgfs_resolved_free(&rp);
            return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                    reply_len);
        }
        src_ro = rp.share->read_only;
        old_path = rp.host_path;
    }

    if (dst_use_handle) {
        HgfsOpenFile *of = hgfs_find_file(ctx->hgfs, dst_fid);
        const HgfsShare *sh;
        if (!of) {
            g_free(old_path);
            return hgfs_build_reply(ctx, HGFS_STATUS_INVALID_HANDLE, NULL, 0,
                                    reply_len);
        }
        if (of->is_share_root) {
            g_free(old_path);
            return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                    reply_len);
        }
        sh = hgfs_find_share(ctx->hgfs, of->share_name, strlen(of->share_name));
        dst_ro = (sh && sh->read_only);
        new_path = g_strdup(of->host_path);
    } else {
        HgfsResolvedPath rp;
        uint32_t st_code = hgfs_resolve_cpname(ctx->hgfs, new_cp, new_len,
                                               true, &rp);
        if (st_code != HGFS_STATUS_SUCCESS) {
            g_free(old_path);
            return hgfs_build_reply(ctx, st_code, NULL, 0, reply_len);
        }
        if (rp.kind != HGFS_PATH_IN_SHARE) {
            g_free(old_path);
            hgfs_resolved_free(&rp);
            return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                    reply_len);
        }
        dst_ro = rp.share->read_only;
        new_path = rp.host_path;
    }

    if (src_ro || dst_ro) {
        g_free(old_path);
        g_free(new_path);
        return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                reply_len);
    }

    if ((hints & HGFS_RENAME_HINT_NO_REPLACE_EXISTING) &&
        strcmp(old_path, new_path) != 0 &&
        lstat(new_path, &st) == 0) {
        /* Allow case-only rename on case-insensitive filesystems (same inode). */
        struct stat old_st;
        if (lstat(old_path, &old_st) != 0 ||
            old_st.st_ino != st.st_ino || old_st.st_dev != st.st_dev) {
            g_free(old_path);
            g_free(new_path);
            return hgfs_build_reply(ctx, HGFS_STATUS_FILE_EXISTS, NULL, 0,
                                    reply_len);
        }
    }

    if (rename(old_path, new_path) != 0) {
        uint32_t err_st = hgfs_errno_to_status(errno);
        g_free(old_path);
        g_free(new_path);
        return hgfs_build_reply(ctx, err_st, NULL, 0, reply_len);
    }

    hgfs_update_open_paths_after_rename(ctx->hgfs, old_path, new_path);
    g_free(old_path);
    g_free(new_path);

    if (ctx->op == HGFS_OP_RENAME_V3) {
        HgfsReplyRenameV3 rep = { 0 };
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    }
    return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, NULL, 0, reply_len);
}

static uint8_t *hgfs_op_query_volume(HgfsReqCtx *ctx, size_t *reply_len)
{
    const char *cp_name = NULL;
    size_t cp_len = 0;
    HgfsResolvedPath rp;
    uint32_t st_code;
    const char *stat_path = "/";
    struct statvfs vfs;
    uint64_t free_bytes;
    uint64_t total_bytes;

    if (ctx->op == HGFS_OP_QUERY_VOLUME_INFO_V3) {
        const HgfsRequestQueryVolumeV3 *req =
            (const HgfsRequestQueryVolumeV3 *)ctx->payload;
        bool use_handle = false;
        uint32_t fid = HGFS_INVALID_HANDLE;

        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        if (!hgfs_unpack_name_v3(&req->file_name,
                                 ctx->payload_size - sizeof(*req),
                                 &use_handle, &fid, &cp_name, &cp_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        if (use_handle) {
            HgfsOpenFile *of = hgfs_find_file(ctx->hgfs, fid);
            if (!of) {
                return hgfs_build_reply(ctx, HGFS_STATUS_INVALID_HANDLE, NULL,
                                        0, reply_len);
            }
            if (statvfs(of->host_path, &vfs) != 0) {
                return hgfs_build_reply(ctx, hgfs_errno_to_status(errno), NULL,
                                        0, reply_len);
            }
            free_bytes = (uint64_t)vfs.f_bavail * (uint64_t)vfs.f_frsize;
            total_bytes = (uint64_t)vfs.f_blocks * (uint64_t)vfs.f_frsize;
            {
                HgfsReplyQueryVolumeV3 rep = { 0 };
                stq_le_p(&rep.free_bytes, free_bytes);
                stq_le_p(&rep.total_bytes, total_bytes);
                return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep,
                                        sizeof(rep), reply_len);
            }
        }
    } else {
        const HgfsRequestQueryVolume *req =
            (const HgfsRequestQueryVolume *)ctx->payload;
        if (ctx->payload_size < sizeof(*req) ||
            !hgfs_unpack_name_v1(&req->file_name,
                                 ctx->payload_size - sizeof(*req),
                                 &cp_name, &cp_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
    }

    st_code = hgfs_resolve_cpname(ctx->hgfs, cp_name, cp_len, false, &rp);
    if (st_code != HGFS_STATUS_SUCCESS) {
        return hgfs_build_reply(ctx, st_code, NULL, 0, reply_len);
    }

    if (rp.kind == HGFS_PATH_VIRTUAL_ROOT) {
        if (ctx->hgfs->shares->len > 0) {
            stat_path = g_array_index(ctx->hgfs->shares, HgfsShare, 0).real_root;
        }
    } else {
        stat_path = rp.host_path;
    }

    if (statvfs(stat_path, &vfs) != 0) {
        uint32_t err_st = hgfs_errno_to_status(errno);
        hgfs_resolved_free(&rp);
        return hgfs_build_reply(ctx, err_st, NULL, 0, reply_len);
    }
    hgfs_resolved_free(&rp);

    free_bytes = (uint64_t)vfs.f_bavail * (uint64_t)vfs.f_frsize;
    total_bytes = (uint64_t)vfs.f_blocks * (uint64_t)vfs.f_frsize;

    if (ctx->op == HGFS_OP_QUERY_VOLUME_INFO_V3) {
        HgfsReplyQueryVolumeV3 rep = { 0 };
        stq_le_p(&rep.free_bytes, free_bytes);
        stq_le_p(&rep.total_bytes, total_bytes);
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    } else {
        HgfsReplyQueryVolume rep = { 0 };
        stq_le_p(&rep.free_bytes, free_bytes);
        stq_le_p(&rep.total_bytes, total_bytes);
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    }
}

static uint8_t *hgfs_op_server_lock_change(HgfsReqCtx *ctx, size_t *reply_len)
{
    HgfsReplyServerLockChange rep = { 0 };

    stl_le_p(&rep.server_lock, HGFS_LOCK_NONE);
    return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                            reply_len);
}

/* =========================================================================
 * Main Entry Point & Share Management API
 * ========================================================================= */

static uint8_t *vmport_hgfs_handle_request_locked(VMPortHgfsState *hgfs,
                                                  const uint8_t *req,
                                                  size_t req_len,
                                                  size_t *reply_len)
{
    HgfsReqCtx ctx;
    const HgfsRequest *legacy_req;
    uint32_t raw_op;

    if (!hgfs || !reply_len) {
        return NULL;
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.hgfs = hgfs;
    ctx.session_id = HGFS_INVALID_SESSION_ID;
    ctx.max_packet_size = HGFS_LEGACY_LARGE_PACKET_MAX;

    /*
     * Clients (open-vm-tools HgfsBd_Enabled and Windows vmhgfs.sys) probe
     * whether HGFS is enabled on the host by sending an empty "f " RPCI
     * command (req_len == 0). The host MUST reply with RPCI success ("1 ")
     * carrying a protocol-error HGFS reply packet; replying "0 ..." tells the
     * guest that HGFS is disabled on the host!
     */
    if (!req || req_len < sizeof(HgfsRequest)) {
        if (hgfs->debug) {
            fprintf(stderr, "vmport-hgfs: probe/short packet len=%zu -> "
                    "PROTOCOL_ERROR (RPCI ok)\n", req_len);
        }
        return hgfs_build_reply(&ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                reply_len);
    }

    legacy_req = (const HgfsRequest *)req;
    raw_op = ldl_le_p(&legacy_req->op);

    if (raw_op == HGFS_OP_NEW_HEADER) {
        const HgfsHeader *hdr = (const HgfsHeader *)req;
        uint32_t pkt_sz, hdr_sz;

        if (req_len < sizeof(HgfsHeader)) {
            if (hgfs->debug) {
                fprintf(stderr, "vmport-hgfs: short V4 header len=%zu\n",
                        req_len);
            }
            ctx.session_enabled = true;
            return hgfs_build_reply(&ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        pkt_sz = ldl_le_p(&hdr->packet_size);
        hdr_sz = ldl_le_p(&hdr->header_size);
        if (hdr->version < HGFS_HEADER_VERSION_1 ||
            hdr_sz < sizeof(HgfsHeader) ||
            pkt_sz < hdr_sz ||
            req_len < pkt_sz) {
            ctx.session_enabled = true;
            ctx.req_id = ldl_le_p(&hdr->request_id);
            ctx.op = ldl_le_p(&hdr->op);
            ctx.session_id = ldq_le_p(&hdr->session_id);
            return hgfs_build_reply(&ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }

        ctx.session_enabled = true;
        ctx.session_id = ldq_le_p(&hdr->session_id);
        ctx.req_id = ldl_le_p(&hdr->request_id);
        ctx.op = ldl_le_p(&hdr->op);
        ctx.payload = req + hdr_sz;
        ctx.payload_size = pkt_sz - hdr_sz;

        if (ctx.op != HGFS_OP_CREATE_SESSION_V4) {
            HgfsSession *sess = hgfs_find_session(hgfs, ctx.session_id);
            if (!sess) {
                return hgfs_build_reply(&ctx, HGFS_STATUS_STALE_SESSION,
                                        NULL, 0, reply_len);
            }
            ctx.max_packet_size = sess->max_packet_size;
        }
    } else if (raw_op >= HGFS_OP_OPEN_V3 && raw_op < HGFS_OP_CREATE_SESSION_V4) {
        ctx.session_enabled = false;
        ctx.req_id = ldl_le_p(&legacy_req->id);
        ctx.op = raw_op;
        ctx.payload = req + sizeof(HgfsRequest);
        ctx.payload_size = req_len - sizeof(HgfsRequest);
    } else if (raw_op < HGFS_OP_OPEN_V3) {
        ctx.session_enabled = false;
        ctx.req_id = ldl_le_p(&legacy_req->id);
        ctx.op = raw_op;
        ctx.payload = req;
        ctx.payload_size = req_len;
    } else {
        ctx.req_id = ldl_le_p(&legacy_req->id);
        ctx.op = raw_op;
        return hgfs_build_reply(&ctx, HGFS_STATUS_OPERATION_NOT_SUPPORTED,
                                NULL, 0, reply_len);
    }

    if (hgfs->debug && ctx.op != HGFS_OP_READ_V3 && ctx.op != HGFS_OP_WRITE_V3) {
        fprintf(stderr, "vmport-hgfs: op=%u id=%u v4=%d sess=%" PRIu64 " len=%zu\n",
                ctx.op, ctx.req_id, ctx.session_enabled ? 1 : 0,
                ctx.session_id, ctx.payload_size);
    }

    switch (ctx.op) {
    case HGFS_OP_CREATE_SESSION_V4:
        return hgfs_op_create_session_v4(&ctx, reply_len);
    case HGFS_OP_DESTROY_SESSION_V4:
        return hgfs_op_destroy_session_v4(&ctx, reply_len);
    case HGFS_OP_OPEN:
    case HGFS_OP_OPEN_V2:
    case HGFS_OP_OPEN_V3:
        return hgfs_op_open(&ctx, reply_len);
    case HGFS_OP_READ:
    case HGFS_OP_READ_V3:
        return hgfs_op_read(&ctx, reply_len);
    case HGFS_OP_WRITE:
    case HGFS_OP_WRITE_V3:
        return hgfs_op_write(&ctx, reply_len);
    case HGFS_OP_CLOSE:
    case HGFS_OP_CLOSE_V3:
        return hgfs_op_close(&ctx, reply_len);
    case HGFS_OP_SEARCH_OPEN:
    case HGFS_OP_SEARCH_OPEN_V3:
        return hgfs_op_search_open(&ctx, reply_len);
    case HGFS_OP_SEARCH_READ:
    case HGFS_OP_SEARCH_READ_V2:
    case HGFS_OP_SEARCH_READ_V3:
        return hgfs_op_search_read(&ctx, reply_len);
    case HGFS_OP_SEARCH_CLOSE:
    case HGFS_OP_SEARCH_CLOSE_V3:
        return hgfs_op_search_close(&ctx, reply_len);
    case HGFS_OP_GETATTR:
    case HGFS_OP_GETATTR_V2:
    case HGFS_OP_GETATTR_V3:
        return hgfs_op_getattr(&ctx, reply_len);
    case HGFS_OP_SETATTR:
    case HGFS_OP_SETATTR_V2:
    case HGFS_OP_SETATTR_V3:
        return hgfs_op_setattr(&ctx, reply_len);
    case HGFS_OP_CREATE_DIR:
    case HGFS_OP_CREATE_DIR_V2:
    case HGFS_OP_CREATE_DIR_V3:
        return hgfs_op_create_dir(&ctx, reply_len);
    case HGFS_OP_DELETE_FILE:
    case HGFS_OP_DELETE_FILE_V2:
    case HGFS_OP_DELETE_FILE_V3:
        return hgfs_op_delete(&ctx, false, reply_len);
    case HGFS_OP_DELETE_DIR:
    case HGFS_OP_DELETE_DIR_V2:
    case HGFS_OP_DELETE_DIR_V3:
        return hgfs_op_delete(&ctx, true, reply_len);
    case HGFS_OP_RENAME:
    case HGFS_OP_RENAME_V2:
    case HGFS_OP_RENAME_V3:
        return hgfs_op_rename(&ctx, reply_len);
    case HGFS_OP_QUERY_VOLUME_INFO:
    case HGFS_OP_QUERY_VOLUME_INFO_V3:
        return hgfs_op_query_volume(&ctx, reply_len);
    case HGFS_OP_SERVER_LOCK_CHANGE:
    case HGFS_OP_SERVER_LOCK_CHANGE_V3:
        return hgfs_op_server_lock_change(&ctx, reply_len);
    default:
        return hgfs_build_reply(&ctx, HGFS_STATUS_OPERATION_NOT_SUPPORTED,
                                NULL, 0, reply_len);
    }
}

uint8_t *vmport_hgfs_handle_request(VMPortHgfsState *hgfs,
                                    const uint8_t *req,
                                    size_t req_len,
                                    size_t *reply_len)
{
    uint8_t *reply;

    if (!hgfs || !reply_len) {
        return NULL;
    }
    g_mutex_lock(&hgfs->lock);
    reply = vmport_hgfs_handle_request_locked(hgfs, req, req_len, reply_len);
    g_mutex_unlock(&hgfs->lock);
    return reply;
}

typedef struct HgfsHandleInvalidateCtx {
    const char *share_name;
    bool writable_only;
} HgfsHandleInvalidateCtx;

static gboolean hgfs_match_file_share(gpointer key, gpointer val, gpointer ud)
{
    const HgfsOpenFile *of = val;
    const HgfsHandleInvalidateCtx *ic = ud;

    (void)key;
    if (!of->share_name || g_ascii_strcasecmp(of->share_name, ic->share_name) != 0) {
        return FALSE;
    }
    if (ic->writable_only && of->read_only) {
        return FALSE;
    }
    return TRUE;
}

static void hgfs_invalidate_share_handles_locked(VMPortHgfsState *hgfs,
                                                 const char *share_name,
                                                 bool writable_only)
{
    HgfsHandleInvalidateCtx ic = {
        .share_name = share_name,
        .writable_only = writable_only,
    };

    g_hash_table_foreach_remove(hgfs->files, hgfs_match_file_share, &ic);
    if (!writable_only) {
        /* Clear active search handles so removed shares vanish cleanly. */
        g_hash_table_remove_all(hgfs->searches);
    }
}

void vmport_hgfs_share_snapshot_free(gpointer data)
{
    VMPortHgfsShareSnapshot *snap = data;

    if (!snap) {
        return;
    }
    g_free(snap->name);
    g_free(snap->host_path);
    g_free(snap);
}

bool vmport_hgfs_add_share(VMPortHgfsState *hgfs,
                           const char *name,
                           const char *host_path,
                           bool read_only,
                           Error **errp)
{
    char resolved[PATH_MAX];
    struct stat st;
    guint i;
    HgfsShare sh;

    if (!hgfs || !name || !host_path) {
        error_setg(errp, "HGFS share name and host path are required");
        return false;
    }
    if (!hgfs_component_valid(name, strlen(name)) ||
        !g_utf8_validate(name, -1, NULL)) {
        error_setg(errp, "Invalid HGFS share name: '%s'", name);
        return false;
    }
    if (host_path[0] != '/') {
        error_setg(errp, "HGFS host path must be absolute: '%s'", host_path);
        return false;
    }
    if (realpath(host_path, resolved) == NULL) {
        error_setg_errno(errp, errno, "Cannot resolve HGFS host path '%s'",
                         host_path);
        return false;
    }
    if (stat(resolved, &st) != 0 || !S_ISDIR(st.st_mode)) {
        error_setg(errp, "HGFS host path is not a directory: '%s'", resolved);
        return false;
    }

    g_mutex_lock(&hgfs->lock);

    /* Replace existing share with same name (case-insensitive). */
    for (i = 0; i < hgfs->shares->len; i++) {
        HgfsShare *existing = &g_array_index(hgfs->shares, HgfsShare, i);
        if (g_ascii_strcasecmp(existing->name, name) == 0) {
            bool path_changed = strcmp(existing->real_root, resolved) != 0;
            bool became_ro = (!existing->read_only && read_only);
            if (path_changed) {
                hgfs_invalidate_share_handles_locked(hgfs, existing->name, false);
            } else if (became_ro) {
                hgfs_invalidate_share_handles_locked(hgfs, existing->name, true);
            }
            g_free(existing->name);
            g_free(existing->real_root);
            existing->name = g_strdup(name);
            existing->real_root = g_strdup(resolved);
            existing->real_root_len = strlen(resolved);
            existing->read_only = read_only;
            g_mutex_unlock(&hgfs->lock);
            return true;
        }
    }

    sh.name = g_strdup(name);
    sh.real_root = g_strdup(resolved);
    sh.real_root_len = strlen(resolved);
    sh.read_only = read_only;
    g_array_append_val(hgfs->shares, sh);
    g_mutex_unlock(&hgfs->lock);
    return true;
}

bool vmport_hgfs_remove_share(VMPortHgfsState *hgfs, const char *name)
{
    guint i;

    if (!hgfs || !name) {
        return false;
    }
    g_mutex_lock(&hgfs->lock);
    for (i = 0; i < hgfs->shares->len; i++) {
        const HgfsShare *sh = &g_array_index(hgfs->shares, HgfsShare, i);
        if (g_ascii_strcasecmp(sh->name, name) == 0) {
            hgfs_invalidate_share_handles_locked(hgfs, sh->name, false);
            g_array_remove_index(hgfs->shares, i);
            g_mutex_unlock(&hgfs->lock);
            return true;
        }
    }
    g_mutex_unlock(&hgfs->lock);
    return false;
}

bool vmport_hgfs_set_share_readonly(VMPortHgfsState *hgfs,
                                    const char *name,
                                    bool read_only,
                                    Error **errp)
{
    guint i;

    if (!hgfs || !name) {
        error_setg(errp, "HGFS share name is required");
        return false;
    }
    g_mutex_lock(&hgfs->lock);
    for (i = 0; i < hgfs->shares->len; i++) {
        HgfsShare *sh = &g_array_index(hgfs->shares, HgfsShare, i);
        if (g_ascii_strcasecmp(sh->name, name) == 0) {
            if (!sh->read_only && read_only) {
                hgfs_invalidate_share_handles_locked(hgfs, sh->name, true);
            }
            sh->read_only = read_only;
            g_mutex_unlock(&hgfs->lock);
            return true;
        }
    }
    g_mutex_unlock(&hgfs->lock);
    error_setg(errp, "HGFS share '%s' not found", name);
    return false;
}

void vmport_hgfs_set_enabled(VMPortHgfsState *hgfs, bool enabled)
{
    if (!hgfs) {
        return;
    }
    g_mutex_lock(&hgfs->lock);
    hgfs->enabled = enabled;
    if (!enabled) {
        g_hash_table_remove_all(hgfs->files);
        g_hash_table_remove_all(hgfs->searches);
    }
    if (hgfs->debug) {
        fprintf(stderr, "vmport-hgfs: shared folders %s\n",
                enabled ? "enabled" : "disabled");
    }
    g_mutex_unlock(&hgfs->lock);
}

bool vmport_hgfs_is_enabled(VMPortHgfsState *hgfs)
{
    bool enabled;

    if (!hgfs) {
        return false;
    }
    g_mutex_lock(&hgfs->lock);
    enabled = hgfs->enabled;
    g_mutex_unlock(&hgfs->lock);
    return enabled;
}

size_t vmport_hgfs_share_count(VMPortHgfsState *hgfs)
{
    size_t count;

    if (!hgfs) {
        return 0;
    }
    g_mutex_lock(&hgfs->lock);
    count = hgfs->shares->len;
    g_mutex_unlock(&hgfs->lock);
    return count;
}

bool vmport_hgfs_get_share(const VMPortHgfsState *hgfs,
                           size_t index,
                           const char **name_out,
                           const char **path_out,
                           bool *read_only_out)
{
    const HgfsShare *sh;

    if (!hgfs || index >= hgfs->shares->len) {
        return false;
    }
    sh = &g_array_index(hgfs->shares, HgfsShare, index);
    if (name_out) {
        *name_out = sh->name;
    }
    if (path_out) {
        *path_out = sh->real_root;
    }
    if (read_only_out) {
        *read_only_out = sh->read_only;
    }
    return true;
}

GPtrArray *vmport_hgfs_list_shares(VMPortHgfsState *hgfs)
{
    GPtrArray *out = g_ptr_array_new_with_free_func(
        vmport_hgfs_share_snapshot_free);
    guint i;

    if (!hgfs) {
        return out;
    }
    g_mutex_lock(&hgfs->lock);
    for (i = 0; i < hgfs->shares->len; i++) {
        const HgfsShare *sh = &g_array_index(hgfs->shares, HgfsShare, i);
        VMPortHgfsShareSnapshot *snap = g_new0(VMPortHgfsShareSnapshot, 1);
        snap->name = g_strdup(sh->name);
        snap->host_path = g_strdup(sh->real_root);
        snap->read_only = sh->read_only;
        g_ptr_array_add(out, snap);
    }
    g_mutex_unlock(&hgfs->lock);
    return out;
}

static void hgfs_parse_env_shares(VMPortHgfsState *hgfs, const char *spec)
{
    g_auto(GStrv) items = NULL;
    size_t i;

    if (!spec || spec[0] == '\0') {
        return;
    }

    items = g_strsplit(spec, ";", -1);
    for (i = 0; items[i] != NULL; i++) {
        char *entry = g_strstrip(items[i]);
        char *eq;
        char *name;
        char *path;
        size_t plen;
        bool read_only = false;
        Error *err = NULL;

        if (entry[0] == '\0') {
            continue;
        }
        eq = strchr(entry, '=');
        if (!eq || eq == entry) {
            fprintf(stderr, "vmport-hgfs: ignoring invalid share spec '%s'\n",
                    entry);
            continue;
        }
        *eq = '\0';
        name = g_strstrip(entry);
        path = g_strstrip(eq + 1);
        plen = strlen(path);
        if (plen > 3 && strcmp(path + plen - 3, ":ro") == 0) {
            path[plen - 3] = '\0';
            read_only = true;
        } else if (plen > 3 && strcmp(path + plen - 3, ":rw") == 0) {
            path[plen - 3] = '\0';
            read_only = false;
        }

        if (vmport_hgfs_add_share(hgfs, name, path, read_only, &err)) {
            fprintf(stderr, "vmport-hgfs: share \"%s\" -> \"%s\" (%s)\n",
                    name, path, read_only ? "ro" : "rw");
        } else {
            fprintf(stderr, "vmport-hgfs: failed to add share \"%s\": %s\n",
                    name, error_get_pretty(err));
            error_free(err);
        }
    }
}

VMPortHgfsState *vmport_hgfs_init(void)
{
    VMPortHgfsState *hgfs = g_new0(VMPortHgfsState, 1);
    const char *dbg = g_getenv("VMPORT_HGFS_DEBUG");

    if (!dbg || dbg[0] == '\0') {
        dbg = g_getenv("VMPORT_DEBUG");
    }

    g_mutex_init(&hgfs->lock);
    hgfs->shares = g_array_new(FALSE, TRUE, sizeof(HgfsShare));
    g_array_set_clear_func(hgfs->shares, hgfs_share_clear);
    hgfs->files = g_hash_table_new_full(g_direct_hash, g_direct_equal,
                                        NULL, hgfs_file_free);
    hgfs->searches = g_hash_table_new_full(g_direct_hash, g_direct_equal,
                                           NULL, hgfs_search_free);
    hgfs->next_session_id = 0;
    hgfs->next_file_handle = 1;
    hgfs->next_search_handle = 1;
    hgfs->enabled = g_strcmp0(g_getenv("VMPORT_HGFS_ENABLED"), "0") != 0;
    hgfs->debug = (dbg != NULL && g_strcmp0(dbg, "1") == 0);

    hgfs_parse_env_shares(hgfs, g_getenv("VMPORT_SHARED_FOLDERS"));
    return hgfs;
}

void vmport_hgfs_reset(VMPortHgfsState *hgfs)
{
    if (!hgfs) {
        return;
    }
    g_mutex_lock(&hgfs->lock);
    g_hash_table_remove_all(hgfs->files);
    g_hash_table_remove_all(hgfs->searches);
    memset(hgfs->sessions, 0, sizeof(hgfs->sessions));
    g_mutex_unlock(&hgfs->lock);
}

void vmport_hgfs_destroy(VMPortHgfsState *hgfs)
{
    if (!hgfs) {
        return;
    }
    g_mutex_lock(&hgfs->lock);
    g_hash_table_destroy(hgfs->files);
    g_hash_table_destroy(hgfs->searches);
    g_array_free(hgfs->shares, TRUE);
    g_mutex_unlock(&hgfs->lock);
    g_mutex_clear(&hgfs->lock);
    g_free(hgfs);
}
