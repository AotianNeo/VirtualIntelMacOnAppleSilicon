/*
 * VMware HGFS (Host-Guest File System) server over VMPort RPCI ("f ").
 *
 * Implements the official VMware HGFS v1/v2/v3/v4 wire protocol compatible
 * with unmodified VMware Tools vmhgfs.sys (Win7 10.3.10+ and Win10/11/2022
 * 13.x), exposing host folders at \\vmware-host\Shared Folders\<ShareName>.
 *
 * Self-contained POSIX/pthread C17 implementation (zero QEMU/GLib deps).
 */

#include "VIMHGFSServer.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>
#include <unistd.h>

#define VIM_HGFS_PACKED __attribute__((packed))
#define VIM_HGFS_MIN(a, b) ((a) < (b) ? (a) : (b))
#define VIM_HGFS_ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

/* =========================================================================
 * Little-Endian Unaligned Load/Store Helpers
 * ========================================================================= */

static inline uint32_t hgfs_ld32_le(const void *ptr)
{
    uint32_t v;
    memcpy(&v, ptr, sizeof(v));
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && \
    (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
    return __builtin_bswap32(v);
#else
    return v;
#endif
}

static inline uint64_t hgfs_ld64_le(const void *ptr)
{
    uint64_t v;
    memcpy(&v, ptr, sizeof(v));
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && \
    (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
    return __builtin_bswap64(v);
#else
    return v;
#endif
}

static inline void hgfs_st32_le(void *ptr, uint32_t v)
{
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && \
    (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
    v = __builtin_bswap32(v);
#endif
    memcpy(ptr, &v, sizeof(v));
}

static inline void hgfs_st64_le(void *ptr, uint64_t v)
{
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && \
    (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
    v = __builtin_bswap64(v);
#endif
    memcpy(ptr, &v, sizeof(v));
}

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
typedef struct VIM_HGFS_PACKED HgfsRequest {
    uint32_t id;
    uint32_t op;
} HgfsRequest;

typedef struct VIM_HGFS_PACKED HgfsReply {
    uint32_t id;
    uint32_t status;
} HgfsReply;

typedef struct VIM_HGFS_PACKED HgfsHeader {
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

typedef struct VIM_HGFS_PACKED HgfsOpCapability {
    uint32_t op;
    uint32_t flags;
} HgfsOpCapability;

typedef struct VIM_HGFS_PACKED HgfsRequestCreateSessionV4 {
    uint32_t num_capabilities;
    uint32_t max_packet_size;
    uint32_t flags;
    uint32_t reserved;
    HgfsOpCapability capabilities[1];
} HgfsRequestCreateSessionV4;

typedef struct VIM_HGFS_PACKED HgfsReplyCreateSessionV4 {
    uint64_t session_id;
    uint32_t num_capabilities;
    uint32_t max_packet_size;
    uint32_t identity_offset;
    uint32_t flags;
    uint32_t reserved;
    HgfsOpCapability capabilities[1];
} HgfsReplyCreateSessionV4;

typedef struct VIM_HGFS_PACKED HgfsReplyDestroySessionV4 {
    uint64_t reserved;
} HgfsReplyDestroySessionV4;

typedef struct VIM_HGFS_PACKED HgfsAttr {
    uint32_t type;
    uint64_t size;
    uint64_t creation_time;
    uint64_t access_time;
    uint64_t write_time;
    uint64_t attr_change_time;
    uint8_t  permissions;
} HgfsAttr;

typedef struct VIM_HGFS_PACKED HgfsAttrV2 {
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

typedef struct VIM_HGFS_PACKED HgfsFileName {
    uint32_t length;
    char     name[1];
} HgfsFileName;

typedef struct VIM_HGFS_PACKED HgfsFileNameV3 {
    uint32_t length;
    uint32_t flags;
    uint32_t case_type;
    uint32_t fid;
    char     name[1];
} HgfsFileNameV3;

typedef struct VIM_HGFS_PACKED HgfsRequestOpen {
    HgfsRequest  header;
    uint32_t     mode;
    uint32_t     flags;
    uint8_t      permissions;
    HgfsFileName file_name;
} HgfsRequestOpen;

typedef struct VIM_HGFS_PACKED HgfsRequestOpenV2 {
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

typedef struct VIM_HGFS_PACKED HgfsRequestOpenV3 {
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

typedef struct VIM_HGFS_PACKED HgfsReplyOpen {
    HgfsReply header;
    uint32_t  file;
} HgfsReplyOpen;

typedef struct VIM_HGFS_PACKED HgfsReplyOpenV2 {
    HgfsReply header;
    uint32_t  file;
    uint32_t  acquired_lock;
} HgfsReplyOpenV2;

typedef struct VIM_HGFS_PACKED HgfsReplyOpenV3 {
    uint32_t file;
    uint32_t acquired_lock;
    uint32_t flags;
    uint32_t reserved;
} HgfsReplyOpenV3;

typedef struct VIM_HGFS_PACKED HgfsRequestRead {
    HgfsRequest header;
    uint32_t    file;
    uint64_t    offset;
    uint32_t    required_size;
} HgfsRequestRead;

typedef struct VIM_HGFS_PACKED HgfsReplyRead {
    HgfsReply header;
    uint32_t  actual_size;
    char      payload[1];
} HgfsReplyRead;

typedef struct VIM_HGFS_PACKED HgfsRequestReadV3 {
    uint32_t file;
    uint64_t offset;
    uint32_t required_size;
    uint64_t reserved;
} HgfsRequestReadV3;

typedef struct VIM_HGFS_PACKED HgfsReplyReadV3 {
    uint32_t actual_size;
    uint64_t reserved;
    char     payload[1];
} HgfsReplyReadV3;

typedef struct VIM_HGFS_PACKED HgfsRequestWrite {
    HgfsRequest header;
    uint32_t    file;
    uint8_t     flags;
    uint64_t    offset;
    uint32_t    required_size;
    char        payload[1];
} HgfsRequestWrite;

typedef struct VIM_HGFS_PACKED HgfsReplyWrite {
    HgfsReply header;
    uint32_t  actual_size;
} HgfsReplyWrite;

typedef struct VIM_HGFS_PACKED HgfsRequestWriteV3 {
    uint32_t file;
    uint8_t  flags;
    uint64_t offset;
    uint32_t required_size;
    uint64_t reserved;
    char     payload[1];
} HgfsRequestWriteV3;

typedef struct VIM_HGFS_PACKED HgfsReplyWriteV3 {
    uint32_t actual_size;
    uint64_t reserved;
} HgfsReplyWriteV3;

typedef struct VIM_HGFS_PACKED HgfsRequestClose {
    HgfsRequest header;
    uint32_t    file;
} HgfsRequestClose;

typedef struct VIM_HGFS_PACKED HgfsRequestCloseV3 {
    uint32_t file;
    uint64_t reserved;
} HgfsRequestCloseV3;

typedef struct VIM_HGFS_PACKED HgfsReplyCloseV3 {
    uint64_t reserved;
} HgfsReplyCloseV3;

typedef struct VIM_HGFS_PACKED HgfsRequestSearchOpen {
    HgfsRequest  header;
    HgfsFileName dir_name;
} HgfsRequestSearchOpen;

typedef struct VIM_HGFS_PACKED HgfsRequestSearchOpenV3 {
    uint64_t       reserved;
    HgfsFileNameV3 dir_name;
} HgfsRequestSearchOpenV3;

typedef struct VIM_HGFS_PACKED HgfsReplySearchOpen {
    HgfsReply header;
    uint32_t  search;
} HgfsReplySearchOpen;

typedef struct VIM_HGFS_PACKED HgfsReplySearchOpenV3 {
    uint32_t search;
    uint64_t reserved;
} HgfsReplySearchOpenV3;

typedef struct VIM_HGFS_PACKED HgfsRequestSearchRead {
    HgfsRequest header;
    uint32_t    search;
    uint32_t    offset;
} HgfsRequestSearchRead;

typedef struct VIM_HGFS_PACKED HgfsRequestSearchReadV3 {
    uint32_t search;
    uint32_t offset;
    uint32_t flags;
    uint64_t reserved;
} HgfsRequestSearchReadV3;

typedef struct VIM_HGFS_PACKED HgfsReplySearchRead {
    HgfsReply    header;
    HgfsAttr     attr;
    HgfsFileName file_name;
} HgfsReplySearchRead;

typedef struct VIM_HGFS_PACKED HgfsReplySearchReadV2 {
    HgfsReply    header;
    HgfsAttrV2   attr;
    HgfsFileName file_name;
} HgfsReplySearchReadV2;

typedef struct VIM_HGFS_PACKED HgfsDirEntry {
    uint32_t       next_entry;
    HgfsAttrV2     attr;
    HgfsFileNameV3 file_name;
    uint8_t        pad[3];
} HgfsDirEntry;

typedef struct VIM_HGFS_PACKED HgfsReplySearchReadV3 {
    uint64_t count;
    uint64_t reserved;
    char     payload[1];
} HgfsReplySearchReadV3;

typedef struct VIM_HGFS_PACKED HgfsRequestSearchClose {
    HgfsRequest header;
    uint32_t    search;
} HgfsRequestSearchClose;

typedef struct VIM_HGFS_PACKED HgfsRequestSearchCloseV3 {
    uint32_t search;
    uint64_t reserved;
} HgfsRequestSearchCloseV3;

typedef struct VIM_HGFS_PACKED HgfsReplySearchCloseV3 {
    uint64_t reserved;
} HgfsReplySearchCloseV3;

typedef struct VIM_HGFS_PACKED HgfsRequestGetattr {
    HgfsRequest  header;
    HgfsFileName file_name;
} HgfsRequestGetattr;

typedef struct VIM_HGFS_PACKED HgfsRequestGetattrV2 {
    HgfsRequest  header;
    uint64_t     hints;
    uint32_t     file;
    HgfsFileName file_name;
} HgfsRequestGetattrV2;

typedef struct VIM_HGFS_PACKED HgfsRequestGetattrV3 {
    uint64_t       hints;
    uint64_t       reserved;
    HgfsFileNameV3 file_name;
} HgfsRequestGetattrV3;

typedef struct VIM_HGFS_PACKED HgfsReplyGetattr {
    HgfsReply header;
    HgfsAttr  attr;
} HgfsReplyGetattr;

typedef struct VIM_HGFS_PACKED HgfsReplyGetattrV2 {
    HgfsReply    header;
    HgfsAttrV2   attr;
    HgfsFileName symlink_target;
} HgfsReplyGetattrV2;

typedef struct VIM_HGFS_PACKED HgfsReplyGetattrV3 {
    HgfsAttrV2     attr;
    uint64_t       reserved;
    HgfsFileNameV3 symlink_target;
} HgfsReplyGetattrV3;

typedef struct VIM_HGFS_PACKED HgfsRequestSetattr {
    HgfsRequest  header;
    uint8_t      update;
    HgfsAttr     attr;
    HgfsFileName file_name;
} HgfsRequestSetattr;

typedef struct VIM_HGFS_PACKED HgfsRequestSetattrV2 {
    HgfsRequest  header;
    uint64_t     hints;
    HgfsAttrV2   attr;
    uint32_t     file;
    HgfsFileName file_name;
} HgfsRequestSetattrV2;

typedef struct VIM_HGFS_PACKED HgfsRequestSetattrV3 {
    uint64_t       hints;
    HgfsAttrV2     attr;
    uint64_t       reserved;
    HgfsFileNameV3 file_name;
} HgfsRequestSetattrV3;

typedef struct VIM_HGFS_PACKED HgfsReplySetattrV3 {
    uint64_t reserved;
} HgfsReplySetattrV3;

typedef struct VIM_HGFS_PACKED HgfsRequestCreateDir {
    HgfsRequest  header;
    uint8_t      permissions;
    HgfsFileName file_name;
} HgfsRequestCreateDir;

typedef struct VIM_HGFS_PACKED HgfsRequestCreateDirV2 {
    HgfsRequest  header;
    uint64_t     mask;
    uint8_t      special_perms;
    uint8_t      owner_perms;
    uint8_t      group_perms;
    uint8_t      other_perms;
    HgfsFileName file_name;
} HgfsRequestCreateDirV2;

typedef struct VIM_HGFS_PACKED HgfsRequestCreateDirV3 {
    uint64_t       mask;
    uint8_t        special_perms;
    uint8_t        owner_perms;
    uint8_t        group_perms;
    uint8_t        other_perms;
    uint64_t       file_attr;
    HgfsFileNameV3 file_name;
} HgfsRequestCreateDirV3;

typedef struct VIM_HGFS_PACKED HgfsReplyCreateDirV3 {
    uint64_t reserved;
} HgfsReplyCreateDirV3;

typedef struct VIM_HGFS_PACKED HgfsRequestDelete {
    HgfsRequest  header;
    HgfsFileName file_name;
} HgfsRequestDelete;

typedef struct VIM_HGFS_PACKED HgfsRequestDeleteV2 {
    HgfsRequest  header;
    uint64_t     hints;
    uint32_t     file;
    HgfsFileName file_name;
} HgfsRequestDeleteV2;

typedef struct VIM_HGFS_PACKED HgfsRequestDeleteV3 {
    uint64_t       hints;
    uint64_t       reserved;
    HgfsFileNameV3 file_name;
} HgfsRequestDeleteV3;

typedef struct VIM_HGFS_PACKED HgfsReplyDeleteV3 {
    uint64_t reserved;
} HgfsReplyDeleteV3;

typedef struct VIM_HGFS_PACKED HgfsRequestRename {
    HgfsRequest  header;
    HgfsFileName old_name;
    HgfsFileName new_name;
} HgfsRequestRename;

typedef struct VIM_HGFS_PACKED HgfsRequestRenameV2 {
    HgfsRequest  header;
    uint64_t     hints;
    uint32_t     src_file;
    uint32_t     target_file;
    HgfsFileName old_name;
    HgfsFileName new_name;
} HgfsRequestRenameV2;

typedef struct VIM_HGFS_PACKED HgfsRequestRenameV3 {
    uint64_t       hints;
    uint64_t       reserved;
    HgfsFileNameV3 old_name;
    HgfsFileNameV3 new_name;
} HgfsRequestRenameV3;

typedef struct VIM_HGFS_PACKED HgfsReplyRenameV3 {
    uint64_t reserved;
} HgfsReplyRenameV3;

typedef struct VIM_HGFS_PACKED HgfsRequestQueryVolume {
    HgfsRequest  header;
    HgfsFileName file_name;
} HgfsRequestQueryVolume;

typedef struct VIM_HGFS_PACKED HgfsReplyQueryVolume {
    HgfsReply header;
    uint64_t  free_bytes;
    uint64_t  total_bytes;
} HgfsReplyQueryVolume;

typedef struct VIM_HGFS_PACKED HgfsRequestQueryVolumeV3 {
    uint64_t       reserved;
    HgfsFileNameV3 file_name;
} HgfsRequestQueryVolumeV3;

typedef struct VIM_HGFS_PACKED HgfsReplyQueryVolumeV3 {
    uint64_t free_bytes;
    uint64_t total_bytes;
    uint64_t reserved;
} HgfsReplyQueryVolumeV3;

typedef struct VIM_HGFS_PACKED HgfsRequestServerLockChange {
    HgfsRequest header;
    uint32_t    file;
    uint32_t    new_server_lock;
} HgfsRequestServerLockChange;

typedef struct VIM_HGFS_PACKED HgfsReplyServerLockChange {
    HgfsReply header;
    uint32_t  server_lock;
} HgfsReplyServerLockChange;

/* Wire-layout sanity assertions against open-vm-tools hgfsProto.h */
_Static_assert(sizeof(HgfsRequest) == 8, "HgfsRequest size");
_Static_assert(sizeof(HgfsReply) == 8, "HgfsReply size");
_Static_assert(sizeof(HgfsHeader) == 52, "HgfsHeader size");
_Static_assert(sizeof(HgfsAttr) == 45, "HgfsAttr size");
_Static_assert(sizeof(HgfsAttrV2) == 104, "HgfsAttrV2 size");
_Static_assert(sizeof(HgfsFileName) == 5, "HgfsFileName size");
_Static_assert(sizeof(HgfsFileNameV3) == 17, "HgfsFileNameV3 size");
_Static_assert(sizeof(HgfsDirEntry) == 128, "HgfsDirEntry size");
_Static_assert(sizeof(HgfsReplyReadV3) == 13, "HgfsReplyReadV3 size");
_Static_assert(sizeof(HgfsRequestWriteV3) == 26, "HgfsRequestWriteV3 size");
_Static_assert(sizeof(HgfsReplySearchReadV3) == 17, "HgfsReplySearchReadV3 size");
_Static_assert(sizeof(HgfsReplyGetattrV3) == 129, "HgfsReplyGetattrV3 size");
_Static_assert(sizeof(HgfsReplyQueryVolumeV3) == 24, "HgfsReplyQueryVolumeV3 size");

/* =========================================================================
 * Pure-C Utility Helpers (Memory, Strings, UTF-8, Handle Hash Table)
 * ========================================================================= */

static void hgfs_set_err(char *errbuf, size_t errsz, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

static void hgfs_set_err(char *errbuf, size_t errsz, const char *fmt, ...)
{
    va_list ap;

    if (!errbuf || errsz == 0) {
        return;
    }
    va_start(ap, fmt);
    vsnprintf(errbuf, errsz, fmt, ap);
    va_end(ap);
}

static char *hgfs_strdup(const char *s)
{
    size_t len;
    char *copy;

    if (!s) {
        return NULL;
    }
    len = strlen(s);
    copy = malloc(len + 1);
    if (copy) {
        memcpy(copy, s, len + 1);
    }
    return copy;
}

static char *hgfs_strndup(const char *s, size_t n)
{
    size_t len = 0;
    char *copy;

    if (!s) {
        return NULL;
    }
    while (len < n && s[len] != '\0') {
        len++;
    }
    copy = malloc(len + 1);
    if (copy) {
        memcpy(copy, s, len);
        copy[len] = '\0';
    }
    return copy;
}

static int hgfs_ascii_tolower(int c)
{
    if (c >= 'A' && c <= 'Z') {
        return c - 'A' + 'a';
    }
    return c;
}

static int hgfs_ascii_strcasecmp(const char *a, const char *b)
{
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;

    while (*pa && *pb) {
        int ca = hgfs_ascii_tolower(*pa);
        int cb = hgfs_ascii_tolower(*pb);
        if (ca != cb) {
            return ca - cb;
        }
        pa++;
        pb++;
    }
    return hgfs_ascii_tolower(*pa) - hgfs_ascii_tolower(*pb);
}

static int hgfs_ascii_strncasecmp(const char *a, const char *b, size_t n)
{
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;

    for (size_t i = 0; i < n; i++) {
        int ca = hgfs_ascii_tolower(pa[i]);
        int cb = hgfs_ascii_tolower(pb[i]);
        if (ca != cb) {
            return ca - cb;
        }
        if (pa[i] == '\0') {
            return 0;
        }
    }
    return 0;
}

static char *hgfs_strstrip(char *s)
{
    size_t len;

    while (*s && isspace((unsigned char)*s)) {
        s++;
    }
    len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

static char *hgfs_path_join(const char *dir, const char *leaf)
{
    size_t dlen = strlen(dir);
    size_t llen = strlen(leaf);
    bool need_slash = (dlen > 0 && dir[dlen - 1] != '/');
    char *out = malloc(dlen + (need_slash ? 1u : 0u) + llen + 1u);

    if (!out) {
        return NULL;
    }
    memcpy(out, dir, dlen);
    if (need_slash) {
        out[dlen] = '/';
        memcpy(out + dlen + 1, leaf, llen + 1);
    } else {
        memcpy(out + dlen, leaf, llen + 1);
    }
    return out;
}

/* RFC 3629 UTF-8 validation */
static bool hgfs_utf8_validate(const char *s, size_t len)
{
    const uint8_t *p = (const uint8_t *)s;
    size_t i = 0;

    if (!s && len > 0) {
        return false;
    }
    while (i < len) {
        uint8_t b0 = p[i];
        if (b0 <= 0x7Fu) {
            i++;
        } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1 >= len || (p[i + 1] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 2;
        } else if (b0 == 0xE0u) {
            if (i + 2 >= len || p[i + 1] < 0xA0u || p[i + 1] > 0xBFu ||
                (p[i + 2] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 3;
        } else if ((b0 >= 0xE1u && b0 <= 0xECu) || (b0 >= 0xEEu && b0 <= 0xEFu)) {
            if (i + 2 >= len || (p[i + 1] & 0xC0u) != 0x80u ||
                (p[i + 2] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 3;
        } else if (b0 == 0xEDu) {
            /* Reject UTF-16 surrogates U+D800..U+DFFF */
            if (i + 2 >= len || p[i + 1] < 0x80u || p[i + 1] > 0x9Fu ||
                (p[i + 2] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 3;
        } else if (b0 == 0xF0u) {
            if (i + 3 >= len || p[i + 1] < 0x90u || p[i + 1] > 0xBFu ||
                (p[i + 2] & 0xC0u) != 0x80u || (p[i + 3] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 4;
        } else if (b0 >= 0xF1u && b0 <= 0xF3u) {
            if (i + 3 >= len || (p[i + 1] & 0xC0u) != 0x80u ||
                (p[i + 2] & 0xC0u) != 0x80u || (p[i + 3] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 4;
        } else if (b0 == 0xF4u) {
            if (i + 3 >= len || p[i + 1] < 0x80u || p[i + 1] > 0x8Fu ||
                (p[i + 2] & 0xC0u) != 0x80u || (p[i + 3] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

/* Open-addressed uint32_t -> void* map (0 = empty, HGFS_INVALID_HANDLE = tombstone). */
typedef struct HgfsHandleEntry {
    uint32_t key;
    void *val;
} HgfsHandleEntry;

typedef void (*HgfsValueFreeFn)(void *val);

typedef struct HgfsHandleMap {
    HgfsHandleEntry *slots;
    size_t cap;
    size_t count;
    size_t used; /* count + tombstones */
    HgfsValueFreeFn free_fn;
} HgfsHandleMap;

static bool hgfs_map_init(HgfsHandleMap *m, size_t initial_cap,
                          HgfsValueFreeFn free_fn)
{
    size_t cap = 64;

    while (cap < initial_cap) {
        cap *= 2;
    }
    m->slots = calloc(cap, sizeof(HgfsHandleEntry));
    if (!m->slots) {
        return false;
    }
    m->cap = cap;
    m->count = 0;
    m->used = 0;
    m->free_fn = free_fn;
    return true;
}

static inline uint32_t hgfs_hash_u32(uint32_t x)
{
    x ^= x >> 16;
    x *= 0x7feb352du;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    x ^= x >> 16;
    return x;
}

static bool hgfs_map_rehash(HgfsHandleMap *m, size_t new_cap)
{
    HgfsHandleEntry *old_slots = m->slots;
    size_t old_cap = m->cap;
    HgfsHandleEntry *new_slots = calloc(new_cap, sizeof(HgfsHandleEntry));

    if (!new_slots) {
        return false;
    }
    m->slots = new_slots;
    m->cap = new_cap;
    m->used = 0;
    size_t mask = new_cap - 1;

    for (size_t i = 0; i < old_cap; i++) {
        uint32_t k = old_slots[i].key;
        if (k != 0 && k != HGFS_INVALID_HANDLE) {
            size_t idx = hgfs_hash_u32(k) & mask;
            while (new_slots[idx].key != 0) {
                idx = (idx + 1) & mask;
            }
            new_slots[idx] = old_slots[i];
            m->used++;
        }
    }
    free(old_slots);
    return true;
}

static void *hgfs_map_lookup(const HgfsHandleMap *m, uint32_t key)
{
    if (!m || !m->slots || key == 0 || key == HGFS_INVALID_HANDLE) {
        return NULL;
    }
    size_t mask = m->cap - 1;
    size_t idx = hgfs_hash_u32(key) & mask;
    for (size_t step = 0; step < m->cap; step++) {
        uint32_t k = m->slots[idx].key;
        if (k == 0) {
            return NULL;
        }
        if (k == key) {
            return m->slots[idx].val;
        }
        idx = (idx + 1) & mask;
    }
    return NULL;
}

static bool hgfs_map_insert(HgfsHandleMap *m, uint32_t key, void *val)
{
    if (!m || key == 0 || key == HGFS_INVALID_HANDLE) {
        return false;
    }
    if ((m->used + 1) * 10 >= m->cap * 7) {
        size_t next_cap = (m->count * 2 >= m->cap) ? m->cap * 2 : m->cap;
        if (!hgfs_map_rehash(m, next_cap)) {
            return false;
        }
    }
    size_t mask = m->cap - 1;
    size_t idx = hgfs_hash_u32(key) & mask;
    size_t first_tomb = SIZE_MAX;

    for (size_t step = 0; step < m->cap; step++) {
        uint32_t k = m->slots[idx].key;
        if (k == 0) {
            size_t target = (first_tomb != SIZE_MAX) ? first_tomb : idx;
            if (first_tomb == SIZE_MAX) {
                m->used++;
            }
            m->slots[target].key = key;
            m->slots[target].val = val;
            m->count++;
            return true;
        }
        if (k == key) {
            if (m->free_fn && m->slots[idx].val != val) {
                m->free_fn(m->slots[idx].val);
            }
            m->slots[idx].val = val;
            return true;
        }
        if (k == HGFS_INVALID_HANDLE && first_tomb == SIZE_MAX) {
            first_tomb = idx;
        }
        idx = (idx + 1) & mask;
    }
    return false;
}

static bool hgfs_map_remove(HgfsHandleMap *m, uint32_t key)
{
    if (!m || !m->slots || key == 0 || key == HGFS_INVALID_HANDLE) {
        return false;
    }
    size_t mask = m->cap - 1;
    size_t idx = hgfs_hash_u32(key) & mask;

    for (size_t step = 0; step < m->cap; step++) {
        uint32_t k = m->slots[idx].key;
        if (k == 0) {
            return false;
        }
        if (k == key) {
            void *val = m->slots[idx].val;
            m->slots[idx].key = HGFS_INVALID_HANDLE;
            m->slots[idx].val = NULL;
            m->count--;
            if (m->free_fn) {
                m->free_fn(val);
            }
            return true;
        }
        idx = (idx + 1) & mask;
    }
    return false;
}

static void hgfs_map_remove_all(HgfsHandleMap *m)
{
    if (!m || !m->slots) {
        return;
    }
    for (size_t i = 0; i < m->cap; i++) {
        uint32_t k = m->slots[i].key;
        if (k != 0 && k != HGFS_INVALID_HANDLE && m->free_fn) {
            m->free_fn(m->slots[i].val);
        }
        m->slots[i].key = 0;
        m->slots[i].val = NULL;
    }
    m->count = 0;
    m->used = 0;
}

typedef bool (*HgfsMapPredicateFn)(uint32_t key, void *val, void *ud);

static void hgfs_map_remove_matching(HgfsHandleMap *m,
                                     HgfsMapPredicateFn pred,
                                     void *ud)
{
    if (!m || !m->slots) {
        return;
    }
    for (size_t i = 0; i < m->cap; i++) {
        uint32_t k = m->slots[i].key;
        if (k != 0 && k != HGFS_INVALID_HANDLE &&
            pred(k, m->slots[i].val, ud)) {
            void *val = m->slots[i].val;
            m->slots[i].key = HGFS_INVALID_HANDLE;
            m->slots[i].val = NULL;
            m->count--;
            if (m->free_fn) {
                m->free_fn(val);
            }
        }
    }
}

static void hgfs_map_destroy(HgfsHandleMap *m)
{
    if (!m) {
        return;
    }
    hgfs_map_remove_all(m);
    free(m->slots);
    m->slots = NULL;
    m->cap = 0;
}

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
    char *utf8_name;       /* NFC-normalized entry name when normalizer set */
    char *host_path;       /* NULL for virtual root "."/".." */
    bool is_virtual_dot;
    bool read_only;
} HgfsSearchEntry;

typedef struct HgfsSearch {
    uint32_t handle;
    uint64_t session_id;
    bool is_virtual_root;
    HgfsSearchEntry *entries;
    size_t entry_count;
    size_t entry_cap;
} HgfsSearch;

typedef struct HgfsSession {
    uint64_t session_id;
    uint32_t max_packet_size;
    bool active;
} HgfsSession;

struct VIMHGFSServer {
    pthread_mutex_t lock;
    HgfsShare *shares;
    size_t share_count;
    size_t share_cap;
    HgfsHandleMap files;     /* uint32_t handle -> HgfsOpenFile* */
    HgfsHandleMap searches;  /* uint32_t handle -> HgfsSearch* */
    HgfsSession sessions[HGFS_MAX_SESSIONS];
    uint64_t next_session_id;
    uint32_t next_file_handle;
    uint32_t next_search_handle;
    bool enabled;
    bool debug;
    VIMHGFSNormalizeUTF8Fn normalize_utf8;
    void *normalize_opaque;
};

typedef struct HgfsReqCtx {
    VIMHGFSServer *hgfs;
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
    int parent_fd;     /* Valid O_RDONLY|O_DIRECTORY fd for HGFS_PATH_IN_SHARE, else -1 */
    char *leaf_name;   /* Leaf component name for HGFS_PATH_IN_SHARE */
    char *host_path;   /* Full resolved host path for SHARE_ROOT or IN_SHARE */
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
    uint64_t secs = nt / HGFS_NT_TICKS_PER_SEC;
    uint64_t rem = nt % HGFS_NT_TICKS_PER_SEC;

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
    hgfs_st64_le(&attr->mask,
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
    hgfs_st32_le(&attr->type, HGFS_FILE_TYPE_DIRECTORY);
    hgfs_st64_le(&attr->size, 4096);
    hgfs_st64_le(&attr->allocation_size, 4096);
    hgfs_st64_le(&attr->creation_time, now);
    hgfs_st64_le(&attr->access_time, now);
    hgfs_st64_le(&attr->write_time, now);
    hgfs_st64_le(&attr->attr_change_time, now);
    attr->special_perms = 0;
    attr->owner_perms = HGFS_PERM_READ | HGFS_PERM_EXEC;
    attr->group_perms = HGFS_PERM_READ | HGFS_PERM_EXEC;
    attr->other_perms = HGFS_PERM_READ | HGFS_PERM_EXEC;
    hgfs_st64_le(&attr->flags, 0);
    hgfs_st32_le(&attr->effective_perms, HGFS_PERM_READ | HGFS_PERM_EXEC);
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

    hgfs_st64_le(&attr->mask,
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
    hgfs_st32_le(&attr->type, ftype);
    hgfs_st64_le(&attr->size, fsize);
    hgfs_st64_le(&attr->creation_time, hgfs_timespec_to_nt(btime_ts));
    hgfs_st64_le(&attr->access_time, hgfs_timespec_to_nt(atime_ts));
    hgfs_st64_le(&attr->write_time, hgfs_timespec_to_nt(mtime_ts));
    hgfs_st64_le(&attr->attr_change_time, hgfs_timespec_to_nt(ctime_ts));
    attr->special_perms = special_perms;
    attr->owner_perms = owner_perms;
    attr->group_perms = group_perms;
    attr->other_perms = other_perms;
    hgfs_st64_le(&attr->flags, flags);
    hgfs_st64_le(&attr->allocation_size, alloc_size);
    hgfs_st32_le(&attr->user_id, (uint32_t)st->st_uid);
    hgfs_st32_le(&attr->group_id, (uint32_t)st->st_gid);
    hgfs_st64_le(&attr->host_file_id, (uint64_t)st->st_ino);
    hgfs_st32_le(&attr->volume_id, (uint32_t)(st->st_dev ? st->st_dev : 1u));
    hgfs_st32_le(&attr->effective_perms, eff_perms);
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

static void hgfs_file_free(void *data)
{
    HgfsOpenFile *f = data;

    if (!f) {
        return;
    }
    if (f->fd >= 0) {
        close(f->fd);
    }
    free(f->host_path);
    free(f->share_name);
    free(f);
}

static void hgfs_search_free(void *data)
{
    HgfsSearch *s = data;

    if (!s) {
        return;
    }
    for (size_t i = 0; i < s->entry_count; i++) {
        free(s->entries[i].utf8_name);
        free(s->entries[i].host_path);
    }
    free(s->entries);
    free(s);
}

static bool hgfs_search_append(HgfsSearch *s, const HgfsSearchEntry *ent)
{
    if (s->entry_count == s->entry_cap) {
        size_t next_cap = s->entry_cap ? s->entry_cap * 2 : 32;
        HgfsSearchEntry *next = realloc(s->entries,
                                        next_cap * sizeof(HgfsSearchEntry));
        if (!next) {
            return false;
        }
        s->entries = next;
        s->entry_cap = next_cap;
    }
    s->entries[s->entry_count++] = *ent;
    return true;
}

static void hgfs_share_clear(HgfsShare *sh)
{
    free(sh->name);
    free(sh->real_root);
    sh->name = NULL;
    sh->real_root = NULL;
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

static const HgfsShare *hgfs_find_share(const VIMHGFSServer *hgfs,
                                        const char *name,
                                        size_t name_len)
{
    for (size_t i = 0; i < hgfs->share_count; i++) {
        const HgfsShare *sh = &hgfs->shares[i];
        if (strlen(sh->name) == name_len &&
            memcmp(sh->name, name, name_len) == 0) {
            return sh;
        }
    }
    for (size_t i = 0; i < hgfs->share_count; i++) {
        const HgfsShare *sh = &hgfs->shares[i];
        if (strlen(sh->name) == name_len &&
            hgfs_ascii_strncasecmp(sh->name, name, name_len) == 0) {
            return sh;
        }
    }
    return NULL;
}

static bool hgfs_component_valid(const char *comp, size_t len)
{
    if (len == 0) {
        return false;
    }
    if ((len == 1 && comp[0] == '.') ||
        (len == 2 && comp[0] == '.' && comp[1] == '.')) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        if (comp[i] == '/' || comp[i] == '\\' || comp[i] == '\0') {
            return false;
        }
    }
    return true;
}

static char *hgfs_normalize_utf8_name(const VIMHGFSServer *hgfs, const char *raw)
{
    if (!raw) {
        return NULL;
    }
    if (hgfs && hgfs->normalize_utf8 && hgfs_utf8_validate(raw, strlen(raw))) {
        char *norm = hgfs->normalize_utf8(raw, hgfs->normalize_opaque);
        if (norm) {
            return norm;
        }
    }
    return hgfs_strdup(raw);
}

/*
 * Case-insensitive / NFC-normalized directory entry lookup inside dir_fd when
 * an exact lookup returns ENOENT on case-sensitive or NFD/NFC-mixed volumes.
 */
static char *hgfs_find_case_match_in_dir(const VIMHGFSServer *hgfs,
                                         int dir_fd,
                                         const char *target)
{
    int scan_fd = openat(dir_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    DIR *dir;
    struct dirent *de;
    char *target_norm = NULL;
    char *match = NULL;

    if (scan_fd < 0) {
        return NULL;
    }
    dir = fdopendir(scan_fd);
    if (!dir) {
        close(scan_fd);
        return NULL;
    }
    target_norm = hgfs_normalize_utf8_name(hgfs, target);
    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        if (hgfs_ascii_strcasecmp(de->d_name, target) == 0) {
            match = hgfs_strdup(de->d_name);
            break;
        }
        if (target_norm && hgfs->normalize_utf8) {
            char *ent_norm = hgfs_normalize_utf8_name(hgfs, de->d_name);
            bool eq = ent_norm &&
                      hgfs_ascii_strcasecmp(ent_norm, target_norm) == 0;
            free(ent_norm);
            if (eq) {
                match = hgfs_strdup(de->d_name);
                break;
            }
        }
    }
    free(target_norm);
    closedir(dir);
    return match;
}

static void hgfs_resolved_free(HgfsResolvedPath *rp)
{
    if (!rp) {
        return;
    }
    if (rp->parent_fd >= 0) {
        close(rp->parent_fd);
        rp->parent_fd = -1;
    }
    free(rp->leaf_name);
    rp->leaf_name = NULL;
    free(rp->host_path);
    rp->host_path = NULL;
}

/*
 * Resolve an HGFS CPName (NUL-separated UTF-8 path components) inside the
 * configured share sandbox using openat/fstatat per component.
 */
static uint32_t hgfs_resolve_cpname_opts(const VIMHGFSServer *hgfs,
                                         const char *cp_name,
                                         size_t cp_len,
                                         uint32_t case_type,
                                         bool allow_missing_leaf,
                                         bool exact_leaf_case,
                                         HgfsResolvedPath *out)
{
    size_t pos = 0;
    const HgfsShare *share;
    char **comps = NULL;
    size_t ncomps = 0;
    size_t cap_comps = 0;
    char *cur_path = NULL;
    int dir_fd = -1;
    char *leaf_actual = NULL;
    uint32_t status = HGFS_STATUS_SUCCESS;

    memset(out, 0, sizeof(*out));
    out->parent_fd = -1;

    /* Trim any trailing NUL separators sent by clients. */
    while (cp_len > 0 && cp_name[cp_len - 1] == '\0') {
        cp_len--;
    }

    if (cp_len == 0) {
        out->kind = HGFS_PATH_VIRTUAL_ROOT;
        return HGFS_STATUS_SUCCESS;
    }

    /* Validate UTF-8 per component and split on NUL. */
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
            !hgfs_utf8_validate(cp_name + start, clen)) {
            status = HGFS_STATUS_ACCESS_DENIED;
            goto fail;
        }
        if (ncomps == cap_comps) {
            size_t next_cap = cap_comps ? cap_comps * 2 : 8;
            char **next = realloc(comps, next_cap * sizeof(char *));
            if (!next) {
                status = HGFS_STATUS_GENERIC_ERROR;
                goto fail;
            }
            comps = next;
            cap_comps = next_cap;
        }
        comps[ncomps] = hgfs_strndup(cp_name + start, clen);
        if (!comps[ncomps]) {
            status = HGFS_STATUS_GENERIC_ERROR;
            goto fail;
        }
        ncomps++;
    }

    if (ncomps == 0) {
        out->kind = HGFS_PATH_VIRTUAL_ROOT;
        goto cleanup_comps;
    }

    if (!hgfs->enabled) {
        status = HGFS_STATUS_NO_SUCH_FILE_OR_DIR;
        goto fail;
    }

    /* Component 0 is the share name. */
    share = hgfs_find_share(hgfs, comps[0], strlen(comps[0]));
    if (!share) {
        status = HGFS_STATUS_NO_SUCH_FILE_OR_DIR;
        goto fail;
    }

    if (ncomps == 1) {
        out->kind = HGFS_PATH_SHARE_ROOT;
        out->share = share;
        out->host_path = hgfs_strdup(share->real_root);
        if (!out->host_path) {
            status = HGFS_STATUS_GENERIC_ERROR;
            goto fail;
        }
        goto cleanup_comps;
    }

    dir_fd = open(share->real_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd < 0) {
        status = hgfs_errno_to_status(errno);
        goto fail;
    }
    cur_path = hgfs_strdup(share->real_root);
    if (!cur_path) {
        status = HGFS_STATUS_GENERIC_ERROR;
        goto fail;
    }

    /* Walk sub-components step by step with openat/fstatat & symlink containment. */
    for (size_t i = 1; i < ncomps; i++) {
        const char *comp = comps[i];
        char *actual = NULL;
        const char *use_comp = comp;
        bool is_leaf = (i + 1 == ncomps);
        struct stat lst;
        char *next_path = NULL;
        char resolved[PATH_MAX];

        if (fstatat(dir_fd, use_comp, &lst, AT_SYMLINK_NOFOLLOW) != 0) {
            int saved = errno;
            if (saved == ENOENT && case_type != HGFS_FILE_NAME_CASE_SENSITIVE &&
                !(is_leaf && exact_leaf_case)) {
                actual = hgfs_find_case_match_in_dir(hgfs, dir_fd, comp);
                if (actual) {
                    use_comp = actual;
                    if (fstatat(dir_fd, use_comp, &lst,
                                AT_SYMLINK_NOFOLLOW) == 0) {
                        saved = 0;
                    } else {
                        saved = errno;
                    }
                }
            }
            if (saved != 0) {
                if (saved == ENOENT && is_leaf && allow_missing_leaf) {
                    next_path = hgfs_path_join(cur_path, comp);
                    if (!next_path) {
                        free(actual);
                        status = HGFS_STATUS_GENERIC_ERROR;
                        goto fail;
                    }
                    free(cur_path);
                    cur_path = next_path;
                    leaf_actual = hgfs_strdup(comp);
                    free(actual);
                    if (!leaf_actual) {
                        status = HGFS_STATUS_GENERIC_ERROR;
                        goto fail;
                    }
                    break;
                }
                free(actual);
                status = hgfs_errno_to_status(saved);
                goto fail;
            }
        }

        next_path = hgfs_path_join(cur_path, use_comp);
        if (!next_path) {
            free(actual);
            status = HGFS_STATUS_GENERIC_ERROR;
            goto fail;
        }

        /* Never allow symlinks (or path components) that escape real_root. */
        if (realpath(next_path, resolved) == NULL) {
            free(actual);
            free(next_path);
            status = S_ISLNK(lst.st_mode) ? HGFS_STATUS_ACCESS_DENIED
                                        : hgfs_errno_to_status(errno);
            goto fail;
        }
        if (!hgfs_path_within_root(resolved, share->real_root,
                                   share->real_root_len)) {
            free(actual);
            free(next_path);
            status = HGFS_STATUS_ACCESS_DENIED;
            goto fail;
        }

        if (is_leaf) {
            free(cur_path);
            cur_path = next_path;
            leaf_actual = actual ? actual : hgfs_strdup(use_comp);
            if (!leaf_actual) {
                status = HGFS_STATUS_GENERIC_ERROR;
                goto fail;
            }
            break;
        }

        int next_fd;
        if (S_ISLNK(lst.st_mode)) {
            /* Verified in-share directory symlink: open canonical target. */
            next_fd = open(resolved, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            free(next_path);
            next_path = hgfs_strdup(resolved);
        } else {
            next_fd = openat(dir_fd, use_comp,
                             O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
        free(actual);
        if (next_fd < 0 || !next_path) {
            int saved = errno;
            if (next_fd >= 0) {
                close(next_fd);
            }
            free(next_path);
            status = next_path ? hgfs_errno_to_status(saved)
                               : HGFS_STATUS_GENERIC_ERROR;
            goto fail;
        }
        close(dir_fd);
        dir_fd = next_fd;
        free(cur_path);
        cur_path = next_path;
    }

    out->kind = HGFS_PATH_IN_SHARE;
    out->share = share;
    out->parent_fd = dir_fd;
    out->leaf_name = leaf_actual;
    out->host_path = cur_path;
    dir_fd = -1;
    leaf_actual = NULL;
    cur_path = NULL;

cleanup_comps:
    for (size_t i = 0; i < ncomps; i++) {
        free(comps[i]);
    }
    free(comps);
    return HGFS_STATUS_SUCCESS;

fail:
    if (dir_fd >= 0) {
        close(dir_fd);
    }
    free(cur_path);
    free(leaf_actual);
    for (size_t i = 0; i < ncomps; i++) {
        free(comps[i]);
    }
    free(comps);
    hgfs_resolved_free(out);
    return status;
}

static uint32_t hgfs_resolve_cpname(const VIMHGFSServer *hgfs,
                                    const char *cp_name,
                                    size_t cp_len,
                                    uint32_t case_type,
                                    bool allow_missing_leaf,
                                    HgfsResolvedPath *out)
{
    return hgfs_resolve_cpname_opts(hgfs, cp_name, cp_len, case_type,
                                    allow_missing_leaf, false, out);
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

static HgfsSession *hgfs_find_session(VIMHGFSServer *hgfs, uint64_t session_id)
{
    for (size_t i = 0; i < HGFS_MAX_SESSIONS; i++) {
        if (hgfs->sessions[i].active &&
            hgfs->sessions[i].session_id == session_id) {
            return &hgfs->sessions[i];
        }
    }
    return NULL;
}

static HgfsOpenFile *hgfs_find_file(VIMHGFSServer *hgfs, uint32_t handle)
{
    return hgfs_map_lookup(&hgfs->files, handle);
}

static HgfsSearch *hgfs_find_search(VIMHGFSServer *hgfs, uint32_t handle)
{
    return hgfs_map_lookup(&hgfs->searches, handle);
}

static uint32_t hgfs_alloc_file_handle(VIMHGFSServer *hgfs)
{
    for (uint32_t tries = 0; tries < HGFS_MAX_OPEN_FILES * 2u; tries++) {
        uint32_t h = hgfs->next_file_handle++;
        if (h == 0 || h == HGFS_INVALID_HANDLE) {
            hgfs->next_file_handle = 1;
            h = hgfs->next_file_handle++;
        }
        if (!hgfs_map_lookup(&hgfs->files, h)) {
            return h;
        }
    }
    return HGFS_INVALID_HANDLE;
}

static uint32_t hgfs_alloc_search_handle(VIMHGFSServer *hgfs)
{
    for (uint32_t tries = 0; tries < HGFS_MAX_SEARCHES * 2u; tries++) {
        uint32_t h = hgfs->next_search_handle++;
        if (h == 0 || h == HGFS_INVALID_HANDLE) {
            hgfs->next_search_handle = 1;
            h = hgfs->next_search_handle++;
        }
        if (!hgfs_map_lookup(&hgfs->searches, h)) {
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
        body_size = payload_size > sizeof(HgfsReply)
                        ? payload_size
                        : sizeof(HgfsReply);
    } else {
        body_size = hdr_size + payload_size;
    }

    total_len = 2 + body_size; /* "1 " + HGFS packet */
    buf = calloc(1, total_len);
    if (!buf) {
        *reply_len_out = 0;
        return NULL;
    }
    buf[0] = '1';
    buf[1] = ' ';
    pkt = buf + 2;

    if (ctx->session_enabled) {
        HgfsHeader *hdr = (HgfsHeader *)pkt;
        hdr->version = HGFS_HEADER_VERSION_1;
        hgfs_st32_le(&hdr->dummy, HGFS_OP_NEW_HEADER);
        hgfs_st32_le(&hdr->packet_size, (uint32_t)body_size);
        hgfs_st32_le(&hdr->header_size, (uint32_t)sizeof(HgfsHeader));
        hgfs_st32_le(&hdr->request_id, ctx->req_id);
        hgfs_st32_le(&hdr->op, ctx->op);
        hgfs_st32_le(&hdr->status, status);
        hgfs_st32_le(&hdr->flags, HGFS_PACKET_FLAG_REPLY);
        hgfs_st32_le(&hdr->information, status);
        hgfs_st64_le(&hdr->session_id, ctx->session_id);
        hgfs_st64_le(&hdr->reserved, 0);
        if (payload && payload_size > 0) {
            memcpy(pkt + sizeof(HgfsHeader), payload, payload_size);
        }
    } else if (hdr_size > 0) {
        HgfsReply *rep = (HgfsReply *)pkt;
        hgfs_st32_le(&rep->id, ctx->req_id);
        hgfs_st32_le(&rep->status, status);
        if (payload && payload_size > 0) {
            memcpy(pkt + sizeof(HgfsReply), payload, payload_size);
        }
    } else {
        HgfsReply *rep = (HgfsReply *)pkt;
        if (payload && payload_size > 0) {
            memcpy(pkt, payload, payload_size);
        }
        hgfs_st32_le(&rep->id, ctx->req_id);
        hgfs_st32_le(&rep->status, status);
    }

    *reply_len_out = total_len;
    return buf;
}

static bool hgfs_unpack_name_v1(const HgfsFileName *fn,
                                size_t avail_after_struct,
                                const char **name_out,
                                size_t *len_out)
{
    uint32_t len = hgfs_ld32_le(&fn->length);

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
                                uint32_t *case_type_out,
                                const char **name_out,
                                size_t *len_out)
{
    uint32_t flags = hgfs_ld32_le(&fn->flags);

    *use_handle_out = false;
    *fid_out = HGFS_INVALID_HANDLE;
    if (case_type_out) {
        *case_type_out = hgfs_ld32_le(&fn->case_type);
    }
    *name_out = NULL;
    *len_out = 0;

    if (flags & HGFS_FILE_NAME_USE_FILE_DESC) {
        *use_handle_out = true;
        *fid_out = hgfs_ld32_le(&fn->fid);
        return true;
    }
    uint32_t len = hgfs_ld32_le(&fn->length);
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
    if (hgfs_ld32_le(&req->flags) & HGFS_SESSION_MAXPACKETSIZE_VALID) {
        req_max_pkt = hgfs_ld32_le(&req->max_packet_size);
    }
    if (req_max_pkt < HGFS_PACKET_MAX) {
        req_max_pkt = HGFS_PACKET_MAX;
    }
    neg_max_pkt = VIM_HGFS_MIN(req_max_pkt, HGFS_LARGE_PACKET_MAX);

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
    rep = calloc(1, rep_size);
    if (!rep) {
        slot->active = false;
        return hgfs_build_reply(ctx, HGFS_STATUS_GENERIC_ERROR, NULL, 0,
                                reply_len);
    }
    hgfs_st64_le(&rep->session_id, slot->session_id);
    hgfs_st32_le(&rep->num_capabilities,
                 (uint32_t)VIM_HGFS_ARRAY_SIZE(hgfs_default_caps));
    hgfs_st32_le(&rep->max_packet_size, neg_max_pkt);
    hgfs_st32_le(&rep->identity_offset, 0);
    hgfs_st32_le(&rep->flags, HGFS_SESSION_MAXPACKETSIZE_VALID);
    hgfs_st32_le(&rep->reserved, 0);
    for (i = 0; i < VIM_HGFS_ARRAY_SIZE(hgfs_default_caps); i++) {
        hgfs_st32_le(&rep->capabilities[i].op, hgfs_default_caps[i].op);
        hgfs_st32_le(&rep->capabilities[i].flags, hgfs_default_caps[i].flags);
    }

    if (ctx->hgfs->debug) {
        fprintf(stderr, "vim-hgfs: CREATE_SESSION_V4 id=%" PRIu64
                " maxPkt=%u shares=%zu\n",
                slot->session_id, neg_max_pkt, ctx->hgfs->share_count);
    }

    out = hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, rep, rep_size, reply_len);
    free(rep);
    return out;
}

static bool hgfs_match_file_session(uint32_t key, void *val, void *ud)
{
    const HgfsOpenFile *f = val;
    uint64_t sid = *(const uint64_t *)ud;
    (void)key;
    return f->session_id == sid;
}

static bool hgfs_match_search_session(uint32_t key, void *val, void *ud)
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

    hgfs_map_remove_matching(&ctx->hgfs->files, hgfs_match_file_session,
                             &ctx->session_id);
    hgfs_map_remove_matching(&ctx->hgfs->searches, hgfs_match_search_session,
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
    uint32_t case_type = HGFS_FILE_NAME_DEFAULT_CASE;
    uint8_t owner_perms = HGFS_PERM_READ | HGFS_PERM_WRITE;
    uint8_t group_perms = HGFS_PERM_READ;
    uint8_t other_perms = HGFS_PERM_READ;
    const char *cp_name = NULL;
    size_t cp_len = 0;
    HgfsResolvedPath rp;
    uint32_t st_code;
    int posix_mode;
    int posix_flags = O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC;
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
        mask = hgfs_ld64_le(&req->mask);
        if (!(mask & HGFS_OPEN_VALID_FILE_NAME)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        if (hgfs_ld32_le(&req->file_name.length) >
            ctx->payload_size - sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        mode = hgfs_ld32_le(&req->mode);
        open_flags = hgfs_ld32_le(&req->flags);
        owner_perms = req->owner_perms;
        group_perms = req->group_perms;
        other_perms = req->other_perms;
        desired_access = hgfs_ld32_le(&req->desired_access);
        case_type = hgfs_ld32_le(&req->file_name.case_type);
        cp_name = req->file_name.name;
        cp_len = hgfs_ld32_le(&req->file_name.length);
    } else if (ctx->op == HGFS_OP_OPEN_V2) {
        const HgfsRequestOpenV2 *req = (const HgfsRequestOpenV2 *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        mask = hgfs_ld64_le(&req->mask);
        if (!(mask & HGFS_OPEN_VALID_FILE_NAME) ||
            hgfs_ld32_le(&req->file_name.length) >
                ctx->payload_size - sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        mode = hgfs_ld32_le(&req->mode);
        open_flags = hgfs_ld32_le(&req->flags);
        owner_perms = req->owner_perms;
        group_perms = req->group_perms;
        other_perms = req->other_perms;
        desired_access = hgfs_ld32_le(&req->desired_access);
        cp_name = req->file_name.name;
        cp_len = hgfs_ld32_le(&req->file_name.length);
    } else {
        const HgfsRequestOpen *req = (const HgfsRequestOpen *)ctx->payload;
        if (ctx->payload_size < sizeof(*req) ||
            hgfs_ld32_le(&req->file_name.length) >
                ctx->payload_size - sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        mask = HGFS_OPEN_VALID_MODE | HGFS_OPEN_VALID_FLAGS |
               HGFS_OPEN_VALID_OWNER_PERMS | HGFS_OPEN_VALID_FILE_NAME;
        mode = hgfs_ld32_le(&req->mode);
        open_flags = hgfs_ld32_le(&req->flags);
        owner_perms = req->permissions;
        cp_name = req->file_name.name;
        cp_len = hgfs_ld32_le(&req->file_name.length);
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

    st_code = hgfs_resolve_cpname(ctx->hgfs, cp_name, cp_len, case_type,
                                  allow_missing, &rp);
    if (st_code != HGFS_STATUS_SUCCESS) {
        return hgfs_build_reply(ctx, st_code, NULL, 0, reply_len);
    }
    if (rp.kind == HGFS_PATH_VIRTUAL_ROOT) {
        hgfs_resolved_free(&rp);
        return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                reply_len);
    }

    if (rp.kind == HGFS_PATH_SHARE_ROOT) {
        exists = (lstat(rp.host_path, &st) == 0);
    } else {
        exists = (fstatat(rp.parent_fd, rp.leaf_name, &st,
                          AT_SYMLINK_NOFOLLOW) == 0);
    }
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
        if (rp.kind == HGFS_PATH_SHARE_ROOT) {
            fd = open(rp.host_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        } else {
            fd = openat(rp.parent_fd, rp.leaf_name,
                        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
    } else if (rp.kind == HGFS_PATH_SHARE_ROOT) {
        hgfs_resolved_free(&rp);
        return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                reply_len);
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
        fd = openat(rp.parent_fd, rp.leaf_name, posix_mode | posix_flags,
                    create_mode);
        if (fd < 0 && errno == EACCES && !rp.share->read_only &&
            (posix_mode == O_RDWR || posix_mode == O_WRONLY) &&
            !wants_create && open_flags == HGFS_OPEN) {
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

    if (ctx->hgfs->files.count >= HGFS_MAX_OPEN_FILES) {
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

    of = calloc(1, sizeof(HgfsOpenFile));
    if (!of) {
        close(fd);
        hgfs_resolved_free(&rp);
        return hgfs_build_reply(ctx, HGFS_STATUS_GENERIC_ERROR, NULL, 0,
                                reply_len);
    }
    of->handle = handle;
    of->session_id = ctx->session_id;
    of->fd = fd;
    of->host_path = rp.host_path;
    rp.host_path = NULL;
    of->share_name = hgfs_strdup(rp.share->name);
    of->is_dir = is_dir;
    of->is_share_root = (rp.kind == HGFS_PATH_SHARE_ROOT);
    of->read_only = rp.share->read_only ||
                    ((mode & HGFS_OPEN_MODE_ACCMODES) == HGFS_OPEN_MODE_READ_ONLY &&
                     !wants_write);
    hgfs_resolved_free(&rp);

    if (!of->share_name || !hgfs_map_insert(&ctx->hgfs->files, handle, of)) {
        hgfs_file_free(of);
        return hgfs_build_reply(ctx, HGFS_STATUS_GENERIC_ERROR, NULL, 0,
                                reply_len);
    }

    if (ctx->op == HGFS_OP_OPEN_V3) {
        HgfsReplyOpenV3 rep = { 0 };
        hgfs_st32_le(&rep.file, handle);
        hgfs_st32_le(&rep.acquired_lock, HGFS_LOCK_NONE);
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    } else if (ctx->op == HGFS_OP_OPEN_V2) {
        HgfsReplyOpenV2 rep = { 0 };
        hgfs_st32_le(&rep.file, handle);
        hgfs_st32_le(&rep.acquired_lock, HGFS_LOCK_NONE);
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    } else {
        HgfsReplyOpen rep = { 0 };
        hgfs_st32_le(&rep.file, handle);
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
        handle = hgfs_ld32_le(&req->file);
        offset = hgfs_ld64_le(&req->offset);
        req_size = hgfs_ld32_le(&req->required_size);
    } else {
        const HgfsRequestRead *req = (const HgfsRequestRead *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        handle = hgfs_ld32_le(&req->file);
        offset = hgfs_ld64_le(&req->offset);
        req_size = hgfs_ld32_le(&req->required_size);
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
    to_read = VIM_HGFS_MIN((size_t)req_size, max_io);

    if (ctx->op == HGFS_OP_READ_V3) {
        size_t alloc_sz = sizeof(HgfsReplyReadV3) + to_read;
        HgfsReplyReadV3 *rep = calloc(1, alloc_sz);
        if (!rep) {
            return hgfs_build_reply(ctx, HGFS_STATUS_GENERIC_ERROR, NULL, 0,
                                    reply_len);
        }
        if (to_read > 0) {
            do {
                n = pread(of->fd, rep->payload, to_read, (off_t)offset);
            } while (n < 0 && errno == EINTR);
            if (n < 0) {
                uint32_t err_st = hgfs_errno_to_status(errno);
                free(rep);
                return hgfs_build_reply(ctx, err_st, NULL, 0, reply_len);
            }
        } else {
            n = 0;
        }
        hgfs_st32_le(&rep->actual_size, (uint32_t)n);
        hgfs_st64_le(&rep->reserved, 0);
        out = hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, rep,
                               sizeof(*rep) + (size_t)n, reply_len);
        free(rep);
        return out;
    } else {
        size_t alloc_sz = sizeof(HgfsReplyRead) + to_read;
        HgfsReplyRead *rep = calloc(1, alloc_sz);
        if (!rep) {
            return hgfs_build_reply(ctx, HGFS_STATUS_GENERIC_ERROR, NULL, 0,
                                    reply_len);
        }
        if (to_read > 0) {
            do {
                n = pread(of->fd, rep->payload, to_read, (off_t)offset);
            } while (n < 0 && errno == EINTR);
            if (n < 0) {
                uint32_t err_st = hgfs_errno_to_status(errno);
                free(rep);
                return hgfs_build_reply(ctx, err_st, NULL, 0, reply_len);
            }
        } else {
            n = 0;
        }
        hgfs_st32_le(&rep->actual_size, (uint32_t)n);
        out = hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, rep,
                               sizeof(*rep) + (size_t)n, reply_len);
        free(rep);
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
        handle = hgfs_ld32_le(&req->file);
        flags = req->flags;
        offset = hgfs_ld64_le(&req->offset);
        req_size = hgfs_ld32_le(&req->required_size);
        if (req_size >
            ctx->payload_size - offsetof(HgfsRequestWriteV3, payload)) {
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
        handle = hgfs_ld32_le(&req->file);
        flags = req->flags;
        offset = hgfs_ld64_le(&req->offset);
        req_size = hgfs_ld32_le(&req->required_size);
        if (req_size >
            ctx->payload_size - offsetof(HgfsRequestWrite, payload)) {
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
        hgfs_st32_le(&rep.actual_size, (uint32_t)n);
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    } else {
        HgfsReplyWrite rep = { 0 };
        hgfs_st32_le(&rep.actual_size, (uint32_t)n);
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
        handle = hgfs_ld32_le(&req->file);
    } else {
        const HgfsRequestClose *req = (const HgfsRequestClose *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        handle = hgfs_ld32_le(&req->file);
    }

    if (!hgfs_map_remove(&ctx->hgfs->files, handle)) {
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
    uint32_t case_type = HGFS_FILE_NAME_DEFAULT_CASE;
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
                                 &use_handle, &fid, &case_type,
                                 &cp_name, &cp_len) ||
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

    st_code = hgfs_resolve_cpname(ctx->hgfs, cp_name, cp_len, case_type,
                                  false, &rp);
    if (st_code != HGFS_STATUS_SUCCESS) {
        return hgfs_build_reply(ctx, st_code, NULL, 0, reply_len);
    }

    if (ctx->hgfs->searches.count >= HGFS_MAX_SEARCHES) {
        hgfs_resolved_free(&rp);
        return hgfs_build_reply(ctx, HGFS_STATUS_GENERIC_ERROR, NULL, 0,
                                reply_len);
    }

    search = calloc(1, sizeof(HgfsSearch));
    if (!search) {
        hgfs_resolved_free(&rp);
        return hgfs_build_reply(ctx, HGFS_STATUS_GENERIC_ERROR, NULL, 0,
                                reply_len);
    }
    search->session_id = ctx->session_id;

    if (rp.kind == HGFS_PATH_VIRTUAL_ROOT) {
        HgfsSearchEntry dot = {
            .utf8_name = hgfs_strdup("."),
            .is_virtual_dot = true,
        };
        HgfsSearchEntry dotdot = {
            .utf8_name = hgfs_strdup(".."),
            .is_virtual_dot = true,
        };

        search->is_virtual_root = true;
        if (!dot.utf8_name || !dotdot.utf8_name ||
            !hgfs_search_append(search, &dot) ||
            !hgfs_search_append(search, &dotdot)) {
            free(dot.utf8_name);
            free(dotdot.utf8_name);
            hgfs_search_free(search);
            hgfs_resolved_free(&rp);
            return hgfs_build_reply(ctx, HGFS_STATUS_GENERIC_ERROR, NULL, 0,
                                    reply_len);
        }

        if (ctx->hgfs->enabled) {
            for (size_t i = 0; i < ctx->hgfs->share_count; i++) {
                const HgfsShare *sh = &ctx->hgfs->shares[i];
                HgfsSearchEntry ent = {
                    .utf8_name = hgfs_strdup(sh->name),
                    .host_path = hgfs_strdup(sh->real_root),
                    .is_virtual_dot = false,
                    .read_only = sh->read_only,
                };
                if (!ent.utf8_name || !ent.host_path ||
                    !hgfs_search_append(search, &ent)) {
                    free(ent.utf8_name);
                    free(ent.host_path);
                    hgfs_search_free(search);
                    hgfs_resolved_free(&rp);
                    return hgfs_build_reply(ctx, HGFS_STATUS_GENERIC_ERROR,
                                            NULL, 0, reply_len);
                }
            }
        }
    } else {
        int dir_fd;
        DIR *dir = NULL;
        struct dirent *de;

        if (rp.kind == HGFS_PATH_SHARE_ROOT) {
            dir_fd = open(rp.host_path,
                          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        } else {
            dir_fd = openat(rp.parent_fd, rp.leaf_name,
                            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
        if (dir_fd >= 0) {
            dir = fdopendir(dir_fd);
            if (!dir) {
                close(dir_fd);
            }
        }
        if (!dir) {
            uint32_t err_st = hgfs_errno_to_status(errno);
            hgfs_search_free(search);
            hgfs_resolved_free(&rp);
            return hgfs_build_reply(ctx, err_st, NULL, 0, reply_len);
        }

        /* Emit "." and ".." first, then real entries normalized to UTF-8 NFC. */
        {
            HgfsSearchEntry dot = {
                .utf8_name = hgfs_strdup("."),
                .host_path = hgfs_strdup(rp.host_path),
                .read_only = rp.share->read_only,
            };
            HgfsSearchEntry dotdot = {
                .utf8_name = hgfs_strdup(".."),
                .host_path = hgfs_strdup(rp.host_path),
                .read_only = rp.share->read_only,
            };
            if (!dot.utf8_name || !dot.host_path ||
                !dotdot.utf8_name || !dotdot.host_path ||
                !hgfs_search_append(search, &dot) ||
                !hgfs_search_append(search, &dotdot)) {
                free(dot.utf8_name);
                free(dot.host_path);
                free(dotdot.utf8_name);
                free(dotdot.host_path);
                closedir(dir);
                hgfs_search_free(search);
                hgfs_resolved_free(&rp);
                return hgfs_build_reply(ctx, HGFS_STATUS_GENERIC_ERROR, NULL,
                                        0, reply_len);
            }
        }

        int d_fd = dirfd(dir);
        while ((de = readdir(dir)) != NULL) {
            char *child_path;
            char resolved[PATH_MAX];
            struct stat lst;
            char *nfc_name;
            HgfsSearchEntry ent;

            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
                continue;
            }
            child_path = hgfs_path_join(rp.host_path, de->d_name);
            if (!child_path) {
                continue;
            }

            /* Hide escaping/dangling symlinks so guests cannot traverse outside root. */
            if (fstatat(d_fd, de->d_name, &lst, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISLNK(lst.st_mode)) {
                if (realpath(child_path, resolved) == NULL ||
                    !hgfs_path_within_root(resolved, rp.share->real_root,
                                           rp.share->real_root_len)) {
                    free(child_path);
                    continue;
                }
            }

            nfc_name = hgfs_normalize_utf8_name(ctx->hgfs, de->d_name);
            if (!nfc_name) {
                free(child_path);
                continue;
            }

            ent.utf8_name = nfc_name;
            ent.host_path = child_path;
            ent.is_virtual_dot = false;
            ent.read_only = rp.share->read_only;
            if (!hgfs_search_append(search, &ent)) {
                free(ent.utf8_name);
                free(ent.host_path);
                closedir(dir);
                hgfs_search_free(search);
                hgfs_resolved_free(&rp);
                return hgfs_build_reply(ctx, HGFS_STATUS_GENERIC_ERROR, NULL,
                                        0, reply_len);
            }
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
    if (!hgfs_map_insert(&ctx->hgfs->searches, handle, search)) {
        hgfs_search_free(search);
        return hgfs_build_reply(ctx, HGFS_STATUS_GENERIC_ERROR, NULL, 0,
                                reply_len);
    }

    if (ctx->op == HGFS_OP_SEARCH_OPEN_V3) {
        HgfsReplySearchOpenV3 rep = { 0 };
        hgfs_st32_le(&rep.search, handle);
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    } else {
        HgfsReplySearchOpen rep = { 0 };
        hgfs_st32_le(&rep.search, handle);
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
        handle = hgfs_ld32_le(&req->search);
        offset = hgfs_ld32_le(&req->offset);
    } else {
        const HgfsRequestSearchRead *req =
            (const HgfsRequestSearchRead *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        handle = hgfs_ld32_le(&req->search);
        offset = hgfs_ld32_le(&req->offset);
    }

    search = hgfs_find_search(ctx->hgfs, handle);
    if (!search) {
        return hgfs_build_reply(ctx, HGFS_STATUS_INVALID_HANDLE, NULL, 0,
                                reply_len);
    }

    memset(&attr, 0, sizeof(attr));
    if (offset < search->entry_count) {
        const HgfsSearchEntry *ent = &search->entries[offset];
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
            hgfs_st64_le(&attr.mask, HGFS_ATTR_VALID_TYPE);
            hgfs_st32_le(&attr.type, HGFS_FILE_TYPE_REGULAR);
        }
    }

    if (ctx->op == HGFS_OP_SEARCH_READ_V3) {
        size_t rep_size = sizeof(HgfsReplySearchReadV3) +
                          sizeof(HgfsDirEntry) + elen;
        uint8_t *rep_buf = calloc(1, rep_size);
        if (!rep_buf) {
            return hgfs_build_reply(ctx, HGFS_STATUS_GENERIC_ERROR, NULL, 0,
                                    reply_len);
        }
        HgfsReplySearchReadV3 *rep = (HgfsReplySearchReadV3 *)rep_buf;
        HgfsDirEntry *de = (HgfsDirEntry *)(rep_buf +
                                            offsetof(HgfsReplySearchReadV3, payload));
        uint8_t *out;

        hgfs_st64_le(&rep->count, 1);
        hgfs_st64_le(&rep->reserved, 0);
        hgfs_st32_le(&de->next_entry, 0);
        hgfs_st32_le(&de->file_name.length, elen);
        hgfs_st32_le(&de->file_name.flags, 0);
        hgfs_st32_le(&de->file_name.case_type, HGFS_FILE_NAME_DEFAULT_CASE);
        hgfs_st32_le(&de->file_name.fid, 0);
        if (elen > 0) {
            de->attr = attr;
            memcpy(de->file_name.name, ename, elen);
            de->file_name.name[elen] = '\0';
        }
        out = hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, rep_buf, rep_size,
                               reply_len);
        free(rep_buf);
        return out;
    } else if (ctx->op == HGFS_OP_SEARCH_READ_V2) {
        size_t rep_size = sizeof(HgfsReplySearchReadV2) + elen;
        HgfsReplySearchReadV2 *rep = calloc(1, rep_size);
        uint8_t *out;

        if (!rep) {
            return hgfs_build_reply(ctx, HGFS_STATUS_GENERIC_ERROR, NULL, 0,
                                    reply_len);
        }
        hgfs_st32_le(&rep->file_name.length, elen);
        if (elen > 0) {
            rep->attr = attr;
            memcpy(rep->file_name.name, ename, elen);
            rep->file_name.name[elen] = '\0';
        }
        out = hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, rep, rep_size,
                               reply_len);
        free(rep);
        return out;
    } else {
        size_t rep_size = sizeof(HgfsReplySearchRead) + elen;
        HgfsReplySearchRead *rep = calloc(1, rep_size);
        uint8_t *out;

        if (!rep) {
            return hgfs_build_reply(ctx, HGFS_STATUS_GENERIC_ERROR, NULL, 0,
                                    reply_len);
        }
        hgfs_st32_le(&rep->file_name.length, elen);
        if (elen > 0) {
            hgfs_attr_v2_to_v1(&attr, &rep->attr);
            memcpy(rep->file_name.name, ename, elen);
            rep->file_name.name[elen] = '\0';
        }
        out = hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, rep, rep_size,
                               reply_len);
        free(rep);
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
        handle = hgfs_ld32_le(&req->search);
    } else {
        const HgfsRequestSearchClose *req =
            (const HgfsRequestSearchClose *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        handle = hgfs_ld32_le(&req->search);
    }

    if (!hgfs_map_remove(&ctx->hgfs->searches, handle)) {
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
    uint32_t case_type = HGFS_FILE_NAME_DEFAULT_CASE;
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
        hints = hgfs_ld64_le(&req->hints);
        if (!hgfs_unpack_name_v3(&req->file_name,
                                 ctx->payload_size - sizeof(*req),
                                 &use_handle, &fid, &case_type,
                                 &cp_name, &cp_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        if (hints & HGFS_ATTR_HINT_USE_FILE_DESC) {
            use_handle = true;
            fid = hgfs_ld32_le(&req->file_name.fid);
        }
    } else if (ctx->op == HGFS_OP_GETATTR_V2) {
        const HgfsRequestGetattrV2 *req =
            (const HgfsRequestGetattrV2 *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        if (hgfs_ld64_le(&req->hints) & HGFS_ATTR_HINT_USE_FILE_DESC) {
            use_handle = true;
            fid = hgfs_ld32_le(&req->file);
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
                                               case_type, false, &rp);
        if (st_code != HGFS_STATUS_SUCCESS) {
            return hgfs_build_reply(ctx, st_code, NULL, 0, reply_len);
        }
        if (rp.kind == HGFS_PATH_VIRTUAL_ROOT) {
            hgfs_fill_default_dir_attr_v2(&attr);
        } else {
            struct stat st;
            int rc = (rp.kind == HGFS_PATH_SHARE_ROOT)
                         ? stat(rp.host_path, &st)
                         : fstatat(rp.parent_fd, rp.leaf_name, &st, 0);
            if (rc != 0) {
                uint32_t err_st = hgfs_errno_to_status(errno);
                hgfs_resolved_free(&rp);
                return hgfs_build_reply(ctx, err_st, NULL, 0, reply_len);
            }
            hgfs_stat_to_attr_v2(&st,
                                 rp.kind == HGFS_PATH_SHARE_ROOT
                                     ? rp.share->name
                                     : rp.leaf_name,
                                 rp.share->read_only, &attr);
        }
        hgfs_resolved_free(&rp);
    }

    if (ctx->op == HGFS_OP_GETATTR_V3) {
        HgfsReplyGetattrV3 rep = { 0 };
        rep.attr = attr;
        hgfs_st32_le(&rep.symlink_target.length, 0);
        hgfs_st32_le(&rep.symlink_target.case_type,
                     HGFS_FILE_NAME_DEFAULT_CASE);
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    } else if (ctx->op == HGFS_OP_GETATTR_V2) {
        HgfsReplyGetattrV2 rep = { 0 };
        rep.attr = attr;
        hgfs_st32_le(&rep.symlink_target.length, 0);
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
    uint32_t case_type = HGFS_FILE_NAME_DEFAULT_CASE;
    uint64_t hints = 0;
    const char *cp_name = NULL;
    size_t cp_len = 0;
    HgfsAttrV2 attr = { 0 };
    uint64_t mask = 0;
    int fd = -1;
    bool fd_read_only = false;
    HgfsResolvedPath rp = { .parent_fd = -1 };
    bool have_rp = false;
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
        hints = hgfs_ld64_le(&req->hints);
        attr = req->attr;
        mask = hgfs_ld64_le(&attr.mask);
        if (!hgfs_unpack_name_v3(&req->file_name,
                                 ctx->payload_size - sizeof(*req),
                                 &use_handle, &fid, &case_type,
                                 &cp_name, &cp_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        if (hints & HGFS_ATTR_HINT_USE_FILE_DESC) {
            use_handle = true;
            fid = hgfs_ld32_le(&req->file_name.fid);
        }
    } else if (ctx->op == HGFS_OP_SETATTR_V2) {
        const HgfsRequestSetattrV2 *req =
            (const HgfsRequestSetattrV2 *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        hints = hgfs_ld64_le(&req->hints);
        attr = req->attr;
        mask = hgfs_ld64_le(&attr.mask);
        if (hints & HGFS_ATTR_HINT_USE_FILE_DESC) {
            use_handle = true;
            fid = hgfs_ld32_le(&req->file);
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
        target_path = hgfs_strdup(of->host_path);
        target_ro = (!sh || sh->read_only);
        is_virtual_or_share_root = of->is_share_root;
    } else {
        uint32_t st_code = hgfs_resolve_cpname(ctx->hgfs, cp_name, cp_len,
                                               case_type, false, &rp);
        if (st_code != HGFS_STATUS_SUCCESS) {
            return hgfs_build_reply(ctx, st_code, NULL, 0, reply_len);
        }
        have_rp = true;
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
        if (have_rp) {
            hgfs_resolved_free(&rp);
        } else {
            free(target_path);
        }
        return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                reply_len);
    }

    /* Truncate / resize */
    if (mask & HGFS_ATTR_VALID_SIZE) {
        off_t new_sz = (off_t)hgfs_ld64_le(&attr.size);
        int rc = (fd >= 0 && !fd_read_only)
                     ? ftruncate(fd, new_sz)
                     : truncate(target_path, new_sz);
        if (rc != 0) {
            uint32_t err_st = hgfs_errno_to_status(errno);
            if (have_rp) {
                hgfs_resolved_free(&rp);
            } else {
                free(target_path);
            }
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
            uint64_t at = hgfs_ld64_le(&attr.access_time);
            if (at == 0) {
                times[0].tv_nsec = UTIME_NOW;
            } else if (!hgfs_nt_to_timespec(at, &times[0])) {
                times[0].tv_nsec = UTIME_OMIT;
            }
        } else if (hints & HGFS_ATTR_HINT_SET_ACCESS_TIME) {
            times[0].tv_nsec = UTIME_NOW;
        }

        if (mask & HGFS_ATTR_VALID_WRITE_TIME) {
            uint64_t wt = hgfs_ld64_le(&attr.write_time);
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
                         : utimensat(rp.parent_fd, rp.leaf_name, times,
                                     AT_SYMLINK_NOFOLLOW);
            if (rc != 0) {
                uint32_t err_st = hgfs_errno_to_status(errno);
                if (have_rp) {
                    hgfs_resolved_free(&rp);
                } else {
                    free(target_path);
                }
                return hgfs_build_reply(ctx, err_st, NULL, 0, reply_len);
            }
        }
    }

    /* Permissions / Read-Only flag */
    if (mask & (HGFS_ATTR_VALID_OWNER_PERMS | HGFS_ATTR_VALID_GROUP_PERMS |
                HGFS_ATTR_VALID_OTHER_PERMS | HGFS_ATTR_VALID_FLAGS)) {
        struct stat st;
        int rc = (fd >= 0)
                     ? fstat(fd, &st)
                     : fstatat(rp.parent_fd, rp.leaf_name, &st, 0);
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
                if (hgfs_ld64_le(&attr.flags) & HGFS_ATTR_READONLY) {
                    new_mode &= ~(mode_t)(S_IWUSR | S_IWGRP | S_IWOTH);
                } else if (!(mask & HGFS_ATTR_VALID_OWNER_PERMS)) {
                    new_mode |= S_IWUSR;
                }
            }
            if (new_mode != (st.st_mode & 07777)) {
                (void)((fd >= 0)
                           ? fchmod(fd, new_mode)
                           : fchmodat(rp.parent_fd, rp.leaf_name, new_mode, 0));
            }
        }
    }

    if (have_rp) {
        hgfs_resolved_free(&rp);
    } else {
        free(target_path);
    }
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
    uint32_t case_type = HGFS_FILE_NAME_DEFAULT_CASE;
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
        mask = hgfs_ld64_le(&req->mask);
        owner_perms = req->owner_perms;
        group_perms = req->group_perms;
        other_perms = req->other_perms;
        if (!(mask & HGFS_CREATE_DIR_VALID_FILE_NAME) ||
            !hgfs_unpack_name_v3(&req->file_name,
                                 ctx->payload_size - sizeof(*req),
                                 &use_handle, &fid, &case_type,
                                 &cp_name, &cp_len) ||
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
        mask = hgfs_ld64_le(&req->mask);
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

    st_code = hgfs_resolve_cpname(ctx->hgfs, cp_name, cp_len, case_type,
                                  true, &rp);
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

    if (mkdirat(rp.parent_fd, rp.leaf_name, mode) != 0) {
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
    uint32_t case_type = HGFS_FILE_NAME_DEFAULT_CASE;
    const char *cp_name = NULL;
    size_t cp_len = 0;
    HgfsResolvedPath rp = { .parent_fd = -1 };
    bool have_rp = false;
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
                                 &use_handle, &fid, &case_type,
                                 &cp_name, &cp_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        if (hgfs_ld64_le(&req->hints) & HGFS_DELETE_HINT_USE_FILE_DESC) {
            use_handle = true;
            fid = hgfs_ld32_le(&req->file_name.fid);
        }
    } else if (is_v2) {
        const HgfsRequestDeleteV2 *req =
            (const HgfsRequestDeleteV2 *)ctx->payload;
        if (ctx->payload_size < sizeof(*req)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        if (hgfs_ld64_le(&req->hints) & HGFS_DELETE_HINT_USE_FILE_DESC) {
            use_handle = true;
            fid = hgfs_ld32_le(&req->file);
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
        target_path = hgfs_strdup(of->host_path);
    } else {
        uint32_t st_code = hgfs_resolve_cpname(ctx->hgfs, cp_name, cp_len,
                                               case_type, false, &rp);
        if (st_code != HGFS_STATUS_SUCCESS) {
            return hgfs_build_reply(ctx, st_code, NULL, 0, reply_len);
        }
        have_rp = true;
        if (rp.kind != HGFS_PATH_IN_SHARE) {
            hgfs_resolved_free(&rp);
            return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                    reply_len);
        }
        target_ro = rp.share->read_only;
    }

    if (target_ro) {
        if (have_rp) {
            hgfs_resolved_free(&rp);
        } else {
            free(target_path);
        }
        return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                reply_len);
    }

    if (have_rp) {
        rc = unlinkat(rp.parent_fd, rp.leaf_name,
                      is_dir_op ? AT_REMOVEDIR : 0);
        hgfs_resolved_free(&rp);
    } else {
        rc = is_dir_op ? rmdir(target_path) : unlink(target_path);
        free(target_path);
    }
    if (rc != 0) {
        int saved_errno = errno;
        if (is_dir_op && saved_errno == EEXIST) {
            saved_errno = ENOTEMPTY;
        }
        return hgfs_build_reply(ctx, hgfs_errno_to_status(saved_errno),
                                NULL, 0, reply_len);
    }

    if (is_v3) {
        HgfsReplyDeleteV3 rep = { 0 };
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    }
    return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, NULL, 0, reply_len);
}

static void hgfs_update_open_paths_after_rename(VIMHGFSServer *hgfs,
                                                const char *old_path,
                                                const char *new_path)
{
    if (!hgfs->files.slots) {
        return;
    }
    for (size_t i = 0; i < hgfs->files.cap; i++) {
        uint32_t k = hgfs->files.slots[i].key;
        if (k != 0 && k != HGFS_INVALID_HANDLE) {
            HgfsOpenFile *of = hgfs->files.slots[i].val;
            if (of->host_path && strcmp(of->host_path, old_path) == 0) {
                char *dup = hgfs_strdup(new_path);
                if (dup) {
                    free(of->host_path);
                    of->host_path = dup;
                }
            }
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
    uint32_t old_case = HGFS_FILE_NAME_DEFAULT_CASE;
    uint32_t new_case = HGFS_FILE_NAME_DEFAULT_CASE;
    const char *old_cp = NULL;
    size_t old_len = 0;
    const char *new_cp = NULL;
    size_t new_len = 0;
    HgfsResolvedPath old_rp = { .parent_fd = -1 };
    HgfsResolvedPath new_rp = { .parent_fd = -1 };
    bool have_old_rp = false;
    bool have_new_rp = false;
    char *old_path = NULL;
    char *new_path = NULL;
    bool src_ro = false;
    bool dst_ro = false;
    struct stat st;
    int rc;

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
        hints = hgfs_ld64_le(&req->hints);

        if (!hgfs_unpack_name_v3(&req->old_name, extra, &src_use_handle,
                                 &src_fid, &old_case, &old_cp, &old_len)) {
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
                                 &dst_fid, &new_case, &new_cp, &new_len)) {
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
        hints = hgfs_ld64_le(&req->hints);
        src_use_handle = (hints & HGFS_RENAME_HINT_USE_SRCFILE_DESC) != 0;
        dst_use_handle = (hints & HGFS_RENAME_HINT_USE_TARGETFILE_DESC) != 0;

        if (src_use_handle) {
            src_fid = hgfs_ld32_le(&req->src_file);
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
            dst_fid = hgfs_ld32_le(&req->target_file);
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
        old_path = hgfs_strdup(of->host_path);
    } else {
        uint32_t st_code = hgfs_resolve_cpname(ctx->hgfs, old_cp, old_len,
                                               old_case, false, &old_rp);
        if (st_code != HGFS_STATUS_SUCCESS) {
            return hgfs_build_reply(ctx, st_code, NULL, 0, reply_len);
        }
        have_old_rp = true;
        if (old_rp.kind != HGFS_PATH_IN_SHARE) {
            hgfs_resolved_free(&old_rp);
            return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                    reply_len);
        }
        src_ro = old_rp.share->read_only;
        old_path = old_rp.host_path;
    }

    if (dst_use_handle) {
        HgfsOpenFile *of = hgfs_find_file(ctx->hgfs, dst_fid);
        const HgfsShare *sh;
        if (!of) {
            if (have_old_rp) {
                hgfs_resolved_free(&old_rp);
            } else {
                free(old_path);
            }
            return hgfs_build_reply(ctx, HGFS_STATUS_INVALID_HANDLE, NULL, 0,
                                    reply_len);
        }
        if (of->is_share_root) {
            if (have_old_rp) {
                hgfs_resolved_free(&old_rp);
            } else {
                free(old_path);
            }
            return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                    reply_len);
        }
        sh = hgfs_find_share(ctx->hgfs, of->share_name, strlen(of->share_name));
        dst_ro = (sh && sh->read_only);
        new_path = hgfs_strdup(of->host_path);
    } else {
        uint32_t st_code = hgfs_resolve_cpname_opts(ctx->hgfs, new_cp, new_len,
                                                    new_case, true, true,
                                                    &new_rp);
        if (st_code != HGFS_STATUS_SUCCESS) {
            if (have_old_rp) {
                hgfs_resolved_free(&old_rp);
            } else {
                free(old_path);
            }
            return hgfs_build_reply(ctx, st_code, NULL, 0, reply_len);
        }
        have_new_rp = true;
        if (new_rp.kind != HGFS_PATH_IN_SHARE) {
            if (have_old_rp) {
                hgfs_resolved_free(&old_rp);
            } else {
                free(old_path);
            }
            hgfs_resolved_free(&new_rp);
            return hgfs_build_reply(ctx, HGFS_STATUS_ACCESS_DENIED, NULL, 0,
                                    reply_len);
        }
        dst_ro = new_rp.share->read_only;
        new_path = new_rp.host_path;
    }

    if (src_ro || dst_ro || !old_path || !new_path) {
        if (have_old_rp) {
            hgfs_resolved_free(&old_rp);
        } else {
            free(old_path);
        }
        if (have_new_rp) {
            hgfs_resolved_free(&new_rp);
        } else {
            free(new_path);
        }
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
            if (have_old_rp) {
                hgfs_resolved_free(&old_rp);
            } else {
                free(old_path);
            }
            if (have_new_rp) {
                hgfs_resolved_free(&new_rp);
            } else {
                free(new_path);
            }
            return hgfs_build_reply(ctx, HGFS_STATUS_FILE_EXISTS, NULL, 0,
                                    reply_len);
        }
    }

    if (have_old_rp && have_new_rp) {
        rc = renameat(old_rp.parent_fd, old_rp.leaf_name,
                      new_rp.parent_fd, new_rp.leaf_name);
    } else {
        rc = rename(old_path, new_path);
    }
    if (rc != 0) {
        uint32_t err_st = hgfs_errno_to_status(errno);
        if (have_old_rp) {
            hgfs_resolved_free(&old_rp);
        } else {
            free(old_path);
        }
        if (have_new_rp) {
            hgfs_resolved_free(&new_rp);
        } else {
            free(new_path);
        }
        return hgfs_build_reply(ctx, err_st, NULL, 0, reply_len);
    }

    hgfs_update_open_paths_after_rename(ctx->hgfs, old_path, new_path);
    if (have_old_rp) {
        hgfs_resolved_free(&old_rp);
    } else {
        free(old_path);
    }
    if (have_new_rp) {
        hgfs_resolved_free(&new_rp);
    } else {
        free(new_path);
    }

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
    uint32_t case_type = HGFS_FILE_NAME_DEFAULT_CASE;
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
                                 &use_handle, &fid, &case_type,
                                 &cp_name, &cp_len)) {
            return hgfs_build_reply(ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        if (use_handle) {
            HgfsOpenFile *of = hgfs_find_file(ctx->hgfs, fid);
            if (!of) {
                return hgfs_build_reply(ctx, HGFS_STATUS_INVALID_HANDLE, NULL,
                                        0, reply_len);
            }
            if ((of->fd >= 0 ? fstatvfs(of->fd, &vfs)
                             : statvfs(of->host_path, &vfs)) != 0) {
                return hgfs_build_reply(ctx, hgfs_errno_to_status(errno), NULL,
                                        0, reply_len);
            }
            free_bytes = (uint64_t)vfs.f_bavail * (uint64_t)vfs.f_frsize;
            total_bytes = (uint64_t)vfs.f_blocks * (uint64_t)vfs.f_frsize;
            {
                HgfsReplyQueryVolumeV3 rep = { 0 };
                hgfs_st64_le(&rep.free_bytes, free_bytes);
                hgfs_st64_le(&rep.total_bytes, total_bytes);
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

    st_code = hgfs_resolve_cpname(ctx->hgfs, cp_name, cp_len, case_type,
                                  false, &rp);
    if (st_code != HGFS_STATUS_SUCCESS) {
        return hgfs_build_reply(ctx, st_code, NULL, 0, reply_len);
    }

    if (rp.kind == HGFS_PATH_VIRTUAL_ROOT) {
        if (ctx->hgfs->share_count > 0) {
            stat_path = ctx->hgfs->shares[0].real_root;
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
        hgfs_st64_le(&rep.free_bytes, free_bytes);
        hgfs_st64_le(&rep.total_bytes, total_bytes);
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    } else {
        HgfsReplyQueryVolume rep = { 0 };
        hgfs_st64_le(&rep.free_bytes, free_bytes);
        hgfs_st64_le(&rep.total_bytes, total_bytes);
        return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                                reply_len);
    }
}

static uint8_t *hgfs_op_server_lock_change(HgfsReqCtx *ctx, size_t *reply_len)
{
    HgfsReplyServerLockChange rep = { 0 };

    hgfs_st32_le(&rep.server_lock, HGFS_LOCK_NONE);
    return hgfs_build_reply(ctx, HGFS_STATUS_SUCCESS, &rep, sizeof(rep),
                            reply_len);
}

/* =========================================================================
 * Main Entry Point & Share Management API
 * ========================================================================= */

static uint8_t *vim_hgfs_handle_request_locked(VIMHGFSServer *hgfs,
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
     * carrying a protocol-error HGFS reply packet.
     */
    if (!req || req_len < sizeof(HgfsRequest)) {
        if (hgfs->debug) {
            fprintf(stderr, "vim-hgfs: probe/short packet len=%zu -> "
                    "PROTOCOL_ERROR (RPCI ok)\n", req_len);
        }
        return hgfs_build_reply(&ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                reply_len);
    }

    legacy_req = (const HgfsRequest *)req;
    raw_op = hgfs_ld32_le(&legacy_req->op);

    if (raw_op == HGFS_OP_NEW_HEADER) {
        const HgfsHeader *hdr = (const HgfsHeader *)req;
        uint32_t pkt_sz, hdr_sz;

        if (req_len < sizeof(HgfsHeader)) {
            if (hgfs->debug) {
                fprintf(stderr, "vim-hgfs: short V4 header len=%zu\n",
                        req_len);
            }
            ctx.session_enabled = true;
            return hgfs_build_reply(&ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }
        pkt_sz = hgfs_ld32_le(&hdr->packet_size);
        hdr_sz = hgfs_ld32_le(&hdr->header_size);
        if (hdr->version < HGFS_HEADER_VERSION_1 ||
            hdr_sz < sizeof(HgfsHeader) ||
            pkt_sz < hdr_sz ||
            req_len < pkt_sz) {
            ctx.session_enabled = true;
            ctx.req_id = hgfs_ld32_le(&hdr->request_id);
            ctx.op = hgfs_ld32_le(&hdr->op);
            ctx.session_id = hgfs_ld64_le(&hdr->session_id);
            return hgfs_build_reply(&ctx, HGFS_STATUS_PROTOCOL_ERROR, NULL, 0,
                                    reply_len);
        }

        ctx.session_enabled = true;
        ctx.session_id = hgfs_ld64_le(&hdr->session_id);
        ctx.req_id = hgfs_ld32_le(&hdr->request_id);
        ctx.op = hgfs_ld32_le(&hdr->op);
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
        ctx.req_id = hgfs_ld32_le(&legacy_req->id);
        ctx.op = raw_op;
        ctx.payload = req + sizeof(HgfsRequest);
        ctx.payload_size = req_len - sizeof(HgfsRequest);
    } else if (raw_op < HGFS_OP_OPEN_V3) {
        ctx.session_enabled = false;
        ctx.req_id = hgfs_ld32_le(&legacy_req->id);
        ctx.op = raw_op;
        ctx.payload = req;
        ctx.payload_size = req_len;
    } else {
        ctx.req_id = hgfs_ld32_le(&legacy_req->id);
        ctx.op = raw_op;
        return hgfs_build_reply(&ctx, HGFS_STATUS_OPERATION_NOT_SUPPORTED,
                                NULL, 0, reply_len);
    }

    if (hgfs->debug && ctx.op != HGFS_OP_READ_V3 && ctx.op != HGFS_OP_WRITE_V3) {
        fprintf(stderr, "vim-hgfs: op=%u id=%u v4=%d sess=%" PRIu64 " len=%zu\n",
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

uint8_t *vim_hgfs_handle_request(VIMHGFSServer *hgfs,
                                 const uint8_t *req,
                                 size_t req_len,
                                 size_t *reply_len)
{
    uint8_t *reply;

    if (!hgfs || !reply_len) {
        return NULL;
    }
    pthread_mutex_lock(&hgfs->lock);
    reply = vim_hgfs_handle_request_locked(hgfs, req, req_len, reply_len);
    pthread_mutex_unlock(&hgfs->lock);
    return reply;
}

typedef struct HgfsHandleInvalidateCtx {
    const char *share_name;
    bool writable_only;
} HgfsHandleInvalidateCtx;

static bool hgfs_match_file_share(uint32_t key, void *val, void *ud)
{
    const HgfsOpenFile *of = val;
    const HgfsHandleInvalidateCtx *ic = ud;

    (void)key;
    if (!of->share_name ||
        hgfs_ascii_strcasecmp(of->share_name, ic->share_name) != 0) {
        return false;
    }
    if (ic->writable_only && of->read_only) {
        return false;
    }
    return true;
}

static void hgfs_invalidate_share_handles_locked(VIMHGFSServer *hgfs,
                                                 const char *share_name,
                                                 bool writable_only)
{
    HgfsHandleInvalidateCtx ic = {
        .share_name = share_name,
        .writable_only = writable_only,
    };

    hgfs_map_remove_matching(&hgfs->files, hgfs_match_file_share, &ic);
    if (!writable_only) {
        hgfs_map_remove_all(&hgfs->searches);
    }
}

static bool hgfs_add_share(VIMHGFSServer *hgfs, const char *name,
                           const char *host_path, bool read_only,
                           bool replace_existing, bool enable_sharing,
                           char *errbuf, size_t errsz)
{
    char resolved[PATH_MAX];
    struct stat st;

    if (!hgfs || !name || !host_path) {
        hgfs_set_err(errbuf, errsz, "HGFS share name and host path are required");
        return false;
    }
    if (!hgfs_component_valid(name, strlen(name)) ||
        !hgfs_utf8_validate(name, strlen(name))) {
        hgfs_set_err(errbuf, errsz, "Invalid HGFS share name: '%s'", name);
        return false;
    }
    if (host_path[0] != '/') {
        hgfs_set_err(errbuf, errsz, "HGFS host path must be absolute: '%s'",
                     host_path);
        return false;
    }
    if (realpath(host_path, resolved) == NULL) {
        hgfs_set_err(errbuf, errsz, "Cannot resolve HGFS host path '%s': %s",
                     host_path, strerror(errno));
        return false;
    }
    if (stat(resolved, &st) != 0 || !S_ISDIR(st.st_mode)) {
        hgfs_set_err(errbuf, errsz, "HGFS host path is not a directory: '%s'",
                     resolved);
        return false;
    }

    pthread_mutex_lock(&hgfs->lock);

    /* Only deliberate configuration loads may replace an existing name. */
    for (size_t i = 0; i < hgfs->share_count; i++) {
        HgfsShare *existing = &hgfs->shares[i];
        if (hgfs_ascii_strcasecmp(existing->name, name) == 0) {
            if (!replace_existing) {
                pthread_mutex_unlock(&hgfs->lock);
                hgfs_set_err(errbuf, errsz, "HGFS share name is already in use");
                return false;
            }
            bool path_changed = strcmp(existing->real_root, resolved) != 0;
            bool became_ro = (!existing->read_only && read_only);
            char *new_name = hgfs_strdup(name);
            char *new_root = hgfs_strdup(resolved);
            if (!new_name || !new_root) {
                free(new_name);
                free(new_root);
                pthread_mutex_unlock(&hgfs->lock);
                hgfs_set_err(errbuf, errsz, "Out of memory");
                return false;
            }
            if (path_changed) {
                hgfs_invalidate_share_handles_locked(hgfs, existing->name, false);
            } else if (became_ro) {
                hgfs_invalidate_share_handles_locked(hgfs, existing->name, true);
            }
            free(existing->name);
            free(existing->real_root);
            existing->name = new_name;
            existing->real_root = new_root;
            existing->real_root_len = strlen(resolved);
            existing->read_only = read_only;
            pthread_mutex_unlock(&hgfs->lock);
            return true;
        }
    }

    if (hgfs->share_count == hgfs->share_cap) {
        size_t next_cap = hgfs->share_cap ? hgfs->share_cap * 2 : 8;
        HgfsShare *next = realloc(hgfs->shares, next_cap * sizeof(HgfsShare));
        if (!next) {
            pthread_mutex_unlock(&hgfs->lock);
            hgfs_set_err(errbuf, errsz, "Out of memory");
            return false;
        }
        hgfs->shares = next;
        hgfs->share_cap = next_cap;
    }

    HgfsShare *sh = &hgfs->shares[hgfs->share_count];
    sh->name = hgfs_strdup(name);
    sh->real_root = hgfs_strdup(resolved);
    sh->real_root_len = strlen(resolved);
    sh->read_only = read_only;
    if (!sh->name || !sh->real_root) {
        hgfs_share_clear(sh);
        pthread_mutex_unlock(&hgfs->lock);
        hgfs_set_err(errbuf, errsz, "Out of memory");
        return false;
    }
    hgfs->share_count++;
    if (enable_sharing) {
        hgfs->enabled = true;
    }
    pthread_mutex_unlock(&hgfs->lock);
    return true;
}

bool vim_hgfs_add_share(VIMHGFSServer *hgfs, const char *name,
                        const char *host_path, bool read_only,
                        char *errbuf, size_t errsz)
{
    return hgfs_add_share(hgfs, name, host_path, read_only, true, false, errbuf, errsz);
}

bool vim_hgfs_register_share(VIMHGFSServer *hgfs, const char *name,
                             const char *host_path, bool read_only,
                             bool enable_sharing, char *errbuf, size_t errsz)
{
    return hgfs_add_share(hgfs, name, host_path, read_only, false, enable_sharing, errbuf, errsz);
}

bool vim_hgfs_remove_share(VIMHGFSServer *hgfs, const char *name)
{
    if (!hgfs || !name) {
        return false;
    }
    pthread_mutex_lock(&hgfs->lock);
    for (size_t i = 0; i < hgfs->share_count; i++) {
        HgfsShare *sh = &hgfs->shares[i];
        if (hgfs_ascii_strcasecmp(sh->name, name) == 0) {
            hgfs_invalidate_share_handles_locked(hgfs, sh->name, false);
            hgfs_share_clear(sh);
            if (i + 1 < hgfs->share_count) {
                memmove(&hgfs->shares[i], &hgfs->shares[i + 1],
                        (hgfs->share_count - i - 1) * sizeof(HgfsShare));
            }
            hgfs->share_count--;
            pthread_mutex_unlock(&hgfs->lock);
            return true;
        }
    }
    pthread_mutex_unlock(&hgfs->lock);
    return false;
}

bool vim_hgfs_set_share_readonly(VIMHGFSServer *hgfs,
                                 const char *name,
                                 bool read_only)
{
    if (!hgfs || !name) {
        return false;
    }
    pthread_mutex_lock(&hgfs->lock);
    for (size_t i = 0; i < hgfs->share_count; i++) {
        HgfsShare *sh = &hgfs->shares[i];
        if (hgfs_ascii_strcasecmp(sh->name, name) == 0) {
            if (!sh->read_only && read_only) {
                hgfs_invalidate_share_handles_locked(hgfs, sh->name, true);
            }
            sh->read_only = read_only;
            pthread_mutex_unlock(&hgfs->lock);
            return true;
        }
    }
    pthread_mutex_unlock(&hgfs->lock);
    return false;
}

void vim_hgfs_clear_shares(VIMHGFSServer *hgfs)
{
    if (!hgfs) {
        return;
    }
    pthread_mutex_lock(&hgfs->lock);
    hgfs_map_remove_all(&hgfs->files);
    hgfs_map_remove_all(&hgfs->searches);
    for (size_t i = 0; i < hgfs->share_count; i++) {
        hgfs_share_clear(&hgfs->shares[i]);
    }
    hgfs->share_count = 0;
    pthread_mutex_unlock(&hgfs->lock);
}

void vim_hgfs_set_enabled(VIMHGFSServer *hgfs, bool enabled)
{
    if (!hgfs) {
        return;
    }
    pthread_mutex_lock(&hgfs->lock);
    hgfs->enabled = enabled;
    if (!enabled) {
        hgfs_map_remove_all(&hgfs->files);
        hgfs_map_remove_all(&hgfs->searches);
    }
    if (hgfs->debug) {
        fprintf(stderr, "vim-hgfs: shared folders %s\n",
                enabled ? "enabled" : "disabled");
    }
    pthread_mutex_unlock(&hgfs->lock);
}

bool vim_hgfs_is_enabled(VIMHGFSServer *hgfs)
{
    bool enabled;

    if (!hgfs) {
        return false;
    }
    pthread_mutex_lock(&hgfs->lock);
    enabled = hgfs->enabled;
    pthread_mutex_unlock(&hgfs->lock);
    return enabled;
}

size_t vim_hgfs_share_count(VIMHGFSServer *hgfs)
{
    size_t count;

    if (!hgfs) {
        return 0;
    }
    pthread_mutex_lock(&hgfs->lock);
    count = hgfs->share_count;
    pthread_mutex_unlock(&hgfs->lock);
    return count;
}

size_t vim_hgfs_list_shares(VIMHGFSServer *hgfs, VIMHGFSShareInfo **out_shares)
{
    VIMHGFSShareInfo *arr = NULL;
    size_t count = 0;

    if (out_shares) {
        *out_shares = NULL;
    }
    if (!hgfs || !out_shares) {
        return 0;
    }
    pthread_mutex_lock(&hgfs->lock);
    if (hgfs->share_count > 0) {
        arr = calloc(hgfs->share_count, sizeof(VIMHGFSShareInfo));
        if (arr) {
            for (size_t i = 0; i < hgfs->share_count; i++) {
                const HgfsShare *sh = &hgfs->shares[i];
                arr[i].name = hgfs_strdup(sh->name);
                arr[i].host_path = hgfs_strdup(sh->real_root);
                arr[i].read_only = sh->read_only;
                if (!arr[i].name || !arr[i].host_path) {
                    vim_hgfs_free_share_list(arr, i + 1);
                    pthread_mutex_unlock(&hgfs->lock);
                    return 0;
                }
            }
            count = hgfs->share_count;
        }
    }
    pthread_mutex_unlock(&hgfs->lock);
    *out_shares = arr;
    return count;
}

void vim_hgfs_free_share_list(VIMHGFSShareInfo *shares, size_t count)
{
    if (!shares) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        free(shares[i].name);
        free(shares[i].host_path);
    }
    free(shares);
}

void vim_hgfs_set_debug(VIMHGFSServer *hgfs, bool debug)
{
    if (!hgfs) {
        return;
    }
    pthread_mutex_lock(&hgfs->lock);
    hgfs->debug = debug;
    pthread_mutex_unlock(&hgfs->lock);
}

void vim_hgfs_set_utf8_normalizer(VIMHGFSServer *hgfs,
                                  VIMHGFSNormalizeUTF8Fn fn,
                                  void *opaque)
{
    if (!hgfs) {
        return;
    }
    pthread_mutex_lock(&hgfs->lock);
    hgfs->normalize_utf8 = fn;
    hgfs->normalize_opaque = opaque;
    pthread_mutex_unlock(&hgfs->lock);
}

void vim_hgfs_load_env_shares(VIMHGFSServer *hgfs, const char *spec)
{
    char *copy;
    char *cursor;

    if (!hgfs || !spec || spec[0] == '\0') {
        return;
    }
    copy = hgfs_strdup(spec);
    if (!copy) {
        return;
    }

    cursor = copy;
    while (cursor) {
        char *semi = strchr(cursor, ';');
        if (semi) {
            *semi = '\0';
        }
        char *entry = hgfs_strstrip(cursor);
        if (entry[0] != '\0') {
            char *eq = strchr(entry, '=');
            if (!eq || eq == entry) {
                fprintf(stderr, "vim-hgfs: ignoring invalid share spec '%s'\n",
                        entry);
            } else {
                *eq = '\0';
                char *name = hgfs_strstrip(entry);
                char *path = hgfs_strstrip(eq + 1);
                size_t plen = strlen(path);
                bool read_only = false;
                char errbuf[256];

                if (plen > 3 && strcmp(path + plen - 3, ":ro") == 0) {
                    path[plen - 3] = '\0';
                    read_only = true;
                } else if (plen > 3 && strcmp(path + plen - 3, ":rw") == 0) {
                    path[plen - 3] = '\0';
                    read_only = false;
                }
                if (vim_hgfs_add_share(hgfs, name, path, read_only,
                                       errbuf, sizeof(errbuf))) {
                    if (hgfs->debug) {
                        fprintf(stderr, "vim-hgfs: share \"%s\" -> \"%s\" (%s)\n",
                                name, path, read_only ? "ro" : "rw");
                    }
                } else {
                    fprintf(stderr, "vim-hgfs: failed to add share \"%s\": %s\n",
                            name, errbuf);
                }
            }
        }
        cursor = semi ? (semi + 1) : NULL;
    }
    free(copy);
}

VIMHGFSServer *vim_hgfs_create(void)
{
    VIMHGFSServer *hgfs = calloc(1, sizeof(VIMHGFSServer));
    const char *dbg = getenv("VMPORT_HGFS_DEBUG");
    const char *en = getenv("VMPORT_HGFS_ENABLED");

    if (!hgfs) {
        return NULL;
    }
    if (!dbg || dbg[0] == '\0') {
        dbg = getenv("VMPORT_DEBUG");
    }
    if (pthread_mutex_init(&hgfs->lock, NULL) != 0) {
        free(hgfs);
        return NULL;
    }
    if (!hgfs_map_init(&hgfs->files, 64, hgfs_file_free) ||
        !hgfs_map_init(&hgfs->searches, 32, hgfs_search_free)) {
        hgfs_map_destroy(&hgfs->files);
        hgfs_map_destroy(&hgfs->searches);
        pthread_mutex_destroy(&hgfs->lock);
        free(hgfs);
        return NULL;
    }
    hgfs->next_session_id = 0;
    hgfs->next_file_handle = 1;
    hgfs->next_search_handle = 1;
    hgfs->enabled = !(en && strcmp(en, "0") == 0);
    hgfs->debug = (dbg && strcmp(dbg, "1") == 0);

    vim_hgfs_load_env_shares(hgfs, getenv("VMPORT_SHARED_FOLDERS"));
    return hgfs;
}

void vim_hgfs_reset(VIMHGFSServer *hgfs)
{
    if (!hgfs) {
        return;
    }
    pthread_mutex_lock(&hgfs->lock);
    hgfs_map_remove_all(&hgfs->files);
    hgfs_map_remove_all(&hgfs->searches);
    memset(hgfs->sessions, 0, sizeof(hgfs->sessions));
    pthread_mutex_unlock(&hgfs->lock);
}

void vim_hgfs_destroy(VIMHGFSServer *hgfs)
{
    if (!hgfs) {
        return;
    }
    pthread_mutex_lock(&hgfs->lock);
    hgfs_map_destroy(&hgfs->files);
    hgfs_map_destroy(&hgfs->searches);
    for (size_t i = 0; i < hgfs->share_count; i++) {
        hgfs_share_clear(&hgfs->shares[i]);
    }
    free(hgfs->shares);
    hgfs->shares = NULL;
    hgfs->share_count = 0;
    hgfs->share_cap = 0;
    pthread_mutex_unlock(&hgfs->lock);
    pthread_mutex_destroy(&hgfs->lock);
    free(hgfs);
}
