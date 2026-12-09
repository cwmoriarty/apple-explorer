#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <objbase.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "../include/apple_explorer.h"

/* ---------------- NTSTATUS Constants (User-Mode Compatible) ---------------- */

typedef LONG NTSTATUS;

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS                  ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_BUFFER_OVERFLOW
#define STATUS_BUFFER_OVERFLOW          ((NTSTATUS)0x80000005L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER        ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_END_OF_FILE
#define STATUS_END_OF_FILE              ((NTSTATUS)0xC0000011L)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED            ((NTSTATUS)0xC0000022L)
#endif
#ifndef STATUS_OBJECT_NAME_INVALID
#define STATUS_OBJECT_NAME_INVALID      ((NTSTATUS)0xC0000033L)
#endif
#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND    ((NTSTATUS)0xC0000034L)
#endif
#ifndef STATUS_OBJECT_NAME_COLLISION
#define STATUS_OBJECT_NAME_COLLISION    ((NTSTATUS)0xC0000035L)
#endif
#ifndef STATUS_DISK_FULL
#define STATUS_DISK_FULL                ((NTSTATUS)0xC000007FL)
#endif
#ifndef STATUS_INSUFFICIENT_RESOURCES
#define STATUS_INSUFFICIENT_RESOURCES   ((NTSTATUS)0xC000009AL)
#endif
#ifndef STATUS_MEDIA_WRITE_PROTECTED
#define STATUS_MEDIA_WRITE_PROTECTED    ((NTSTATUS)0xC00000A2L)
#endif
#ifndef STATUS_FILE_IS_A_DIRECTORY
#define STATUS_FILE_IS_A_DIRECTORY      ((NTSTATUS)0xC00000BAL)
#endif
#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED            ((NTSTATUS)0xC00000BBL)
#endif
#ifndef STATUS_DIRECTORY_NOT_EMPTY
#define STATUS_DIRECTORY_NOT_EMPTY      ((NTSTATUS)0xC0000101L)
#endif
#ifndef STATUS_NOT_A_DIRECTORY
#define STATUS_NOT_A_DIRECTORY          ((NTSTATUS)0xC0000103L)
#endif
#ifndef STATUS_IO_DEVICE_ERROR
#define STATUS_IO_DEVICE_ERROR          ((NTSTATUS)0xC0000185L)
#endif

#ifndef FILE_DIRECTORY_FILE
#define FILE_DIRECTORY_FILE             0x00000001U
#endif
#ifndef FILE_NON_DIRECTORY_FILE
#define FILE_NON_DIRECTORY_FILE         0x00000040U
#endif

static NTSTATUS errno_to_ntstatus(int err) {
    int e = (err < 0) ? -err : err;
    switch (e) {
    case 0:         return STATUS_SUCCESS;
    case ENOENT:    return STATUS_OBJECT_NAME_NOT_FOUND;
    case EEXIST:    return STATUS_OBJECT_NAME_COLLISION;
    case EROFS:     return STATUS_MEDIA_WRITE_PROTECTED;
    case EACCES:
    case EPERM:     return STATUS_ACCESS_DENIED;
    case EISDIR:    return STATUS_FILE_IS_A_DIRECTORY;
    case ENOTDIR:   return STATUS_NOT_A_DIRECTORY;
    case ENOTEMPTY: return STATUS_DIRECTORY_NOT_EMPTY;
    case ENOSPC:    return STATUS_DISK_FULL;
    case ENOMEM:    return STATUS_INSUFFICIENT_RESOURCES;
    case ENAMETOOLONG: return STATUS_OBJECT_NAME_INVALID;
    case EINVAL:    return STATUS_INVALID_PARAMETER;
    default:        return STATUS_IO_DEVICE_ERROR;
    }
}

static UINT64 unix_to_win_time64(int64_t sec) {
    if (sec <= 0) return 0ULL;
    return (UINT64)((sec + 11644473600LL) * 10000000LL);
}

static int64_t win_time64_to_unix(UINT64 ft) {
    if (ft == 0 || ft == (UINT64)-1) return 0;
    int64_t s = (int64_t)(ft / 10000000ULL) - 11644473600LL;
    return (s > 0) ? s : 0;
}

static int wpath_to_utf8_posix(PCWSTR wpath, char *out_utf8, size_t cap) {
    if (!out_utf8 || cap < 2U) return -EINVAL;
    if (!wpath || !wpath[0]) {
        out_utf8[0] = '/';
        out_utf8[1] = '\0';
        return 0;
    }
    int need = WideCharToMultiByte(CP_UTF8, 0, wpath, -1, NULL, 0, NULL, NULL);
    if (need <= 0) return -EINVAL;
    if ((size_t)need > cap) return -ENAMETOOLONG;

    char stack_raw[4096];
    char *raw = stack_raw;
    if ((size_t)need > sizeof(stack_raw)) {
        raw = (char *)malloc((size_t)need);
        if (!raw) return -ENOMEM;
    }
    int n = WideCharToMultiByte(CP_UTF8, 0, wpath, -1, raw, need, NULL, NULL);
    if (n <= 0) {
        if (raw != stack_raw) free(raw);
        return -EINVAL;
    }
    size_t p = 0;
    if (raw[0] != '/' && raw[0] != '\\') {
        if (p + 1U >= cap) {
            if (raw != stack_raw) free(raw);
            return -ENAMETOOLONG;
        }
        out_utf8[p++] = '/';
    }
    for (int i = 0; raw[i]; i++) {
        char c = (raw[i] == '\\') ? '/' : raw[i];
        if (c == '/' && p > 0 && out_utf8[p - 1U] == '/') continue;
        if (p + 1U >= cap) {
            if (raw != stack_raw) free(raw);
            return -ENAMETOOLONG;
        }
        out_utf8[p++] = c;
    }
    while (p > 1U && out_utf8[p - 1U] == '/') p--;
    out_utf8[p] = '\0';
    if (raw != stack_raw) free(raw);
    return 0;
}

static int split_posix_parent_base(const char *path, char *pdir, size_t pcap, char *base, size_t bcap) {
    if (!path || path[0] != '/') return -EINVAL;
    const char *last = strrchr(path, '/');
    if (!last || last[1] == '\0') return -EINVAL;
    if (strlen(last + 1) >= bcap) return -EINVAL;
    snprintf(base, bcap, "%s", last + 1);
    if (last == path) {
        snprintf(pdir, pcap, "/");
    } else {
        size_t plen = (size_t)(last - path);
        if (plen >= pcap) return -EINVAL;
        memcpy(pdir, path, plen);
        pdir[plen] = '\0';
    }
    return 0;
}

/* ---------------- Dynamic WinFsp C ABI (winfsp-x64.dll / winfsp-a64.dll) ---------------- */

typedef struct _FSP_FILE_SYSTEM FSP_FILE_SYSTEM;

#define FSP_FSCTL_VOLUME_PARAMS_VERSION 0U

typedef struct {
    UINT16 Version;
    UINT16 SectorSize;
    UINT16 SectorsPerAllocationUnit;
    UINT16 MaxComponentLength;
    UINT64 VolumeCreationTime;
    UINT32 VolumeSerialNumber;
    UINT32 TransactTimeout;
    UINT32 IrpTimeout;
    UINT32 IrpCapacity;
    UINT32 FileInfoTimeout;
    UINT32 CaseSensitiveSearch:1;
    UINT32 CasePreservedNames:1;
    UINT32 UnicodeOnDisk:1;
    UINT32 PersistentAcls:1;
    UINT32 ReparsePoints:1;
    UINT32 ReparsePointsAccessCheck:1;
    UINT32 NamedStreams:1;
    UINT32 HardLinks:1;
    UINT32 ExtendedAttributes:1;
    UINT32 ReadOnlyVolume:1;
    UINT32 PostCleanupWhenModifiedOnly:1;
    UINT32 PassQueryDirectoryPattern:1;
    UINT32 AlwaysUseDoubleBuffering:1;
    UINT32 PassQueryDirectoryFileName:1;
    UINT32 FlushAndPurgeOnCleanup:1;
    UINT32 DeviceControl:1;
    UINT32 UmFileContextIsUserContext2:1;
    UINT32 UmFileContextIsFullContext:1;
    UINT32 UmNoReparsePointsDirCheck:1;
    UINT32 UmReservedFlags:5;
    UINT32 AllowOpenInKernelMode:1;
    UINT32 CasePreservedExtendedAttributes:1;
    UINT32 WslFeatures:1;
    UINT32 DirectoryMarkerAsNextOffset:1;
    UINT32 RejectIrpPriorToTransact0:1;
    UINT32 SupportsPosixUnlinkRename:1;
    UINT32 PostDispositionWhenNecessaryOnly:1;
    UINT32 KmReservedFlags:1;
    WCHAR  Prefix[192];
    WCHAR  FileSystemName[16];
    UINT32 VolumeInfoTimeoutValid:1;
    UINT32 DirInfoTimeoutValid:1;
    UINT32 SecurityTimeoutValid:1;
    UINT32 StreamInfoTimeoutValid:1;
    UINT32 EaTimeoutValid:1;
    UINT32 KmAdditionalReservedFlags:27;
    UINT32 VolumeInfoTimeout;
    UINT32 DirInfoTimeout;
    UINT32 SecurityTimeout;
    UINT32 StreamInfoTimeout;
    UINT32 EaTimeout;
    UINT32 FsextControlCode;
    UINT32 Reserved32[1];
    UINT64 Reserved64[2];
} FSP_FSCTL_VOLUME_PARAMS;
_Static_assert(sizeof(FSP_FSCTL_VOLUME_PARAMS) == 504, "FSP_FSCTL_VOLUME_PARAMS size mismatch");

typedef struct {
    UINT64 TotalSize;
    UINT64 FreeSize;
    UINT16 VolumeLabelLength;
    WCHAR  VolumeLabel[32];
} FSP_FSCTL_VOLUME_INFO;
_Static_assert(sizeof(FSP_FSCTL_VOLUME_INFO) == 88, "FSP_FSCTL_VOLUME_INFO size mismatch");

typedef struct {
    UINT32 FileAttributes;
    UINT32 ReparseTag;
    UINT64 AllocationSize;
    UINT64 FileSize;
    UINT64 CreationTime;
    UINT64 LastAccessTime;
    UINT64 LastWriteTime;
    UINT64 ChangeTime;
    UINT64 IndexNumber;
    UINT32 HardLinks;
    UINT32 EaSize;
} FSP_FSCTL_FILE_INFO;
_Static_assert(sizeof(FSP_FSCTL_FILE_INFO) == 72, "FSP_FSCTL_FILE_INFO size mismatch");

typedef struct {
    UINT16              Size;
    FSP_FSCTL_FILE_INFO FileInfo;
    union {
        UINT64 NextOffset;
        UINT8  Padding[24];
    } DUMMYUNIONNAME;
    WCHAR               FileNameBuf[];
} FSP_FSCTL_DIR_INFO;
_Static_assert(sizeof(FSP_FSCTL_DIR_INFO) == 104, "FSP_FSCTL_DIR_INFO size mismatch");

typedef struct _FSP_FILE_SYSTEM_INTERFACE {
    NTSTATUS (*GetVolumeInfo)(FSP_FILE_SYSTEM *, FSP_FSCTL_VOLUME_INFO *);
    NTSTATUS (*SetVolumeLabel)(FSP_FILE_SYSTEM *, PWSTR, FSP_FSCTL_VOLUME_INFO *);
    NTSTATUS (*GetSecurityByName)(FSP_FILE_SYSTEM *, PWSTR, PUINT32, PSECURITY_DESCRIPTOR, SIZE_T *);
    NTSTATUS (*Create)(FSP_FILE_SYSTEM *, PWSTR, UINT32, UINT32, UINT32, PSECURITY_DESCRIPTOR, UINT64, PVOID *, FSP_FSCTL_FILE_INFO *);
    NTSTATUS (*Open)(FSP_FILE_SYSTEM *, PWSTR, UINT32, UINT32, PVOID *, FSP_FSCTL_FILE_INFO *);
    NTSTATUS (*Overwrite)(FSP_FILE_SYSTEM *, PVOID, UINT32, BOOLEAN, UINT64, FSP_FSCTL_FILE_INFO *);
    VOID     (*Cleanup)(FSP_FILE_SYSTEM *, PVOID, PWSTR, ULONG);
    VOID     (*Close)(FSP_FILE_SYSTEM *, PVOID);
    NTSTATUS (*Read)(FSP_FILE_SYSTEM *, PVOID, PVOID, UINT64, ULONG, PULONG);
    NTSTATUS (*Write)(FSP_FILE_SYSTEM *, PVOID, PVOID, UINT64, ULONG, BOOLEAN, BOOLEAN, PULONG, FSP_FSCTL_FILE_INFO *);
    NTSTATUS (*Flush)(FSP_FILE_SYSTEM *, PVOID, FSP_FSCTL_FILE_INFO *);
    NTSTATUS (*GetFileInfo)(FSP_FILE_SYSTEM *, PVOID, FSP_FSCTL_FILE_INFO *);
    NTSTATUS (*SetBasicInfo)(FSP_FILE_SYSTEM *, PVOID, UINT32, UINT64, UINT64, UINT64, UINT64, FSP_FSCTL_FILE_INFO *);
    NTSTATUS (*SetFileSize)(FSP_FILE_SYSTEM *, PVOID, UINT64, BOOLEAN, FSP_FSCTL_FILE_INFO *);
    NTSTATUS (*CanDelete)(FSP_FILE_SYSTEM *, PVOID, PWSTR);
    NTSTATUS (*Rename)(FSP_FILE_SYSTEM *, PVOID, PWSTR, PWSTR, BOOLEAN);
    NTSTATUS (*GetSecurity)(FSP_FILE_SYSTEM *, PVOID, PSECURITY_DESCRIPTOR, SIZE_T *);
    NTSTATUS (*SetSecurity)(FSP_FILE_SYSTEM *, PVOID, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
    NTSTATUS (*ReadDirectory)(FSP_FILE_SYSTEM *, PVOID, PWSTR, PWSTR, PVOID, ULONG, PULONG);
    NTSTATUS (*ResolveReparsePoints)(FSP_FILE_SYSTEM *, PWSTR, UINT32, BOOLEAN, PVOID, PVOID, PSIZE_T);
    NTSTATUS (*GetReparsePoint)(FSP_FILE_SYSTEM *, PVOID, PWSTR, PVOID, PSIZE_T);
    NTSTATUS (*SetReparsePoint)(FSP_FILE_SYSTEM *, PVOID, PWSTR, PVOID, SIZE_T);
    NTSTATUS (*DeleteReparsePoint)(FSP_FILE_SYSTEM *, PVOID, PWSTR, PVOID, SIZE_T);
    NTSTATUS (*GetStreamInfo)(FSP_FILE_SYSTEM *, PVOID, PVOID, ULONG, PULONG);
    NTSTATUS (*GetDirInfoByName)(FSP_FILE_SYSTEM *, PVOID, PWSTR, FSP_FSCTL_DIR_INFO *);
    NTSTATUS (*Control)(FSP_FILE_SYSTEM *, PVOID, UINT32, PVOID, ULONG, PVOID, ULONG, PULONG);
    NTSTATUS (*SetDelete)(FSP_FILE_SYSTEM *, PVOID, PWSTR, BOOLEAN);
    NTSTATUS (*CreateEx)(FSP_FILE_SYSTEM *, PWSTR, UINT32, UINT32, UINT32, PSECURITY_DESCRIPTOR, UINT64, PVOID, ULONG, BOOLEAN, PVOID *, FSP_FSCTL_FILE_INFO *);
    NTSTATUS (*OverwriteEx)(FSP_FILE_SYSTEM *, PVOID, UINT32, BOOLEAN, UINT64, PVOID, ULONG, FSP_FSCTL_FILE_INFO *);
    NTSTATUS (*GetEa)(FSP_FILE_SYSTEM *, PVOID, PVOID, ULONG, PULONG);
    NTSTATUS (*SetEa)(FSP_FILE_SYSTEM *, PVOID, PVOID, ULONG, FSP_FSCTL_FILE_INFO *);
    NTSTATUS (*Obsolete0)(VOID);
    VOID     (*DispatcherStopped)(FSP_FILE_SYSTEM *, BOOLEAN);
    NTSTATUS (*Reserved[31])(VOID);
} FSP_FILE_SYSTEM_INTERFACE;
_Static_assert(sizeof(FSP_FILE_SYSTEM_INTERFACE) == 64 * sizeof(void *), "FSP_FILE_SYSTEM_INTERFACE size mismatch");

typedef NTSTATUS (*PFN_FspFileSystemCreate)(PWSTR, const FSP_FSCTL_VOLUME_PARAMS *, const FSP_FILE_SYSTEM_INTERFACE *, FSP_FILE_SYSTEM **);
typedef VOID     (*PFN_FspFileSystemDelete)(FSP_FILE_SYSTEM *);
typedef NTSTATUS (*PFN_FspFileSystemSetMountPoint)(FSP_FILE_SYSTEM *, PWSTR);
typedef NTSTATUS (*PFN_FspFileSystemStartDispatcher)(FSP_FILE_SYSTEM *, ULONG);
typedef VOID     (*PFN_FspFileSystemStopDispatcher)(FSP_FILE_SYSTEM *);
typedef BOOLEAN  (*PFN_FspFileSystemAddDirInfo)(FSP_FSCTL_DIR_INFO *, PVOID, ULONG, PULONG);

typedef struct {
    WCHAR               wname[256];
    FSP_FSCTL_FILE_INFO finfo;
} fsp_dir_row_t;

typedef struct {
    fsp_dir_row_t *rows;
    size_t         count;
    size_t         cap;
} fsp_dir_vec_t;

typedef struct {
    uint64_t      ino;
    int           is_dir;
    char          posix_path[4096];
    fsp_dir_vec_t dir_cache;
    uint64_t      dir_cache_gen;
    int           dir_cache_valid;
} fsp_ctx_node_t;

static struct {
    aex_t                       *fs;
    CRITICAL_SECTION             lock;
    PSECURITY_DESCRIPTOR         default_sd;
    ULONG                        default_sd_len;
    PFN_FspFileSystemAddDirInfo  AddDirInfo;
    uint64_t                     dir_gen;
    volatile LONG                stop_requested;
} g_fsp;

static void fill_fsp_file_info(const aex_attr_t *a, FSP_FSCTL_FILE_INFO *fi) {
    memset(fi, 0, sizeof(*fi));
    int rw = aex_is_writable(g_fsp.fs);
    if (a->ftype == AEX_FT_DIR) {
        fi->FileAttributes = FILE_ATTRIBUTE_DIRECTORY;
        fi->FileSize = 0;
        fi->AllocationSize = 0;
    } else {
        fi->FileAttributes = rw ? FILE_ATTRIBUTE_NORMAL : FILE_ATTRIBUTE_READONLY;
        fi->FileSize = a->size;
        fi->AllocationSize = (a->size + 4095ULL) & ~4095ULL;
    }
    fi->CreationTime = unix_to_win_time64(a->crtime_sec ? a->crtime_sec : a->mtime_sec);
    fi->LastAccessTime = unix_to_win_time64(a->atime_sec ? a->atime_sec : a->mtime_sec);
    fi->LastWriteTime = unix_to_win_time64(a->mtime_sec);
    fi->ChangeTime = unix_to_win_time64(a->ctime_sec ? a->ctime_sec : a->mtime_sec);
    fi->IndexNumber = a->ino;
}

static NTSTATUS fsp_copy_sd(PSECURITY_DESCRIPTOR dst, SIZE_T *psize) {
    if (!psize) return STATUS_SUCCESS;
    SIZE_T avail = *psize;
    *psize = g_fsp.default_sd_len;
    if (!dst) return STATUS_SUCCESS;
    if (avail < g_fsp.default_sd_len) return STATUS_BUFFER_OVERFLOW;
    if (g_fsp.default_sd && g_fsp.default_sd_len > 0) {
        memcpy(dst, g_fsp.default_sd, g_fsp.default_sd_len);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS fsp_cb_get_volume_info(FSP_FILE_SYSTEM *fs_obj, FSP_FSCTL_VOLUME_INFO *vinfo) {
    (void)fs_obj;
    memset(vinfo, 0, sizeof(*vinfo));
    EnterCriticalSection(&g_fsp.lock);
    uint64_t tot = 0, used = 0;
    uint32_t bsz = 4096U;
    (void)aex_statfs(g_fsp.fs, &tot, &used, &bsz);
    vinfo->TotalSize = tot;
    vinfo->FreeSize = (aex_is_writable(g_fsp.fs) && tot >= used) ? (tot - used) : 0ULL;
    const char *vname = aex_volume_name(g_fsp.fs);
    if (vname && vname[0]) {
        WCHAR tmp_lbl[128];
        int wchars = MultiByteToWideChar(CP_UTF8, 0, vname, -1, tmp_lbl, (int)(sizeof(tmp_lbl) / sizeof(tmp_lbl[0])));
        if (wchars <= 0) {
            /* Very long volume label: convert the leading UTF-8 bytes directly */
            size_t vlen = strlen(vname);
            if (vlen > 96U) vlen = 96U;
            while (vlen > 0 && ((unsigned char)vname[vlen] & 0xC0U) == 0x80U) vlen--;
            wchars = MultiByteToWideChar(CP_UTF8, 0, vname, (int)vlen, tmp_lbl, (int)(sizeof(tmp_lbl) / sizeof(tmp_lbl[0])));
            if (wchars > 0) wchars++; /* match NUL-inclusive count */
        }
        if (wchars > 1) {
            size_t ncopy = (size_t)(wchars - 1);
            if (ncopy > 32U) {
                ncopy = 32U;
                /* Do not split a UTF-16 surrogate pair at index 31 */
                if (tmp_lbl[ncopy - 1U] >= 0xD800U && tmp_lbl[ncopy - 1U] <= 0xDBFFU) {
                    ncopy--;
                }
            }
            memcpy(vinfo->VolumeLabel, tmp_lbl, ncopy * sizeof(WCHAR));
            vinfo->VolumeLabelLength = (UINT16)(ncopy * sizeof(WCHAR));
        }
    }
    LeaveCriticalSection(&g_fsp.lock);
    return STATUS_SUCCESS;
}

static NTSTATUS fsp_cb_get_security_by_name(
    FSP_FILE_SYSTEM *fs_obj,
    PWSTR file_name,
    PUINT32 pfile_attrs,
    PSECURITY_DESCRIPTOR sd,
    SIZE_T *psd_size
) {
    (void)fs_obj;
    char path[4096];
    int prc = wpath_to_utf8_posix(file_name, path, sizeof(path));
    if (prc != 0) return errno_to_ntstatus(prc);

    EnterCriticalSection(&g_fsp.lock);
    uint64_t ino = 0;
    aex_attr_t attr;
    int rc = aex_lookup_path(g_fsp.fs, path, &ino);
    if (rc == 0) rc = aex_getattr(g_fsp.fs, ino, &attr);
    LeaveCriticalSection(&g_fsp.lock);
    if (rc != 0) return errno_to_ntstatus(rc);

    if (pfile_attrs) {
        if (attr.ftype == AEX_FT_DIR) *pfile_attrs = FILE_ATTRIBUTE_DIRECTORY;
        else *pfile_attrs = aex_is_writable(g_fsp.fs) ? FILE_ATTRIBUTE_NORMAL : FILE_ATTRIBUTE_READONLY;
    }
    return fsp_copy_sd(sd, psd_size);
}

static NTSTATUS fsp_cb_open(
    FSP_FILE_SYSTEM *fs_obj,
    PWSTR file_name,
    UINT32 create_options,
    UINT32 granted_access,
    PVOID *pfile_ctx,
    FSP_FSCTL_FILE_INFO *finfo
) {
    (void)fs_obj; (void)granted_access;
    char path[4096];
    int prc = wpath_to_utf8_posix(file_name, path, sizeof(path));
    if (prc != 0) return errno_to_ntstatus(prc);

    EnterCriticalSection(&g_fsp.lock);
    uint64_t ino = 0;
    aex_attr_t attr;
    int rc = aex_lookup_path(g_fsp.fs, path, &ino);
    if (rc == 0) rc = aex_getattr(g_fsp.fs, ino, &attr);
    LeaveCriticalSection(&g_fsp.lock);
    if (rc != 0) return errno_to_ntstatus(rc);

    if ((create_options & FILE_DIRECTORY_FILE) != 0 && attr.ftype != AEX_FT_DIR) return STATUS_NOT_A_DIRECTORY;
    if ((create_options & FILE_NON_DIRECTORY_FILE) != 0 && attr.ftype == AEX_FT_DIR) return STATUS_FILE_IS_A_DIRECTORY;

    fsp_ctx_node_t *node = (fsp_ctx_node_t *)calloc(1, sizeof(fsp_ctx_node_t));
    if (!node) return STATUS_INSUFFICIENT_RESOURCES;
    node->ino = ino;
    node->is_dir = (attr.ftype == AEX_FT_DIR) ? 1 : 0;
    snprintf(node->posix_path, sizeof(node->posix_path), "%s", path);

    *pfile_ctx = node;
    fill_fsp_file_info(&attr, finfo);
    return STATUS_SUCCESS;
}

static NTSTATUS fsp_cb_create(
    FSP_FILE_SYSTEM *fs_obj,
    PWSTR file_name,
    UINT32 create_options,
    UINT32 granted_access,
    UINT32 file_attrs,
    PSECURITY_DESCRIPTOR sd,
    UINT64 alloc_size,
    PVOID *pfile_ctx,
    FSP_FSCTL_FILE_INFO *finfo
) {
    (void)fs_obj; (void)granted_access; (void)file_attrs; (void)sd; (void)alloc_size;
    if (!aex_is_writable(g_fsp.fs)) return STATUS_MEDIA_WRITE_PROTECTED;

    char path[4096], pdir[4096], base[768];
    int prc = wpath_to_utf8_posix(file_name, path, sizeof(path));
    if (prc != 0) return errno_to_ntstatus(prc);
    if (split_posix_parent_base(path, pdir, sizeof(pdir), base, sizeof(base)) != 0) {
        return STATUS_OBJECT_NAME_INVALID;
    }

    int is_dir = ((create_options & FILE_DIRECTORY_FILE) != 0) ? 1 : 0;
    uint64_t dir_ino = 0, new_ino = 0;
    aex_attr_t attr;

    EnterCriticalSection(&g_fsp.lock);
    int rc = aex_lookup_path(g_fsp.fs, pdir, &dir_ino);
    if (rc == 0) {
        rc = is_dir
            ? aex_mkdir(g_fsp.fs, dir_ino, base, 0755U, &new_ino)
            : aex_create(g_fsp.fs, dir_ino, base, 0644U, &new_ino);
    }
    if (rc == 0) {
        g_fsp.dir_gen++;
        rc = aex_getattr(g_fsp.fs, new_ino, &attr);
    }
    LeaveCriticalSection(&g_fsp.lock);
    if (rc != 0) return errno_to_ntstatus(rc);

    fsp_ctx_node_t *node = (fsp_ctx_node_t *)calloc(1, sizeof(fsp_ctx_node_t));
    if (!node) return STATUS_INSUFFICIENT_RESOURCES;
    node->ino = new_ino;
    node->is_dir = is_dir;
    snprintf(node->posix_path, sizeof(node->posix_path), "%s", path);

    *pfile_ctx = node;
    fill_fsp_file_info(&attr, finfo);
    return STATUS_SUCCESS;
}

static NTSTATUS fsp_cb_overwrite(
    FSP_FILE_SYSTEM *fs_obj,
    PVOID file_ctx,
    UINT32 file_attrs,
    BOOLEAN replace_attrs,
    UINT64 alloc_size,
    FSP_FSCTL_FILE_INFO *finfo
) {
    (void)fs_obj; (void)file_attrs; (void)replace_attrs; (void)alloc_size;
    if (!aex_is_writable(g_fsp.fs)) return STATUS_MEDIA_WRITE_PROTECTED;
    fsp_ctx_node_t *node = (fsp_ctx_node_t *)file_ctx;
    if (!node) return STATUS_INVALID_PARAMETER;

    aex_attr_t attr;
    EnterCriticalSection(&g_fsp.lock);
    int rc = aex_truncate(g_fsp.fs, node->ino, 0ULL);
    if (rc == 0) rc = aex_getattr(g_fsp.fs, node->ino, &attr);
    LeaveCriticalSection(&g_fsp.lock);
    if (rc != 0) return errno_to_ntstatus(rc);

    fill_fsp_file_info(&attr, finfo);
    return STATUS_SUCCESS;
}

static VOID fsp_cb_cleanup(FSP_FILE_SYSTEM *fs_obj, PVOID file_ctx, PWSTR file_name, ULONG flags) {
    (void)fs_obj;
    if ((flags & 0x01UL) != 0 && aex_is_writable(g_fsp.fs)) { /* FspCleanupDelete */
        fsp_ctx_node_t *node = (fsp_ctx_node_t *)file_ctx;
        char path[4096], pdir[4096], base[768];
        int prc = -EINVAL;
        EnterCriticalSection(&g_fsp.lock);
        if (file_name && file_name[0]) prc = wpath_to_utf8_posix(file_name, path, sizeof(path));
        else if (node) { snprintf(path, sizeof(path), "%s", node->posix_path); prc = 0; }

        if (prc == 0 && split_posix_parent_base(path, pdir, sizeof(pdir), base, sizeof(base)) == 0) {
            uint64_t dir_ino = 0;
            if (aex_lookup_path(g_fsp.fs, pdir, &dir_ino) == 0) {
                int drc = (node && node->is_dir)
                    ? aex_rmdir(g_fsp.fs, dir_ino, base)
                    : aex_unlink(g_fsp.fs, dir_ino, base);
                if (drc == 0) g_fsp.dir_gen++;
            }
        }
        LeaveCriticalSection(&g_fsp.lock);
    }
}

static VOID fsp_cb_close(FSP_FILE_SYSTEM *fs_obj, PVOID file_ctx) {
    (void)fs_obj;
    fsp_ctx_node_t *node = (fsp_ctx_node_t *)file_ctx;
    if (node) {
        free(node->dir_cache.rows);
        free(node);
    }
}

static NTSTATUS fsp_cb_read(
    FSP_FILE_SYSTEM *fs_obj,
    PVOID file_ctx,
    PVOID buffer,
    UINT64 offset,
    ULONG length,
    PULONG pbytes_read
) {
    (void)fs_obj;
    fsp_ctx_node_t *node = (fsp_ctx_node_t *)file_ctx;
    if (!node) return STATUS_INVALID_PARAMETER;

    size_t got = 0;
    EnterCriticalSection(&g_fsp.lock);
    aex_attr_t attr;
    int rc = aex_getattr(g_fsp.fs, node->ino, &attr);
    if (rc == 0 && offset >= attr.size) {
        LeaveCriticalSection(&g_fsp.lock);
        *pbytes_read = 0;
        return STATUS_END_OF_FILE;
    }
    if (rc == 0) rc = aex_read(g_fsp.fs, node->ino, offset, length, buffer, &got);
    LeaveCriticalSection(&g_fsp.lock);
    if (rc != 0) return errno_to_ntstatus(rc);
    if (got == 0) return STATUS_END_OF_FILE;
    *pbytes_read = (ULONG)got;
    return STATUS_SUCCESS;
}

static NTSTATUS fsp_cb_write(
    FSP_FILE_SYSTEM *fs_obj,
    PVOID file_ctx,
    PVOID buffer,
    UINT64 offset,
    ULONG length,
    BOOLEAN write_to_eof,
    BOOLEAN constrained_io,
    PULONG pbytes_written,
    FSP_FSCTL_FILE_INFO *finfo
) {
    (void)fs_obj;
    if (!aex_is_writable(g_fsp.fs)) return STATUS_MEDIA_WRITE_PROTECTED;
    fsp_ctx_node_t *node = (fsp_ctx_node_t *)file_ctx;
    if (!node) return STATUS_INVALID_PARAMETER;

    EnterCriticalSection(&g_fsp.lock);
    aex_attr_t attr;
    int rc = aex_getattr(g_fsp.fs, node->ino, &attr);
    if (rc != 0) { LeaveCriticalSection(&g_fsp.lock); return errno_to_ntstatus(rc); }

    UINT64 woff = write_to_eof ? attr.size : offset;
    ULONG wlen = length;
    if (constrained_io) {
        if (woff >= attr.size) {
            *pbytes_written = 0;
            fill_fsp_file_info(&attr, finfo);
            LeaveCriticalSection(&g_fsp.lock);
            return STATUS_SUCCESS;
        }
        if (woff + wlen > attr.size) wlen = (ULONG)(attr.size - woff);
    }

    size_t put = 0;
    rc = aex_write(g_fsp.fs, node->ino, woff, wlen, buffer, &put);
    if (rc == 0) rc = aex_getattr(g_fsp.fs, node->ino, &attr);
    LeaveCriticalSection(&g_fsp.lock);
    if (rc != 0) return errno_to_ntstatus(rc);

    *pbytes_written = (ULONG)put;
    fill_fsp_file_info(&attr, finfo);
    return STATUS_SUCCESS;
}

static NTSTATUS fsp_cb_flush(FSP_FILE_SYSTEM *fs_obj, PVOID file_ctx, FSP_FSCTL_FILE_INFO *finfo) {
    (void)fs_obj;
    EnterCriticalSection(&g_fsp.lock);
    int rc = aex_sync(g_fsp.fs);
    if (rc == 0 && file_ctx && finfo) {
        fsp_ctx_node_t *node = (fsp_ctx_node_t *)file_ctx;
        aex_attr_t attr;
        if (aex_getattr(g_fsp.fs, node->ino, &attr) == 0) fill_fsp_file_info(&attr, finfo);
    }
    LeaveCriticalSection(&g_fsp.lock);
    return errno_to_ntstatus(rc);
}

static NTSTATUS fsp_cb_get_file_info(FSP_FILE_SYSTEM *fs_obj, PVOID file_ctx, FSP_FSCTL_FILE_INFO *finfo) {
    (void)fs_obj;
    fsp_ctx_node_t *node = (fsp_ctx_node_t *)file_ctx;
    if (!node) return STATUS_INVALID_PARAMETER;
    aex_attr_t attr;
    EnterCriticalSection(&g_fsp.lock);
    int rc = aex_getattr(g_fsp.fs, node->ino, &attr);
    LeaveCriticalSection(&g_fsp.lock);
    if (rc != 0) return errno_to_ntstatus(rc);
    fill_fsp_file_info(&attr, finfo);
    return STATUS_SUCCESS;
}

static NTSTATUS fsp_cb_set_basic_info(
    FSP_FILE_SYSTEM *fs_obj,
    PVOID file_ctx,
    UINT32 file_attrs,
    UINT64 creation_time,
    UINT64 last_access_time,
    UINT64 last_write_time,
    UINT64 change_time,
    FSP_FSCTL_FILE_INFO *finfo
) {
    (void)fs_obj; (void)file_attrs; (void)creation_time; (void)change_time;
    if (!aex_is_writable(g_fsp.fs)) return STATUS_MEDIA_WRITE_PROTECTED;
    fsp_ctx_node_t *node = (fsp_ctx_node_t *)file_ctx;
    if (!node) return STATUS_INVALID_PARAMETER;

    aex_attr_t attr;
    EnterCriticalSection(&g_fsp.lock);
    int rc = aex_utimens(g_fsp.fs, node->ino, win_time64_to_unix(last_access_time), win_time64_to_unix(last_write_time));
    if (rc == 0) rc = aex_getattr(g_fsp.fs, node->ino, &attr);
    LeaveCriticalSection(&g_fsp.lock);
    if (rc != 0) return errno_to_ntstatus(rc);
    fill_fsp_file_info(&attr, finfo);
    return STATUS_SUCCESS;
}

static NTSTATUS fsp_cb_set_file_size(
    FSP_FILE_SYSTEM *fs_obj,
    PVOID file_ctx,
    UINT64 new_size,
    BOOLEAN set_alloc_size,
    FSP_FSCTL_FILE_INFO *finfo
) {
    (void)fs_obj;
    if (!aex_is_writable(g_fsp.fs)) return STATUS_MEDIA_WRITE_PROTECTED;
    fsp_ctx_node_t *node = (fsp_ctx_node_t *)file_ctx;
    if (!node) return STATUS_INVALID_PARAMETER;

    aex_attr_t attr;
    EnterCriticalSection(&g_fsp.lock);
    int rc = aex_getattr(g_fsp.fs, node->ino, &attr);
    if (rc == 0 && (!set_alloc_size || new_size < attr.size)) {
        rc = aex_truncate(g_fsp.fs, node->ino, new_size);
        if (rc == 0) rc = aex_getattr(g_fsp.fs, node->ino, &attr);
    }
    LeaveCriticalSection(&g_fsp.lock);
    if (rc != 0) return errno_to_ntstatus(rc);
    fill_fsp_file_info(&attr, finfo);
    return STATUS_SUCCESS;
}

static int has_any_child_cb(void *ctx, const char *name, uint64_t ino, aex_ftype_t ft) {
    (void)ino; (void)ft;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return 0;
    *(int *)ctx = 1;
    return 1;
}

static NTSTATUS fsp_cb_can_delete(FSP_FILE_SYSTEM *fs_obj, PVOID file_ctx, PWSTR file_name) {
    (void)fs_obj; (void)file_name;
    if (!aex_is_writable(g_fsp.fs)) return STATUS_MEDIA_WRITE_PROTECTED;
    fsp_ctx_node_t *node = (fsp_ctx_node_t *)file_ctx;
    if (!node) return STATUS_INVALID_PARAMETER;
    if (node->is_dir) {
        int non_empty = 0;
        EnterCriticalSection(&g_fsp.lock);
        (void)aex_readdir(g_fsp.fs, node->ino, has_any_child_cb, &non_empty);
        LeaveCriticalSection(&g_fsp.lock);
        if (non_empty) return STATUS_DIRECTORY_NOT_EMPTY;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS fsp_cb_rename(
    FSP_FILE_SYSTEM *fs_obj,
    PVOID file_ctx,
    PWSTR file_name,
    PWSTR new_file_name,
    BOOLEAN replace_if_exists
) {
    (void)fs_obj;
    if (!aex_is_writable(g_fsp.fs)) return STATUS_MEDIA_WRITE_PROTECTED;

    char opath[4096], npath[4096], opdir[4096], obase[768], npdir[4096], nbase[768];
    int orc = wpath_to_utf8_posix(file_name, opath, sizeof(opath));
    int nrc = wpath_to_utf8_posix(new_file_name, npath, sizeof(npath));
    if (orc != 0) return errno_to_ntstatus(orc);
    if (nrc != 0) return errno_to_ntstatus(nrc);
    if (split_posix_parent_base(opath, opdir, sizeof(opdir), obase, sizeof(obase)) != 0 ||
        split_posix_parent_base(npath, npdir, sizeof(npdir), nbase, sizeof(nbase)) != 0) {
        return STATUS_OBJECT_NAME_INVALID;
    }

    EnterCriticalSection(&g_fsp.lock);
    uint64_t odir = 0, ndir = 0, existing = 0;
    int rc = aex_lookup_path(g_fsp.fs, opdir, &odir);
    if (rc == 0) rc = aex_lookup_path(g_fsp.fs, npdir, &ndir);
    if (rc == 0 && !replace_if_exists && aex_lookup(g_fsp.fs, ndir, nbase, &existing) == 0) {
        LeaveCriticalSection(&g_fsp.lock);
        return STATUS_OBJECT_NAME_COLLISION;
    }
    if (rc == 0) rc = aex_rename(g_fsp.fs, odir, obase, ndir, nbase);
    if (rc == 0) {
        g_fsp.dir_gen++;
        if (file_ctx) {
            fsp_ctx_node_t *node = (fsp_ctx_node_t *)file_ctx;
            snprintf(node->posix_path, sizeof(node->posix_path), "%s", npath);
        }
    }
    LeaveCriticalSection(&g_fsp.lock);
    return errno_to_ntstatus(rc);
}

static NTSTATUS fsp_cb_get_security(
    FSP_FILE_SYSTEM *fs_obj,
    PVOID file_ctx,
    PSECURITY_DESCRIPTOR sd,
    SIZE_T *psd_size
) {
    (void)fs_obj; (void)file_ctx;
    return fsp_copy_sd(sd, psd_size);
}

static void fsp_vec_push(fsp_dir_vec_t *v, const WCHAR *wname, const aex_attr_t *attr) {
    if (v->count == v->cap) {
        size_t ncap = v->cap ? v->cap * 2U : 64U;
        fsp_dir_row_t *nr = (fsp_dir_row_t *)realloc(v->rows, ncap * sizeof(fsp_dir_row_t));
        if (!nr) return;
        v->rows = nr;
        v->cap = ncap;
    }
    fsp_dir_row_t *r = &v->rows[v->count++];
    memset(r, 0, sizeof(*r));
    wcsncpy(r->wname, wname, 255U);
    r->wname[255] = L'\0';
    fill_fsp_file_info(attr, &r->finfo);
}

static int fsp_collect_dir_cb(void *ctx, const char *name, uint64_t ino, aex_ftype_t ftype) {
    (void)ftype;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return 0;
    fsp_dir_vec_t *v = (fsp_dir_vec_t *)ctx;
    WCHAR wn[256];
    if (MultiByteToWideChar(CP_UTF8, 0, name, -1, wn, 256) <= 0) return 0;
    aex_attr_t attr;
    memset(&attr, 0, sizeof(attr));
    (void)aex_getattr(g_fsp.fs, ino, &attr);
    fsp_vec_push(v, wn, &attr);
    return 0;
}

static int cmp_fsp_names(const WCHAR *a, const WCHAR *b) {
    int c = _wcsicmp(a, b);
    if (c != 0) return c;
    return wcscmp(a, b);
}

static int cmp_fsp_rows(const void *a, const void *b) {
    const fsp_dir_row_t *ra = (const fsp_dir_row_t *)a;
    const fsp_dir_row_t *rb = (const fsp_dir_row_t *)b;
    return cmp_fsp_names(ra->wname, rb->wname);
}

static NTSTATUS fsp_cb_read_directory(
    FSP_FILE_SYSTEM *fs_obj,
    PVOID file_ctx,
    PWSTR pattern,
    PWSTR marker,
    PVOID buffer,
    ULONG length,
    PULONG pbytes_transferred
) {
    (void)fs_obj; (void)pattern;
    fsp_ctx_node_t *node = (fsp_ctx_node_t *)file_ctx;
    if (!node || !node->is_dir) return STATUS_NOT_A_DIRECTORY;

    EnterCriticalSection(&g_fsp.lock);
    /* Refresh cached snapshot on fresh enumeration (no marker) or after directory mutation */
    if (!node->dir_cache_valid || node->dir_cache_gen != g_fsp.dir_gen || !marker || !marker[0]) {
        node->dir_cache.count = 0;
        aex_attr_t self_attr;
        if (aex_getattr(g_fsp.fs, node->ino, &self_attr) == 0) {
            fsp_vec_push(&node->dir_cache, L".", &self_attr);
            fsp_vec_push(&node->dir_cache, L"..", &self_attr);
        }
        (void)aex_readdir(g_fsp.fs, node->ino, fsp_collect_dir_cb, &node->dir_cache);
        size_t sort_off = (node->dir_cache.count >= 2U &&
                           wcscmp(node->dir_cache.rows[0].wname, L".") == 0 &&
                           wcscmp(node->dir_cache.rows[1].wname, L"..") == 0) ? 2U : 0U;
        if (node->dir_cache.count > sort_off + 1U) {
            qsort(node->dir_cache.rows + sort_off,
                  node->dir_cache.count - sort_off,
                  sizeof(fsp_dir_row_t), cmp_fsp_rows);
        }
        node->dir_cache_gen = g_fsp.dir_gen;
        node->dir_cache_valid = 1;
    }

    const fsp_dir_vec_t *vec = &node->dir_cache;
    size_t sort_off = (vec->count >= 2U &&
                       wcscmp(vec->rows[0].wname, L".") == 0 &&
                       wcscmp(vec->rows[1].wname, L"..") == 0) ? 2U : 0U;
    size_t start_idx = 0;
    if (marker && marker[0]) {
        if (sort_off == 2U && wcscmp(marker, L".") == 0) {
            start_idx = 1U;
        } else if (sort_off == 2U && wcscmp(marker, L"..") == 0) {
            start_idx = 2U;
        } else {
            /* Binary search for first entry strictly greater than marker so deleted or
             * case-colliding markers always advance forward and never loop. */
            size_t lo = sort_off, hi = vec->count;
            while (lo < hi) {
                size_t mid = lo + (hi - lo) / 2U;
                if (cmp_fsp_names(vec->rows[mid].wname, marker) <= 0) lo = mid + 1U;
                else hi = mid;
            }
            start_idx = lo;
        }
    }

    *pbytes_transferred = 0;
    union {
        FSP_FSCTL_DIR_INFO d;
        UINT8 raw[sizeof(FSP_FSCTL_DIR_INFO) + 256 * sizeof(WCHAR)];
    } di_buf;

    int all_emitted = 1;
    for (size_t i = start_idx; i < vec->count; i++) {
        size_t nlen_bytes = wcslen(vec->rows[i].wname) * sizeof(WCHAR);
        memset(&di_buf, 0, sizeof(FSP_FSCTL_DIR_INFO));
        di_buf.d.Size = (UINT16)(sizeof(FSP_FSCTL_DIR_INFO) + nlen_bytes);
        di_buf.d.FileInfo = vec->rows[i].finfo;
        memcpy(di_buf.d.FileNameBuf, vec->rows[i].wname, nlen_bytes);
        if (!g_fsp.AddDirInfo(&di_buf.d, buffer, length, pbytes_transferred)) {
            all_emitted = 0;
            break;
        }
    }
    /* End-of-directory sentinel only when all entries have been emitted */
    if (all_emitted) {
        g_fsp.AddDirInfo(NULL, buffer, length, pbytes_transferred);
    }
    LeaveCriticalSection(&g_fsp.lock);
    return STATUS_SUCCESS;
}

static HMODULE load_winfsp_dll(void) {
#if defined(_M_ARM64) || defined(__aarch64__)
    const WCHAR *dll_name = L"winfsp-a64.dll";
#else
    const WCHAR *dll_name = L"winfsp-x64.dll";
#endif
    HMODULE h = LoadLibraryW(dll_name);
    if (h) return h;

    HKEY hkey = NULL;
    WCHAR reg_dir[MAX_PATH] = L"";
    DWORD reg_sz = sizeof(reg_dir);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\WinFsp", 0, KEY_READ, &hkey) == ERROR_SUCCESS ||
        RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WinFsp", 0, KEY_READ, &hkey) == ERROR_SUCCESS) {
        if (RegQueryValueExW(hkey, L"InstallDir", NULL, NULL, (LPBYTE)reg_dir, &reg_sz) == ERROR_SUCCESS) {
            WCHAR full[MAX_PATH];
            _snwprintf(full, MAX_PATH - 1, L"%ls\\bin\\%ls", reg_dir, dll_name);
            full[MAX_PATH - 1] = L'\0';
            h = LoadLibraryW(full);
        }
        RegCloseKey(hkey);
        if (h) return h;
    }

    WCHAR p1[MAX_PATH], p2[MAX_PATH];
    _snwprintf(p1, MAX_PATH - 1, L"C:\\Program Files (x86)\\WinFsp\\bin\\%ls", dll_name);
    _snwprintf(p2, MAX_PATH - 1, L"C:\\Program Files\\WinFsp\\bin\\%ls", dll_name);
    p1[MAX_PATH - 1] = L'\0';
    p2[MAX_PATH - 1] = L'\0';
    h = LoadLibraryW(p1);
    if (!h) h = LoadLibraryW(p2);
    return h;
}

static BOOL WINAPI fsp_ctrl_handler(DWORD type) {
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT || type == CTRL_CLOSE_EVENT) {
        InterlockedExchange(&g_fsp.stop_requested, 1);
        return TRUE;
    }
    return FALSE;
}

static int mount_via_winfsp(HMODULE wf, aex_t *fs, const char *mountpoint) {
    PFN_FspFileSystemCreate CreateFs = (PFN_FspFileSystemCreate)(void *)GetProcAddress(wf, "FspFileSystemCreate");
    PFN_FspFileSystemDelete DeleteFs = (PFN_FspFileSystemDelete)(void *)GetProcAddress(wf, "FspFileSystemDelete");
    PFN_FspFileSystemSetMountPoint SetMp = (PFN_FspFileSystemSetMountPoint)(void *)GetProcAddress(wf, "FspFileSystemSetMountPoint");
    PFN_FspFileSystemStartDispatcher StartDisp = (PFN_FspFileSystemStartDispatcher)(void *)GetProcAddress(wf, "FspFileSystemStartDispatcher");
    PFN_FspFileSystemStopDispatcher StopDisp = (PFN_FspFileSystemStopDispatcher)(void *)GetProcAddress(wf, "FspFileSystemStopDispatcher");
    g_fsp.AddDirInfo = (PFN_FspFileSystemAddDirInfo)(void *)GetProcAddress(wf, "FspFileSystemAddDirInfo");

    if (!CreateFs || !DeleteFs || !SetMp || !StartDisp || !StopDisp || !g_fsp.AddDirInfo) {
        fprintf(stderr, "WinFsp DLL is missing required entrypoints.\n");
        return -1;
    }

    g_fsp.fs = fs;
    g_fsp.stop_requested = 0;
    InitializeCriticalSection(&g_fsp.lock);
    ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"O:BAG:BAD:P(A;;FA;;;WD)",
        SDDL_REVISION_1,
        &g_fsp.default_sd,
        &g_fsp.default_sd_len
    );

    FSP_FSCTL_VOLUME_PARAMS vp;
    memset(&vp, 0, sizeof(vp));
    vp.Version = FSP_FSCTL_VOLUME_PARAMS_VERSION;
    vp.SectorSize = 4096U;
    vp.SectorsPerAllocationUnit = 1U;
    vp.MaxComponentLength = 255U;
    vp.VolumeCreationTime = unix_to_win_time64(1700000000LL);
    vp.VolumeSerialNumber = 0xA991E030U;
    vp.FileInfoTimeout = 1000U;
    vp.CaseSensitiveSearch = 0U;
    vp.CasePreservedNames = 1U;
    vp.UnicodeOnDisk = 1U;
    vp.PersistentAcls = 1U;
    vp.ReadOnlyVolume = aex_is_writable(fs) ? 0U : 1U;
    vp.PostCleanupWhenModifiedOnly = 1U;
    vp.UmFileContextIsUserContext2 = 1U;
    const WCHAR *fs_label = (aex_fs_kind(fs) == AEX_FS_APFS) ? L"APFS" : L"HFS+";
    wcsncpy(vp.FileSystemName, fs_label, 15U);

    static FSP_FILE_SYSTEM_INTERFACE iface;
    memset(&iface, 0, sizeof(iface));
    iface.GetVolumeInfo     = fsp_cb_get_volume_info;
    iface.GetSecurityByName = fsp_cb_get_security_by_name;
    iface.Create            = fsp_cb_create;
    iface.Open              = fsp_cb_open;
    iface.Overwrite         = fsp_cb_overwrite;
    iface.Cleanup           = fsp_cb_cleanup;
    iface.Close             = fsp_cb_close;
    iface.Read              = fsp_cb_read;
    iface.Write             = fsp_cb_write;
    iface.Flush             = fsp_cb_flush;
    iface.GetFileInfo       = fsp_cb_get_file_info;
    iface.SetBasicInfo      = fsp_cb_set_basic_info;
    iface.SetFileSize       = fsp_cb_set_file_size;
    iface.CanDelete         = fsp_cb_can_delete;
    iface.Rename            = fsp_cb_rename;
    iface.GetSecurity       = fsp_cb_get_security;
    iface.ReadDirectory     = fsp_cb_read_directory;

    WCHAR dev_name[] = L"WinFsp.Disk";
    FSP_FILE_SYSTEM *fsp_fs = NULL;
    NTSTATUS st = CreateFs(dev_name, &vp, &iface, &fsp_fs);
    if (st < 0 || !fsp_fs) {
        fprintf(stderr, "FspFileSystemCreate failed (NTSTATUS 0x%08lX).\n", (unsigned long)st);
        if (g_fsp.default_sd) LocalFree(g_fsp.default_sd);
        DeleteCriticalSection(&g_fsp.lock);
        return -1;
    }

    WCHAR wmp[MAX_PATH] = L"";
    PWSTR mp_arg = NULL;
    if (strcmp(mountpoint, "*") != 0) {
        MultiByteToWideChar(CP_UTF8, 0, mountpoint, -1, wmp, MAX_PATH);
        /* Trim trailing backslash on "E:\" -> "E:" for DefineDosDevice */
        size_t wlen = wcslen(wmp);
        if (wlen == 3U && wmp[1] == L':' && (wmp[2] == L'\\' || wmp[2] == L'/')) {
            wmp[2] = L'\0';
        }
        mp_arg = wmp;
    }

    st = SetMp(fsp_fs, mp_arg);
    if (st < 0) {
        fprintf(stderr, "FspFileSystemSetMountPoint failed on %s (NTSTATUS 0x%08lX).\n", mountpoint, (unsigned long)st);
        DeleteFs(fsp_fs);
        if (g_fsp.default_sd) LocalFree(g_fsp.default_sd);
        DeleteCriticalSection(&g_fsp.lock);
        return -1;
    }

    st = StartDisp(fsp_fs, 0U);
    if (st < 0) {
        fprintf(stderr, "FspFileSystemStartDispatcher failed (NTSTATUS 0x%08lX).\n", (unsigned long)st);
        DeleteFs(fsp_fs);
        if (g_fsp.default_sd) LocalFree(g_fsp.default_sd);
        DeleteCriticalSection(&g_fsp.lock);
        return -1;
    }

    SetConsoleCtrlHandler(fsp_ctrl_handler, TRUE);
    printf("Mounted \"%s\" (%s) at %s via WinFsp (Press Ctrl+C to unmount)...\n",
           aex_volume_name(fs),
           aex_is_writable(fs) ? "read-write" : "read-only",
           mountpoint);
    while (!g_fsp.stop_requested) {
        Sleep(250);
    }

    StopDisp(fsp_fs);
    DeleteFs(fsp_fs);
    if (g_fsp.default_sd) {
        LocalFree(g_fsp.default_sd);
        g_fsp.default_sd = NULL;
    }
    DeleteCriticalSection(&g_fsp.lock);
    printf("Unmounted %s.\n", mountpoint);
    return 0;
}

/* ---------------- Dynamic Windows Projected File System (ProjectedFSLib.dll) ABI ---------------- */

typedef void *PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT;
typedef void *PRJ_DIR_ENTRY_BUFFER_HANDLE;

typedef struct {
    UINT32                               Size;
    UINT32                               Flags;
    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT NamespaceVirtualizationContext;
    INT32                                CommandId;
    GUID                                 FileId;
    GUID                                 DataStreamId;
    PCWSTR                               FilePathName;
    void                                *VersionInfo;
    UINT32                               TriggeringProcessId;
    PCWSTR                               TriggeringProcessImageFileName;
    void                                *InstanceContext;
} PRJ_CALLBACK_DATA;

typedef struct {
    BOOLEAN IsDirectory;
    INT64 FileSize;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    UINT32 FileAttributes;
} PRJ_FILE_BASIC_INFO;

#ifndef PRJ_CB_DATA_FLAG_ENUM_RESTART_SCAN
#define PRJ_CB_DATA_FLAG_ENUM_RESTART_SCAN 0x00000001U
#endif

typedef struct {
    PRJ_FILE_BASIC_INFO FileBasicInfo;
    struct { UINT32 EaBufferSize; UINT32 OffsetToFirstEa; } EaInformation;
    struct { UINT32 SecurityBufferSize; UINT32 OffsetToSecurityDescriptor; } SecurityInformation;
    struct { UINT32 StreamsInfoBufferSize; UINT32 OffsetToFirstStreamInfo; } StreamsInformation;
    UINT8 VersionInfo[256];
    UINT8 VariableData[1];
} PRJ_PLACEHOLDER_INFO;

typedef HRESULT (CALLBACK *PRJ_START_DIR_ENUM_CB)(const PRJ_CALLBACK_DATA *, const GUID *);
typedef HRESULT (CALLBACK *PRJ_END_DIR_ENUM_CB)(const PRJ_CALLBACK_DATA *, const GUID *);
typedef HRESULT (CALLBACK *PRJ_GET_DIR_ENUM_CB)(const PRJ_CALLBACK_DATA *, const GUID *, PCWSTR, PRJ_DIR_ENTRY_BUFFER_HANDLE);
typedef HRESULT (CALLBACK *PRJ_GET_PLACEHOLDER_CB)(const PRJ_CALLBACK_DATA *);
typedef HRESULT (CALLBACK *PRJ_GET_FILE_DATA_CB)(const PRJ_CALLBACK_DATA *, UINT64, UINT32);

typedef struct {
    PRJ_START_DIR_ENUM_CB   StartDirectoryEnumerationCallback;
    PRJ_END_DIR_ENUM_CB     EndDirectoryEnumerationCallback;
    PRJ_GET_DIR_ENUM_CB     GetDirectoryEnumerationCallback;
    PRJ_GET_PLACEHOLDER_CB  GetPlaceholderInfoCallback;
    PRJ_GET_FILE_DATA_CB    GetFileDataCallback;
    void                   *QueryFileNameCallback;
    void                   *NotificationCallback;
    void                   *CancelCommandCallback;
} PRJ_CALLBACKS;

typedef HRESULT (WINAPI *PFN_PrjMarkDirectoryAsPlaceholder)(PCWSTR, PCWSTR, const void *, const GUID *);
typedef HRESULT (WINAPI *PFN_PrjStartVirtualizing)(PCWSTR, const PRJ_CALLBACKS *, const void *, const void *, PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT *);
typedef void    (WINAPI *PFN_PrjStopVirtualizing)(PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT);
typedef HRESULT (WINAPI *PFN_PrjFillDirEntryBuffer)(PCWSTR, PRJ_FILE_BASIC_INFO *, PRJ_DIR_ENTRY_BUFFER_HANDLE);
typedef BOOLEAN (WINAPI *PFN_PrjFileNameMatch)(PCWSTR, PCWSTR);
typedef int     (WINAPI *PFN_PrjFileNameCompare)(PCWSTR, PCWSTR);
typedef HRESULT (WINAPI *PFN_PrjWritePlaceholderInfo)(PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT, PCWSTR, const PRJ_PLACEHOLDER_INFO *, UINT32);
typedef void *  (WINAPI *PFN_PrjAllocateAlignedBuffer)(PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT, SIZE_T);
typedef void    (WINAPI *PFN_PrjFreeAlignedBuffer)(void *);
typedef HRESULT (WINAPI *PFN_PrjWriteFileData)(PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT, const GUID *, void *, UINT64, UINT32);

typedef struct {
    WCHAR       wname[256];
    uint64_t    ino;
    aex_ftype_t ftype;
    aex_attr_t  attr;
} proj_entry_t;

typedef struct proj_enum_session {
    GUID                       id;
    int                        populated;
    int                        refcnt;
    size_t                     cursor;
    size_t                     count;
    size_t                     cap;
    proj_entry_t              *entries;
    struct proj_enum_session  *next;
} proj_enum_session_t;

static struct {
    aex_t                             *fs;
    CRITICAL_SECTION                   lock;
    proj_enum_session_t               *sessions;
    PFN_PrjFillDirEntryBuffer          FillDirEntryBuffer;
    PFN_PrjFileNameMatch               FileNameMatch;
    PFN_PrjFileNameCompare             FileNameCompare;
    PFN_PrjWritePlaceholderInfo        WritePlaceholderInfo;
    PFN_PrjAllocateAlignedBuffer       AllocateAlignedBuffer;
    PFN_PrjFreeAlignedBuffer           FreeAlignedBuffer;
    PFN_PrjWriteFileData               WriteFileData;
    volatile LONG                      stop_requested;
} g_prj;

static void unix_to_large_filetime(int64_t sec, LARGE_INTEGER *out) {
    if (sec <= 0) { out->QuadPart = 0; return; }
    out->QuadPart = (LONGLONG)((sec + 11644473600LL) * 10000000LL);
}

static void attr_to_basic_info(const aex_attr_t *a, PRJ_FILE_BASIC_INFO *bi) {
    memset(bi, 0, sizeof(*bi));
    bi->IsDirectory = (a->ftype == AEX_FT_DIR) ? TRUE : FALSE;
    bi->FileSize = (a->ftype == AEX_FT_DIR) ? 0 : (INT64)a->size;
    unix_to_large_filetime(a->crtime_sec ? a->crtime_sec : a->mtime_sec, &bi->CreationTime);
    unix_to_large_filetime(a->atime_sec ? a->atime_sec : a->mtime_sec, &bi->LastAccessTime);
    unix_to_large_filetime(a->mtime_sec, &bi->LastWriteTime);
    unix_to_large_filetime(a->ctime_sec ? a->ctime_sec : a->mtime_sec, &bi->ChangeTime);
    bi->FileAttributes = (a->ftype == AEX_FT_DIR) ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_READONLY;
}

static int collect_enum_cb(void *user_ctx, const char *name, uint64_t ino, aex_ftype_t ftype) {
    proj_enum_session_t *s = (proj_enum_session_t *)user_ctx;
    if (s->count == s->cap) {
        size_t ncap = s->cap ? s->cap * 2U : 64U;
        proj_entry_t *ne = (proj_entry_t *)realloc(s->entries, ncap * sizeof(proj_entry_t));
        if (!ne) return 1;
        s->entries = ne;
        s->cap = ncap;
    }
    proj_entry_t *e = &s->entries[s->count++];
    memset(e, 0, sizeof(*e));
    MultiByteToWideChar(CP_UTF8, 0, name, -1, e->wname, 255);
    e->ino = ino;
    e->ftype = ftype;
    (void)aex_getattr(g_prj.fs, ino, &e->attr);
    return 0;
}

static int cmp_proj_entries(const void *a, const void *b) {
    const proj_entry_t *ea = (const proj_entry_t *)a;
    const proj_entry_t *eb = (const proj_entry_t *)b;
    return g_prj.FileNameCompare(ea->wname, eb->wname);
}

static HRESULT CALLBACK prj_start_enum(const PRJ_CALLBACK_DATA *cbData, const GUID *enumId) {
    (void)cbData;
    EnterCriticalSection(&g_prj.lock);
    proj_enum_session_t *s = (proj_enum_session_t *)calloc(1, sizeof(proj_enum_session_t));
    if (!s) { LeaveCriticalSection(&g_prj.lock); return E_OUTOFMEMORY; }
    s->id = *enumId;
    s->refcnt = 1;
    s->next = g_prj.sessions;
    g_prj.sessions = s;
    LeaveCriticalSection(&g_prj.lock);
    return S_OK;
}

static HRESULT CALLBACK prj_end_enum(const PRJ_CALLBACK_DATA *cbData, const GUID *enumId) {
    (void)cbData;
    proj_enum_session_t *to_free = NULL;
    EnterCriticalSection(&g_prj.lock);
    proj_enum_session_t **pp = &g_prj.sessions;
    while (*pp) {
        if (IsEqualGUID(&(*pp)->id, enumId)) {
            proj_enum_session_t *victim = *pp;
            *pp = victim->next;
            victim->next = NULL;
            victim->refcnt--;
            if (victim->refcnt <= 0) to_free = victim;
            break;
        }
        pp = &(*pp)->next;
    }
    LeaveCriticalSection(&g_prj.lock);
    if (to_free) {
        free(to_free->entries);
        free(to_free);
    }
    return S_OK;
}

static HRESULT CALLBACK prj_get_enum(
    const PRJ_CALLBACK_DATA *cbData,
    const GUID *enumId,
    PCWSTR searchExpr,
    PRJ_DIR_ENTRY_BUFFER_HANDLE dirBuf
) {
    EnterCriticalSection(&g_prj.lock);
    proj_enum_session_t *s = g_prj.sessions;
    while (s && !IsEqualGUID(&s->id, enumId)) s = s->next;
    if (!s) { LeaveCriticalSection(&g_prj.lock); return E_INVALIDARG; }
    s->refcnt++;

    if (!s->populated) {
        char path_utf8[4096];
        if (wpath_to_utf8_posix(cbData->FilePathName, path_utf8, sizeof(path_utf8)) == 0) {
            uint64_t dir_ino = 0;
            if (aex_lookup_path(g_prj.fs, path_utf8, &dir_ino) == 0) {
                (void)aex_readdir(g_prj.fs, dir_ino, collect_enum_cb, s);
                if (s->count > 1U && g_prj.FileNameCompare) {
                    qsort(s->entries, s->count, sizeof(proj_entry_t), cmp_proj_entries);
                }
            }
        }
        s->populated = 1;
        s->cursor = 0;
    } else if ((cbData->Flags & PRJ_CB_DATA_FLAG_ENUM_RESTART_SCAN) != 0U) {
        s->cursor = 0;
    }
    size_t cur = s->cursor;
    size_t total = s->count;
    LeaveCriticalSection(&g_prj.lock);

    /* Never hold g_prj.lock while calling back into ProjectedFSLib.dll */
    while (cur < total) {
        proj_entry_t *e = &s->entries[cur];
        if (searchExpr && searchExpr[0] && g_prj.FileNameMatch && !g_prj.FileNameMatch(e->wname, searchExpr)) {
            cur++;
            continue;
        }
        PRJ_FILE_BASIC_INFO bi;
        attr_to_basic_info(&e->attr, &bi);
        HRESULT hr = g_prj.FillDirEntryBuffer(e->wname, &bi, dirBuf);
        if (hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)) {
            break;
        }
        cur++;
    }

    proj_enum_session_t *to_free = NULL;
    EnterCriticalSection(&g_prj.lock);
    s->cursor = cur;
    s->refcnt--;
    if (s->refcnt <= 0) to_free = s;
    LeaveCriticalSection(&g_prj.lock);
    if (to_free) {
        free(to_free->entries);
        free(to_free);
    }
    return S_OK;
}

static HRESULT CALLBACK prj_get_placeholder(const PRJ_CALLBACK_DATA *cbData) {
    char path_utf8[4096];
    int prc = wpath_to_utf8_posix(cbData->FilePathName, path_utf8, sizeof(path_utf8));
    if (prc != 0) {
        return (prc == -ENAMETOOLONG)
            ? HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE)
            : HRESULT_FROM_WIN32(ERROR_INVALID_NAME);
    }

    EnterCriticalSection(&g_prj.lock);
    uint64_t ino = 0;
    aex_attr_t attr;
    int ok = (aex_lookup_path(g_prj.fs, path_utf8, &ino) == 0 && aex_getattr(g_prj.fs, ino, &attr) == 0);
    LeaveCriticalSection(&g_prj.lock);
    if (!ok) {
        return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
    }

    PRJ_PLACEHOLDER_INFO pi;
    memset(&pi, 0, sizeof(pi));
    attr_to_basic_info(&attr, &pi.FileBasicInfo);
    return g_prj.WritePlaceholderInfo(cbData->NamespaceVirtualizationContext, cbData->FilePathName, &pi, sizeof(pi));
}

static HRESULT CALLBACK prj_get_file_data(const PRJ_CALLBACK_DATA *cbData, UINT64 byteOffset, UINT32 length) {
    char path_utf8[4096];
    int prc = wpath_to_utf8_posix(cbData->FilePathName, path_utf8, sizeof(path_utf8));
    if (prc != 0) {
        return (prc == -ENAMETOOLONG)
            ? HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE)
            : HRESULT_FROM_WIN32(ERROR_INVALID_NAME);
    }
    if (!g_prj.AllocateAlignedBuffer || !g_prj.FreeAlignedBuffer) {
        return E_NOTIMPL;
    }

    /* Allocate and write ProjFS buffers outside g_prj.lock */
    void *abuf = g_prj.AllocateAlignedBuffer(cbData->NamespaceVirtualizationContext, length);
    if (!abuf) {
        return E_OUTOFMEMORY;
    }
    memset(abuf, 0, length);

    EnterCriticalSection(&g_prj.lock);
    uint64_t ino = 0;
    int lrc = aex_lookup_path(g_prj.fs, path_utf8, &ino);
    size_t got = 0;
    int rc = (lrc == 0) ? aex_read(g_prj.fs, ino, byteOffset, length, abuf, &got) : lrc;
    LeaveCriticalSection(&g_prj.lock);

    HRESULT hr;
    if (lrc != 0) {
        hr = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
    } else if (rc != 0) {
        hr = HRESULT_FROM_WIN32(ERROR_IO_DEVICE);
    } else {
        hr = g_prj.WriteFileData(cbData->NamespaceVirtualizationContext, &cbData->DataStreamId, abuf, byteOffset, length);
    }
    g_prj.FreeAlignedBuffer(abuf);
    return hr;
}

static BOOL WINAPI prj_ctrl_handler(DWORD type) {
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT || type == CTRL_CLOSE_EVENT) {
        InterlockedExchange(&g_prj.stop_requested, 1);
        return TRUE;
    }
    return FALSE;
}

int aex_win_mount(aex_t *fs, const char *mountpoint, const char *backend) {
    if (!fs || !mountpoint) return -1;
    int is_drive_letter = (strcmp(mountpoint, "*") == 0) ||
                          (strlen(mountpoint) >= 2 &&
                           ((mountpoint[0] >= 'A' && mountpoint[0] <= 'Z') || (mountpoint[0] >= 'a' && mountpoint[0] <= 'z')) &&
                           mountpoint[1] == ':' && (mountpoint[2] == '\0' || ((mountpoint[2] == '\\' || mountpoint[2] == '/') && mountpoint[3] == '\0')));

    if (strcmp(backend, "winfsp") == 0 || aex_is_writable(fs) || (strcmp(backend, "auto") == 0 && is_drive_letter)) {
        HMODULE wf = load_winfsp_dll();
        if (!wf) {
            fprintf(stderr,
                    "WinFsp runtime not found for %s.\n"
                    "  Option 1 (drive letter / read-write): install WinFsp via 'winget install WinFsp.WinFsp'.\n"
                    "  Option 2 (zero-driver read-only): pass a folder path instead (e.g. C:\\Mounts\\AppleVol) to mount via built-in Windows ProjFS.\n",
                    mountpoint);
            return -1;
        }
        int mrc = mount_via_winfsp(wf, fs, mountpoint);
        FreeLibrary(wf);
        return mrc;
    }

    HMODULE hprj = LoadLibraryW(L"ProjectedFSLib.dll");
    if (!hprj) {
        fprintf(stderr,
                "Windows ProjectedFSLib.dll is not enabled on this system.\n"
                "Enable it once in Administrator PowerShell:\n"
                "  Enable-WindowsOptionalFeature -Online -FeatureName Client-ProjFS -NoRestart\n"
                "Or install WinFsp ('winget install WinFsp.WinFsp') to mount drive letters (E:\\).\n");
        return -1;
    }

    PFN_PrjMarkDirectoryAsPlaceholder MarkDir = (PFN_PrjMarkDirectoryAsPlaceholder)(void *)GetProcAddress(hprj, "PrjMarkDirectoryAsPlaceholder");
    PFN_PrjStartVirtualizing StartVirt = (PFN_PrjStartVirtualizing)(void *)GetProcAddress(hprj, "PrjStartVirtualizing");
    PFN_PrjStopVirtualizing StopVirt = (PFN_PrjStopVirtualizing)(void *)GetProcAddress(hprj, "PrjStopVirtualizing");
    g_prj.FillDirEntryBuffer = (PFN_PrjFillDirEntryBuffer)(void *)GetProcAddress(hprj, "PrjFillDirEntryBuffer");
    g_prj.FileNameMatch = (PFN_PrjFileNameMatch)(void *)GetProcAddress(hprj, "PrjFileNameMatch");
    g_prj.FileNameCompare = (PFN_PrjFileNameCompare)(void *)GetProcAddress(hprj, "PrjFileNameCompare");
    g_prj.WritePlaceholderInfo = (PFN_PrjWritePlaceholderInfo)(void *)GetProcAddress(hprj, "PrjWritePlaceholderInfo");
    g_prj.AllocateAlignedBuffer = (PFN_PrjAllocateAlignedBuffer)(void *)GetProcAddress(hprj, "PrjAllocateAlignedBuffer");
    g_prj.FreeAlignedBuffer = (PFN_PrjFreeAlignedBuffer)(void *)GetProcAddress(hprj, "PrjFreeAlignedBuffer");
    g_prj.WriteFileData = (PFN_PrjWriteFileData)(void *)GetProcAddress(hprj, "PrjWriteFileData");

    if (!MarkDir || !StartVirt || !StopVirt || !g_prj.FillDirEntryBuffer ||
        !g_prj.WritePlaceholderInfo || !g_prj.WriteFileData ||
        !g_prj.AllocateAlignedBuffer || !g_prj.FreeAlignedBuffer) {
        FreeLibrary(hprj);
        return -1;
    }

    WCHAR wroot[4096];
    if (MultiByteToWideChar(CP_UTF8, 0, mountpoint, -1, wroot, (int)(sizeof(wroot) / sizeof(wroot[0]))) <= 0) {
        FreeLibrary(hprj);
        return -1;
    }
    CreateDirectoryW(wroot, NULL);

    GUID instId;
    (void)CoCreateGuid(&instId);
    HRESULT hr = MarkDir(wroot, NULL, NULL, &instId);
    if (FAILED(hr)) {
        fprintf(stderr, "PrjMarkDirectoryAsPlaceholder failed on %s (HRESULT 0x%08lX)\n", mountpoint, (unsigned long)hr);
        FreeLibrary(hprj);
        return -1;
    }

    g_prj.fs = fs;
    g_prj.stop_requested = 0;
    InitializeCriticalSection(&g_prj.lock);

    PRJ_CALLBACKS cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.StartDirectoryEnumerationCallback = prj_start_enum;
    cbs.EndDirectoryEnumerationCallback = prj_end_enum;
    cbs.GetDirectoryEnumerationCallback = prj_get_enum;
    cbs.GetPlaceholderInfoCallback = prj_get_placeholder;
    cbs.GetFileDataCallback = prj_get_file_data;

    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT ctx = NULL;
    hr = StartVirt(wroot, &cbs, NULL, NULL, &ctx);
    if (FAILED(hr)) {
        DeleteCriticalSection(&g_prj.lock);
        FreeLibrary(hprj);
        fprintf(stderr, "PrjStartVirtualizing failed on %s (HRESULT 0x%08lX)\n", mountpoint, (unsigned long)hr);
        return -1;
    }

    SetConsoleCtrlHandler(prj_ctrl_handler, TRUE);
    printf("Projected \"%s\" at %s via Windows ProjFS (Press Ctrl+C to unmount)...\n", aex_volume_name(fs), mountpoint);
    while (!g_prj.stop_requested) {
        Sleep(250);
    }

    StopVirt(ctx);
    while (g_prj.sessions) {
        proj_enum_session_t *s = g_prj.sessions;
        g_prj.sessions = s->next;
        free(s->entries);
        free(s);
    }
    DeleteCriticalSection(&g_prj.lock);
    FreeLibrary(hprj);
    printf("Stopped virtualization at %s.\n", mountpoint);
    return 0;
}
#endif
