#define FUSE_USE_VERSION 31
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "apple_explorer.h"
#include <errno.h>
#include <fcntl.h>
#include <fuse.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    aex_t          *fs;
    pthread_mutex_t lock;
    int             override_uid;
    uid_t           uid;
    int             override_gid;
    gid_t           gid;
} aex_fuse_state_t;

static aex_fuse_state_t g_state;

static int split_parent_and_base(const char *path, char *parent_out, size_t pcap, char *base_out, size_t bcap) {
    if (!path || path[0] != '/') return -EINVAL;
    const char *last = strrchr(path, '/');
    if (!last || last[1] == '\0') return -EINVAL;
    if (strlen(last + 1) >= bcap) return -ENAMETOOLONG;
    snprintf(base_out, bcap, "%s", last + 1);
    if (last == path) {
        snprintf(parent_out, pcap, "/");
    } else {
        size_t plen = (size_t)(last - path);
        if (plen >= pcap) return -ENAMETOOLONG;
        memcpy(parent_out, path, plen);
        parent_out[plen] = '\0';
    }
    return 0;
}

static void attr_to_stat(const aex_attr_t *a, struct stat *st) {
    memset(st, 0, sizeof(*st));
    st->st_ino = (ino_t)a->ino;
    st->st_mode = aex_is_writable(g_state.fs)
        ? (mode_t)a->mode
        : (mode_t)(a->mode & ~(mode_t)0222);
    st->st_nlink = (nlink_t)(a->nlink ? a->nlink : 1);
    st->st_uid = g_state.override_uid ? g_state.uid : (uid_t)a->uid;
    st->st_gid = g_state.override_gid ? g_state.gid : (gid_t)a->gid;
    st->st_size = (off_t)a->size;
    st->st_blocks = (blkcnt_t)((a->size + 511ULL) / 512ULL);
    st->st_atime = (time_t)a->atime_sec;
    st->st_mtime = (time_t)a->mtime_sec;
    st->st_ctime = (time_t)a->ctime_sec;
}

static int aex_fuse_getattr(const char *path, struct stat *stbuf, struct fuse_file_info *fi) {
    (void)fi;
    pthread_mutex_lock(&g_state.lock);
    uint64_t ino = 0;
    int rc = aex_lookup_path(g_state.fs, path, &ino);
    if (rc == 0) {
        aex_attr_t attr;
        rc = aex_getattr(g_state.fs, ino, &attr);
        if (rc == 0) attr_to_stat(&attr, stbuf);
    }
    pthread_mutex_unlock(&g_state.lock);
    return rc;
}

typedef struct {
    void           *buf;
    fuse_fill_dir_t filler;
} dir_pack_t;

static int readdir_cb(void *user_ctx, const char *name, uint64_t ino, aex_ftype_t ftype) {
    dir_pack_t *pk = (dir_pack_t *)user_ctx;
    struct stat st;
    memset(&st, 0, sizeof(st));
    st.st_ino = (ino_t)ino;
    int rw = aex_is_writable(g_state.fs);
    if (ftype == AEX_FT_DIR) st.st_mode = S_IFDIR | (rw ? 0755 : 0555);
    else if (ftype == AEX_FT_SYMLINK) st.st_mode = S_IFLNK | 0777;
    else st.st_mode = S_IFREG | (rw ? 0644 : 0444);
    return pk->filler(pk->buf, name, &st, 0, (enum fuse_fill_dir_flags)0);
}

static int aex_fuse_readdir(
    const char *path,
    void *buf,
    fuse_fill_dir_t filler,
    off_t offset,
    struct fuse_file_info *fi,
    enum fuse_readdir_flags flags
) {
    (void)offset;
    (void)fi;
    (void)flags;
    pthread_mutex_lock(&g_state.lock);
    uint64_t ino = 0;
    int rc = aex_lookup_path(g_state.fs, path, &ino);
    if (rc == 0) {
        filler(buf, ".", NULL, 0, (enum fuse_fill_dir_flags)0);
        filler(buf, "..", NULL, 0, (enum fuse_fill_dir_flags)0);
        dir_pack_t pk = { buf, filler };
        rc = aex_readdir(g_state.fs, ino, readdir_cb, &pk);
    }
    pthread_mutex_unlock(&g_state.lock);
    return rc;
}

static int aex_fuse_open(const char *path, struct fuse_file_info *fi) {
    pthread_mutex_lock(&g_state.lock);
    if ((fi->flags & O_ACCMODE) != O_RDONLY && !aex_is_writable(g_state.fs)) {
        pthread_mutex_unlock(&g_state.lock);
        return -EROFS;
    }
    uint64_t ino = 0;
    int rc = aex_lookup_path(g_state.fs, path, &ino);
    if (rc == 0 && (fi->flags & O_TRUNC) != 0) {
        if (!aex_is_writable(g_state.fs)) rc = -EROFS;
        else rc = aex_truncate(g_state.fs, ino, 0ULL);
    }
    if (rc == 0) fi->fh = ino;
    pthread_mutex_unlock(&g_state.lock);
    return rc;
}

static int aex_fuse_create(const char *path, mode_t mode, struct fuse_file_info *fi) {
    char pdir[1024], base[256];
    int rc = split_parent_and_base(path, pdir, sizeof(pdir), base, sizeof(base));
    if (rc != 0) return rc;

    pthread_mutex_lock(&g_state.lock);
    uint64_t dir_ino = 0, new_ino = 0;
    rc = aex_lookup_path(g_state.fs, pdir, &dir_ino);
    if (rc == 0) rc = aex_create(g_state.fs, dir_ino, base, (uint32_t)mode, &new_ino);
    if (rc == 0 && fi) fi->fh = new_ino;
    pthread_mutex_unlock(&g_state.lock);
    return rc;
}

static int aex_fuse_mkdir(const char *path, mode_t mode) {
    char pdir[1024], base[256];
    int rc = split_parent_and_base(path, pdir, sizeof(pdir), base, sizeof(base));
    if (rc != 0) return rc;

    pthread_mutex_lock(&g_state.lock);
    uint64_t dir_ino = 0, new_ino = 0;
    rc = aex_lookup_path(g_state.fs, pdir, &dir_ino);
    if (rc == 0) rc = aex_mkdir(g_state.fs, dir_ino, base, (uint32_t)mode, &new_ino);
    pthread_mutex_unlock(&g_state.lock);
    return rc;
}

static int aex_fuse_symlink(const char *target, const char *linkpath) {
    char pdir[1024], base[256];
    int rc = split_parent_and_base(linkpath, pdir, sizeof(pdir), base, sizeof(base));
    if (rc != 0) return rc;

    pthread_mutex_lock(&g_state.lock);
    uint64_t dir_ino = 0, new_ino = 0;
    rc = aex_lookup_path(g_state.fs, pdir, &dir_ino);
    if (rc == 0) rc = aex_symlink(g_state.fs, dir_ino, base, target, &new_ino);
    pthread_mutex_unlock(&g_state.lock);
    return rc;
}

static int aex_fuse_read(const char *path, char *buf, size_t size, off_t offset, struct fuse_file_info *fi) {
    if (offset < 0) return -EINVAL;
    if (size > (size_t)INT_MAX) size = (size_t)INT_MAX;
    pthread_mutex_lock(&g_state.lock);
    uint64_t ino = (fi && fi->fh) ? fi->fh : 0;
    int rc = 0;
    if (!ino) rc = aex_lookup_path(g_state.fs, path, &ino);
    size_t got = 0;
    if (rc == 0) rc = aex_read(g_state.fs, ino, (uint64_t)offset, size, buf, &got);
    pthread_mutex_unlock(&g_state.lock);
    return (rc < 0) ? rc : (int)got;
}

static int aex_fuse_write(const char *path, const char *buf, size_t size, off_t offset, struct fuse_file_info *fi) {
    if (offset < 0) return -EINVAL;
    if (size > (size_t)INT_MAX) size = (size_t)INT_MAX;
    pthread_mutex_lock(&g_state.lock);
    uint64_t ino = (fi && fi->fh) ? fi->fh : 0;
    int rc = 0;
    if (!ino) rc = aex_lookup_path(g_state.fs, path, &ino);
    size_t put = 0;
    if (rc == 0) rc = aex_write(g_state.fs, ino, (uint64_t)offset, size, buf, &put);
    pthread_mutex_unlock(&g_state.lock);
    return (rc < 0) ? rc : (int)put;
}

static int aex_fuse_truncate(const char *path, off_t size, struct fuse_file_info *fi) {
    if (size < 0) return -EINVAL;
    pthread_mutex_lock(&g_state.lock);
    uint64_t ino = (fi && fi->fh) ? fi->fh : 0;
    int rc = 0;
    if (!ino) rc = aex_lookup_path(g_state.fs, path, &ino);
    if (rc == 0) rc = aex_truncate(g_state.fs, ino, (uint64_t)size);
    pthread_mutex_unlock(&g_state.lock);
    return rc;
}

static int aex_fuse_unlink(const char *path) {
    char pdir[1024], base[256];
    int rc = split_parent_and_base(path, pdir, sizeof(pdir), base, sizeof(base));
    if (rc != 0) return rc;

    pthread_mutex_lock(&g_state.lock);
    uint64_t dir_ino = 0;
    rc = aex_lookup_path(g_state.fs, pdir, &dir_ino);
    if (rc == 0) rc = aex_unlink(g_state.fs, dir_ino, base);
    pthread_mutex_unlock(&g_state.lock);
    return rc;
}

static int aex_fuse_rmdir(const char *path) {
    char pdir[1024], base[256];
    int rc = split_parent_and_base(path, pdir, sizeof(pdir), base, sizeof(base));
    if (rc != 0) return rc;

    pthread_mutex_lock(&g_state.lock);
    uint64_t dir_ino = 0;
    rc = aex_lookup_path(g_state.fs, pdir, &dir_ino);
    if (rc == 0) rc = aex_rmdir(g_state.fs, dir_ino, base);
    pthread_mutex_unlock(&g_state.lock);
    return rc;
}

static int aex_fuse_rename(const char *from, const char *to, unsigned int flags) {
    if (flags != 0) return -EINVAL;
    char opdir[1024], obase[256], npdir[1024], nbase[256];
    int rc = split_parent_and_base(from, opdir, sizeof(opdir), obase, sizeof(obase));
    if (rc != 0) return rc;
    rc = split_parent_and_base(to, npdir, sizeof(npdir), nbase, sizeof(nbase));
    if (rc != 0) return rc;

    pthread_mutex_lock(&g_state.lock);
    uint64_t odir = 0, ndir = 0;
    rc = aex_lookup_path(g_state.fs, opdir, &odir);
    if (rc == 0) rc = aex_lookup_path(g_state.fs, npdir, &ndir);
    if (rc == 0) rc = aex_rename(g_state.fs, odir, obase, ndir, nbase);
    pthread_mutex_unlock(&g_state.lock);
    return rc;
}

static int aex_fuse_chmod(const char *path, mode_t mode, struct fuse_file_info *fi) {
    (void)fi;
    pthread_mutex_lock(&g_state.lock);
    uint64_t ino = 0;
    int rc = aex_lookup_path(g_state.fs, path, &ino);
    if (rc == 0) rc = aex_chmod(g_state.fs, ino, (uint32_t)mode);
    pthread_mutex_unlock(&g_state.lock);
    return rc;
}

static int aex_fuse_utimens(const char *path, const struct timespec tv[2], struct fuse_file_info *fi) {
    (void)fi;
    pthread_mutex_lock(&g_state.lock);
    uint64_t ino = 0;
    int rc = aex_lookup_path(g_state.fs, path, &ino);
    if (rc == 0) {
        int64_t at = tv ? (int64_t)tv[0].tv_sec : 0;
        int64_t mt = tv ? (int64_t)tv[1].tv_sec : 0;
        rc = aex_utimens(g_state.fs, ino, at, mt);
    }
    pthread_mutex_unlock(&g_state.lock);
    return rc;
}

static int aex_fuse_fsync(const char *path, int isdatasync, struct fuse_file_info *fi) {
    (void)path; (void)isdatasync; (void)fi;
    pthread_mutex_lock(&g_state.lock);
    int rc = aex_sync(g_state.fs);
    pthread_mutex_unlock(&g_state.lock);
    return rc;
}

static int aex_fuse_readlink(const char *path, char *buf, size_t size) {
    pthread_mutex_lock(&g_state.lock);
    uint64_t ino = 0;
    int rc = aex_lookup_path(g_state.fs, path, &ino);
    size_t got = 0;
    if (rc == 0) rc = aex_readlink(g_state.fs, ino, buf, size, &got);
    pthread_mutex_unlock(&g_state.lock);
    return rc;
}

static int aex_fuse_statfs(const char *path, struct statvfs *stbuf) {
    (void)path;
    memset(stbuf, 0, sizeof(*stbuf));
    pthread_mutex_lock(&g_state.lock);
    uint64_t tot = 0, used = 0;
    uint32_t bsz = 4096U;
    int rc = aex_statfs(g_state.fs, &tot, &used, &bsz);
    if (rc == 0 && bsz > 0) {
        stbuf->f_bsize = bsz;
        stbuf->f_frsize = bsz;
        stbuf->f_blocks = (fsblkcnt_t)(tot / bsz);
        if (aex_is_writable(g_state.fs) && tot >= used) {
            fsblkcnt_t fblks = (fsblkcnt_t)((tot - used) / bsz);
            stbuf->f_bfree = fblks;
            stbuf->f_bavail = fblks;
        }
        stbuf->f_namemax = 255;
    }
    pthread_mutex_unlock(&g_state.lock);
    return rc;
}

static void aex_fuse_destroy(void *priv) {
    (void)priv;
    if (g_state.fs) {
        aex_close(g_state.fs);
        g_state.fs = NULL;
    }
    pthread_mutex_destroy(&g_state.lock);
}

static const struct fuse_operations k_ops = {
    .getattr  = aex_fuse_getattr,
    .readlink = aex_fuse_readlink,
    .mkdir    = aex_fuse_mkdir,
    .unlink   = aex_fuse_unlink,
    .rmdir    = aex_fuse_rmdir,
    .symlink  = aex_fuse_symlink,
    .rename   = aex_fuse_rename,
    .chmod    = aex_fuse_chmod,
    .truncate = aex_fuse_truncate,
    .open     = aex_fuse_open,
    .create   = aex_fuse_create,
    .read     = aex_fuse_read,
    .write    = aex_fuse_write,
    .statfs   = aex_fuse_statfs,
    .fsync    = aex_fuse_fsync,
    .readdir  = aex_fuse_readdir,
    .utimens  = aex_fuse_utimens,
    .destroy  = aex_fuse_destroy,
};

static void aex_secure_zero(void *p, size_t n) {
    if (!p || n == 0) return;
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (n--) *vp++ = 0U;
}

static void filter_mount_options(
    const char *raw_opts,
    aex_open_options_t *open_opts,
    char *snap_buf,
    size_t snap_cap,
    char *out_opts,
    size_t out_cap
) {
    if (!raw_opts || !raw_opts[0]) return;
    char *copy = strdup(raw_opts);
    if (!copy) return;
    char *saveptr = NULL;
    for (char *tok = strtok_r(copy, ",", &saveptr); tok != NULL; tok = strtok_r(NULL, ",", &saveptr)) {
        if (strcmp(tok, "rw") == 0) {
            open_opts->writable = 1;
        } else if (strcmp(tok, "ro") == 0) {
            open_opts->writable = 0;
        } else if (strncmp(tok, "uid=", 4) == 0) {
            g_state.override_uid = 1;
            g_state.uid = (uid_t)strtoul(tok + 4, NULL, 10);
        } else if (strncmp(tok, "gid=", 4) == 0) {
            g_state.override_gid = 1;
            g_state.gid = (gid_t)strtoul(tok + 4, NULL, 10);
        } else if (strncmp(tok, "partition=", 10) == 0) {
            open_opts->partition_index = atoi(tok + 10);
        } else if (strncmp(tok, "volume=", 7) == 0) {
            open_opts->volume_index = atoi(tok + 7);
        } else if (strncmp(tok, "snapshot=", 9) == 0) {
            snprintf(snap_buf, snap_cap, "%.*s", (int)(snap_cap - 1U), tok + 9);
            open_opts->snapshot_name = snap_buf;
        } else if (strcmp(tok, "allow_other") == 0 ||
                   strcmp(tok, "default_permissions") == 0 ||
                   strcmp(tok, "nosuid") == 0 ||
                   strcmp(tok, "nodev") == 0 ||
                   strcmp(tok, "noexec") == 0 ||
                   strncmp(tok, "fsname=", 7) == 0 ||
                   strncmp(tok, "subtype=", 8) == 0 ||
                   strncmp(tok, "volname=", 8) == 0) {
#ifndef __APPLE__
            if (strncmp(tok, "volname=", 8) == 0) continue;
#endif
            size_t cur = strlen(out_opts);
            if (cur + strlen(tok) + 2U < out_cap) {
                snprintf(out_opts + cur, out_cap - cur, ",%s", tok);
            }
        }
    }
    free(copy);
}

int main(int argc, char **argv) {
    memset(&g_state, 0, sizeof(g_state));
    pthread_mutex_init(&g_state.lock, NULL);

    const char *prog_base = strrchr(argv[0], '/');
    prog_base = prog_base ? (prog_base + 1) : argv[0];
    int is_mount_helper = (strncmp(prog_base, "mount.", 6) == 0);
    const char *helper_subtype = is_mount_helper ? (prog_base + 6) : "apple-explorer";

    aex_open_options_t opts = { -1, -1, NULL, NULL, 0 };
    char pw_buf[512] = "";
    char snap_buf[256] = "";
    const char *target = NULL;
    const char *mountpoint = NULL;
    int foreground = 0;
    int fake_mount = 0;
    int debug = 0;
    char extra_opts[480] = "";

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--foreground") == 0) foreground = 1;
        else if (strcmp(a, "--rw") == 0) opts.writable = 1;
        else if (strcmp(a, "-f") == 0) {
            if (is_mount_helper) fake_mount = 1;
            else foreground = 1;
        } else if (strcmp(a, "-d") == 0) { debug = 1; foreground = 1; }
        else if (strcmp(a, "-r") == 0) opts.writable = 0;
        else if (strcmp(a, "-w") == 0 && !is_mount_helper) opts.writable = 1;
        else if (strcmp(a, "-w") == 0 || strcmp(a, "-n") == 0 || strcmp(a, "-v") == 0 || strcmp(a, "-s") == 0) {
            /* Standard Linux mount(8) flags (note mount(8) passes -w by default unless -r; -o rw selects writable) */
        } else if (strcmp(a, "-N") == 0 && i + 1 < argc) {
            i++;
        } else if (strcmp(a, "-t") == 0 && i + 1 < argc) {
            i++;
        } else if (strcmp(a, "--partition") == 0 && i + 1 < argc) opts.partition_index = atoi(argv[++i]);
        else if (strcmp(a, "--volume") == 0 && i + 1 < argc) opts.volume_index = atoi(argv[++i]);
        else if (strcmp(a, "--snapshot") == 0 && i + 1 < argc) opts.snapshot_name = argv[++i];
        else if (strcmp(a, "--password-stdin") == 0) {
            if (fgets(pw_buf, sizeof(pw_buf), stdin)) {
                size_t n = strlen(pw_buf);
                while (n > 0 && (pw_buf[n - 1] == '\n' || pw_buf[n - 1] == '\r')) pw_buf[--n] = '\0';
                opts.password = pw_buf;
            }
        } else if (strcmp(a, "-o") == 0 && i + 1 < argc) {
            filter_mount_options(argv[++i], &opts, snap_buf, sizeof(snap_buf), extra_opts, sizeof(extra_opts));
        } else if (strncmp(a, "-o", 2) == 0 && a[2] != '\0') {
            filter_mount_options(a + 2, &opts, snap_buf, sizeof(snap_buf), extra_opts, sizeof(extra_opts));
        } else if (strcmp(a, "--version") == 0 || strcmp(a, "-V") == 0) {
            aex_secure_zero(pw_buf, sizeof(pw_buf));
            printf("apple-explorer-mount %s\n", aex_version());
            return 0;
        } else if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
            aex_secure_zero(pw_buf, sizeof(pw_buf));
            printf("Usage: %s [-f|--foreground] [--rw] [--volume N] [--snapshot name] [--password-stdin] [-o opts] <target> <mountpoint>\n", argv[0]);
            return 0;
        } else if (a[0] != '-') {
            if (!target) target = a;
            else if (!mountpoint) mountpoint = a;
        }
    }

    if (!target || !mountpoint) {
        aex_secure_zero(pw_buf, sizeof(pw_buf));
        fprintf(stderr, "Usage: %s [-f|--foreground] [--rw] [--volume N] [--snapshot name] [--password-stdin] [-o opts] <target> <mountpoint>\n", argv[0]);
        return 1;
    }

    int rc = aex_open_path(target, &opts, &g_state.fs);
    aex_secure_zero(pw_buf, sizeof(pw_buf));
    if (rc != 0) {
        fprintf(stderr, "%s: failed to open %s: %s\n", argv[0], target, aex_strerror(rc));
        return 1;
    }

    if (fake_mount) {
        aex_close(g_state.fs);
        g_state.fs = NULL;
        pthread_mutex_destroy(&g_state.lock);
        return 0;
    }

    char filtered_opts[512];
    snprintf(filtered_opts, sizeof(filtered_opts), "%s%s", aex_is_writable(g_state.fs) ? "rw" : "ro", extra_opts);

#ifdef __linux__
    if (strstr(filtered_opts, "subtype=") == NULL) {
        size_t cur = strlen(filtered_opts);
        snprintf(filtered_opts + cur, sizeof(filtered_opts) - cur, ",subtype=%s", helper_subtype);
    }
#else
    (void)helper_subtype;
#endif

    char *fuse_argv[8];
    int fuse_argc = 0;
    fuse_argv[fuse_argc++] = argv[0];
    if (foreground) fuse_argv[fuse_argc++] = "-f";
    if (debug) fuse_argv[fuse_argc++] = "-d";
    fuse_argv[fuse_argc++] = "-o";
    fuse_argv[fuse_argc++] = filtered_opts;
    fuse_argv[fuse_argc++] = (char *)mountpoint;
    fuse_argv[fuse_argc] = NULL;

    return fuse_main(fuse_argc, fuse_argv, &k_ops, NULL);
}
