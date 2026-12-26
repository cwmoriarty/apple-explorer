#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "aex_internal.h"
#include <ctype.h>
#include <sys/stat.h>
#include <time.h>

#define HFS_MAC_EPOCH_DELTA 2082844800LL
#define HFS_VDIR_TAG        0x4000000000000000ULL
#define HFS_IDX_NONE        UINT32_MAX

/* HFS+ Volume Header attribute bits */
#define HFS_VOL_HWLOCK_BIT       (1U << 7)
#define HFS_VOL_UNMOUNTED_BIT    (1U << 8)
#define HFS_VOL_INCONSISTENT_BIT (1U << 11)
#define HFS_VOL_JOURNALED_BIT    (1U << 13)
#define HFS_VOL_SWLOCK_BIT       (1U << 15)

/* B-Tree header attribute bits */
#define HFS_BT_BIG_KEYS          0x00000002U
#define HFS_BT_VAR_INDEX_KEYS    0x00000004U

typedef struct {
    uint32_t start_block;
    uint32_t block_count;
} hfs_extent_t;

typedef struct {
    uint64_t     logical_size;
    uint32_t     clump_size;
    uint32_t     total_blocks;
    hfs_extent_t extents[8];
} hfs_fork_t;

typedef struct {
    uint32_t   cnid;
    uint32_t   parent_cnid;
    uint16_t   rec_type; /* 1 = dir, 2 = file */
    uint16_t   rec_flags;
    uint32_t   valence;
    uint16_t   mode;
    uint8_t    owner_flags;
    uint32_t   uid;
    uint32_t   gid;
    uint32_t   nlink;
    int64_t    crtime;
    int64_t    mtime;
    int64_t    ctime;
    int64_t    atime;
    uint32_t   fd_type;
    uint32_t   fd_creator;
    uint32_t   special_inum;
    hfs_fork_t data_fork;
    hfs_fork_t rsrc_fork;
    uint8_t    raw_rec[248];
    int        has_raw_rec;
    char       name[256];
    int        is_hidden_meta;
    uint32_t   next_cnid_idx;
    uint32_t   next_parent_idx;
    uint32_t   next_name_idx;
} hfs_cat_item_t;

typedef struct {
    aex_slice_t     vol_slice; /* Slice starting at HFS/HFS+ volume (embedded if wrapped) */
    int             is_classic;
    int             case_sensitive;
    int             writable;
    int             dirty_vh;
    int             dirty_bitmap;
    uint32_t        block_size;
    uint64_t        alloc_base_off; /* 0 for HFS+, drAlBlSt*512 for Classic HFS */
    uint64_t        total_blocks;
    uint64_t        free_blocks;

    uint32_t        file_count;
    uint32_t        folder_count;
    uint32_t        next_allocation;
    uint32_t        next_cnid;
    uint32_t        write_count;
    uint32_t        vh_attributes;
    uint8_t         vh_raw[512];

    hfs_fork_t      allocation_file;
    hfs_fork_t      extents_file;
    hfs_fork_t      catalog_file;
    hfs_fork_t      attrs_file;
    uint8_t        *alloc_bitmap;
    size_t          alloc_bitmap_len;

    uint16_t        ext_node_size;
    uint32_t        ext_root_node;
    uint32_t        ext_first_leaf;
    uint32_t        ext_total_nodes;
    uint16_t        cat_node_size;
    uint32_t        cat_root_node;
    uint32_t        cat_first_leaf;
    uint32_t        cat_total_nodes;
    uint32_t        cat_bt_attrs;
    uint16_t        cat_max_key_len;
    uint16_t        att_node_size;
    uint32_t        att_root_node;
    uint32_t        att_first_leaf;
    uint32_t        att_total_nodes;

    uint32_t        priv_dir_data_cnid;  /* \0\0\0\0HFS+ Private Directory Data\r */
    uint32_t        priv_file_data_cnid; /* \0\0\0\0HFS+ Private Data */

    /* Parsed catalog table + O(1) hash indices by CNID, parent_cnid, and (parent_cnid, name) */
    hfs_cat_item_t *items;
    size_t          item_count;
    size_t          item_cap;
    uint32_t       *cnid_head;
    uint32_t       *parent_head;
    uint32_t       *name_head;
    size_t          hash_cap;

    /* 1-entry decmpfs decompressed file cache */
    uint64_t        decmp_cache_ino;
    uint8_t        *decmp_cache_buf;
    size_t          decmp_cache_len;
    int             decmp_cache_valid;
} hfs_priv_t;

static void hfs_invalidate_decmp_cache(hfs_priv_t *hp) {
    if (!hp) return;
    free(hp->decmp_cache_buf);
    hp->decmp_cache_buf = NULL;
    hp->decmp_cache_len = 0;
    hp->decmp_cache_ino = 0;
    hp->decmp_cache_valid = 0;
}

static int64_t mac_to_unix_time(uint32_t mac_sec) {
    if (mac_sec == 0) return 0;
    return (int64_t)mac_sec - HFS_MAC_EPOCH_DELTA;
}

static uint32_t unix_to_mac_time(int64_t unix_sec) {
    if (unix_sec == 0) return 0U;
    int64_t m = unix_sec + HFS_MAC_EPOCH_DELTA;
    if (m < 0) return 0U;
    if (m > (int64_t)UINT32_MAX) return UINT32_MAX;
    return (uint32_t)m;
}

static void parse_hfsplus_fork(const uint8_t *p, hfs_fork_t *out) {
    memset(out, 0, sizeof(*out));
    out->logical_size = aex_be64(p + 0U);
    out->clump_size = aex_be32(p + 8U);
    out->total_blocks = aex_be32(p + 12U);
    for (int i = 0; i < 8; i++) {
        out->extents[i].start_block = aex_be32(p + 16U + i * 8U);
        out->extents[i].block_count = aex_be32(p + 20U + i * 8U);
    }
}

static void write_hfsplus_fork(uint8_t *p, const hfs_fork_t *fk) {
    aex_put_be64(p + 0U, fk->logical_size);
    aex_put_be32(p + 8U, fk->clump_size);
    aex_put_be32(p + 12U, fk->total_blocks);
    for (int i = 0; i < 8; i++) {
        aex_put_be32(p + 16U + i * 8U, fk->extents[i].start_block);
        aex_put_be32(p + 20U + i * 8U, fk->extents[i].block_count);
    }
}

static void parse_classic_ext_rec(const uint8_t *p, uint32_t logical_sz, uint32_t blk_sz, hfs_fork_t *out) {
    memset(out, 0, sizeof(*out));
    out->logical_size = logical_sz;
    out->total_blocks = blk_sz ? ((logical_sz + blk_sz - 1U) / blk_sz) : 0U;
    for (int i = 0; i < 3; i++) {
        out->extents[i].start_block = aex_be16(p + i * 4U);
        out->extents[i].block_count = aex_be16(p + i * 4U + 2U);
    }
}

/* Look up overflow extents in Extents Overflow B-tree (CNID 3) for target_block (greatest rec_start <= target_block) */
static int lookup_overflow_extents(
    const hfs_priv_t *hp,
    uint32_t file_cnid,
    uint8_t fork_type, /* 0x00 = data, 0xFF = rsrc */
    uint32_t target_block,
    uint32_t *out_rec_start,
    hfs_extent_t out_ext[8]
);

static int read_fork_bytes(
    const hfs_priv_t *hp,
    uint32_t file_cnid,
    uint8_t fork_type,
    const hfs_fork_t *fk,
    uint64_t offset,
    size_t length,
    void *buffer,
    size_t *out_read
) {
    *out_read = 0;
    if (length == 0 || offset >= fk->logical_size) return 0;
    if (length > fk->logical_size - offset) {
        length = (size_t)(fk->logical_size - offset);
    }
    if (hp->block_size == 0) return -EINVAL;

    int max_ext = hp->is_classic ? 3 : 8;
    uint8_t *dst = (uint8_t *)buffer;
    size_t done = 0;
    while (done < length) {
        uint64_t cur = offset + done;
        uint64_t fblk = cur / hp->block_size;
        uint64_t boff = cur % hp->block_size;

        uint32_t accum = 0;
        int found = 0;
        uint32_t phys_blk = 0;
        uint32_t rem_blks = 0;

        for (int i = 0; i < max_ext; i++) {
            uint32_t cnt = fk->extents[i].block_count;
            if (cnt == 0) break;
            if (fblk >= accum && fblk < (uint64_t)accum + cnt) {
                uint32_t delta = (uint32_t)(fblk - accum);
                phys_blk = fk->extents[i].start_block + delta;
                rem_blks = cnt - delta;
                found = 1;
                break;
            }
            accum += cnt;
        }

        /* CNID 3 is the Extents Overflow file itself; all other forks (including CNID 4 Catalog
           and Classic HFS files) may have arbitrarily many overflow extent records. */
        if (!found && file_cnid != 3U && hp->ext_node_size >= 512U && fblk <= UINT32_MAX) {
            uint32_t ov_start = 0;
            hfs_extent_t ov[8];
            if (lookup_overflow_extents(hp, file_cnid, fork_type, (uint32_t)fblk, &ov_start, ov) == 0 &&
                ov_start >= accum) {
                uint32_t ov_acc = ov_start;
                for (int i = 0; i < max_ext; i++) {
                    uint32_t cnt = ov[i].block_count;
                    if (cnt == 0) break;
                    if (fblk >= ov_acc && fblk < (uint64_t)ov_acc + cnt) {
                        uint32_t delta = (uint32_t)(fblk - ov_acc);
                        phys_blk = ov[i].start_block + delta;
                        rem_blks = cnt - delta;
                        found = 1;
                        break;
                    }
                    ov_acc += cnt;
                }
            }
        }

        size_t want = length - done;
        if (!found) {
            memset(dst + done, 0, want);
            done += want;
            break;
        }

        uint64_t max_contig = (uint64_t)rem_blks * hp->block_size - boff;
        if (want > max_contig) want = (size_t)max_contig;
        uint64_t disk_off = hp->alloc_base_off + (uint64_t)phys_blk * hp->block_size + boff;
        int rc = aex_slice_read(&hp->vol_slice, disk_off, want, dst + done);
        if (rc != 0) return rc;
        done += want;
    }
    *out_read = done;
    return 0;
}

static int write_fork_bytes_ex(
    const hfs_priv_t *hp,
    uint32_t file_cnid,
    uint8_t fork_type,
    const hfs_fork_t *fk,
    uint64_t offset,
    size_t length,
    const void *buffer
) {
    if (length == 0) return 0;
    uint64_t cap = (uint64_t)fk->total_blocks * hp->block_size;
    if (offset > cap || length > cap - offset) return -ENOSPC;

    int max_ext = hp->is_classic ? 3 : 8;
    const uint8_t *src = (const uint8_t *)buffer;
    size_t done = 0;
    while (done < length) {
        uint64_t cur = offset + done;
        uint64_t fblk = cur / hp->block_size;
        uint64_t boff = cur % hp->block_size;

        uint32_t accum = 0;
        int found = 0;
        uint32_t phys_blk = 0;
        uint32_t rem_blks = 0;

        for (int i = 0; i < max_ext; i++) {
            uint32_t cnt = fk->extents[i].block_count;
            if (cnt == 0) break;
            if (fblk >= accum && fblk < (uint64_t)accum + cnt) {
                uint32_t delta = (uint32_t)(fblk - accum);
                phys_blk = fk->extents[i].start_block + delta;
                rem_blks = cnt - delta;
                found = 1;
                break;
            }
            accum += cnt;
        }
        if (!found && file_cnid != 3U && hp->ext_node_size >= 512U && fblk <= UINT32_MAX) {
            uint32_t ov_start = 0;
            hfs_extent_t ov[8];
            if (lookup_overflow_extents(hp, file_cnid, fork_type, (uint32_t)fblk, &ov_start, ov) == 0 &&
                ov_start >= accum) {
                uint32_t ov_acc = ov_start;
                for (int i = 0; i < max_ext; i++) {
                    uint32_t cnt = ov[i].block_count;
                    if (cnt == 0) break;
                    if (fblk >= ov_acc && fblk < (uint64_t)ov_acc + cnt) {
                        uint32_t delta = (uint32_t)(fblk - ov_acc);
                        phys_blk = ov[i].start_block + delta;
                        rem_blks = cnt - delta;
                        found = 1;
                        break;
                    }
                    ov_acc += cnt;
                }
            }
        }
        if (!found) return -ENOSPC;

        size_t step = length - done;
        uint64_t max_contig = (uint64_t)rem_blks * hp->block_size - boff;
        if (step > max_contig) step = (size_t)max_contig;
        uint64_t disk_off = hp->alloc_base_off + (uint64_t)phys_blk * hp->block_size + boff;
        int rc = aex_slice_write(&hp->vol_slice, disk_off, step, src + done);
        if (rc != 0) return rc;
        done += step;
    }
    return 0;
}

static int read_btree_header(
    const hfs_priv_t *hp,
    uint32_t cnid,
    const hfs_fork_t *fk,
    uint16_t *out_nsz,
    uint32_t *out_root_node,
    uint32_t *out_first_leaf,
    uint32_t *out_total_nodes,
    uint32_t *out_bt_attrs,
    uint16_t *out_max_key
) {
    uint8_t hdr_buf[512];
    size_t got = 0;
    if (fk->logical_size < 128U) return -EINVAL;
    size_t probe_len = (fk->logical_size < sizeof(hdr_buf)) ? (size_t)fk->logical_size : sizeof(hdr_buf);
    int rc = read_fork_bytes(hp, cnid, 0, fk, 0, probe_len, hdr_buf, &got);
    if (rc != 0 || got < 64U) return -EIO;
    if (hdr_buf[8] != 1) return -EINVAL; /* BTNodeDescriptor kind 1 = header node */
    uint16_t nsz = aex_be16(hdr_buf + 14U + 18U);
    uint32_t root_n = aex_be32(hdr_buf + 14U + 2U);
    uint32_t fleaf = aex_be32(hdr_buf + 14U + 10U);
    uint32_t tot_n = aex_be32(hdr_buf + 14U + 22U);
    if (nsz < 512U || (nsz & (nsz - 1U)) != 0 || nsz > 32768U) return -EINVAL;
    *out_nsz = nsz;
    if (out_root_node) *out_root_node = root_n;
    *out_first_leaf = fleaf;
    if (out_total_nodes) *out_total_nodes = tot_n;
    if (out_max_key) *out_max_key = aex_be16(hdr_buf + 14U + 20U);
    if (out_bt_attrs) *out_bt_attrs = aex_be32(hdr_buf + 14U + 38U);
    return 0;
}

static int cmp_ext_key_fields(
    uint32_t cnid_a, uint8_t fork_a, uint32_t sblk_a,
    uint32_t cnid_b, uint8_t fork_b, uint32_t sblk_b
) {
    if (cnid_a != cnid_b) return (cnid_a < cnid_b) ? -1 : 1;
    if (fork_a != fork_b) return (fork_a < fork_b) ? -1 : 1;
    if (sblk_a != sblk_b) return (sblk_a < sblk_b) ? -1 : 1;
    return 0;
}

static int parse_ext_key_at(
    const hfs_priv_t *hp,
    const uint8_t *nbuf,
    uint16_t roff,
    uint32_t *out_cnid,
    uint8_t *out_fork,
    uint32_t *out_sblk,
    size_t *out_val_off
) {
    if (hp->is_classic) {
        if (roff < 14U || (size_t)roff + 8U > hp->ext_node_size) return -EINVAL;
        uint8_t klen = nbuf[roff];
        if (klen < 7U) return -EINVAL;
        size_t voff = (size_t)roff + ((1U + (size_t)klen + 1U) & ~(size_t)1U);
        if (voff > hp->ext_node_size) return -EINVAL;
        *out_fork = nbuf[roff + 1U];
        *out_cnid = aex_be32(nbuf + roff + 2U);
        *out_sblk = (uint32_t)aex_be16(nbuf + roff + 6U);
        *out_val_off = voff;
        return 0;
    } else {
        if (roff < 14U || (size_t)roff + 12U > hp->ext_node_size) return -EINVAL;
        uint16_t klen = aex_be16(nbuf + roff);
        if (klen != 10U) return -EINVAL;
        *out_fork = nbuf[roff + 2U];
        *out_cnid = aex_be32(nbuf + roff + 4U);
        *out_sblk = aex_be32(nbuf + roff + 8U);
        *out_val_off = (size_t)roff + 12U;
        return 0;
    }
}

static int lookup_overflow_extents(
    const hfs_priv_t *hp,
    uint32_t file_cnid,
    uint8_t fork_type,
    uint32_t target_block,
    uint32_t *out_rec_start,
    hfs_extent_t out_ext[8]
) {
    memset(out_ext, 0, sizeof(hfs_extent_t) * 8U);
    if (out_rec_start) *out_rec_start = 0;
    if (hp->ext_node_size < 512U || (hp->ext_root_node == 0 && hp->ext_first_leaf == 0)) return -ENOENT;
    uint8_t *nbuf = (uint8_t *)malloc(hp->ext_node_size);
    if (!nbuf) return -ENOMEM;

    uint32_t node = hp->ext_root_node ? hp->ext_root_node : hp->ext_first_leaf;
    uint32_t max_nodes = hp->ext_total_nodes
        ? hp->ext_total_nodes
        : (uint32_t)((hp->extents_file.logical_size / hp->ext_node_size) + 2U);
    if (max_nodes < 2U) max_nodes = 2U;

    /* Descend B-tree index nodes to the leaf containing (file_cnid, fork_type, target_block) */
    for (int depth = 0; depth < 32 && node != 0; depth++) {
        size_t got = 0;
        if (read_fork_bytes(hp, 3U, 0, &hp->extents_file, (uint64_t)node * hp->ext_node_size, hp->ext_node_size, nbuf, &got) != 0 ||
            got != hp->ext_node_size) {
            free(nbuf);
            return -ENOENT;
        }
        int8_t kind = (int8_t)nbuf[8];
        if (kind == -1) break; /* Reached leaf */
        if (kind != 0) { free(nbuf); return -ENOENT; }

        uint16_t nrecs = aex_be16(nbuf + 10U);
        uint32_t chosen_child = 0;
        for (uint16_t r = 0; r < nrecs && 14U + 2U * ((size_t)r + 1U) <= hp->ext_node_size; r++) {
            uint16_t roff = aex_be16(nbuf + hp->ext_node_size - 2U * (r + 1U));
            uint32_t rcnid = 0, rsblk = 0;
            uint8_t rfork = 0;
            size_t voff = 0;
            if (parse_ext_key_at(hp, nbuf, roff, &rcnid, &rfork, &rsblk, &voff) != 0) continue;
            if (voff + 4U > hp->ext_node_size) continue;
            uint32_t child = aex_be32(nbuf + voff);
            if (r == 0 || cmp_ext_key_fields(file_cnid, fork_type, target_block, rcnid, rfork, rsblk) >= 0) {
                chosen_child = child;
            } else {
                break;
            }
        }
        if (chosen_child == 0) { free(nbuf); return -ENOENT; }
        node = chosen_child;
    }

    int found_best = 0;
    uint32_t best_sblk = 0;
    hfs_extent_t best_ext[8];
    memset(best_ext, 0, sizeof(best_ext));

    uint32_t visited = 0;
    size_t ext_val_bytes = hp->is_classic ? 12U : 64U;
    int max_ext = hp->is_classic ? 3 : 8;
    while (node != 0 && visited++ < max_nodes) {
        if (visited > 1U) {
            size_t got = 0;
            if (read_fork_bytes(hp, 3U, 0, &hp->extents_file, (uint64_t)node * hp->ext_node_size, hp->ext_node_size, nbuf, &got) != 0 ||
                got != hp->ext_node_size) break;
        }
        if ((int8_t)nbuf[8] != -1) break;
        uint16_t nrecs = aex_be16(nbuf + 10U);
        int passed_target = 0;
        for (uint16_t r = 0; r < nrecs && 14U + 2U * ((size_t)r + 1U) <= hp->ext_node_size; r++) {
            uint16_t roff = aex_be16(nbuf + hp->ext_node_size - 2U * (r + 1U));
            uint32_t rcnid = 0, rsblk = 0;
            uint8_t rfork = 0;
            size_t voff = 0;
            if (parse_ext_key_at(hp, nbuf, roff, &rcnid, &rfork, &rsblk, &voff) != 0) continue;
            if (voff + ext_val_bytes > hp->ext_node_size) continue;
            int cmp = cmp_ext_key_fields(rcnid, rfork, rsblk, file_cnid, fork_type, target_block);
            if (cmp > 0) {
                passed_target = 1;
                break;
            }
            if (rcnid == file_cnid && rfork == fork_type) {
                best_sblk = rsblk;
                memset(best_ext, 0, sizeof(best_ext));
                for (int i = 0; i < max_ext; i++) {
                    if (hp->is_classic) {
                        best_ext[i].start_block = aex_be16(nbuf + voff + i * 4U);
                        best_ext[i].block_count = aex_be16(nbuf + voff + i * 4U + 2U);
                    } else {
                        best_ext[i].start_block = aex_be32(nbuf + voff + i * 8U);
                        best_ext[i].block_count = aex_be32(nbuf + voff + i * 8U + 4U);
                    }
                }
                found_best = 1;
            }
        }
        if (passed_target || hp->ext_root_node != 0) break;
        node = aex_be32(nbuf); /* fLink (leaf-only fallback) */
    }
    free(nbuf);
    if (!found_best) return -ENOENT;
    if (out_rec_start) *out_rec_start = best_sblk;
    memcpy(out_ext, best_ext, sizeof(best_ext));
    return 0;
}

static int cmp_attr_key_fields(
    uint32_t cnid_a, uint32_t sblk_a, const uint8_t *u16_a, uint16_t na,
    uint32_t cnid_b, uint32_t sblk_b, const uint8_t *u16_b, uint16_t nb
) {
    if (cnid_a != cnid_b) return (cnid_a < cnid_b) ? -1 : 1;
    if (sblk_a != sblk_b) return (sblk_a < sblk_b) ? -1 : 1;
    uint16_t mn = (na < nb) ? na : nb;
    for (uint16_t i = 0; i < mn; i++) {
        uint16_t ca = aex_be16(u16_a + (size_t)i * 2U);
        uint16_t cb = aex_be16(u16_b + (size_t)i * 2U);
        if (ca != cb) return (ca < cb) ? -1 : 1;
    }
    if (na != nb) return (na < nb) ? -1 : 1;
    return 0;
}

/* Read an inline extended attribute from Attributes B-tree (CNID 8), e.g., com.apple.decmpfs */
static int lookup_hfsplus_xattr(
    const hfs_priv_t *hp,
    uint32_t file_cnid,
    const char *attr_name,
    uint8_t **out_data,
    size_t *out_len
) {
    if (hp->is_classic || hp->att_node_size < 512U || (hp->att_root_node == 0 && hp->att_first_leaf == 0)) return -ENOENT;
    uint8_t target_u16[512];
    uint16_t target_nchars = (uint16_t)aex_utf8_to_utf16be(attr_name, target_u16, 255U);

    uint8_t *nbuf = (uint8_t *)malloc(hp->att_node_size);
    if (!nbuf) return -ENOMEM;

    uint32_t node = hp->att_root_node ? hp->att_root_node : hp->att_first_leaf;
    uint32_t max_nodes = hp->att_total_nodes
        ? hp->att_total_nodes
        : (uint32_t)((hp->attrs_file.logical_size / hp->att_node_size) + 2U);
    if (max_nodes < 2U) max_nodes = 2U;

    /* Proper B-tree index traversal from att_root_node down to the target leaf */
    for (int depth = 0; depth < 32 && node != 0; depth++) {
        size_t got = 0;
        if (read_fork_bytes(hp, 8U, 0, &hp->attrs_file, (uint64_t)node * hp->att_node_size, hp->att_node_size, nbuf, &got) != 0 ||
            got != hp->att_node_size) {
            free(nbuf);
            return -ENOENT;
        }
        int8_t kind = (int8_t)nbuf[8];
        if (kind == -1) break; /* Leaf node */
        if (kind != 0) { free(nbuf); return -ENOENT; }

        uint16_t nrecs = aex_be16(nbuf + 10U);
        uint32_t chosen_child = 0;
        for (uint16_t r = 0; r < nrecs && 14U + 2U * ((size_t)r + 1U) <= hp->att_node_size; r++) {
            uint16_t roff = aex_be16(nbuf + hp->att_node_size - 2U * (r + 1U));
            if (roff < 14U || (size_t)roff + 14U > hp->att_node_size) continue;
            uint16_t klen = aex_be16(nbuf + roff);
            size_t child_off = (size_t)roff + 2U + (((size_t)klen + 1U) & ~(size_t)1U);
            if (klen < 12U || child_off + 4U > hp->att_node_size) continue;
            uint32_t rcnid = aex_be32(nbuf + roff + 4U);
            uint32_t rsblk = aex_be32(nbuf + roff + 8U);
            uint16_t rnchars = aex_be16(nbuf + roff + 12U);
            if (12U + (size_t)rnchars * 2U > klen) continue;
            uint32_t child = aex_be32(nbuf + child_off);
            if (r == 0 || cmp_attr_key_fields(file_cnid, 0U, target_u16, target_nchars,
                                              rcnid, rsblk, nbuf + roff + 14U, rnchars) >= 0) {
                chosen_child = child;
            } else {
                break;
            }
        }
        if (chosen_child == 0) { free(nbuf); return -ENOENT; }
        node = chosen_child;
    }

    uint32_t visited = 0;
    while (node != 0 && visited++ < max_nodes) {
        if (visited > 1U) {
            size_t got = 0;
            if (read_fork_bytes(hp, 8U, 0, &hp->attrs_file, (uint64_t)node * hp->att_node_size, hp->att_node_size, nbuf, &got) != 0 ||
                got != hp->att_node_size) break;
        }
        if ((int8_t)nbuf[8] != -1) break;
        uint16_t nrecs = aex_be16(nbuf + 10U);
        for (uint16_t r = 0; r < nrecs && 14U + 2U * ((size_t)r + 1U) <= hp->att_node_size; r++) {
            uint16_t roff = aex_be16(nbuf + hp->att_node_size - 2U * (r + 1U));
            if (roff < 14U || roff + 14U > hp->att_node_size) continue;
            uint16_t klen = aex_be16(nbuf + roff);
            if (klen < 12U || (size_t)roff + 2U + klen + 16U > hp->att_node_size) continue;
            uint32_t cnid = aex_be32(nbuf + roff + 4U);
            if (cnid < file_cnid) continue;
            if (cnid > file_cnid) { free(nbuf); return -ENOENT; }
            uint16_t nchars = aex_be16(nbuf + roff + 12U);
            if (12U + (size_t)nchars * 2U > klen) continue;
            char aname[256];
            aex_utf16be_to_utf8(nbuf + roff + 14U, nchars, aname, sizeof(aname));
            if (strcmp(aname, attr_name) != 0) continue;

            size_t val_off = (size_t)roff + 2U + (((size_t)klen + 1U) & ~(size_t)1U);
            if (val_off + 16U > hp->att_node_size) continue;
            const uint8_t *val = nbuf + val_off;
            uint32_t rtype = aex_be32(val);
            if (rtype == 0x00000010U) { /* kHFSPlusAttrInlineData */
                uint32_t asz = aex_be32(val + 12U);
                if (val_off + 16U + asz > hp->att_node_size) break;
                uint8_t *copy = (uint8_t *)malloc(asz ? asz : 1U);
                if (!copy) { free(nbuf); return -ENOMEM; }
                if (asz > 0) memcpy(copy, val + 16U, asz);
                *out_data = copy;
                *out_len = asz;
                free(nbuf);
                return 0;
            }
        }
        node = aex_be32(nbuf);
    }
    free(nbuf);
    return -ENOENT;
}

/* ---------------- O(1) Catalog Hash Index (CNID, Parent, Parent+Name) ---------------- */

static inline uint32_t hfs_hash_u32(uint32_t x) {
    x ^= x >> 16;
    x *= 0x7FEB352DU;
    x ^= x >> 15;
    x *= 0x846CA68BU;
    x ^= x >> 16;
    return x;
}

static uint32_t hfs_hash_parent_name(const hfs_priv_t *hp, uint32_t parent_cnid, const char *name) {
    uint32_t h = 2166136261U ^ hfs_hash_u32(parent_cnid);
    if (name) {
        for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
            unsigned char c = hp->case_sensitive ? *p : (unsigned char)tolower(*p);
            h ^= (uint32_t)c;
            h *= 16777619U;
        }
    }
    return h;
}

static void hfs_index_link(hfs_priv_t *hp, uint32_t idx) {
    if (!hp->cnid_head || hp->hash_cap == 0) return;
    size_t mask = hp->hash_cap - 1U;
    hfs_cat_item_t *it = &hp->items[idx];

    size_t cb = (size_t)hfs_hash_u32(it->cnid) & mask;
    it->next_cnid_idx = hp->cnid_head[cb];
    hp->cnid_head[cb] = idx;

    size_t pb = (size_t)hfs_hash_u32(it->parent_cnid) & mask;
    it->next_parent_idx = hp->parent_head[pb];
    hp->parent_head[pb] = idx;

    size_t nb = (size_t)hfs_hash_parent_name(hp, it->parent_cnid, it->name) & mask;
    it->next_name_idx = hp->name_head[nb];
    hp->name_head[nb] = idx;
}

static void hfs_index_unlink(hfs_priv_t *hp, uint32_t idx) {
    if (!hp->cnid_head || hp->hash_cap == 0) return;
    size_t mask = hp->hash_cap - 1U;
    const hfs_cat_item_t *it = &hp->items[idx];

    size_t cb = (size_t)hfs_hash_u32(it->cnid) & mask;
    uint32_t *pp = &hp->cnid_head[cb];
    while (*pp != HFS_IDX_NONE) {
        if (*pp == idx) { *pp = hp->items[idx].next_cnid_idx; break; }
        pp = &hp->items[*pp].next_cnid_idx;
    }

    size_t pb = (size_t)hfs_hash_u32(it->parent_cnid) & mask;
    pp = &hp->parent_head[pb];
    while (*pp != HFS_IDX_NONE) {
        if (*pp == idx) { *pp = hp->items[idx].next_parent_idx; break; }
        pp = &hp->items[*pp].next_parent_idx;
    }

    size_t nb = (size_t)hfs_hash_parent_name(hp, it->parent_cnid, it->name) & mask;
    pp = &hp->name_head[nb];
    while (*pp != HFS_IDX_NONE) {
        if (*pp == idx) { *pp = hp->items[idx].next_name_idx; break; }
        pp = &hp->items[*pp].next_name_idx;
    }
    hp->items[idx].next_cnid_idx = HFS_IDX_NONE;
    hp->items[idx].next_parent_idx = HFS_IDX_NONE;
    hp->items[idx].next_name_idx = HFS_IDX_NONE;
}

static int hfs_rebuild_index(hfs_priv_t *hp) {
    size_t want = 256U;
    while (want < hp->item_count * 2U && want < (1U << 26)) want <<= 1;
    uint32_t *ch = (uint32_t *)malloc(want * sizeof(uint32_t));
    uint32_t *ph = (uint32_t *)malloc(want * sizeof(uint32_t));
    uint32_t *nh = (uint32_t *)malloc(want * sizeof(uint32_t));
    if (!ch || !ph || !nh) { free(ch); free(ph); free(nh); return -ENOMEM; }
    for (size_t i = 0; i < want; i++) {
        ch[i] = HFS_IDX_NONE;
        ph[i] = HFS_IDX_NONE;
        nh[i] = HFS_IDX_NONE;
    }
    free(hp->cnid_head);
    free(hp->parent_head);
    free(hp->name_head);
    hp->cnid_head = ch;
    hp->parent_head = ph;
    hp->name_head = nh;
    hp->hash_cap = want;

    /* Link in reverse order so bucket chains preserve original catalog iteration order */
    for (size_t i = hp->item_count; i > 0; i--) {
        hfs_index_link(hp, (uint32_t)(i - 1U));
    }
    return 0;
}

static int append_cat_item(hfs_priv_t *hp, const hfs_cat_item_t *it) {
    if (hp->item_count == hp->item_cap) {
        size_t ncap = hp->item_cap ? (hp->item_cap * 2U) : 256U;
        hfs_cat_item_t *narr = (hfs_cat_item_t *)realloc(hp->items, ncap * sizeof(hfs_cat_item_t));
        if (!narr) return -ENOMEM;
        hp->items = narr;
        hp->item_cap = ncap;
    }
    uint32_t idx = (uint32_t)hp->item_count++;
    hp->items[idx] = *it;
    hp->items[idx].next_cnid_idx = HFS_IDX_NONE;
    hp->items[idx].next_parent_idx = HFS_IDX_NONE;
    hp->items[idx].next_name_idx = HFS_IDX_NONE;
    if (hp->cnid_head) {
        if (hp->item_count * 2U > hp->hash_cap) {
            (void)hfs_rebuild_index(hp);
        } else {
            hfs_index_link(hp, idx);
        }
    }
    return 0;
}

static int is_private_dir_data_u16(const uint8_t *u16, uint16_t nchars) {
    static const char suffix[] = "HFS+ Private Directory Data\r";
    if (nchars != 4U + sizeof(suffix) - 1U) return 0;
    for (int i = 0; i < 4; i++) if (aex_be16(u16 + i * 2) != 0) return 0;
    for (size_t i = 0; i < sizeof(suffix) - 1U; i++) {
        if (aex_be16(u16 + (4U + i) * 2U) != (uint16_t)(unsigned char)suffix[i]) return 0;
    }
    return 1;
}

static int is_private_file_data_u16(const uint8_t *u16, uint16_t nchars) {
    static const char suffix[] = "HFS+ Private Data";
    if (nchars != 4U + sizeof(suffix) - 1U) return 0;
    for (int i = 0; i < 4; i++) if (aex_be16(u16 + i * 2) != 0) return 0;
    for (size_t i = 0; i < sizeof(suffix) - 1U; i++) {
        if (aex_be16(u16 + (4U + i) * 2U) != (uint16_t)(unsigned char)suffix[i]) return 0;
    }
    return 1;
}

static int load_catalog_leaves(hfs_priv_t *hp, char *vol_name_out, size_t vol_name_cap) {
    uint8_t *nbuf = (uint8_t *)malloc(hp->cat_node_size);
    if (!nbuf) return -ENOMEM;

    uint32_t node = hp->cat_first_leaf;
    uint32_t max_nodes = (uint32_t)((hp->catalog_file.logical_size / hp->cat_node_size) + 2U);
    uint32_t visited = 0;

    while (node != 0 && visited++ < max_nodes) {
        size_t got = 0;
        if (read_fork_bytes(hp, 4U, 0, &hp->catalog_file, (uint64_t)node * hp->cat_node_size, hp->cat_node_size, nbuf, &got) != 0 ||
            got != hp->cat_node_size) break;
        if ((int8_t)nbuf[8] != -1) break;
        uint16_t nrecs = aex_be16(nbuf + 10U);

        for (uint16_t r = 0; r < nrecs && 14U + 2U * ((size_t)r + 1U) <= hp->cat_node_size; r++) {
            uint16_t roff = aex_be16(nbuf + hp->cat_node_size - 2U * (r + 1U));
            if (roff < 14U || roff + 10U >= hp->cat_node_size) continue;

            if (hp->is_classic) {
                uint8_t klen = nbuf[roff];
                if (klen < 6U) continue;
                size_t data_off = roff + ((1U + (size_t)klen + 1U) & ~(size_t)1U);
                if (data_off + 2U > hp->cat_node_size) continue;
                uint32_t parent_id = aex_be32(nbuf + roff + 2U);
                uint8_t nlen = nbuf[roff + 6U];
                if (6U + nlen > klen) continue;
                uint8_t rtype = nbuf[data_off];
                if (rtype != 1U && rtype != 2U) continue;

                hfs_cat_item_t it;
                memset(&it, 0, sizeof(it));
                it.parent_cnid = parent_id;
                it.rec_type = rtype;
                aex_macroman_to_utf8(nbuf + roff + 7U, nlen, it.name, sizeof(it.name));

                if (rtype == 1U) {
                    if (data_off + 30U > hp->cat_node_size) continue;
                    it.cnid = aex_be32(nbuf + data_off + 6U);
                    it.crtime = mac_to_unix_time(aex_be32(nbuf + data_off + 10U));
                    it.mtime = mac_to_unix_time(aex_be32(nbuf + data_off + 14U));
                    it.ctime = it.mtime;
                    it.atime = it.mtime;
                    it.mode = S_IFDIR | 0755;
                    it.nlink = 2U;
                    if (it.cnid == 2U && vol_name_out && vol_name_cap > 0U && !vol_name_out[0]) {
                        snprintf(vol_name_out, vol_name_cap, "%.*s", (int)(vol_name_cap - 1U), it.name);
                    }
                } else {
                    if (data_off + 98U > hp->cat_node_size) continue;
                    it.fd_type = aex_be32(nbuf + data_off + 4U);
                    it.fd_creator = aex_be32(nbuf + data_off + 8U);
                    it.cnid = aex_be32(nbuf + data_off + 20U);
                    uint32_t dsz = aex_be32(nbuf + data_off + 26U);
                    uint32_t rsz = aex_be32(nbuf + data_off + 36U);
                    it.crtime = mac_to_unix_time(aex_be32(nbuf + data_off + 44U));
                    it.mtime = mac_to_unix_time(aex_be32(nbuf + data_off + 48U));
                    it.ctime = it.mtime;
                    it.atime = it.mtime;
                    it.mode = S_IFREG | 0644;
                    it.nlink = 1U;
                    parse_classic_ext_rec(nbuf + data_off + 74U, dsz, hp->block_size, &it.data_fork);
                    parse_classic_ext_rec(nbuf + data_off + 86U, rsz, hp->block_size, &it.rsrc_fork);
                }
                (void)append_cat_item(hp, &it);
            } else {
                uint16_t klen = aex_be16(nbuf + roff);
                if (klen < 6U || (size_t)roff + 2U + klen + 4U > hp->cat_node_size) continue;
                uint32_t parent_id = aex_be32(nbuf + roff + 2U);
                uint16_t nchars = aex_be16(nbuf + roff + 6U);
                if (6U + (size_t)nchars * 2U > klen) continue;
                const uint8_t *u16 = nbuf + roff + 8U;
                const uint8_t *val = nbuf + roff + 2U + klen;
                uint16_t rtype = aex_be16(val);
                if (rtype != 1U && rtype != 2U) continue;

                hfs_cat_item_t it;
                memset(&it, 0, sizeof(it));
                it.parent_cnid = parent_id;
                it.rec_type = rtype;

                if (parent_id == 2U && is_private_dir_data_u16(u16, nchars)) {
                    it.is_hidden_meta = 1;
                    snprintf(it.name, sizeof(it.name), ".HFS+ Private Directory Data");
                } else if (parent_id == 2U && is_private_file_data_u16(u16, nchars)) {
                    it.is_hidden_meta = 1;
                    snprintf(it.name, sizeof(it.name), ".HFS+ Private Data");
                } else {
                    aex_utf16be_to_utf8(u16, nchars, it.name, sizeof(it.name));
                }

                if (rtype == 1U) { /* kHFSPlusFolderRecord (88 bytes) */
                    if ((size_t)(val - nbuf) + 88U > hp->cat_node_size) continue;
                    memcpy(it.raw_rec, val, 88U);
                    it.has_raw_rec = 1;
                    it.rec_flags = aex_be16(val + 2U);
                    it.valence = aex_be32(val + 4U);
                    it.cnid = aex_be32(val + 8U);
                    it.crtime = mac_to_unix_time(aex_be32(val + 12U));
                    it.mtime = mac_to_unix_time(aex_be32(val + 16U));
                    it.ctime = mac_to_unix_time(aex_be32(val + 20U));
                    it.atime = mac_to_unix_time(aex_be32(val + 24U));
                    it.uid = aex_be32(val + 32U);
                    it.gid = aex_be32(val + 36U);
                    it.owner_flags = val[41];
                    it.mode = aex_be16(val + 42U);
                    if ((it.mode & S_IFMT) == 0) it.mode = S_IFDIR | 0755;
                    it.nlink = it.valence + 2U;
                    if (it.cnid == 2U && vol_name_out && vol_name_cap > 0U) {
                        snprintf(vol_name_out, vol_name_cap, "%.*s", (int)(vol_name_cap - 1U), it.name);
                    }
                    if (parent_id == 2U && is_private_dir_data_u16(u16, nchars)) {
                        hp->priv_dir_data_cnid = it.cnid;
                    } else if (parent_id == 2U && is_private_file_data_u16(u16, nchars)) {
                        hp->priv_file_data_cnid = it.cnid;
                    }
                } else { /* kHFSPlusFileRecord (248 bytes) */
                    if ((size_t)(val - nbuf) + 248U > hp->cat_node_size) continue;
                    memcpy(it.raw_rec, val, 248U);
                    it.has_raw_rec = 1;
                    it.rec_flags = aex_be16(val + 2U);
                    it.cnid = aex_be32(val + 8U);
                    it.crtime = mac_to_unix_time(aex_be32(val + 12U));
                    it.mtime = mac_to_unix_time(aex_be32(val + 16U));
                    it.ctime = mac_to_unix_time(aex_be32(val + 20U));
                    it.atime = mac_to_unix_time(aex_be32(val + 24U));
                    it.uid = aex_be32(val + 32U);
                    it.gid = aex_be32(val + 36U);
                    it.owner_flags = val[41];
                    it.mode = aex_be16(val + 42U);
                    it.special_inum = aex_be32(val + 44U);
                    it.fd_type = aex_be32(val + 48U);
                    it.fd_creator = aex_be32(val + 52U);
                    if ((it.mode & S_IFMT) == 0) {
                        if (it.fd_type == 0x736C6E6BU && it.fd_creator == 0x72686170U) it.mode = S_IFLNK | 0777;
                        else it.mode = S_IFREG | 0644;
                    }
                    it.nlink = 1U;
                    parse_hfsplus_fork(val + 88U, &it.data_fork);
                    parse_hfsplus_fork(val + 168U, &it.rsrc_fork);
                }
                if (it.cnid >= hp->next_cnid && it.cnid < UINT32_MAX - 1U) {
                    hp->next_cnid = it.cnid + 1U;
                }
                (void)append_cat_item(hp, &it);
            }
        }
        node = aex_be32(nbuf);
    }
    free(nbuf);
    if (hp->item_count == 0) return -EINVAL;
    return hfs_rebuild_index(hp);
}

static hfs_cat_item_t *find_mut_by_cnid(hfs_priv_t *hp, uint32_t cnid) {
    if (hp->cnid_head && hp->hash_cap > 0) {
        size_t cb = (size_t)hfs_hash_u32(cnid) & (hp->hash_cap - 1U);
        for (uint32_t idx = hp->cnid_head[cb]; idx != HFS_IDX_NONE; idx = hp->items[idx].next_cnid_idx) {
            if (hp->items[idx].cnid == cnid) return &hp->items[idx];
        }
        return NULL;
    }
    for (size_t i = 0; i < hp->item_count; i++) {
        if (hp->items[i].cnid == cnid) return &hp->items[i];
    }
    return NULL;
}

static const hfs_cat_item_t *find_by_cnid(const hfs_priv_t *hp, uint32_t cnid) {
    if (hp->cnid_head && hp->hash_cap > 0) {
        size_t cb = (size_t)hfs_hash_u32(cnid) & (hp->hash_cap - 1U);
        for (uint32_t idx = hp->cnid_head[cb]; idx != HFS_IDX_NONE; idx = hp->items[idx].next_cnid_idx) {
            if (hp->items[idx].cnid == cnid) return &hp->items[idx];
        }
        return NULL;
    }
    for (size_t i = 0; i < hp->item_count; i++) {
        if (hp->items[i].cnid == cnid) return &hp->items[i];
    }
    return NULL;
}

static const hfs_cat_item_t *find_child_raw(const hfs_priv_t *hp, uint32_t parent_cnid, const char *name) {
    if (hp->name_head && hp->hash_cap > 0) {
        size_t nb = (size_t)hfs_hash_parent_name(hp, parent_cnid, name) & (hp->hash_cap - 1U);
        for (uint32_t idx = hp->name_head[nb]; idx != HFS_IDX_NONE; idx = hp->items[idx].next_name_idx) {
            const hfs_cat_item_t *it = &hp->items[idx];
            if (it->parent_cnid != parent_cnid) continue;
            int match = hp->case_sensitive
                ? (strcmp(it->name, name) == 0)
                : (aex_strcasecmp_utf8(it->name, name) == 0);
            if (match) return it;
        }
        return NULL;
    }
    for (size_t i = 0; i < hp->item_count; i++) {
        if (hp->items[i].parent_cnid != parent_cnid) continue;
        int match = hp->case_sensitive
            ? (strcmp(hp->items[i].name, name) == 0)
            : (aex_strcasecmp_utf8(hp->items[i].name, name) == 0);
        if (match) return &hp->items[i];
    }
    return NULL;
}

static hfs_cat_item_t *find_child_mut(hfs_priv_t *hp, uint32_t parent_cnid, const char *name, size_t *out_idx) {
    if (hp->name_head && hp->hash_cap > 0) {
        size_t nb = (size_t)hfs_hash_parent_name(hp, parent_cnid, name) & (hp->hash_cap - 1U);
        for (uint32_t idx = hp->name_head[nb]; idx != HFS_IDX_NONE; idx = hp->items[idx].next_name_idx) {
            hfs_cat_item_t *it = &hp->items[idx];
            if (it->parent_cnid != parent_cnid || it->is_hidden_meta) continue;
            int match = hp->case_sensitive
                ? (strcmp(it->name, name) == 0)
                : (aex_strcasecmp_utf8(it->name, name) == 0);
            if (match) {
                if (out_idx) *out_idx = (size_t)idx;
                return it;
            }
        }
        return NULL;
    }
    for (size_t i = 0; i < hp->item_count; i++) {
        if (hp->items[i].parent_cnid != parent_cnid || hp->items[i].is_hidden_meta) continue;
        int match = hp->case_sensitive
            ? (strcmp(hp->items[i].name, name) == 0)
            : (aex_strcasecmp_utf8(hp->items[i].name, name) == 0);
        if (match) {
            if (out_idx) *out_idx = i;
            return &hp->items[i];
        }
    }
    return NULL;
}

/* Resolve Time Machine Backups.backupdb directory hard links ('fldr'/'hlnk') and file hard links ('hlnk'/'hfs+') */
static const hfs_cat_item_t *resolve_item_target(const hfs_priv_t *hp, const hfs_cat_item_t *it, uint64_t *out_public_ino) {
    if (!it) return NULL;
    if (it->rec_type == 2U && it->fd_type == 0x666C6472U && it->fd_creator == 0x686C6E6BU && hp->priv_dir_data_cnid != 0) {
        char dname[64];
        snprintf(dname, sizeof(dname), "dir_%u", it->special_inum);
        const hfs_cat_item_t *target_dir = find_child_raw(hp, hp->priv_dir_data_cnid, dname);
        if (target_dir && target_dir->rec_type == 1U) {
            if (out_public_ino) {
                *out_public_ino = HFS_VDIR_TAG | ((uint64_t)it->cnid << 32) | (uint64_t)target_dir->cnid;
            }
            return target_dir;
        }
    }
    if (it->rec_type == 2U && it->fd_type == 0x686C6E6BU && it->fd_creator == 0x6866732BU && hp->priv_file_data_cnid != 0) {
        char fname[64];
        snprintf(fname, sizeof(fname), "iNode%u", it->special_inum);
        const hfs_cat_item_t *target_file = find_child_raw(hp, hp->priv_file_data_cnid, fname);
        if (target_file && target_file->rec_type == 2U) {
            if (out_public_ino) *out_public_ino = it->cnid;
            return target_file;
        }
    }
    if (out_public_ino) *out_public_ino = it->cnid;
    return it;
}

static const hfs_cat_item_t *resolve_ino(const hfs_priv_t *hp, uint64_t ino) {
    if ((ino & HFS_VDIR_TAG) != 0) {
        uint32_t target_cnid = (uint32_t)(ino & 0xFFFFFFFFULL);
        return find_by_cnid(hp, target_cnid);
    }
    const hfs_cat_item_t *raw = find_by_cnid(hp, (uint32_t)ino);
    return resolve_item_target(hp, raw, NULL);
}

static aex_ftype_t item_ftype(const hfs_cat_item_t *it) {
    if (it->rec_type == 1U) return AEX_FT_DIR;
    if ((it->mode & S_IFMT) == S_IFLNK || (it->fd_type == 0x736C6E6BU && it->fd_creator == 0x72686170U)) {
        return AEX_FT_SYMLINK;
    }
    return AEX_FT_REG;
}

/* ---------------- Allocation Bitmap & Catalog B-Tree Read-Write Engine ---------------- */

static int bm_get(const uint8_t *bm, size_t bm_len, uint32_t bit) {
    size_t byte_idx = bit >> 3;
    if (byte_idx >= bm_len) return 1;
    return (bm[byte_idx] & (uint8_t)(0x80U >> (bit & 7U))) != 0;
}

static void bm_set(uint8_t *bm, size_t bm_len, uint32_t bit, int val) {
    size_t byte_idx = bit >> 3;
    if (byte_idx >= bm_len) return;
    uint8_t mask = (uint8_t)(0x80U >> (bit & 7U));
    if (val) bm[byte_idx] |= mask;
    else bm[byte_idx] &= (uint8_t)~mask;
}

/* Clear kHFSVolumeUnmountedBit on first mutation so an interrupted write triggers fsck on next mount */
static int mark_volume_dirty(hfs_priv_t *hp) {
    if (!hp->writable) return -EROFS;
    if (!hp->dirty_vh) {
        hp->vh_attributes &= ~HFS_VOL_UNMOUNTED_BIT;
        aex_put_be32(hp->vh_raw + 4U, hp->vh_attributes);
        int rc = aex_slice_write(&hp->vol_slice, 1024ULL, sizeof(hp->vh_raw), hp->vh_raw);
        if (rc != 0) return rc;
        hp->dirty_vh = 1;
    }
    return 0;
}

static int alloc_volume_blocks(hfs_priv_t *hp, uint32_t want_blocks, uint32_t *out_start, uint32_t *out_count) {
    if (!hp->alloc_bitmap || hp->free_blocks == 0 || want_blocks == 0) return -ENOSPC;
    uint32_t total = (uint32_t)hp->total_blocks;
    uint32_t start_hint = (hp->next_allocation >= 1U && hp->next_allocation < total) ? hp->next_allocation : 1U;

    /* Pass 1: find contiguous run of `want_blocks`, Pass 2: take largest available run >= 1 */
    for (int pass = 0; pass < 2; pass++) {
        uint32_t best_start = 0, best_len = 0;
        uint32_t run_start = 0, run_len = 0;
        for (uint32_t step = 0; step < total; step++) {
            uint32_t b = (start_hint + step) % total;
            if (b == 0 || b == total - 1U) { /* avoid block 0 (VH) and last block (AltVH) */
                run_len = 0;
                continue;
            }
            if (!bm_get(hp->alloc_bitmap, hp->alloc_bitmap_len, b)) {
                if (run_len == 0 || b != run_start + run_len) {
                    run_start = b;
                    run_len = 1U;
                } else {
                    run_len++;
                }
                if (run_len > best_len) {
                    best_start = run_start;
                    best_len = run_len;
                }
                if (run_len >= want_blocks) {
                    for (uint32_t k = 0; k < want_blocks; k++) {
                        bm_set(hp->alloc_bitmap, hp->alloc_bitmap_len, run_start + k, 1);
                    }
                    hp->free_blocks -= want_blocks;
                    hp->next_allocation = (run_start + want_blocks) % total;
                    hp->dirty_bitmap = 1;
                    *out_start = run_start;
                    *out_count = want_blocks;
                    return 0;
                }
            } else {
                run_len = 0;
            }
        }
        if (pass == 1 && best_len > 0) {
            uint32_t take = (best_len < want_blocks) ? best_len : want_blocks;
            for (uint32_t k = 0; k < take; k++) {
                bm_set(hp->alloc_bitmap, hp->alloc_bitmap_len, best_start + k, 1);
            }
            hp->free_blocks -= take;
            hp->next_allocation = (best_start + take) % total;
            hp->dirty_bitmap = 1;
            *out_start = best_start;
            *out_count = take;
            return 0;
        }
    }
    return -ENOSPC;
}

static int grow_fork_to_blocks(hfs_priv_t *hp, hfs_fork_t *fk, uint32_t target_blocks, int zero_new) {
    if (fk->total_blocks >= target_blocks) return 0;
    uint8_t *zblk = NULL;
    if (zero_new) {
        zblk = (uint8_t *)calloc(1, hp->block_size);
        if (!zblk) return -ENOMEM;
    }

    while (fk->total_blocks < target_blocks) {
        uint32_t need = target_blocks - fk->total_blocks;
        uint32_t sblk = 0, got = 0;
        int rc = alloc_volume_blocks(hp, need, &sblk, &got);
        if (rc != 0) { free(zblk); return rc; }

        int placed = 0;
        for (int i = 0; i < 8; i++) {
            if (fk->extents[i].block_count == 0) {
                if (i > 0 && fk->extents[i - 1].start_block + fk->extents[i - 1].block_count == sblk) {
                    fk->extents[i - 1].block_count += got;
                } else {
                    fk->extents[i].start_block = sblk;
                    fk->extents[i].block_count = got;
                }
                placed = 1;
                break;
            }
        }
        if (!placed) {
            if (fk->extents[7].start_block + fk->extents[7].block_count == sblk) {
                fk->extents[7].block_count += got;
            } else {
                for (uint32_t k = 0; k < got; k++) bm_set(hp->alloc_bitmap, hp->alloc_bitmap_len, sblk + k, 0);
                hp->free_blocks += got;
                free(zblk);
                return -ENOSPC;
            }
        }

        if (zero_new) {
            for (uint32_t k = 0; k < got; k++) {
                int wrc = aex_slice_write(&hp->vol_slice, (uint64_t)(sblk + k) * hp->block_size, hp->block_size, zblk);
                if (wrc != 0) { free(zblk); return wrc; }
            }
        }
        fk->total_blocks += got;
    }

    free(zblk);
    return 0;
}

static int ext_read_node(const hfs_priv_t *hp, uint32_t nid, uint8_t *buf) {
    size_t got = 0;
    int rc = read_fork_bytes(hp, 3U, 0, &hp->extents_file, (uint64_t)nid * hp->ext_node_size, hp->ext_node_size, buf, &got);
    if (rc != 0 || got != hp->ext_node_size) return -EIO;
    return 0;
}

static int ext_write_node(const hfs_priv_t *hp, uint32_t nid, const uint8_t *buf) {
    return write_fork_bytes_ex(hp, 3U, 0, &hp->extents_file, (uint64_t)nid * hp->ext_node_size, hp->ext_node_size, buf);
}

static void bt_free_node_in_hdr(uint8_t *hdr0, uint16_t nsz, uint32_t nid) {
    if (aex_be16(hdr0 + 10U) < 3U) return;
    uint16_t moff = aex_be16(hdr0 + nsz - 6U);
    uint16_t mend = aex_be16(hdr0 + nsz - 8U);
    if (moff >= 120U && mend > moff && mend <= nsz - 8U) {
        bm_set(hdr0 + moff, (size_t)(mend - moff), nid, 0);
        aex_put_be32(hdr0 + 14U + 26U, aex_be32(hdr0 + 14U + 26U) + 1U);
    }
}

/* Forward declarations for node pack/unpack helpers used by both Catalog and Extents B-trees */
typedef struct {
    uint8_t *bytes;
    uint16_t len;
} bt_rec_t;

static int unpack_bt_node(const uint8_t *nbuf, uint16_t nsz, bt_rec_t *out_recs, uint16_t max_recs, uint16_t *out_cnt);
static void free_bt_recs(bt_rec_t *recs, uint16_t cnt);
static int pack_bt_node(uint8_t *nbuf, uint16_t nsz, const bt_rec_t *recs, uint16_t cnt);

static int ext_find_leaf_path(
    const hfs_priv_t *hp,
    const uint8_t *hdr0,
    uint32_t file_cnid,
    uint8_t fork_type,
    uint32_t start_block,
    uint32_t out_path[16],
    int *out_depth
) {
    uint32_t root = aex_be32(hdr0 + 14U + 2U);
    if (root == 0) root = hp->ext_first_leaf;
    if (root == 0) return -ENOENT;
    uint16_t nsz = hp->ext_node_size;
    uint8_t *nbuf = (uint8_t *)malloc(nsz);
    if (!nbuf) return -ENOMEM;

    uint32_t cur = root;
    int d = 0;
    while (d < 12) {
        out_path[d++] = cur;
        if (ext_read_node(hp, cur, nbuf) != 0) { free(nbuf); return -EIO; }
        int8_t kind = (int8_t)nbuf[8];
        if (kind == -1) {
            free(nbuf);
            *out_depth = d;
            return 0;
        }
        if (kind != 0) { free(nbuf); return -EIO; }
        uint16_t nrecs = aex_be16(nbuf + 10U);
        if (nrecs == 0) { free(nbuf); return -EIO; }
        uint32_t chosen = 0;
        for (uint16_t r = 0; r < nrecs && 14U + 2U * ((size_t)r + 1U) <= nsz; r++) {
            uint16_t roff = aex_be16(nbuf + nsz - 2U * (r + 1U));
            uint32_t rcnid = 0, rsblk = 0;
            uint8_t rfork = 0;
            size_t voff = 0;
            if (parse_ext_key_at(hp, nbuf, roff, &rcnid, &rfork, &rsblk, &voff) != 0) continue;
            if (voff + 4U > nsz) continue;
            uint32_t child = aex_be32(nbuf + voff);
            if (r == 0 || cmp_ext_key_fields(file_cnid, fork_type, start_block, rcnid, rfork, rsblk) >= 0) {
                chosen = child;
            } else {
                break;
            }
        }
        if (chosen == 0) { free(nbuf); return -EIO; }
        cur = chosen;
    }
    free(nbuf);
    return -ELOOP;
}

static void ext_refresh_index_key0(
    const hfs_priv_t *hp,
    const uint32_t *path,
    int depth_cnt,
    uint32_t child_nid,
    const uint8_t key12[12]
) {
    uint16_t nsz = hp->ext_node_size;
    uint32_t target = child_nid;
    for (int lvl = depth_cnt - 2; lvl >= 0; lvl--) {
        uint32_t inid = path[lvl];
        uint8_t *ibuf = (uint8_t *)malloc(nsz);
        if (!ibuf) return;
        if (ext_read_node(hp, inid, ibuf) != 0) { free(ibuf); return; }
        bt_rec_t recs[512];
        uint16_t cnt = 0;
        if (unpack_bt_node(ibuf, nsz, recs, 512U, &cnt) != 0) { free(ibuf); return; }
        int changed0 = 0;
        for (uint16_t i = 0; i < cnt; i++) {
            if (recs[i].len >= 16U && aex_be32(recs[i].bytes + 12U) == target) {
                memcpy(recs[i].bytes, key12, 12U);
                if (pack_bt_node(ibuf, nsz, recs, cnt) == 0) (void)ext_write_node(hp, inid, ibuf);
                if (i == 0) changed0 = 1;
                break;
            }
        }
        free_bt_recs(recs, cnt);
        free(ibuf);
        if (!changed0) break;
        target = inid;
    }
}

static void ext_delete_from_index(
    hfs_priv_t *hp,
    uint8_t *hdr0,
    const uint32_t *path,
    int level_idx,
    uint32_t child_nid
) {
    uint16_t nsz = hp->ext_node_size;
    uint32_t inid = path[level_idx];
    uint8_t *ibuf = (uint8_t *)malloc(nsz);
    if (!ibuf) return;
    if (ext_read_node(hp, inid, ibuf) != 0) { free(ibuf); return; }

    bt_rec_t recs[512];
    uint16_t cnt = 0;
    if (unpack_bt_node(ibuf, nsz, recs, 512U, &cnt) != 0) { free(ibuf); return; }

    int del_slot = -1;
    for (uint16_t i = 0; i < cnt; i++) {
        if (recs[i].len >= 16U && aex_be32(recs[i].bytes + 12U) == child_nid) {
            del_slot = (int)i;
            break;
        }
    }
    if (del_slot < 0) { free_bt_recs(recs, cnt); free(ibuf); return; }

    free(recs[del_slot].bytes);
    for (uint16_t j = (uint16_t)del_slot; j + 1U < cnt; j++) recs[j] = recs[j + 1U];
    cnt--;

    if (cnt == 0) {
        uint32_t fl = aex_be32(ibuf + 0U);
        uint32_t bl = aex_be32(ibuf + 4U);
        if (bl != 0) {
            uint8_t *pb = (uint8_t *)malloc(nsz);
            if (pb && ext_read_node(hp, bl, pb) == 0) {
                aex_put_be32(pb + 0U, fl);
                (void)ext_write_node(hp, bl, pb);
            }
            free(pb);
        }
        if (fl != 0) {
            uint8_t *nb = (uint8_t *)malloc(nsz);
            if (nb && ext_read_node(hp, fl, nb) == 0) {
                aex_put_be32(nb + 4U, bl);
                (void)ext_write_node(hp, fl, nb);
            }
            free(nb);
        }
        bt_free_node_in_hdr(hdr0, nsz, inid);
        free_bt_recs(recs, cnt);
        free(ibuf);
        if (level_idx > 0) {
            ext_delete_from_index(hp, hdr0, path, level_idx - 1, inid);
        } else {
            aex_put_be16(hdr0 + 14U + 0U, 0U);
            aex_put_be32(hdr0 + 14U + 2U, 0U);
            aex_put_be32(hdr0 + 14U + 10U, 0U);
            aex_put_be32(hdr0 + 14U + 14U, 0U);
            hp->ext_root_node = 0;
            hp->ext_first_leaf = 0;
        }
        return;
    }

    if (cnt == 1U && level_idx == 0) {
        uint32_t only_child = (recs[0].len >= 16U) ? aex_be32(recs[0].bytes + 12U) : 0U;
        if (only_child != 0) {
            uint16_t cur_depth = aex_be16(hdr0 + 14U + 0U);
            if (cur_depth > 1U) aex_put_be16(hdr0 + 14U + 0U, (uint16_t)(cur_depth - 1U));
            aex_put_be32(hdr0 + 14U + 2U, only_child);
            hp->ext_root_node = only_child;
            bt_free_node_in_hdr(hdr0, nsz, inid);
            free_bt_recs(recs, cnt);
            free(ibuf);
            return;
        }
    }

    if (pack_bt_node(ibuf, nsz, recs, cnt) == 0) {
        (void)ext_write_node(hp, inid, ibuf);
        if (del_slot == 0 && level_idx > 0 && recs[0].len >= 12U) {
            uint8_t k0[12];
            memcpy(k0, recs[0].bytes, 12U);
            ext_refresh_index_key0(hp, path, level_idx + 1, inid, k0);
        }
    }
    free_bt_recs(recs, cnt);
    free(ibuf);
}

/* Free overflow blocks past keep_blocks and update/delete Extents Overflow B-tree records */
static void shrink_overflow_extents(
    hfs_priv_t *hp,
    uint32_t file_cnid,
    uint8_t fork_type,
    uint32_t inline_end_blk,
    uint32_t keep_blocks
) {
    if (hp->is_classic || file_cnid == 3U || hp->ext_node_size < 512U) return;
    if (hp->ext_root_node == 0 && hp->ext_first_leaf == 0) return;

    uint16_t nsz = hp->ext_node_size;
    uint8_t *hdr0 = (uint8_t *)malloc(nsz);
    uint8_t *lbuf = (uint8_t *)malloc(nsz);
    if (!hdr0 || !lbuf) { free(hdr0); free(lbuf); return; }
    if (ext_read_node(hp, 0U, hdr0) != 0) { free(hdr0); free(lbuf); return; }

    uint32_t search_sblk = inline_end_blk;
    uint32_t guard = 0;
    uint32_t max_iters = hp->ext_total_nodes ? (hp->ext_total_nodes * 64U) : 65536U;
    if (max_iters < 1024U) max_iters = 1024U;

    while (guard++ < max_iters) {
        uint32_t path[16];
        int depth = 0;
        if (ext_find_leaf_path(hp, hdr0, file_cnid, fork_type, search_sblk, path, &depth) != 0) break;
        uint32_t leaf_nid = path[depth - 1];
        if (ext_read_node(hp, leaf_nid, lbuf) != 0 || (int8_t)lbuf[8] != -1) break;

        bt_rec_t recs[512];
        uint16_t cnt = 0;
        if (unpack_bt_node(lbuf, nsz, recs, 512U, &cnt) != 0) break;

        int hit = -1;
        uint32_t hit_sblk = 0;
        for (uint16_t i = 0; i < cnt; i++) {
            if (recs[i].len < 76U || aex_be16(recs[i].bytes) != 10U) continue;
            uint8_t rfork = recs[i].bytes[2];
            uint32_t rcnid = aex_be32(recs[i].bytes + 4U);
            uint32_t rsblk = aex_be32(recs[i].bytes + 8U);
            if (rcnid > file_cnid || (rcnid == file_cnid && rfork > fork_type)) break;
            if (rcnid == file_cnid && rfork == fork_type && rsblk >= search_sblk) {
                hit = (int)i;
                hit_sblk = rsblk;
                break;
            }
        }

        if (hit < 0) {
            /* Advance to next leaf if search_sblk sits right at the boundary */
            uint32_t next_leaf = aex_be32(lbuf + 0U);
            free_bt_recs(recs, cnt);
            if (next_leaf == 0) break;
            if (ext_read_node(hp, next_leaf, lbuf) != 0 || (int8_t)lbuf[8] != -1) break;
            if (unpack_bt_node(lbuf, nsz, recs, 512U, &cnt) != 0) break;
            int found_next = 0;
            for (uint16_t i = 0; i < cnt; i++) {
                if (recs[i].len < 76U || aex_be16(recs[i].bytes) != 10U) continue;
                uint8_t rfork = recs[i].bytes[2];
                uint32_t rcnid = aex_be32(recs[i].bytes + 4U);
                uint32_t rsblk = aex_be32(recs[i].bytes + 8U);
                if (rcnid == file_cnid && rfork == fork_type && rsblk >= search_sblk) {
                    search_sblk = rsblk;
                    found_next = 1;
                }
                break;
            }
            free_bt_recs(recs, cnt);
            if (!found_next) break;
            continue;
        }

        /* Process this overflow extent record (8 extents starting at recs[hit].bytes + 12) */
        uint32_t seen = hit_sblk;
        int any_kept = 0;
        for (int e = 0; e < 8; e++) {
            uint8_t *ep = recs[hit].bytes + 12U + (size_t)e * 8U;
            uint32_t sb = aex_be32(ep);
            uint32_t bc = aex_be32(ep + 4U);
            if (bc == 0) break;
            if (seen >= keep_blocks) {
                for (uint32_t k = 0; k < bc; k++) bm_set(hp->alloc_bitmap, hp->alloc_bitmap_len, sb + k, 0);
                hp->free_blocks += bc;
                hp->dirty_bitmap = 1;
                aex_put_be32(ep, 0U);
                aex_put_be32(ep + 4U, 0U);
            } else if (seen + bc > keep_blocks) {
                uint32_t keep_here = keep_blocks - seen;
                uint32_t drop = bc - keep_here;
                for (uint32_t k = 0; k < drop; k++) bm_set(hp->alloc_bitmap, hp->alloc_bitmap_len, sb + keep_here + k, 0);
                hp->free_blocks += drop;
                hp->dirty_bitmap = 1;
                aex_put_be32(ep + 4U, keep_here);
                any_kept = 1;
            } else {
                any_kept = 1;
            }
            seen += bc;
        }

        uint32_t next_sblk = (seen > hit_sblk) ? seen : (hit_sblk + 1U);
        if (any_kept) {
            if (pack_bt_node(lbuf, nsz, recs, cnt) == 0) (void)ext_write_node(hp, leaf_nid, lbuf);
            free_bt_recs(recs, cnt);
        } else {
            /* Delete entire overflow record from Extents Overflow B-tree */
            free(recs[hit].bytes);
            for (uint16_t j = (uint16_t)hit; j + 1U < cnt; j++) recs[j] = recs[j + 1U];
            cnt--;
            uint32_t ltot = aex_be32(hdr0 + 14U + 6U);
            if (ltot > 0) aex_put_be32(hdr0 + 14U + 6U, ltot - 1U);

            if (cnt == 0 && depth >= 2) {
                uint32_t fl = aex_be32(lbuf + 0U);
                uint32_t bl = aex_be32(lbuf + 4U);
                if (bl != 0) {
                    uint8_t *pb = (uint8_t *)malloc(nsz);
                    if (pb && ext_read_node(hp, bl, pb) == 0) {
                        aex_put_be32(pb + 0U, fl);
                        (void)ext_write_node(hp, bl, pb);
                    }
                    free(pb);
                } else {
                    aex_put_be32(hdr0 + 14U + 10U, fl);
                    hp->ext_first_leaf = fl;
                }
                if (fl != 0) {
                    uint8_t *nb = (uint8_t *)malloc(nsz);
                    if (nb && ext_read_node(hp, fl, nb) == 0) {
                        aex_put_be32(nb + 4U, bl);
                        (void)ext_write_node(hp, fl, nb);
                    }
                    free(nb);
                } else {
                    aex_put_be32(hdr0 + 14U + 14U, bl);
                }
                bt_free_node_in_hdr(hdr0, nsz, leaf_nid);
                ext_delete_from_index(hp, hdr0, path, depth - 2, leaf_nid);
            } else {
                uint8_t k0[12];
                int has_k0 = (cnt > 0 && recs[0].len >= 12U);
                if (has_k0) memcpy(k0, recs[0].bytes, 12U);
                if (pack_bt_node(lbuf, nsz, recs, cnt) == 0) {
                    (void)ext_write_node(hp, leaf_nid, lbuf);
                    if (hit == 0 && has_k0 && depth >= 2) {
                        ext_refresh_index_key0(hp, path, depth, leaf_nid, k0);
                    }
                }
            }
            (void)ext_write_node(hp, 0U, hdr0);
            free_bt_recs(recs, cnt);
        }

        if (next_sblk <= search_sblk) break;
        search_sblk = next_sblk;
    }

    free(hdr0);
    free(lbuf);
}

static void shrink_fork_to_blocks(
    hfs_priv_t *hp,
    uint32_t file_cnid,
    uint8_t fork_type,
    hfs_fork_t *fk,
    uint32_t keep_blocks
) {
    if (fk->total_blocks <= keep_blocks) return;
    uint32_t orig_total = fk->total_blocks;
    uint32_t seen = 0;
    for (int i = 0; i < 8; i++) {
        uint32_t cnt = fk->extents[i].block_count;
        if (cnt == 0) break;
        uint32_t start = fk->extents[i].start_block;
        if (seen >= keep_blocks) {
            for (uint32_t k = 0; k < cnt; k++) {
                bm_set(hp->alloc_bitmap, hp->alloc_bitmap_len, start + k, 0);
            }
            hp->free_blocks += cnt;
            fk->extents[i].start_block = 0;
            fk->extents[i].block_count = 0;
            hp->dirty_bitmap = 1;
        } else if (seen + cnt > keep_blocks) {
            uint32_t keep_here = keep_blocks - seen;
            uint32_t drop = cnt - keep_here;
            for (uint32_t k = 0; k < drop; k++) {
                bm_set(hp->alloc_bitmap, hp->alloc_bitmap_len, start + keep_here + k, 0);
            }
            hp->free_blocks += drop;
            fk->extents[i].block_count = keep_here;
            hp->dirty_bitmap = 1;
        }
        seen += cnt;
    }
    if (orig_total > seen) {
        shrink_overflow_extents(hp, file_cnid, fork_type, seen, keep_blocks);
    }
    fk->total_blocks = keep_blocks;
}

/* TN1150 FastUnicodeCompare case-folding & ignorable-character rules */
static uint16_t fold_hfs_u16(uint16_t c) {
    if (c == 0x0000U) return 0x0100U; /* U+0000 maps to unused uppercase slot U+0100 */
    if ((c >= 0x200CU && c <= 0x200FU) ||
        (c >= 0x202AU && c <= 0x202EU) ||
        (c >= 0x206AU && c <= 0x206FU) ||
        c == 0xFEFFU) {
        return 0U; /* ignorable formatting code points */
    }
    if (c >= 'A' && c <= 'Z') return (uint16_t)(c + 32U);
    if ((c >= 0x00C0U && c <= 0x00D6U) || (c >= 0x00D8U && c <= 0x00DEU)) return (uint16_t)(c + 32U);
    if (c >= 0x0100U && c <= 0x0136U && (c & 1U) == 0U) return (uint16_t)(c + 1U);
    return c;
}

static int cmp_cat_keys(const hfs_priv_t *hp, const uint8_t *ka, const uint8_t *kb) {
    uint32_t pa = aex_be32(ka + 2U);
    uint32_t pb = aex_be32(kb + 2U);
    if (pa < pb) return -1;
    if (pa > pb) return 1;

    uint16_t na = aex_be16(ka + 6U);
    uint16_t nb = aex_be16(kb + 6U);
    if (hp->case_sensitive) {
        uint16_t min_n = (na < nb) ? na : nb;
        for (uint16_t i = 0; i < min_n; i++) {
            uint16_t ca = aex_be16(ka + 8U + i * 2U);
            uint16_t cb = aex_be16(kb + 8U + i * 2U);
            if (ca < cb) return -1;
            if (ca > cb) return 1;
        }
        if (na < nb) return -1;
        if (na > nb) return 1;
        return 0;
    }

    uint16_t ia = 0, ib = 0;
    for (;;) {
        uint16_t ca = 0, cb = 0;
        while (ia < na && ca == 0U) {
            ca = fold_hfs_u16(aex_be16(ka + 8U + ia * 2U));
            ia++;
        }
        while (ib < nb && cb == 0U) {
            cb = fold_hfs_u16(aex_be16(kb + 8U + ib * 2U));
            ib++;
        }
        if (ca != cb) return (ca < cb) ? -1 : 1;
        if (ca == 0U) return 0;
    }
}

static size_t build_cat_key(uint32_t parent_id, const char *utf8_name, uint8_t out_key[520]) {
    uint16_t nchars = 0;
    if (utf8_name && utf8_name[0]) {
        nchars = (uint16_t)aex_utf8_to_utf16be(utf8_name, out_key + 8U, 255U);
    }
    uint16_t klen = (uint16_t)(6U + nchars * 2U);
    aex_put_be16(out_key + 0U, klen);
    aex_put_be32(out_key + 2U, parent_id);
    aex_put_be16(out_key + 6U, nchars);
    return 2U + (size_t)klen;
}

static size_t build_thread_val(uint16_t rec_type, uint32_t parent_id, const char *utf8_name, uint8_t out_val[524]) {
    memset(out_val, 0, 10U);
    aex_put_be16(out_val + 0U, rec_type);
    aex_put_be32(out_val + 4U, parent_id);
    uint16_t nchars = 0;
    if (utf8_name && utf8_name[0]) {
        nchars = (uint16_t)aex_utf8_to_utf16be(utf8_name, out_val + 10U, 255U);
    }
    aex_put_be16(out_val + 8U, nchars);
    return 10U + (size_t)nchars * 2U;
}

static void encode_folder_val(const hfs_cat_item_t *it, uint8_t out88[88]) {
    if (it->has_raw_rec) memcpy(out88, it->raw_rec, 88U);
    else memset(out88, 0, 88U);
    aex_put_be16(out88 + 0U, 1U);
    aex_put_be16(out88 + 2U, it->rec_flags);
    aex_put_be32(out88 + 4U, it->valence);
    aex_put_be32(out88 + 8U, it->cnid);
    aex_put_be32(out88 + 12U, unix_to_mac_time(it->crtime));
    aex_put_be32(out88 + 16U, unix_to_mac_time(it->mtime));
    aex_put_be32(out88 + 20U, unix_to_mac_time(it->ctime));
    aex_put_be32(out88 + 24U, unix_to_mac_time(it->atime));
    aex_put_be32(out88 + 32U, it->uid);
    aex_put_be32(out88 + 36U, it->gid);
    out88[41] = it->owner_flags;
    aex_put_be16(out88 + 42U, it->mode);
}

static void encode_file_val(const hfs_cat_item_t *it, uint8_t out248[248]) {
    if (it->has_raw_rec) memcpy(out248, it->raw_rec, 248U);
    else memset(out248, 0, 248U);
    aex_put_be16(out248 + 0U, 2U);
    aex_put_be16(out248 + 2U, it->rec_flags | 0x0002U); /* kHFSThreadExistsMask */
    aex_put_be32(out248 + 8U, it->cnid);
    aex_put_be32(out248 + 12U, unix_to_mac_time(it->crtime));
    aex_put_be32(out248 + 16U, unix_to_mac_time(it->mtime));
    aex_put_be32(out248 + 20U, unix_to_mac_time(it->ctime));
    aex_put_be32(out248 + 24U, unix_to_mac_time(it->atime));
    aex_put_be32(out248 + 32U, it->uid);
    aex_put_be32(out248 + 36U, it->gid);
    out248[41] = it->owner_flags;
    aex_put_be16(out248 + 42U, it->mode);
    aex_put_be32(out248 + 44U, it->special_inum);
    aex_put_be32(out248 + 48U, it->fd_type);
    aex_put_be32(out248 + 52U, it->fd_creator);
    write_hfsplus_fork(out248 + 88U, &it->data_fork);
    write_hfsplus_fork(out248 + 168U, &it->rsrc_fork);
}

static int cat_read_node(const hfs_priv_t *hp, uint32_t nid, uint8_t *buf) {
    size_t got = 0;
    int rc = read_fork_bytes(hp, 4U, 0, &hp->catalog_file, (uint64_t)nid * hp->cat_node_size, hp->cat_node_size, buf, &got);
    if (rc != 0 || got != hp->cat_node_size) return -EIO;
    return 0;
}

static int cat_write_node(const hfs_priv_t *hp, uint32_t nid, const uint8_t *buf) {
    return write_fork_bytes_ex(hp, 4U, 0, &hp->catalog_file, (uint64_t)nid * hp->cat_node_size, hp->cat_node_size, buf);
}

static int unpack_bt_node(const uint8_t *nbuf, uint16_t nsz, bt_rec_t *out_recs, uint16_t max_recs, uint16_t *out_cnt) {
    uint16_t nrecs = aex_be16(nbuf + 10U);
    if (nrecs > max_recs) return -E2BIG;
    if (14U + 2U * ((size_t)nrecs + 1U) > nsz) return -EIO;
    for (uint16_t r = 0; r < nrecs; r++) {
        uint16_t roff = aex_be16(nbuf + nsz - 2U * (r + 1U));
        uint16_t next_off = aex_be16(nbuf + nsz - 2U * (r + 2U));
        if (next_off == 0 && r + 1U == nrecs) {
            /* Tolerate synthetic images that omitted the trailing free-space offset */
            next_off = (uint16_t)(nsz - 2U * (nrecs + 1U));
        }
        if (roff < 14U || next_off < roff || next_off > nsz - 2U * (nrecs + 1U)) {
            for (uint16_t k = 0; k < r; k++) free(out_recs[k].bytes);
            return -EIO;
        }
        uint16_t rlen = (uint16_t)(next_off - roff);
        out_recs[r].bytes = (uint8_t *)calloc(1U, rlen ? rlen : 1U);
        if (!out_recs[r].bytes) {
            for (uint16_t k = 0; k < r; k++) free(out_recs[k].bytes);
            return -ENOMEM;
        }
        if (rlen > 0) memcpy(out_recs[r].bytes, nbuf + roff, rlen);
        out_recs[r].len = rlen;
    }
    *out_cnt = nrecs;
    return 0;
}

static void free_bt_recs(bt_rec_t *recs, uint16_t cnt) {
    for (uint16_t i = 0; i < cnt; i++) free(recs[i].bytes);
}

static int pack_bt_node(uint8_t *nbuf, uint16_t nsz, const bt_rec_t *recs, uint16_t cnt) {
    size_t cur = 14U;
    for (uint16_t i = 0; i < cnt; i++) {
        cur += ((size_t)recs[i].len + 1U) & ~(size_t)1U;
    }
    if (cur + 2U * ((size_t)cnt + 1U) > nsz) return -ENOSPC;

    uint32_t flink = aex_be32(nbuf + 0U);
    uint32_t blink = aex_be32(nbuf + 4U);
    uint8_t kind = nbuf[8];
    uint8_t height = nbuf[9];
    memset(nbuf, 0, nsz);
    aex_put_be32(nbuf + 0U, flink);
    aex_put_be32(nbuf + 4U, blink);
    nbuf[8] = kind;
    nbuf[9] = height;
    aex_put_be16(nbuf + 10U, cnt);

    uint16_t off = 14U;
    for (uint16_t i = 0; i < cnt; i++) {
        aex_put_be16(nbuf + nsz - 2U * (i + 1U), off);
        if (recs[i].len > 0) memcpy(nbuf + off, recs[i].bytes, recs[i].len);
        off = (uint16_t)((off + recs[i].len + 1U) & ~1U);
    }
    aex_put_be16(nbuf + nsz - 2U * (cnt + 1U), off);
    return 0;
}

static int make_index_rec(const hfs_priv_t *hp, const uint8_t *leaf_key, uint32_t child_nid, bt_rec_t *out) {
    uint16_t raw_klen = aex_be16(leaf_key);
    if (raw_klen > 516U) return -EINVAL;
    uint16_t idx_klen = ((hp->cat_bt_attrs & HFS_BT_VAR_INDEX_KEYS) != 0)
        ? (uint16_t)((raw_klen + 1U) & ~1U)
        : (hp->cat_max_key_len ? hp->cat_max_key_len : 516U);
    if (idx_klen < raw_klen) idx_klen = (uint16_t)((raw_klen + 1U) & ~1U);
    if (idx_klen > 516U) idx_klen = 516U;

    uint16_t total = (uint16_t)(2U + idx_klen + 4U);
    uint8_t *b = (uint8_t *)calloc(1, total);
    if (!b) return -ENOMEM;
    aex_put_be16(b, idx_klen);
    memcpy(b + 2U, leaf_key + 2U, raw_klen);
    aex_put_be32(b + 2U + idx_klen, child_nid);
    out->bytes = b;
    out->len = total;
    return 0;
}

/* Allocate a B-tree node from Header Node 0 Map Record, growing catalog_file if needed */
static int cat_alloc_bt_node(hfs_priv_t *hp, uint8_t *hdr0, uint32_t *out_nid) {
    uint16_t nsz = hp->cat_node_size;
    uint32_t total_nodes = aex_be32(hdr0 + 14U + 22U);
    uint32_t free_nodes = aex_be32(hdr0 + 14U + 26U);
    if (total_nodes == 0) {
        total_nodes = (uint32_t)(hp->catalog_file.logical_size / nsz);
        aex_put_be32(hdr0 + 14U + 22U, total_nodes);
    }

    /* Ensure Header Node 0 has a valid Map Record (record index 2) */
    uint16_t hdr_recs = aex_be16(hdr0 + 10U);
    uint16_t map_off = 248U;
    uint16_t map_len = (uint16_t)(nsz - 256U);
    if (hdr_recs < 3U) {
        memset(hdr0 + 120U, 0, 128U);
        memset(hdr0 + 248U, 0, map_len);
        for (uint32_t n = 0; n < total_nodes; n++) bm_set(hdr0 + map_off, map_len, n, 1);
        aex_put_be16(hdr0 + 10U, 3U);
        aex_put_be16(hdr0 + nsz - 2U, 14U);
        aex_put_be16(hdr0 + nsz - 4U, 120U);
        aex_put_be16(hdr0 + nsz - 6U, 248U);
        aex_put_be16(hdr0 + nsz - 8U, (uint16_t)(248U + map_len));
        free_nodes = 0;
    } else {
        map_off = aex_be16(hdr0 + nsz - 6U);
        uint16_t map_end = aex_be16(hdr0 + nsz - 8U);
        if (map_off < 120U || map_end <= map_off || map_end > nsz - 8U) return -EIO;
        map_len = (uint16_t)(map_end - map_off);
    }

    if (free_nodes == 0) {
        uint32_t add_nodes = 8U;
        uint64_t new_bytes = (uint64_t)(total_nodes + add_nodes) * nsz;
        uint32_t need_blks = (uint32_t)((new_bytes + hp->block_size - 1ULL) / hp->block_size);
        if ((total_nodes + add_nodes + 7U) / 8U > map_len) return -ENOSPC;
        int rc = grow_fork_to_blocks(hp, &hp->catalog_file, need_blks, 1);
        if (rc != 0) return rc;
        hp->catalog_file.logical_size = (uint64_t)need_blks * hp->block_size;
        uint32_t actual_total = (uint32_t)(hp->catalog_file.logical_size / nsz);
        free_nodes += (actual_total - total_nodes);
        total_nodes = actual_total;
        aex_put_be32(hdr0 + 14U + 22U, total_nodes);
        aex_put_be32(hdr0 + 14U + 26U, free_nodes);
    }

    for (uint32_t n = 1U; n < total_nodes; n++) {
        if (!bm_get(hdr0 + map_off, map_len, n)) {
            bm_set(hdr0 + map_off, map_len, n, 1);
            aex_put_be32(hdr0 + 14U + 26U, free_nodes - 1U);
            *out_nid = n;
            return 0;
        }
    }
    return -ENOSPC;
}

static uint32_t index_rec_child(const bt_rec_t *r) {
    if (r->len < 2U) return 0;
    uint16_t klen = aex_be16(r->bytes);
    size_t pos = 2U + (((size_t)klen + 1U) & ~(size_t)1U);
    if (2U + (size_t)klen + 4U <= r->len) pos = 2U + (size_t)klen;
    if (pos + 4U > r->len) return 0;
    return aex_be32(r->bytes + pos);
}

static int cat_insert_into_index(
    hfs_priv_t *hp,
    uint8_t *hdr0,
    const uint32_t *path_nodes,
    int level_idx, /* index into path_nodes; -1 means split root and grow treeDepth */
    uint8_t child_height,
    uint32_t left_nid,
    const uint8_t *left_key0,
    uint32_t right_nid,
    const uint8_t *right_key0
) {
    uint16_t nsz = hp->cat_node_size;
    if (level_idx < 0) {
        uint32_t new_root = 0;
        int rc = cat_alloc_bt_node(hp, hdr0, &new_root);
        if (rc != 0) return rc;

        bt_rec_t rpair[2] = { { NULL, 0 }, { NULL, 0 } };
        if (make_index_rec(hp, left_key0, left_nid, &rpair[0]) != 0 ||
            make_index_rec(hp, right_key0, right_nid, &rpair[1]) != 0) {
            free_bt_recs(rpair, 2);
            return -ENOMEM;
        }
        uint8_t *rbuf = (uint8_t *)calloc(1, nsz);
        if (!rbuf) { free_bt_recs(rpair, 2); return -ENOMEM; }
        rbuf[8] = 0; /* kBTIndexNode */
        rbuf[9] = (uint8_t)(child_height + 1U);
        rc = pack_bt_node(rbuf, nsz, rpair, 2);
        free_bt_recs(rpair, 2);
        if (rc == 0) rc = cat_write_node(hp, new_root, rbuf);
        free(rbuf);
        if (rc != 0) return rc;

        uint16_t old_depth = aex_be16(hdr0 + 14U + 0U);
        aex_put_be16(hdr0 + 14U + 0U, (uint16_t)(old_depth + 1U));
        aex_put_be32(hdr0 + 14U + 2U, new_root);
        return 0;
    }

    uint32_t idx_nid = path_nodes[level_idx];
    uint8_t *ibuf = (uint8_t *)malloc(nsz);
    if (!ibuf) return -ENOMEM;
    if (cat_read_node(hp, idx_nid, ibuf) != 0) { free(ibuf); return -EIO; }

    bt_rec_t recs[512];
    uint16_t cnt = 0;
    if (unpack_bt_node(ibuf, nsz, recs, 512U, &cnt) != 0) { free(ibuf); return -EIO; }

    int slot = -1;
    for (uint16_t i = 0; i < cnt; i++) {
        if (index_rec_child(&recs[i]) == left_nid) {
            slot = (int)i;
            break;
        }
    }
    if (slot < 0 || cnt >= 510U) {
        free_bt_recs(recs, cnt);
        free(ibuf);
        return -EIO;
    }

    /* Refresh left_nid separator key and insert right_nid right after slot */
    bt_rec_t new_left = { NULL, 0 }, new_right = { NULL, 0 };
    if (make_index_rec(hp, left_key0, left_nid, &new_left) != 0 ||
        make_index_rec(hp, right_key0, right_nid, &new_right) != 0) {
        free(new_left.bytes); free(new_right.bytes);
        free_bt_recs(recs, cnt); free(ibuf);
        return -ENOMEM;
    }
    free(recs[slot].bytes);
    if ((uint16_t)(slot + 1) < cnt) {
        memmove(&recs[slot + 2], &recs[slot + 1], (size_t)(cnt - (uint16_t)(slot + 1)) * sizeof(bt_rec_t));
    }
    recs[slot] = new_left;
    recs[slot + 1] = new_right;
    cnt++;

    if (pack_bt_node(ibuf, nsz, recs, cnt) == 0) {
        int rc = cat_write_node(hp, idx_nid, ibuf);
        free_bt_recs(recs, cnt);
        free(ibuf);
        return rc;
    }

    /* Split index node as well */
    uint32_t right_idx_nid = 0;
    int rc = cat_alloc_bt_node(hp, hdr0, &right_idx_nid);
    if (rc != 0) { free_bt_recs(recs, cnt); free(ibuf); return rc; }

    uint16_t mid = cnt / 2U;
    uint8_t *ribuf = (uint8_t *)calloc(1, nsz);
    if (!ribuf) { free_bt_recs(recs, cnt); free(ibuf); return -ENOMEM; }
    uint32_t old_flink = aex_be32(ibuf + 0U);
    ribuf[8] = 0;
    ribuf[9] = ibuf[9];
    aex_put_be32(ribuf + 0U, old_flink);
    aex_put_be32(ribuf + 4U, idx_nid);
    aex_put_be32(ibuf + 0U, right_idx_nid);

    uint8_t lkey0[520], rkey0[520];
    memset(lkey0, 0, sizeof(lkey0));
    memset(rkey0, 0, sizeof(rkey0));
    if (recs[0].len < 8U || recs[mid].len < 8U) {
        free_bt_recs(recs, cnt);
        free(ibuf);
        free(ribuf);
        return -EIO;
    }
    uint16_t lchars = aex_be16(recs[0].bytes + 6U);
    uint16_t rchars = aex_be16(recs[mid].bytes + 6U);
    if (lchars > 255U || rchars > 255U) {
        free_bt_recs(recs, cnt);
        free(ibuf);
        free(ribuf);
        return -EIO;
    }
    uint16_t lkn = (uint16_t)(6U + lchars * 2U);
    uint16_t rkn = (uint16_t)(6U + rchars * 2U);
    if (2U + (size_t)lkn > sizeof(lkey0) || 2U + (size_t)lkn > recs[0].len ||
        2U + (size_t)rkn > sizeof(rkey0) || 2U + (size_t)rkn > recs[mid].len) {
        free_bt_recs(recs, cnt);
        free(ibuf);
        free(ribuf);
        return -EIO;
    }
    memcpy(lkey0, recs[0].bytes, 2U + lkn); aex_put_be16(lkey0, lkn);
    memcpy(rkey0, recs[mid].bytes, 2U + rkn); aex_put_be16(rkey0, rkn);

    rc = pack_bt_node(ibuf, nsz, recs, mid);
    if (rc == 0) rc = pack_bt_node(ribuf, nsz, recs + mid, (uint16_t)(cnt - mid));
    if (rc == 0) rc = cat_write_node(hp, idx_nid, ibuf);
    if (rc == 0) rc = cat_write_node(hp, right_idx_nid, ribuf);
    if (rc == 0 && old_flink != 0) {
        uint8_t *nb = (uint8_t *)malloc(nsz);
        if (nb && cat_read_node(hp, old_flink, nb) == 0) {
            aex_put_be32(nb + 4U, right_idx_nid);
            (void)cat_write_node(hp, old_flink, nb);
        }
        free(nb);
    }
    uint8_t cur_h = ibuf[9];
    free_bt_recs(recs, cnt);
    free(ibuf);
    free(ribuf);
    if (rc != 0) return rc;

    return cat_insert_into_index(hp, hdr0, path_nodes, level_idx - 1, cur_h, idx_nid, lkey0, right_idx_nid, rkey0);
}

static void cat_refresh_index_key0(
    const hfs_priv_t *hp,
    const uint32_t *path_nodes,
    int depth_cnt,
    uint32_t child_nid,
    const uint8_t *new_key0
) {
    uint16_t nsz = hp->cat_node_size;
    uint8_t cur_key[520];
    uint16_t klen = aex_be16(new_key0);
    if (2U + klen > sizeof(cur_key)) return;
    memcpy(cur_key, new_key0, 2U + klen);

    uint32_t target_child = child_nid;
    for (int lvl = depth_cnt - 2; lvl >= 0; lvl--) {
        uint32_t inid = path_nodes[lvl];
        uint8_t *ibuf = (uint8_t *)malloc(nsz);
        if (!ibuf) return;
        if (cat_read_node(hp, inid, ibuf) != 0) { free(ibuf); return; }
        bt_rec_t recs[512];
        uint16_t cnt = 0;
        if (unpack_bt_node(ibuf, nsz, recs, 512U, &cnt) != 0) { free(ibuf); return; }
        int changed0 = 0;
        for (uint16_t i = 0; i < cnt; i++) {
            if (index_rec_child(&recs[i]) == target_child) {
                bt_rec_t repl = { NULL, 0 };
                if (make_index_rec(hp, cur_key, target_child, &repl) == 0) {
                    free(recs[i].bytes);
                    recs[i] = repl;
                    if (pack_bt_node(ibuf, nsz, recs, cnt) == 0) {
                        (void)cat_write_node(hp, inid, ibuf);
                    }
                    if (i == 0) changed0 = 1;
                }
                break;
            }
        }
        free_bt_recs(recs, cnt);
        free(ibuf);
        if (!changed0) break;
        target_child = inid;
    }
}

/* Descend from rootNode to the leaf node containing `key` */
static int cat_find_leaf_path(
    const hfs_priv_t *hp,
    const uint8_t *hdr0,
    const uint8_t *key,
    uint32_t out_path[16],
    int *out_depth
) {
    uint16_t depth = aex_be16(hdr0 + 14U + 0U);
    uint32_t root = aex_be32(hdr0 + 14U + 2U);
    if (root == 0) root = hp->cat_first_leaf;
    if (depth == 0) depth = 1U;
    if (depth > 12U || root == 0) return -EINVAL;

    uint16_t nsz = hp->cat_node_size;
    uint8_t *nbuf = (uint8_t *)malloc(nsz);
    if (!nbuf) return -ENOMEM;

    uint32_t cur = root;
    int d = 0;
    while (d < 12) {
        out_path[d++] = cur;
        if (cat_read_node(hp, cur, nbuf) != 0) { free(nbuf); return -EIO; }
        int8_t kind = (int8_t)nbuf[8];
        if (kind == -1) {
            free(nbuf);
            *out_depth = d;
            return 0;
        }
        if (kind != 0) { free(nbuf); return -EIO; }

        uint16_t nrecs = aex_be16(nbuf + 10U);
        if (nrecs == 0) { free(nbuf); return -EIO; }
        uint32_t chosen_child = 0;
        for (uint16_t r = 0; r < nrecs; r++) {
            uint16_t roff = aex_be16(nbuf + nsz - 2U * (r + 1U));
            if (roff < 14U || roff + 12U > nsz) continue;
            uint8_t norm_k[520];
            uint16_t nchars = aex_be16(nbuf + roff + 6U);
            if (nchars > 255U || (size_t)roff + 8U + (size_t)nchars * 2U > nsz) continue;
            uint16_t rklen = (uint16_t)(6U + nchars * 2U);
            aex_put_be16(norm_k, rklen);
            memcpy(norm_k + 2U, nbuf + roff + 2U, rklen);

            uint16_t idx_klen = aex_be16(nbuf + roff);
            if ((size_t)roff + 2U + idx_klen + 4U > nsz) continue;
            uint32_t child = aex_be32(nbuf + roff + 2U + idx_klen);
            if (r == 0 || cmp_cat_keys(hp, key, norm_k) >= 0) {
                chosen_child = child;
            } else {
                break;
            }
        }
        if (chosen_child == 0) { free(nbuf); return -EIO; }
        cur = chosen_child;
    }
    free(nbuf);
    return -ELOOP;
}

static int cat_btree_upsert(
    hfs_priv_t *hp,
    const uint8_t *key,
    size_t key_bytes,
    const uint8_t *val,
    size_t val_bytes
) {
    uint16_t nsz = hp->cat_node_size;
    uint8_t *hdr0 = (uint8_t *)malloc(nsz);
    uint8_t *lbuf = (uint8_t *)malloc(nsz);
    if (!hdr0 || !lbuf) { free(hdr0); free(lbuf); return -ENOMEM; }

    int rc = cat_read_node(hp, 0U, hdr0);
    if (rc != 0) { free(hdr0); free(lbuf); return rc; }

    uint32_t path[16];
    int depth = 0;
    rc = cat_find_leaf_path(hp, hdr0, key, path, &depth);
    if (rc != 0) { free(hdr0); free(lbuf); return rc; }

    uint32_t leaf_nid = path[depth - 1];
    rc = cat_read_node(hp, leaf_nid, lbuf);
    if (rc != 0) { free(hdr0); free(lbuf); return rc; }

    bt_rec_t recs[512];
    uint16_t cnt = 0;
    rc = unpack_bt_node(lbuf, nsz, recs, 512U, &cnt);
    if (rc != 0) { free(hdr0); free(lbuf); return rc; }

    size_t comb_len = key_bytes + val_bytes;
    uint8_t *comb = (uint8_t *)malloc(comb_len);
    if (!comb) { free_bt_recs(recs, cnt); free(hdr0); free(lbuf); return -ENOMEM; }
    memcpy(comb, key, key_bytes);
    memcpy(comb + key_bytes, val, val_bytes);

    int ins_pos = (int)cnt;
    int replaced = 0;
    for (uint16_t i = 0; i < cnt; i++) {
        if (recs[i].len < 8U || 8U + (size_t)aex_be16(recs[i].bytes + 6U) * 2U > recs[i].len) {
            free(comb); free_bt_recs(recs, cnt); free(hdr0); free(lbuf);
            return -EIO;
        }
        int c = cmp_cat_keys(hp, key, recs[i].bytes);
        if (c == 0) {
            free(recs[i].bytes);
            recs[i].bytes = comb;
            recs[i].len = (uint16_t)comb_len;
            ins_pos = (int)i;
            replaced = 1;
            break;
        }
        if (c < 0) {
            ins_pos = (int)i;
            break;
        }
    }

    if (!replaced) {
        if (cnt >= 510U) {
            free(comb); free_bt_recs(recs, cnt); free(hdr0); free(lbuf);
            return -ENOSPC;
        }
        for (int i = (int)cnt; i > ins_pos; i--) recs[i] = recs[i - 1];
        recs[ins_pos].bytes = comb;
        recs[ins_pos].len = (uint16_t)comb_len;
        cnt++;
    }

    uint32_t leaf_recs_tot = aex_be32(hdr0 + 14U + 6U);
    if (leaf_recs_tot == 0 && cnt > 1U) leaf_recs_tot = (uint32_t)(cnt - 1U);
    if (!replaced) aex_put_be32(hdr0 + 14U + 6U, leaf_recs_tot + 1U);
    if (aex_be32(hdr0 + 14U + 2U) == 0) {
        aex_put_be16(hdr0 + 14U + 0U, 1U);
        aex_put_be32(hdr0 + 14U + 2U, leaf_nid);
        aex_put_be32(hdr0 + 14U + 14U, leaf_nid);
    }

    lbuf[9] = 1U; /* leaf height = 1 */
    if (pack_bt_node(lbuf, nsz, recs, cnt) == 0) {
        uint8_t k0[520];
        if (recs[0].len < 2U) {
            free_bt_recs(recs, cnt); free(hdr0); free(lbuf); return -EIO;
        }
        uint16_t k0len = aex_be16(recs[0].bytes);
        if (2U + (size_t)k0len > sizeof(k0) || 2U + (size_t)k0len > recs[0].len) {
            free_bt_recs(recs, cnt); free(hdr0); free(lbuf); return -EIO;
        }
        memcpy(k0, recs[0].bytes, 2U + k0len);
        rc = cat_write_node(hp, leaf_nid, lbuf);
        if (rc == 0 && ins_pos == 0 && depth >= 2) {
            cat_refresh_index_key0(hp, path, depth, leaf_nid, k0);
        }
        if (rc == 0) rc = cat_write_node(hp, 0U, hdr0);
        free_bt_recs(recs, cnt);
        free(hdr0);
        free(lbuf);
        return rc;
    }

    /* Leaf split: allocate right_nid, move upper half, link fLink/bLink, update index */
    uint32_t right_nid = 0;
    rc = cat_alloc_bt_node(hp, hdr0, &right_nid);
    if (rc != 0) { free_bt_recs(recs, cnt); free(hdr0); free(lbuf); return rc; }

    uint16_t mid = cnt / 2U;
    uint8_t *rlbuf = (uint8_t *)calloc(1, nsz);
    if (!rlbuf) { free_bt_recs(recs, cnt); free(hdr0); free(lbuf); return -ENOMEM; }

    uint32_t old_flink = aex_be32(lbuf + 0U);
    rlbuf[8] = (uint8_t)-1;
    rlbuf[9] = 1U;
    aex_put_be32(rlbuf + 0U, old_flink);
    aex_put_be32(rlbuf + 4U, leaf_nid);
    aex_put_be32(lbuf + 0U, right_nid);

    uint8_t lk0[520], rk0[520];
    if (recs[0].len < 2U || recs[mid].len < 2U) {
        free_bt_recs(recs, cnt); free(rlbuf); free(hdr0); free(lbuf); return -EIO;
    }
    uint16_t lk0len = aex_be16(recs[0].bytes);
    uint16_t rk0len = aex_be16(recs[mid].bytes);
    if (2U + (size_t)lk0len > sizeof(lk0) || 2U + (size_t)lk0len > recs[0].len ||
        2U + (size_t)rk0len > sizeof(rk0) || 2U + (size_t)rk0len > recs[mid].len) {
        free_bt_recs(recs, cnt); free(rlbuf); free(hdr0); free(lbuf); return -EIO;
    }
    memcpy(lk0, recs[0].bytes, 2U + lk0len);
    memcpy(rk0, recs[mid].bytes, 2U + rk0len);

    rc = pack_bt_node(lbuf, nsz, recs, mid);
    if (rc == 0) rc = pack_bt_node(rlbuf, nsz, recs + mid, (uint16_t)(cnt - mid));
    if (rc == 0) rc = cat_write_node(hp, leaf_nid, lbuf);
    if (rc == 0) rc = cat_write_node(hp, right_nid, rlbuf);

    if (rc == 0) {
        if (old_flink != 0) {
            uint8_t *nb = (uint8_t *)malloc(nsz);
            if (nb && cat_read_node(hp, old_flink, nb) == 0) {
                aex_put_be32(nb + 4U, right_nid);
                (void)cat_write_node(hp, old_flink, nb);
            }
            free(nb);
        } else {
            aex_put_be32(hdr0 + 14U + 14U, right_nid); /* lastLeafNode */
        }
        rc = cat_insert_into_index(hp, hdr0, path, depth - 2, 1U, leaf_nid, lk0, right_nid, rk0);
    }
    if (rc == 0) rc = cat_write_node(hp, 0U, hdr0);

    free_bt_recs(recs, cnt);
    free(rlbuf);
    free(hdr0);
    free(lbuf);
    return rc;
}

static void cat_delete_from_index(
    hfs_priv_t *hp,
    uint8_t *hdr0,
    const uint32_t *path,
    int level_idx,
    uint32_t child_nid
) {
    uint16_t nsz = hp->cat_node_size;
    uint32_t inid = path[level_idx];
    uint8_t *ibuf = (uint8_t *)malloc(nsz);
    if (!ibuf) return;
    if (cat_read_node(hp, inid, ibuf) != 0) { free(ibuf); return; }

    bt_rec_t irecs[512];
    uint16_t icnt = 0;
    if (unpack_bt_node(ibuf, nsz, irecs, 512U, &icnt) != 0) { free(ibuf); return; }

    int del_slot = -1;
    for (uint16_t i = 0; i < icnt; i++) {
        if (index_rec_child(&irecs[i]) == child_nid) {
            del_slot = (int)i;
            break;
        }
    }
    if (del_slot < 0) { free_bt_recs(irecs, icnt); free(ibuf); return; }

    free(irecs[del_slot].bytes);
    for (uint16_t j = (uint16_t)del_slot; j + 1U < icnt; j++) irecs[j] = irecs[j + 1U];
    icnt--;

    if (icnt == 0) {
        /* Never write a 0-record index node: unlink from sibling chain, free node, and propagate up */
        uint32_t fl = aex_be32(ibuf + 0U);
        uint32_t bl = aex_be32(ibuf + 4U);
        if (bl != 0) {
            uint8_t *pb = (uint8_t *)malloc(nsz);
            if (pb && cat_read_node(hp, bl, pb) == 0) {
                aex_put_be32(pb + 0U, fl);
                (void)cat_write_node(hp, bl, pb);
            }
            free(pb);
        }
        if (fl != 0) {
            uint8_t *nb = (uint8_t *)malloc(nsz);
            if (nb && cat_read_node(hp, fl, nb) == 0) {
                aex_put_be32(nb + 4U, bl);
                (void)cat_write_node(hp, fl, nb);
            }
            free(nb);
        }
        bt_free_node_in_hdr(hdr0, nsz, inid);
        free_bt_recs(irecs, icnt);
        free(ibuf);
        if (level_idx > 0) {
            cat_delete_from_index(hp, hdr0, path, level_idx - 1, inid);
        } else {
            aex_put_be16(hdr0 + 14U + 0U, 0U);
            aex_put_be32(hdr0 + 14U + 2U, 0U);
            aex_put_be32(hdr0 + 14U + 10U, 0U);
            aex_put_be32(hdr0 + 14U + 14U, 0U);
            hp->cat_root_node = 0;
            hp->cat_first_leaf = 0;
        }
        return;
    }

    if (icnt == 1U && level_idx == 0) {
        /* Collapse single-child root index node */
        uint32_t only_child = index_rec_child(&irecs[0]);
        if (only_child != 0) {
            uint16_t cur_depth = aex_be16(hdr0 + 14U + 0U);
            if (cur_depth > 1U) aex_put_be16(hdr0 + 14U + 0U, (uint16_t)(cur_depth - 1U));
            aex_put_be32(hdr0 + 14U + 2U, only_child);
            hp->cat_root_node = only_child;
            bt_free_node_in_hdr(hdr0, nsz, inid);
            free_bt_recs(irecs, icnt);
            free(ibuf);
            return;
        }
    }

    if (pack_bt_node(ibuf, nsz, irecs, icnt) == 0) {
        (void)cat_write_node(hp, inid, ibuf);
        /* If key 0 of this index node changed at depth >= 3 (level_idx > 0), refresh ancestors */
        if (del_slot == 0 && level_idx > 0 && irecs[0].len >= 8U) {
            uint16_t nchars = aex_be16(irecs[0].bytes + 6U);
            if (nchars <= 255U) {
                uint16_t rklen = (uint16_t)(6U + nchars * 2U);
                if (2U + (size_t)rklen <= irecs[0].len) {
                    uint8_t norm_k0[520];
                    aex_put_be16(norm_k0, rklen);
                    memcpy(norm_k0 + 2U, irecs[0].bytes + 2U, rklen);
                    cat_refresh_index_key0(hp, path, level_idx + 1, inid, norm_k0);
                }
            }
        }
    }
    free_bt_recs(irecs, icnt);
    free(ibuf);
}

static int cat_btree_delete(hfs_priv_t *hp, const uint8_t *key) {
    uint16_t nsz = hp->cat_node_size;
    uint8_t *hdr0 = (uint8_t *)malloc(nsz);
    uint8_t *lbuf = (uint8_t *)malloc(nsz);
    if (!hdr0 || !lbuf) { free(hdr0); free(lbuf); return -ENOMEM; }

    int rc = cat_read_node(hp, 0U, hdr0);
    if (rc != 0) { free(hdr0); free(lbuf); return rc; }

    uint32_t path[16];
    int depth = 0;
    rc = cat_find_leaf_path(hp, hdr0, key, path, &depth);
    if (rc != 0) { free(hdr0); free(lbuf); return rc; }

    uint32_t leaf_nid = path[depth - 1];
    rc = cat_read_node(hp, leaf_nid, lbuf);
    if (rc != 0) { free(hdr0); free(lbuf); return rc; }

    bt_rec_t recs[512];
    uint16_t cnt = 0;
    rc = unpack_bt_node(lbuf, nsz, recs, 512U, &cnt);
    if (rc != 0) { free(hdr0); free(lbuf); return rc; }

    int del_pos = -1;
    for (uint16_t i = 0; i < cnt; i++) {
        if (recs[i].len < 8U || 8U + (size_t)aex_be16(recs[i].bytes + 6U) * 2U > recs[i].len) {
            free_bt_recs(recs, cnt); free(hdr0); free(lbuf);
            return -EIO;
        }
        if (cmp_cat_keys(hp, key, recs[i].bytes) == 0) {
            del_pos = (int)i;
            break;
        }
    }
    if (del_pos < 0) {
        free_bt_recs(recs, cnt);
        free(hdr0);
        free(lbuf);
        return -ENOENT;
    }

    free(recs[del_pos].bytes);
    for (uint16_t i = (uint16_t)del_pos; i + 1U < cnt; i++) recs[i] = recs[i + 1U];
    cnt--;

    uint32_t leaf_recs_tot = aex_be32(hdr0 + 14U + 6U);
    if (leaf_recs_tot > 0) aex_put_be32(hdr0 + 14U + 6U, leaf_recs_tot - 1U);

    if (cnt == 0 && depth >= 2) {
        /* Unlink empty leaf node from doubly-linked leaf chain and recursively clean up parent indices */
        uint32_t fl = aex_be32(lbuf + 0U);
        uint32_t bl = aex_be32(lbuf + 4U);
        if (bl != 0) {
            uint8_t *pb = (uint8_t *)malloc(nsz);
            if (pb && cat_read_node(hp, bl, pb) == 0) {
                aex_put_be32(pb + 0U, fl);
                (void)cat_write_node(hp, bl, pb);
            }
            free(pb);
        } else {
            aex_put_be32(hdr0 + 14U + 10U, fl);
            hp->cat_first_leaf = fl;
        }
        if (fl != 0) {
            uint8_t *nb = (uint8_t *)malloc(nsz);
            if (nb && cat_read_node(hp, fl, nb) == 0) {
                aex_put_be32(nb + 4U, bl);
                (void)cat_write_node(hp, fl, nb);
            }
            free(nb);
        } else {
            aex_put_be32(hdr0 + 14U + 14U, bl);
        }

        /* Release leaf_nid and recursively remove pointer from parent index nodes */
        bt_free_node_in_hdr(hdr0, nsz, leaf_nid);
        cat_delete_from_index(hp, hdr0, path, depth - 2, leaf_nid);
    } else {
        uint8_t k0[520];
        int has_k0 = (cnt > 0);
        if (has_k0) {
            if (recs[0].len < 2U) {
                free_bt_recs(recs, cnt); free(hdr0); free(lbuf); return -EIO;
            }
            uint16_t k0len = aex_be16(recs[0].bytes);
            if (2U + (size_t)k0len > sizeof(k0) || 2U + (size_t)k0len > recs[0].len) {
                free_bt_recs(recs, cnt); free(hdr0); free(lbuf); return -EIO;
            }
            memcpy(k0, recs[0].bytes, 2U + k0len);
        }
        rc = pack_bt_node(lbuf, nsz, recs, cnt);
        if (rc == 0) rc = cat_write_node(hp, leaf_nid, lbuf);
        if (rc == 0 && del_pos == 0 && has_k0 && depth >= 2) {
            cat_refresh_index_key0(hp, path, depth, leaf_nid, k0);
        }
    }

    if (rc == 0) rc = cat_write_node(hp, 0U, hdr0);
    free_bt_recs(recs, cnt);
    free(hdr0);
    free(lbuf);
    return rc;
}

static int sync_item_to_catalog(hfs_priv_t *hp, const hfs_cat_item_t *it) {
    uint8_t key[520];
    size_t klen = build_cat_key(it->parent_cnid, it->name, key);
    if (it->rec_type == 1U) {
        uint8_t val[88];
        encode_folder_val(it, val);
        return cat_btree_upsert(hp, key, klen, val, sizeof(val));
    } else {
        uint8_t val[248];
        encode_file_val(it, val);
        return cat_btree_upsert(hp, key, klen, val, sizeof(val));
    }
}

static int sync_thread_to_catalog(hfs_priv_t *hp, const hfs_cat_item_t *it) {
    uint8_t tkey[520], tval[524];
    size_t tklen = build_cat_key(it->cnid, "", tkey);
    size_t tvlen = build_thread_val(it->rec_type == 1U ? 3U : 4U, it->parent_cnid, it->name, tval);
    return cat_btree_upsert(hp, tkey, tklen, tval, tvlen);
}

static int is_valid_hfs_name(const char *name) {
    if (!name || !name[0]) return 0;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return 0;
    if (strlen(name) > 255U) return 0;
    if (strchr(name, '/') != NULL) return 0;
    return 1;
}

static int hfs_sync_op(void *priv) {
    hfs_priv_t *hp = (hfs_priv_t *)priv;
    if (!hp || !hp->writable) return 0;

    if (hp->dirty_bitmap && hp->alloc_bitmap && hp->allocation_file.total_blocks > 0) {
        size_t max_bm = hp->alloc_bitmap_len;
        if ((uint64_t)max_bm > hp->allocation_file.logical_size) {
            max_bm = (size_t)hp->allocation_file.logical_size;
        }
        int rc = write_fork_bytes_ex(hp, 6U, 0, &hp->allocation_file, 0ULL, max_bm, hp->alloc_bitmap);
        if (rc != 0) return rc;
        hp->dirty_bitmap = 0;
    }

    if (hp->dirty_vh) {
        hp->write_count++;
        hp->vh_attributes |= HFS_VOL_UNMOUNTED_BIT;
        aex_put_be32(hp->vh_raw + 4U, hp->vh_attributes);
        aex_put_be32(hp->vh_raw + 16U, unix_to_mac_time((int64_t)time(NULL)));
        aex_put_be32(hp->vh_raw + 32U, hp->file_count);
        aex_put_be32(hp->vh_raw + 36U, hp->folder_count);
        aex_put_be32(hp->vh_raw + 48U, (uint32_t)hp->free_blocks);
        aex_put_be32(hp->vh_raw + 52U, hp->next_allocation);
        aex_put_be32(hp->vh_raw + 64U, hp->next_cnid);
        aex_put_be32(hp->vh_raw + 68U, hp->write_count);
        write_hfsplus_fork(hp->vh_raw + 112U, &hp->allocation_file);
        write_hfsplus_fork(hp->vh_raw + 192U, &hp->extents_file);
        write_hfsplus_fork(hp->vh_raw + 272U, &hp->catalog_file);
        write_hfsplus_fork(hp->vh_raw + 352U, &hp->attrs_file);

        int rc = aex_slice_write(&hp->vol_slice, 1024ULL, sizeof(hp->vh_raw), hp->vh_raw);
        if (rc != 0) return rc;

        if (hp->vol_slice.size >= 2048ULL) {
            uint8_t alt[512];
            uint64_t alt_off = hp->vol_slice.size - 1024ULL;
            if (aex_slice_read(&hp->vol_slice, alt_off, sizeof(alt), alt) == 0) {
                uint16_t asig = aex_be16(alt);
                if (asig == 0x482BU || asig == 0x4858U) {
                    (void)aex_slice_write(&hp->vol_slice, alt_off, sizeof(hp->vh_raw), hp->vh_raw);
                }
            }
        }
        hp->dirty_vh = 0;
    }

    return aex_slice_sync(&hp->vol_slice);
}

static int hfs_create_entry(
    hfs_priv_t *hp,
    uint64_t dir_ino,
    const char *name,
    uint32_t mode,
    uint16_t rec_type,
    const char *symlink_target,
    uint64_t *out_ino
) {
    if (!hp->writable) return -EROFS;
    if ((dir_ino & HFS_VDIR_TAG) != 0 || dir_ino > UINT32_MAX) return -EROFS;
    if (!is_valid_hfs_name(name)) return -EINVAL;

    hfs_cat_item_t *parent = find_mut_by_cnid(hp, (uint32_t)dir_ino);
    if (!parent || parent->rec_type != 1U) return -ENOTDIR;
    if (find_child_mut(hp, parent->cnid, name, NULL) != NULL) return -EEXIST;

    int rc = mark_volume_dirty(hp);
    if (rc != 0) return rc;

    int64_t now = (int64_t)time(NULL);
    hfs_cat_item_t it;
    memset(&it, 0, sizeof(it));
    it.cnid = hp->next_cnid++;
    it.parent_cnid = parent->cnid;
    it.rec_type = rec_type;
    it.crtime = now;
    it.mtime = now;
    it.ctime = now;
    it.atime = now;
    snprintf(it.name, sizeof(it.name), "%s", name);

    if (rec_type == 1U) {
        it.mode = (uint16_t)(S_IFDIR | ((mode ? mode : 0755U) & 07777U));
        it.nlink = 2U;
    } else if (symlink_target != NULL) {
        it.mode = S_IFLNK | 0777U;
        it.fd_type = 0x736C6E6BU;    /* 'slnk' */
        it.fd_creator = 0x72686170U; /* 'rhap' */
        it.nlink = 1U;
        size_t slen = strlen(symlink_target);
        if (slen > 0) {
            uint32_t need_blks = (uint32_t)((slen + hp->block_size - 1U) / hp->block_size);
            rc = grow_fork_to_blocks(hp, &it.data_fork, need_blks, 1);
            if (rc != 0) return rc;
            it.data_fork.logical_size = slen;
            rc = write_fork_bytes_ex(hp, it.cnid, 0x00U, &it.data_fork, 0ULL, slen, symlink_target);
            if (rc != 0) {
                shrink_fork_to_blocks(hp, it.cnid, 0x00U, &it.data_fork, 0U);
                return rc;
            }
        }
    } else {
        it.mode = (uint16_t)(S_IFREG | ((mode ? mode : 0644U) & 07777U));
        it.nlink = 1U;
    }

    rc = sync_item_to_catalog(hp, &it);
    if (rc != 0) {
        shrink_fork_to_blocks(hp, it.cnid, 0x00U, &it.data_fork, 0U);
        return rc;
    }
    rc = sync_thread_to_catalog(hp, &it);
    if (rc != 0) {
        uint8_t rollback_key[520];
        build_cat_key(it.parent_cnid, it.name, rollback_key);
        (void)cat_btree_delete(hp, rollback_key);
        shrink_fork_to_blocks(hp, it.cnid, 0x00U, &it.data_fork, 0U);
        return rc;
    }

    /* Re-find parent pointer before append in case realloc moves items */
    rc = append_cat_item(hp, &it);
    if (rc != 0) {
        uint8_t rollback_key[520], rollback_tkey[520];
        build_cat_key(it.parent_cnid, it.name, rollback_key);
        build_cat_key(it.cnid, "", rollback_tkey);
        (void)cat_btree_delete(hp, rollback_key);
        (void)cat_btree_delete(hp, rollback_tkey);
        shrink_fork_to_blocks(hp, it.cnid, 0x00U, &it.data_fork, 0U);
        return rc;
    }

    parent = find_mut_by_cnid(hp, (uint32_t)dir_ino);
    if (parent) {
        parent->valence++;
        parent->nlink = parent->valence + 2U;
        parent->mtime = now;
        parent->ctime = now;
        (void)sync_item_to_catalog(hp, parent);
    }

    if (rec_type == 1U) hp->folder_count++;
    else hp->file_count++;

    *out_ino = it.cnid;
    return 0;
}

static int hfs_create_op(void *priv, uint64_t dir_ino, const char *name, uint32_t mode, uint64_t *out_ino) {
    return hfs_create_entry((hfs_priv_t *)priv, dir_ino, name, mode, 2U, NULL, out_ino);
}

static int hfs_mkdir_op(void *priv, uint64_t dir_ino, const char *name, uint32_t mode, uint64_t *out_ino) {
    return hfs_create_entry((hfs_priv_t *)priv, dir_ino, name, mode, 1U, NULL, out_ino);
}

static int hfs_symlink_op(void *priv, uint64_t dir_ino, const char *name, const char *target, uint64_t *out_ino) {
    return hfs_create_entry((hfs_priv_t *)priv, dir_ino, name, 0777U, 2U, target, out_ino);
}

static int hfs_write_op(void *priv, uint64_t ino, uint64_t offset, size_t length, const void *buffer, size_t *out_written) {
    hfs_priv_t *hp = (hfs_priv_t *)priv;
    if (!hp->writable || (ino & HFS_VDIR_TAG) != 0 || ino > UINT32_MAX) return -EROFS;
    hfs_cat_item_t *it = find_mut_by_cnid(hp, (uint32_t)ino);
    if (!it) return -ENOENT;
    if (it->rec_type == 1U) return -EISDIR;
    if ((it->owner_flags & 0x20U) != 0) return -ENOTSUP; /* reject overwriting decmpfs system files */
    if (length == 0) {
        if (out_written) *out_written = 0;
        return 0;
    }
    if (offset > (1ULL << 40) || length > (1ULL << 30)) return -EFBIG;

    int rc = mark_volume_dirty(hp);
    if (rc != 0) return rc;

    uint64_t end_off = offset + (uint64_t)length;
    uint32_t need_blks = (uint32_t)((end_off + hp->block_size - 1ULL) / hp->block_size);
    rc = grow_fork_to_blocks(hp, &it->data_fork, need_blks, 1);
    if (rc != 0) return rc;

    rc = write_fork_bytes_ex(hp, it->cnid, 0x00U, &it->data_fork, offset, length, buffer);
    if (rc != 0) return rc;

    if (end_off > it->data_fork.logical_size) {
        it->data_fork.logical_size = end_off;
    }
    int64_t now = (int64_t)time(NULL);
    it->mtime = now;
    it->ctime = now;
    rc = sync_item_to_catalog(hp, it);
    if (rc != 0) return rc;

    if (out_written) *out_written = length;
    return 0;
}

static int hfs_truncate_op(void *priv, uint64_t ino, uint64_t new_size) {
    hfs_priv_t *hp = (hfs_priv_t *)priv;
    if (!hp->writable || (ino & HFS_VDIR_TAG) != 0 || ino > UINT32_MAX) return -EROFS;
    hfs_cat_item_t *it = find_mut_by_cnid(hp, (uint32_t)ino);
    if (!it) return -ENOENT;
    if (it->rec_type == 1U) return -EISDIR;
    if ((it->owner_flags & 0x20U) != 0) return -ENOTSUP;

    int rc = mark_volume_dirty(hp);
    if (rc != 0) return rc;

    uint32_t need_blks = (uint32_t)((new_size + hp->block_size - 1ULL) / hp->block_size);
    if (need_blks > it->data_fork.total_blocks) {
        rc = grow_fork_to_blocks(hp, &it->data_fork, need_blks, 1);
        if (rc != 0) return rc;
    } else if (need_blks < it->data_fork.total_blocks) {
        shrink_fork_to_blocks(hp, it->cnid, 0x00U, &it->data_fork, need_blks);
    }

    if (new_size < it->data_fork.logical_size && (new_size % hp->block_size) != 0 && need_blks > 0) {
        size_t tail = hp->block_size - (size_t)(new_size % hp->block_size);
        uint8_t *zeros = (uint8_t *)calloc(1, tail);
        if (zeros) {
            (void)write_fork_bytes_ex(hp, it->cnid, 0x00U, &it->data_fork, new_size, tail, zeros);
            free(zeros);
        }
    }

    it->data_fork.logical_size = new_size;
    int64_t now = (int64_t)time(NULL);
    it->mtime = now;
    it->ctime = now;
    return sync_item_to_catalog(hp, it);
}

static int hfs_remove_entry(hfs_priv_t *hp, uint64_t dir_ino, const char *name, int want_dir) {
    if (!hp->writable || (dir_ino & HFS_VDIR_TAG) != 0 || dir_ino > UINT32_MAX) return -EROFS;
    hfs_cat_item_t *parent = find_mut_by_cnid(hp, (uint32_t)dir_ino);
    if (!parent || parent->rec_type != 1U) return -ENOTDIR;

    size_t idx = 0;
    hfs_cat_item_t *victim = find_child_mut(hp, parent->cnid, name, &idx);
    if (!victim) return -ENOENT;
    if (victim->cnid == 2U) return -EBUSY;

    if (want_dir) {
        if (victim->rec_type != 1U) return -ENOTDIR;
        if (hp->parent_head && hp->hash_cap > 0) {
            size_t pb = (size_t)hfs_hash_u32(victim->cnid) & (hp->hash_cap - 1U);
            for (uint32_t ci = hp->parent_head[pb]; ci != HFS_IDX_NONE; ci = hp->items[ci].next_parent_idx) {
                if (hp->items[ci].parent_cnid == victim->cnid) return -ENOTEMPTY;
            }
        } else {
            for (size_t i = 0; i < hp->item_count; i++) {
                if (hp->items[i].parent_cnid == victim->cnid) return -ENOTEMPTY;
            }
        }
    } else {
        if (victim->rec_type == 1U) return -EISDIR;
    }

    int rc = mark_volume_dirty(hp);
    if (rc != 0) return rc;

    /* Delete catalog entry & thread record BEFORE freeing fork blocks so a B-tree error
       never leaves the catalog referencing freed allocation blocks. */
    uint8_t key[520], tkey[520];
    build_cat_key(victim->parent_cnid, victim->name, key);
    build_cat_key(victim->cnid, "", tkey);
    rc = cat_btree_delete(hp, key);
    if (rc != 0) return rc;
    int trc = cat_btree_delete(hp, tkey);
    if (trc != 0 && trc != -ENOENT) {
        (void)sync_item_to_catalog(hp, victim);
        return trc;
    }

    if (victim->rec_type == 2U) {
        if (hp->decmp_cache_valid && hp->decmp_cache_ino == (uint64_t)victim->cnid) {
            hfs_invalidate_decmp_cache(hp);
        }
        shrink_fork_to_blocks(hp, victim->cnid, 0x00U, &victim->data_fork, 0U);
        shrink_fork_to_blocks(hp, victim->cnid, 0xFFU, &victim->rsrc_fork, 0U);
    }

    uint16_t rtype = victim->rec_type;
    /* O(1) swap-with-last removal while keeping all hash buckets consistent */
    hfs_index_unlink(hp, (uint32_t)idx);
    size_t last = hp->item_count - 1U;
    if (idx != last) {
        hfs_index_unlink(hp, (uint32_t)last);
        hp->items[idx] = hp->items[last];
        hfs_index_link(hp, (uint32_t)idx);
    }
    hp->item_count--;

    parent = find_mut_by_cnid(hp, (uint32_t)dir_ino);
    if (parent && parent->valence > 0) {
        parent->valence--;
        parent->nlink = parent->valence + 2U;
        parent->mtime = (int64_t)time(NULL);
        parent->ctime = parent->mtime;
        (void)sync_item_to_catalog(hp, parent);
    }

    if (rtype == 1U && hp->folder_count > 0) hp->folder_count--;
    else if (rtype == 2U && hp->file_count > 0) hp->file_count--;
    return 0;
}

static int hfs_unlink_op(void *priv, uint64_t dir_ino, const char *name) {
    return hfs_remove_entry((hfs_priv_t *)priv, dir_ino, name, 0);
}

static int hfs_rmdir_op(void *priv, uint64_t dir_ino, const char *name) {
    return hfs_remove_entry((hfs_priv_t *)priv, dir_ino, name, 1);
}

static int hfs_rename_op(void *priv, uint64_t old_dir_ino, const char *old_name, uint64_t new_dir_ino, const char *new_name) {
    hfs_priv_t *hp = (hfs_priv_t *)priv;
    if (!hp->writable) return -EROFS;
    if ((old_dir_ino & HFS_VDIR_TAG) != 0 || (new_dir_ino & HFS_VDIR_TAG) != 0) return -EROFS;
    if (!is_valid_hfs_name(old_name) || !is_valid_hfs_name(new_name)) return -EINVAL;

    hfs_cat_item_t *old_parent = find_mut_by_cnid(hp, (uint32_t)old_dir_ino);
    hfs_cat_item_t *new_parent = find_mut_by_cnid(hp, (uint32_t)new_dir_ino);
    if (!old_parent || old_parent->rec_type != 1U || !new_parent || new_parent->rec_type != 1U) return -ENOTDIR;

    size_t src_idx = 0;
    hfs_cat_item_t *src = find_child_mut(hp, old_parent->cnid, old_name, &src_idx);
    if (!src) return -ENOENT;
    if (src->cnid == 2U) return -EBUSY;

    hfs_cat_item_t *existing = find_child_mut(hp, new_parent->cnid, new_name, NULL);
    if (existing && existing->cnid == src->cnid) {
        if (strcmp(existing->name, new_name) == 0) return 0;
    } else if (existing) {
        int rc = hfs_remove_entry(hp, new_dir_ino, new_name, src->rec_type == 1U ? 1 : 0);
        if (rc != 0) return rc;
        src = find_child_mut(hp, (uint32_t)old_dir_ino, old_name, &src_idx);
        if (!src) return -ENOENT;
    }

    int rc = mark_volume_dirty(hp);
    if (rc != 0) return rc;

    uint32_t prev_parent = src->parent_cnid;
    char prev_name[256];
    snprintf(prev_name, sizeof(prev_name), "%s", src->name);
    int64_t prev_ctime = src->ctime;

    uint8_t old_key[520], new_key[520];
    build_cat_key(prev_parent, prev_name, old_key);
    build_cat_key((uint32_t)new_dir_ino, new_name, new_key);
    int same_bt_key = (cmp_cat_keys(hp, old_key, new_key) == 0);

    hfs_cat_item_t updated = *src;
    updated.parent_cnid = (uint32_t)new_dir_ino;
    snprintf(updated.name, sizeof(updated.name), "%s", new_name);
    updated.ctime = (int64_t)time(NULL);

    /* Upsert new catalog record FIRST so on failure the old catalog record stays intact */
    rc = sync_item_to_catalog(hp, &updated);
    if (rc != 0) return rc;

    rc = sync_thread_to_catalog(hp, &updated);
    if (rc != 0) {
        if (same_bt_key) (void)sync_item_to_catalog(hp, src);
        else (void)cat_btree_delete(hp, new_key);
        return rc;
    }

    if (!same_bt_key) {
        rc = cat_btree_delete(hp, old_key);
        if (rc != 0) {
            (void)cat_btree_delete(hp, new_key);
            (void)sync_thread_to_catalog(hp, src);
            return rc;
        }
    }

    hfs_index_unlink(hp, (uint32_t)src_idx);
    src->parent_cnid = updated.parent_cnid;
    snprintf(src->name, sizeof(src->name), "%s", updated.name);
    src->ctime = updated.ctime;
    hfs_index_link(hp, (uint32_t)src_idx);
    (void)prev_ctime;

    if (prev_parent != (uint32_t)new_dir_ino) {
        old_parent = find_mut_by_cnid(hp, prev_parent);
        new_parent = find_mut_by_cnid(hp, (uint32_t)new_dir_ino);
        if (old_parent && old_parent->valence > 0) {
            old_parent->valence--;
            old_parent->nlink = old_parent->valence + 2U;
            (void)sync_item_to_catalog(hp, old_parent);
        }
        if (new_parent) {
            new_parent->valence++;
            new_parent->nlink = new_parent->valence + 2U;
            (void)sync_item_to_catalog(hp, new_parent);
        }
    }
    return 0;
}

static int hfs_chmod_op(void *priv, uint64_t ino, uint32_t mode) {
    hfs_priv_t *hp = (hfs_priv_t *)priv;
    if (!hp->writable || (ino & HFS_VDIR_TAG) != 0 || ino > UINT32_MAX) return -EROFS;
    hfs_cat_item_t *it = find_mut_by_cnid(hp, (uint32_t)ino);
    if (!it) return -ENOENT;
    int rc = mark_volume_dirty(hp);
    if (rc != 0) return rc;
    it->mode = (uint16_t)((it->mode & S_IFMT) | (mode & 07777U));
    it->ctime = (int64_t)time(NULL);
    return sync_item_to_catalog(hp, it);
}

static int hfs_utimens_op(void *priv, uint64_t ino, int64_t atime_sec, int64_t mtime_sec) {
    hfs_priv_t *hp = (hfs_priv_t *)priv;
    if (!hp->writable || (ino & HFS_VDIR_TAG) != 0 || ino > UINT32_MAX) return -EROFS;
    hfs_cat_item_t *it = find_mut_by_cnid(hp, (uint32_t)ino);
    if (!it) return -ENOENT;
    int rc = mark_volume_dirty(hp);
    if (rc != 0) return rc;
    if (atime_sec != 0) it->atime = atime_sec;
    if (mtime_sec != 0) it->mtime = mtime_sec;
    it->ctime = (int64_t)time(NULL);
    return sync_item_to_catalog(hp, it);
}

/* ---------------- Read Vtable Operations ---------------- */

static void hfs_close_priv(void *priv) {
    hfs_priv_t *hp = (hfs_priv_t *)priv;
    if (!hp) return;
    hfs_invalidate_decmp_cache(hp);
    free(hp->alloc_bitmap);
    free(hp->cnid_head);
    free(hp->parent_head);
    free(hp->name_head);
    free(hp->items);
    free(hp);
}

static uint64_t hfs_root_ino(const void *priv) {
    (void)priv;
    return 2ULL; /* kHFSRootFolderID */
}

static int hfs_statfs(void *priv, uint64_t *total_bytes, uint64_t *used_bytes, uint32_t *block_size) {
    const hfs_priv_t *hp = (const hfs_priv_t *)priv;
    uint64_t tot = hp->total_blocks * hp->block_size;
    uint64_t fre = hp->free_blocks * hp->block_size;
    if (total_bytes) *total_bytes = tot;
    if (used_bytes) *used_bytes = (tot >= fre) ? (tot - fre) : 0ULL;
    if (block_size) *block_size = hp->block_size;
    return 0;
}

static int hfs_getattr(void *priv, uint64_t ino, aex_attr_t *out_attr) {
    const hfs_priv_t *hp = (const hfs_priv_t *)priv;
    const hfs_cat_item_t *it = resolve_ino(hp, ino);
    if (!it) return -ENOENT;

    memset(out_attr, 0, sizeof(*out_attr));
    out_attr->ino = ino;
    out_attr->ftype = item_ftype(it);
    if (hp->writable) {
        out_attr->mode = it->mode;
    } else if (out_attr->ftype == AEX_FT_SYMLINK) {
        out_attr->mode = S_IFLNK | 0777;
    } else if ((it->mode & 0777U) != 0) {
        out_attr->mode = (uint32_t)(it->mode & ~0222U);
    } else if (out_attr->ftype == AEX_FT_DIR) {
        out_attr->mode = S_IFDIR | 0555;
    } else {
        out_attr->mode = S_IFREG | 0444;
    }
    out_attr->uid = it->uid;
    out_attr->gid = it->gid;
    out_attr->nlink = it->nlink ? it->nlink : 1U;
    out_attr->size = it->data_fork.logical_size;
    out_attr->rsrc_size = it->rsrc_fork.logical_size;
    out_attr->crtime_sec = it->crtime;
    out_attr->mtime_sec = it->mtime;
    out_attr->ctime_sec = it->ctime;
    out_attr->atime_sec = it->atime;

    if (!hp->is_classic && out_attr->ftype == AEX_FT_REG && (it->owner_flags & 0x20U) != 0) {
        uint8_t *xa = NULL;
        size_t xalen = 0;
        if (lookup_hfsplus_xattr(hp, it->cnid, "com.apple.decmpfs", &xa, &xalen) == 0) {
            if (xalen >= 16U && aex_le32(xa) == 0x636D7066U) {
                out_attr->size = aex_le64(xa + 8U);
            }
            free(xa);
        }
    }
    return 0;
}

static int hfs_readdir(void *priv, uint64_t dir_ino, aex_readdir_cb cb, void *user_ctx) {
    const hfs_priv_t *hp = (const hfs_priv_t *)priv;
    const hfs_cat_item_t *dir = resolve_ino(hp, dir_ino);
    if (!dir || dir->rec_type != 1U) return -ENOTDIR;

    if (hp->parent_head && hp->hash_cap > 0) {
        size_t pb = (size_t)hfs_hash_u32(dir->cnid) & (hp->hash_cap - 1U);
        for (uint32_t idx = hp->parent_head[pb]; idx != HFS_IDX_NONE; idx = hp->items[idx].next_parent_idx) {
            const hfs_cat_item_t *child = &hp->items[idx];
            if (child->parent_cnid != dir->cnid) continue;
            if (child->is_hidden_meta) continue;
            if (!child->name[0]) continue;
            uint64_t pub_ino = 0;
            const hfs_cat_item_t *resolved = resolve_item_target(hp, child, &pub_ino);
            if (!resolved) continue;
            if (cb(user_ctx, child->name, pub_ino, item_ftype(resolved)) != 0) break;
        }
        return 0;
    }

    for (size_t i = 0; i < hp->item_count; i++) {
        const hfs_cat_item_t *child = &hp->items[i];
        if (child->parent_cnid != dir->cnid) continue;
        if (child->is_hidden_meta) continue;
        if (!child->name[0]) continue;

        uint64_t pub_ino = 0;
        const hfs_cat_item_t *resolved = resolve_item_target(hp, child, &pub_ino);
        if (!resolved) continue;
        if (cb(user_ctx, child->name, pub_ino, item_ftype(resolved)) != 0) break;
    }
    return 0;
}

static int hfs_lookup(void *priv, uint64_t dir_ino, const char *name, uint64_t *out_ino) {
    const hfs_priv_t *hp = (const hfs_priv_t *)priv;
    const hfs_cat_item_t *dir = resolve_ino(hp, dir_ino);
    if (!dir || dir->rec_type != 1U) return -ENOTDIR;

    if (hp->name_head && hp->hash_cap > 0) {
        size_t nb = (size_t)hfs_hash_parent_name(hp, dir->cnid, name) & (hp->hash_cap - 1U);
        for (uint32_t idx = hp->name_head[nb]; idx != HFS_IDX_NONE; idx = hp->items[idx].next_name_idx) {
            const hfs_cat_item_t *child = &hp->items[idx];
            if (child->parent_cnid != dir->cnid || child->is_hidden_meta) continue;
            int match = hp->case_sensitive
                ? (strcmp(child->name, name) == 0)
                : (aex_strcasecmp_utf8(child->name, name) == 0);
            if (match) {
                uint64_t pub_ino = 0;
                if (!resolve_item_target(hp, child, &pub_ino)) return -ENOENT;
                *out_ino = pub_ino;
                return 0;
            }
        }
        return -ENOENT;
    }

    for (size_t i = 0; i < hp->item_count; i++) {
        const hfs_cat_item_t *child = &hp->items[i];
        if (child->parent_cnid != dir->cnid || child->is_hidden_meta) continue;
        int match = hp->case_sensitive
            ? (strcmp(child->name, name) == 0)
            : (aex_strcasecmp_utf8(child->name, name) == 0);
        if (match) {
            uint64_t pub_ino = 0;
            if (!resolve_item_target(hp, child, &pub_ino)) return -ENOENT;
            *out_ino = pub_ino;
            return 0;
        }
    }
    return -ENOENT;
}

static int hfs_read_data(
    void *priv,
    uint64_t ino,
    int is_rsrc,
    uint64_t offset,
    size_t length,
    void *buffer,
    size_t *out_read
) {
    hfs_priv_t *hp = (hfs_priv_t *)priv;
    const hfs_cat_item_t *it = resolve_ino(hp, ino);
    if (!it) return -ENOENT;
    if (it->rec_type == 1U) return -EISDIR;

    if (is_rsrc) {
        return read_fork_bytes(hp, it->cnid, 0xFFU, &it->rsrc_fork, offset, length, buffer, out_read);
    }

    if (!hp->is_classic && (it->owner_flags & 0x20U) != 0) {
        if (hp->decmp_cache_valid && hp->decmp_cache_ino == ino && hp->decmp_cache_buf) {
            if (offset >= hp->decmp_cache_len) {
                *out_read = 0;
            } else {
                size_t avail = hp->decmp_cache_len - (size_t)offset;
                if (avail > length) avail = length;
                memcpy(buffer, hp->decmp_cache_buf + (size_t)offset, avail);
                *out_read = avail;
            }
            return 0;
        }
        uint8_t *xa = NULL;
        size_t xalen = 0;
        if (lookup_hfsplus_xattr(hp, it->cnid, "com.apple.decmpfs", &xa, &xalen) == 0) {
            uint8_t *rbuf = NULL;
            size_t rlen = 0;
            if (it->rsrc_fork.logical_size > 0 && it->rsrc_fork.logical_size <= (64ULL << 20)) {
                rbuf = (uint8_t *)malloc((size_t)it->rsrc_fork.logical_size);
                if (!rbuf) { free(xa); return -ENOMEM; }
                int rrc = read_fork_bytes(hp, it->cnid, 0xFFU, &it->rsrc_fork, 0, (size_t)it->rsrc_fork.logical_size, rbuf, &rlen);
                if (rrc != 0) { free(xa); free(rbuf); return rrc; }
            }
            uint8_t *decomp = NULL;
            size_t decomp_len = 0;
            int rc = aex_decmpfs_decompress(xa, xalen, rbuf, rlen, 0, &decomp, &decomp_len);
            free(xa);
            free(rbuf);
            if (rc != 0 || !decomp) {
                free(decomp);
                return (rc != 0) ? rc : -EIO;
            }
            hfs_invalidate_decmp_cache(hp);
            hp->decmp_cache_buf = decomp;
            hp->decmp_cache_len = decomp_len;
            hp->decmp_cache_ino = ino;
            hp->decmp_cache_valid = 1;
            if (offset >= decomp_len) {
                *out_read = 0;
            } else {
                size_t avail = decomp_len - (size_t)offset;
                if (avail > length) avail = length;
                memcpy(buffer, decomp + (size_t)offset, avail);
                *out_read = avail;
            }
            return 0;
        }
    }

    return read_fork_bytes(hp, it->cnid, 0x00U, &it->data_fork, offset, length, buffer, out_read);
}

static int hfs_readlink(void *priv, uint64_t ino, char *buffer, size_t buffer_cap, size_t *out_len) {
    if (!buffer || buffer_cap == 0) return -EINVAL;
    const hfs_priv_t *hp = (const hfs_priv_t *)priv;
    const hfs_cat_item_t *it = resolve_ino(hp, ino);
    if (!it || item_ftype(it) != AEX_FT_SYMLINK) return -EINVAL;

    size_t got = 0;
    int rc = read_fork_bytes(hp, it->cnid, 0x00U, &it->data_fork, 0, buffer_cap - 1U, buffer, &got);
    if (rc != 0) return rc;
    buffer[got] = '\0';
    if (out_len) *out_len = got;
    return 0;
}

static const aex_fs_ops_t g_hfs_ops = {
    .close_priv     = hfs_close_priv,
    .root_ino       = hfs_root_ino,
    .list_snapshots = NULL,
    .statfs         = hfs_statfs,
    .getattr        = hfs_getattr,
    .readdir        = hfs_readdir,
    .lookup         = hfs_lookup,
    .read_data      = hfs_read_data,
    .readlink       = hfs_readlink,
    .create         = hfs_create_op,
    .mkdir_op       = hfs_mkdir_op,
    .symlink_op     = hfs_symlink_op,
    .write_data     = hfs_write_op,
    .truncate_op    = hfs_truncate_op,
    .unlink_op      = hfs_unlink_op,
    .rmdir_op       = hfs_rmdir_op,
    .rename_op      = hfs_rename_op,
    .chmod_op       = hfs_chmod_op,
    .utimens_op     = hfs_utimens_op,
    .sync_op        = hfs_sync_op,
};

/* ---------------- Journal Safety Validation & Open Entrypoints ---------------- */

static int validate_hfsplus_journal_clean(const uint8_t vh[512]) {
    uint32_t attrs = aex_be32(vh + 4U);
    if (attrs & (HFS_VOL_HWLOCK_BIT | HFS_VOL_SWLOCK_BIT | HFS_VOL_INCONSISTENT_BIT)) {
        return -EROFS;
    }
    /* Refuse journaled HFS+ in RW mode: direct in-place writes bypass journal transactions. */
    if ((attrs & HFS_VOL_JOURNALED_BIT) != 0U) {
        return -EROFS;
    }
    /* Require the cleanly unmounted bit (refuses dirty mounts and zero-attribute headers). */
    if ((attrs & HFS_VOL_UNMOUNTED_BIT) == 0U) {
        return -EROFS;
    }
    return 0;
}

int aex_hfs_slice_can_rw(const aex_slice_t *sl) {
    uint8_t vh[512];
    if (!sl || aex_slice_read(sl, 1024ULL, sizeof(vh), vh) != 0) return 0;
    uint16_t sig = aex_be16(vh);
    /* Refuse Classic HFS ('BD') and HFS-wrapped HFS+ in RW mode. */
    if (sig != 0x482BU && sig != 0x4858U) return 0;
    uint32_t bsz = aex_be32(vh + 40U);
    uint32_t total_blks = aex_be32(vh + 44U);
    if (bsz < 512U || (bsz & (bsz - 1U)) != 0U || total_blks < 4U || (uint64_t)total_blks > (1ULL << 29)) {
        return 0;
    }
    if (validate_hfsplus_journal_clean(vh) != 0) return 0;
    hfs_fork_t alloc_fork;
    parse_hfsplus_fork(vh + 112U, &alloc_fork);
    if (alloc_fork.logical_size == 0 || alloc_fork.total_blocks == 0) return 0;
    return 1;
}

int aex_hfs_has_priv_dir_data(const aex_t *h) {
    if (!h || h->kind != AEX_FS_HFSPLUS || !h->priv) return 0;
    const hfs_priv_t *hp = (const hfs_priv_t *)h->priv;
    return hp->priv_dir_data_cnid != 0U ? 1 : 0;
}

static int hfs_vh_sig_valid(const uint8_t vh[512]) {
    uint16_t sig = aex_be16(vh);
    if (sig == 0x482BU || sig == 0x4858U) {
        uint32_t bsz = aex_be32(vh + 40U);
        return (bsz >= 512U && (bsz & (bsz - 1U)) == 0U);
    }
    if (sig == 0x4244U) {
        uint32_t ablk_sz = aex_be32(vh + 20U);
        return (ablk_sz >= 512U && (ablk_sz % 512U) == 0U);
    }
    return 0;
}

static int hfs_read_vh_with_fallback(const aex_slice_t *sl, int allow_alt, uint8_t vh[512]) {
    if (aex_slice_read(sl, 1024ULL, 512U, vh) == 0 && hfs_vh_sig_valid(vh)) {
        return 0;
    }
    if (allow_alt && sl->size >= 4096ULL) {
        if (aex_slice_read(sl, sl->size - 1024ULL, 512U, vh) == 0 && hfs_vh_sig_valid(vh)) {
            return 0;
        }
    }
    return -EINVAL;
}

int aex_hfs_probe_slice(const aex_slice_t *sl, aex_fs_kind_t *out_kind, char *out_label, size_t label_cap) {
    uint8_t vh[512];
    if (hfs_read_vh_with_fallback(sl, 1, vh) != 0) return -EINVAL;
    uint16_t sig = aex_be16(vh);

    if (sig == 0x482BU || sig == 0x4858U) { /* 'H+' or 'HX' */
        if (out_kind) *out_kind = AEX_FS_HFSPLUS;
        if (out_label && label_cap > 0) out_label[0] = '\0';
        return 0;
    }

    if (sig == 0x4244U) { /* 'BD' Classic HFS or HFS-wrapped HFS+ */
        uint16_t embed_sig = aex_be16(vh + 124U);
        if (out_kind) *out_kind = (embed_sig == 0x482BU) ? AEX_FS_HFSPLUS : AEX_FS_HFS;
        if (out_label && label_cap > 0) {
            uint8_t nlen = vh[36];
            if (nlen > 27U) nlen = 27U;
            aex_macroman_to_utf8(vh + 37U, nlen, out_label, label_cap);
        }
        return 0;
    }

    return -EINVAL;
}

int aex_hfs_open(aex_t *h, int want_writable) {
    uint8_t vh[512];
    int rc = hfs_read_vh_with_fallback(&h->slice, !want_writable, vh);
    if (rc != 0) return rc;

    hfs_priv_t *hp = (hfs_priv_t *)calloc(1, sizeof(hfs_priv_t));
    if (!hp) return -ENOMEM;
    hp->vol_slice = h->slice;
    hp->next_cnid = 16U;

    uint16_t sig = aex_be16(vh);
    if (sig == 0x4244U && aex_be16(vh + 124U) == 0x482BU) {
        if (want_writable) {
            free(hp);
            return -EROFS;
        }
        uint16_t al_bl_st = aex_be16(vh + 28U);
        uint32_t al_blk_sz = aex_be32(vh + 20U);
        uint16_t emb_start = aex_be16(vh + 126U);
        uint16_t emb_cnt = aex_be16(vh + 128U);
        if (al_blk_sz < 512U || (al_blk_sz % 512U) != 0U) {
            free(hp);
            return -EINVAL;
        }
        uint64_t emb_off = (uint64_t)al_bl_st * 512ULL + (uint64_t)emb_start * (uint64_t)al_blk_sz;
        uint64_t emb_sz = (uint64_t)emb_cnt * (uint64_t)al_blk_sz;
        if (emb_sz < 2048ULL || emb_off > h->slice.size || emb_sz > h->slice.size - emb_off) {
            free(hp);
            return -EINVAL;
        }
        hp->vol_slice.offset += emb_off;
        hp->vol_slice.size = emb_sz;
        if (aex_slice_read(&hp->vol_slice, 1024ULL, sizeof(vh), vh) != 0) {
            free(hp);
            return -EIO;
        }
        sig = aex_be16(vh);
    }

    if (sig == 0x482BU || sig == 0x4858U) {
        memcpy(hp->vh_raw, vh, sizeof(vh));
        hp->is_classic = 0;
        hp->vh_attributes = aex_be32(vh + 4U);
        hp->file_count = aex_be32(vh + 32U);
        hp->folder_count = aex_be32(vh + 36U);
        hp->block_size = aex_be32(vh + 40U);
        hp->total_blocks = aex_be32(vh + 44U);
        hp->free_blocks = aex_be32(vh + 48U);
        hp->next_allocation = aex_be32(vh + 52U);
        uint32_t vh_next_cnid = aex_be32(vh + 64U);
        if (vh_next_cnid >= 16U) hp->next_cnid = vh_next_cnid;
        hp->write_count = aex_be32(vh + 68U);
        if (hp->block_size < 512U || (hp->block_size & (hp->block_size - 1U)) != 0 || hp->total_blocks < 4ULL) {
            free(hp);
            return -EINVAL;
        }
        parse_hfsplus_fork(vh + 112U, &hp->allocation_file);
        parse_hfsplus_fork(vh + 192U, &hp->extents_file);
        parse_hfsplus_fork(vh + 272U, &hp->catalog_file);
        parse_hfsplus_fork(vh + 352U, &hp->attrs_file);
        (void)read_btree_header(hp, 3U, &hp->extents_file, &hp->ext_node_size, &hp->ext_root_node, &hp->ext_first_leaf, &hp->ext_total_nodes, NULL, NULL);
        if (read_btree_header(hp, 4U, &hp->catalog_file, &hp->cat_node_size, &hp->cat_root_node, &hp->cat_first_leaf, &hp->cat_total_nodes, &hp->cat_bt_attrs, &hp->cat_max_key_len) != 0) {
            free(hp);
            return -EINVAL;
        }
        if (sig == 0x4858U) {
            uint8_t chdr[64];
            size_t got = 0;
            if (read_fork_bytes(hp, 4U, 0, &hp->catalog_file, 0, sizeof(chdr), chdr, &got) == 0 && got >= 52U) {
                hp->case_sensitive = (chdr[51] == 0xBCU) ? 1 : 0;
            }
        }
        (void)read_btree_header(hp, 8U, &hp->attrs_file, &hp->att_node_size, &hp->att_root_node, &hp->att_first_leaf, &hp->att_total_nodes, NULL, NULL);
        h->kind = AEX_FS_HFSPLUS;
    } else if (sig == 0x4244U) {
        if (want_writable) {
            free(hp);
            return -EROFS;
        }
        hp->is_classic = 1;
        hp->block_size = aex_be32(vh + 20U);
        hp->total_blocks = aex_be16(vh + 18U);
        hp->free_blocks = aex_be16(vh + 34U);
        hp->alloc_base_off = (uint64_t)aex_be16(vh + 28U) * 512ULL;
        if (hp->block_size < 512U || (hp->block_size % 512U) != 0) {
            free(hp);
            return -EINVAL;
        }
        uint8_t nlen = vh[36];
        if (nlen > 27U) nlen = 27U;
        aex_macroman_to_utf8(vh + 37U, nlen, h->vol_name, sizeof(h->vol_name));

        parse_classic_ext_rec(vh + 134U, aex_be32(vh + 130U), hp->block_size, &hp->extents_file);
        parse_classic_ext_rec(vh + 150U, aex_be32(vh + 146U), hp->block_size, &hp->catalog_file);
        (void)read_btree_header(hp, 3U, &hp->extents_file, &hp->ext_node_size, &hp->ext_root_node, &hp->ext_first_leaf, &hp->ext_total_nodes, NULL, NULL);
        if (read_btree_header(hp, 4U, &hp->catalog_file, &hp->cat_node_size, &hp->cat_root_node, &hp->cat_first_leaf, &hp->cat_total_nodes, NULL, NULL) != 0) {
            free(hp);
            return -EINVAL;
        }
        h->kind = AEX_FS_HFS;
    } else {
        free(hp);
        return -EINVAL;
    }

    rc = load_catalog_leaves(hp, h->vol_name, sizeof(h->vol_name));
    if (rc != 0) {
        hfs_close_priv(hp);
        return rc;
    }
    if (!h->vol_name[0]) snprintf(h->vol_name, sizeof(h->vol_name), "Apple HFS Volume");

    if (want_writable) {
        if (!aex_stream_can_write(hp->vol_slice.parent) ||
            hp->priv_dir_data_cnid != 0U ||
            find_child_raw(hp, 2U, "Backups.backupdb") != NULL) {
            hfs_close_priv(hp);
            return -EROFS;
        }
        rc = validate_hfsplus_journal_clean(vh);
        if (rc != 0) {
            hfs_close_priv(hp);
            return rc;
        }
        if (hp->total_blocks > (1ULL << 29)) {
            hfs_close_priv(hp);
            return -ENOMEM;
        }
        hp->alloc_bitmap_len = (size_t)((hp->total_blocks + 7ULL) / 8ULL);
        hp->alloc_bitmap = (uint8_t *)calloc(1, hp->alloc_bitmap_len);
        if (!hp->alloc_bitmap) {
            hfs_close_priv(hp);
            return -ENOMEM;
        }
        if (hp->allocation_file.logical_size > 0 && hp->allocation_file.total_blocks > 0) {
            size_t got = 0;
            size_t want_bm = hp->alloc_bitmap_len;
            if ((uint64_t)want_bm > hp->allocation_file.logical_size) want_bm = (size_t)hp->allocation_file.logical_size;
            rc = read_fork_bytes(hp, 6U, 0, &hp->allocation_file, 0ULL, want_bm, hp->alloc_bitmap, &got);
            if (rc != 0) {
                hfs_close_priv(hp);
                return rc;
            }
        } else {
            hfs_close_priv(hp);
            return -EROFS;
        }
        hp->writable = 1;
        h->writable = 1;
    }

    h->ops = &g_hfs_ops;
    h->priv = hp;
    return 0;
}
