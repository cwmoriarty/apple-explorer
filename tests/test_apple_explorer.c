#define _DARWIN_C_SOURCE
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "../src/aex_internal.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define APFS_NX_MAGIC  0x4253584EU
#define APFS_VOL_MAGIC 0x42535041U

#ifdef _WIN32
#include <direct.h>
#define MKDIR_P(p) _mkdir(p)
#else
#include <unistd.h>
#define MKDIR_P(p) mkdir(p, 0755)
#endif

static void put_be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put_be32(uint8_t *p, uint32_t v) { p[0]=(uint8_t)(v>>24); p[1]=(uint8_t)(v>>16); p[2]=(uint8_t)(v>>8); p[3]=(uint8_t)v; }
static void put_be64(uint8_t *p, uint64_t v) { put_be32(p, (uint32_t)(v >> 32)); put_be32(p + 4, (uint32_t)v); }
static void put_le16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put_le32(uint8_t *p, uint32_t v) { p[0]=(uint8_t)v; p[1]=(uint8_t)(v>>8); p[2]=(uint8_t)(v>>16); p[3]=(uint8_t)(v>>24); }
static void put_le64(uint8_t *p, uint64_t v) { put_le32(p, (uint32_t)v); put_le32(p + 4, (uint32_t)(v >> 32)); }

/* Build a minimal valid Classic HFS ('BD') image in memory */
static void build_classic_hfs_image(uint8_t *img, size_t img_len) {
    memset(img, 0, img_len);
    uint8_t *mdb = img + 1024U;
    put_be16(mdb + 0U, 0x4244U);  /* 'BD' */
    put_be16(mdb + 18U, 64U);     /* drNmAlBlks */
    put_be32(mdb + 20U, 512U);    /* drAlBlkSiz = 512 */
    put_be16(mdb + 28U, 4U);      /* drAlBlSt = sector 4 (offset 2048) */
    put_be16(mdb + 34U, 40U);     /* drFreeBks */
    mdb[36] = 9U;
    memcpy(mdb + 37U, "RetroMac9", 9U);

    /* Catalog file: 2 nodes of 512B = 1024B at alloc block 0 (offset 2048) */
    put_be32(mdb + 146U, 1024U);
    put_be16(mdb + 150U, 0U);
    put_be16(mdb + 152U, 2U);

    /* Node 0 (offset 2048): BTHeaderNode (nodeSize=512, firstLeaf=1) */
    uint8_t *n0 = img + 2048U;
    n0[8] = 1; /* header node */
    put_be16(n0 + 10U, 1U);
    put_be32(n0 + 14U + 10U, 1U); /* firstLeafNode = 1 */
    put_be16(n0 + 14U + 18U, 512U);
    put_be16(n0 + 510U, 14U);

    /* Node 1 (offset 2560): Leaf node with root folder (CNID 2) and /ReadMe.txt (CNID 16, alloc blk 2 = offset 3072) */
    uint8_t *n1 = img + 2560U;
    n1[8] = (uint8_t)-1; /* leaf */
    put_be16(n1 + 10U, 2U);

    /* Record 0 at +14: root folder (parent 1, name "RetroMac9") */
    size_t r0 = 14U;
    n1[r0 + 0U] = 6U + 9U;
    put_be32(n1 + r0 + 2U, 1U);
    n1[r0 + 6U] = 9U;
    memcpy(n1 + r0 + 7U, "RetroMac9", 9U);
    size_t d0 = r0 + ((1U + 15U + 1U) & ~1U); /* 30 */
    n1[d0 + 0U] = 1U; /* folder */
    put_be32(n1 + d0 + 6U, 2U); /* CNID 2 */

    /* Record 1 at +110: /ReadMe.txt (parent 2, CNID 16, data "Welcome to Classic HFS!" at alloc blk 2, rsrc "RSRC!" at alloc blk 3) */
    size_t r1 = 110U;
    n1[r1 + 0U] = 6U + 10U;
    put_be32(n1 + r1 + 2U, 2U);
    n1[r1 + 6U] = 10U;
    memcpy(n1 + r1 + 7U, "ReadMe.txt", 10U);
    size_t d1 = r1 + 18U;
    n1[d1 + 0U] = 2U; /* file */
    put_be32(n1 + d1 + 20U, 16U); /* fileID */
    const char *msg = "Welcome to Classic HFS!";
    const char *rsrc = "RSRC_FORK_BYTES";
    put_be32(n1 + d1 + 26U, (uint32_t)strlen(msg));
    put_be32(n1 + d1 + 36U, (uint32_t)strlen(rsrc));
    put_be16(n1 + d1 + 74U, 2U); put_be16(n1 + d1 + 76U, 1U); /* data extent: blk 2, cnt 1 */
    put_be16(n1 + d1 + 86U, 3U); put_be16(n1 + d1 + 88U, 1U); /* rsrc extent: blk 3, cnt 1 */

    put_be16(n1 + 510U, (uint16_t)r0);
    put_be16(n1 + 508U, (uint16_t)r1);

    memcpy(img + 2048U + 2U * 512U, msg, strlen(msg));
    memcpy(img + 2048U + 3U * 512U, rsrc, strlen(rsrc));
}

/* Helper to write an HFS+ Catalog key (UTF-16BE ASCII) and return data start offset */
static size_t write_hfsp_cat_key(uint8_t *node, size_t roff, uint32_t parent_id, const uint16_t *u16, size_t nchars) {
    uint16_t klen = (uint16_t)(6U + nchars * 2U);
    put_be16(node + roff, klen);
    put_be32(node + roff + 2U, parent_id);
    put_be16(node + roff + 6U, (uint16_t)nchars);
    for (size_t i = 0; i < nchars; i++) put_be16(node + roff + 8U + i * 2U, u16[i]);
    return roff + 2U + klen;
}

static size_t ascii_to_u16(const char *s, uint16_t *out) {
    size_t n = strlen(s);
    for (size_t i = 0; i < n; i++) out[i] = (uint8_t)s[i];
    return n;
}

/* Build an HFS+ image containing Backups.backupdb directory hard links AND decmpfs compressed file */
static void build_hfsplus_time_machine_image(uint8_t *img, size_t img_len) {
    memset(img, 0, img_len);
    const uint32_t bsz = 4096U;
    uint8_t *vh = img + 1024U;
    put_be16(vh + 0U, 0x482BU); /* 'H+' */
    put_be16(vh + 2U, 4U);
    put_be32(vh + 40U, bsz);
    put_be32(vh + 44U, (uint32_t)(img_len / bsz));
    put_be32(vh + 48U, 10U);

    /* Catalog file at blocks 2..3 (nodeSize = 4096, node 0 = blk 2, node 1 = blk 3) */
    put_be64(vh + 272U + 0U, 8192ULL);
    put_be32(vh + 272U + 12U, 2U);
    put_be32(vh + 272U + 16U, 2U);
    put_be32(vh + 272U + 20U, 2U);

    /* Attributes file at blocks 4..5 (nodeSize = 4096, node 0 = blk 4, node 1 = blk 5) */
    put_be64(vh + 352U + 0U, 8192ULL);
    put_be32(vh + 352U + 12U, 2U);
    put_be32(vh + 352U + 16U, 4U);
    put_be32(vh + 352U + 20U, 2U);

    /* Catalog Node 0 (Header) */
    uint8_t *cn0 = img + 2U * bsz;
    cn0[8] = 1;
    put_be16(cn0 + 10U, 1U);
    put_be32(cn0 + 14U + 10U, 1U);
    put_be16(cn0 + 14U + 18U, 4096U);
    put_be16(cn0 + 4094U, 14U);

    /* Catalog Node 1 (Leaf) */
    uint8_t *cn1 = img + 3U * bsz;
    cn1[8] = (uint8_t)-1;
    uint16_t rec_offs[16];
    uint16_t rc = 0;
    size_t cur = 14U;
    uint16_t u16[64];
    size_t ulen = 0;

    /* 0: Root folder CNID 2 ("TimeMachineHD") */
    rec_offs[rc++] = (uint16_t)cur;
    ulen = ascii_to_u16("TimeMachineHD", u16);
    cur = write_hfsp_cat_key(cn1, cur, 1U, u16, ulen);
    put_be16(cn1 + cur, 1U); put_be32(cn1 + cur + 8U, 2U);
    cur += 88U;

    /* 1: "\0\0\0\0HFS+ Private Directory Data\r" (CNID 20, parent 2) */
    rec_offs[rc++] = (uint16_t)cur;
    static const char pdd_suf[] = "HFS+ Private Directory Data\r";
    memset(u16, 0, sizeof(u16));
    for (size_t i = 0; i < sizeof(pdd_suf) - 1U; i++) u16[4U + i] = (uint8_t)pdd_suf[i];
    cur = write_hfsp_cat_key(cn1, cur, 2U, u16, 4U + sizeof(pdd_suf) - 1U);
    put_be16(cn1 + cur, 1U); put_be32(cn1 + cur + 8U, 20U);
    cur += 88U;

    /* 2: "Backups.backupdb" (CNID 30, parent 2) */
    rec_offs[rc++] = (uint16_t)cur;
    ulen = ascii_to_u16("Backups.backupdb", u16);
    cur = write_hfsp_cat_key(cn1, cur, 2U, u16, ulen);
    put_be16(cn1 + cur, 1U); put_be32(cn1 + cur + 8U, 30U);
    cur += 88U;

    /* 3: "MacBookPro" (CNID 31, parent 30) */
    rec_offs[rc++] = (uint16_t)cur;
    ulen = ascii_to_u16("MacBookPro", u16);
    cur = write_hfsp_cat_key(cn1, cur, 30U, u16, ulen);
    put_be16(cn1 + cur, 1U); put_be32(cn1 + cur + 8U, 31U);
    cur += 88U;

    /* 4: "2026-11-24-090000" (CNID 32, parent 31) */
    rec_offs[rc++] = (uint16_t)cur;
    ulen = ascii_to_u16("2026-11-24-090000", u16);
    cur = write_hfsp_cat_key(cn1, cur, 31U, u16, ulen);
    put_be16(cn1 + cur, 1U); put_be32(cn1 + cur + 8U, 32U);
    cur += 88U;

    /* 5: Directory hard-link stub "Documents" inside 2026-11-24-090000 (CNID 33, parent 32 -> special_inum=777, 'fldr'/'hlnk') */
    rec_offs[rc++] = (uint16_t)cur;
    ulen = ascii_to_u16("Documents", u16);
    cur = write_hfsp_cat_key(cn1, cur, 32U, u16, ulen);
    put_be16(cn1 + cur, 2U); /* File record acting as directory hard link */
    put_be32(cn1 + cur + 8U, 33U);
    put_be16(cn1 + cur + 42U, 0100444);
    put_be32(cn1 + cur + 44U, 777U);        /* special.iNodeNum = 777 */
    put_be32(cn1 + cur + 48U, 0x666C6472U); /* 'fldr' */
    put_be32(cn1 + cur + 52U, 0x686C6E6BU); /* 'hlnk' */
    cur += 248U;

    /* 6: Target shared directory "dir_777" inside Private Directory Data (CNID 50, parent 20) */
    rec_offs[rc++] = (uint16_t)cur;
    ulen = ascii_to_u16("dir_777", u16);
    cur = write_hfsp_cat_key(cn1, cur, 20U, u16, ulen);
    put_be16(cn1 + cur, 1U); put_be32(cn1 + cur + 8U, 50U);
    cur += 88U;

    /* 7: File "budget.txt" inside dir_777 (CNID 51, parent 50, UF_COMPRESSED inline decmpfs!) */
    rec_offs[rc++] = (uint16_t)cur;
    ulen = ascii_to_u16("budget.txt", u16);
    cur = write_hfsp_cat_key(cn1, cur, 50U, u16, ulen);
    put_be16(cn1 + cur, 2U);
    put_be32(cn1 + cur + 8U, 51U);
    cn1[cur + 41U] = 0x20U; /* UF_COMPRESSED */
    put_be16(cn1 + cur + 42U, 0100644);
    cur += 248U;

    put_be16(cn1 + 10U, rc);
    for (uint16_t i = 0; i < rc; i++) {
        put_be16(cn1 + 4096U - 2U * (i + 1U), rec_offs[i]);
    }

    /* Attributes B-tree Node 0 & Node 1: inline com.apple.decmpfs for CNID 51 */
    uint8_t *an0 = img + 4U * bsz;
    an0[8] = 1;
    put_be16(an0 + 10U, 1U);
    put_be32(an0 + 14U + 10U, 1U);
    put_be16(an0 + 14U + 18U, 4096U);
    put_be16(an0 + 4094U, 14U);

    uint8_t *an1 = img + 5U * bsz;
    an1[8] = (uint8_t)-1;
    put_be16(an1 + 10U, 1U);
    size_t aoff = 14U;
    ulen = ascii_to_u16("com.apple.decmpfs", u16);
    uint16_t aklen = (uint16_t)(12U + ulen * 2U);
    put_be16(an1 + aoff, aklen);
    put_be32(an1 + aoff + 4U, 51U); /* fileID = 51 */
    put_be16(an1 + aoff + 12U, (uint16_t)ulen);
    for (size_t i = 0; i < ulen; i++) put_be16(an1 + aoff + 14U + i * 2U, u16[i]);

    const char *plain_budget = "Recovered Time Machine Q4 Budget: $42,000";
    size_t pblen = strlen(plain_budget);
    uint8_t *aval = an1 + aoff + 2U + aklen;
    put_be32(aval + 0U, 0x00000010U); /* kHFSPlusAttrInlineData */
    put_be32(aval + 12U, (uint32_t)(16U + 1U + pblen));
    put_le32(aval + 16U, 0x636D7066U); /* 'cmpf' */
    put_le32(aval + 20U, 3U);          /* inline zlib / 0xFF uncompressed */
    put_le64(aval + 24U, pblen);
    aval[32] = 0xFFU;                  /* uncompressed inline marker */
    memcpy(aval + 33U, plain_budget, pblen);
    put_be16(an1 + 4094U, (uint16_t)aoff);
}

/* Seal an APFS 4096-byte block with Fletcher-64 checksum */
static void seal_apfs_block(uint8_t *blk, uint64_t oid, uint64_t xid, uint32_t otype, uint32_t osubtype) {
    put_le64(blk + 8U, oid);
    put_le64(blk + 16U, xid);
    put_le32(blk + 24U, otype);
    put_le32(blk + 28U, osubtype);
    put_le64(blk + 0U, aex_fletcher64(blk, 4096U));
}

/* Write a variable-KV APFS leaf B-tree record into a 4096-byte root+leaf node */
typedef struct {
    uint8_t *blk;
    uint16_t count;
    uint16_t key_cur;
    uint16_t val_cur; /* offset from val_end (4096 - 40 = 4056) growing downward */
} apfs_leaf_builder_t;

static void apfs_leaf_init(apfs_leaf_builder_t *b, uint8_t *blk) {
    memset(blk, 0, 4096U);
    b->blk = blk;
    b->count = 0;
    put_le16(blk + 32U, 0x0001U | 0x0002U); /* BTNODE_ROOT | BTNODE_LEAF */
    put_le16(blk + 40U, 0U);
    put_le16(blk + 42U, 256U); /* 32 variable KV TOC entries * 8B */
    b->key_cur = 0U;
    b->val_cur = 0U;
}

static void apfs_leaf_add(apfs_leaf_builder_t *b, const void *k, uint16_t klen, const void *v, uint16_t vlen) {
    size_t key_base = 56U + 256U;
    size_t val_end = 4096U - 40U;
    b->val_cur = (uint16_t)(b->val_cur + vlen);
    memcpy(b->blk + key_base + b->key_cur, k, klen);
    memcpy(b->blk + (val_end - b->val_cur), v, vlen);
    size_t tpos = 56U + (size_t)b->count * 8U;
    put_le16(b->blk + tpos + 0U, b->key_cur);
    put_le16(b->blk + tpos + 2U, klen);
    put_le16(b->blk + tpos + 4U, b->val_cur);
    put_le16(b->blk + tpos + 6U, vlen);
    b->key_cur = (uint16_t)(b->key_cur + klen);
    b->count++;
    put_le32(b->blk + 36U, b->count);
}

/* Build an APFS image with Time Machine role, live FS tree (xid 20), and historical snapshot (xid 10) */
static void build_apfs_snapshot_image(uint8_t *img, size_t img_len) {
    memset(img, 0, img_len);
    const uint32_t bsz = 4096U;

    /* Block layout:
       0: NXSB (xid 20)
       1: Container OMAP phys -> tree at block 2
       2: Container OMAP root+leaf B-tree (oid 100 -> block 3 APSB live)
       3: Live APSB (role=0x0080 TimeMachine, xid 20, vol_omap=4, root_tree_oid=200, snap_meta_tree=8)
       4: Volume OMAP phys -> tree at block 5
       5: Volume OMAP root+leaf B-tree:
            (oid=200, xid=10) -> block 6 (snapshot FS root tree!)
            (oid=200, xid=20) -> block 7 (live FS root tree!)
       6: Snapshot FS B-tree (xid 10): / (ino 2) -> note.txt (ino 16) -> block 10 ("Snapshot v1 content")
       7: Live FS B-tree (xid 20):     / (ino 2) -> note.txt (ino 16) -> block 11 ("Live v2 content")
       8: Snapshot Metadata B-tree:    xid=10 -> sblock_oid=9, name="com.apple.TimeMachine.2026-11-24-103000.backup"
       9: Frozen Snapshot APSB (xid 10, vol_omap=4, root_tree_oid=200)
       10: Data block for snapshot v1
       11: Data block for live v2
    */
    uint8_t *nxsb = img + 0U * bsz;
    put_le32(nxsb + 32U, APFS_NX_MAGIC);
    put_le32(nxsb + 36U, bsz);
    put_le64(nxsb + 40U, img_len / bsz);
    put_le64(nxsb + 160U, 1ULL);   /* nx_omap_oid = block 1 */
    put_le64(nxsb + 184U, 100ULL); /* nx_fs_oid[0] = virtual oid 100 */
    seal_apfs_block(nxsb, 1ULL, 20ULL, 0x80000001U, 0U);

    /* Block 1: Container OMAP */
    uint8_t *comap = img + 1U * bsz;
    put_le64(comap + 48U, 2ULL);
    seal_apfs_block(comap, 1ULL, 20ULL, 0x0000000BU, 0U);

    /* Block 2: Container OMAP B-tree (fixed KV) */
    uint8_t *cot = img + 2U * bsz;
    put_le16(cot + 32U, 0x0001U | 0x0002U | 0x0004U);
    put_le32(cot + 36U, 1U);
    put_le16(cot + 42U, 64U);
    put_le16(cot + 56U, 0U);
    put_le16(cot + 58U, 16U);
    put_le64(cot + 56U + 64U + 0U, 100ULL);
    put_le64(cot + 56U + 64U + 8U, 20ULL);
    put_le64(cot + (4056U - 16U) + 8U, 3ULL); /* paddr = 3 */
    seal_apfs_block(cot, 2ULL, 20ULL, 0x40000002U, 0x0000000BU);

    /* Block 3 (Live APSB) and Block 9 (Snapshot APSB) */
    for (int is_snap = 0; is_snap < 2; is_snap++) {
        uint8_t *apsb = img + (is_snap ? 9U : 3U) * bsz;
        put_le32(apsb + 32U, APFS_VOL_MAGIC);
        put_le64(apsb + 56U, 0x01ULL); /* case-insensitive */
        put_le64(apsb + 88U, 12ULL);
        put_le64(apsb + 128U, 4ULL);   /* apfs_omap_oid = block 4 */
        put_le64(apsb + 136U, 200ULL); /* apfs_root_tree_oid = virtual 200 */
        if (!is_snap) {
            put_le64(apsb + 152U, 8ULL); /* snap_meta_tree_oid = block 8 */
            put_le64(apsb + 216U, 1ULL); /* 1 snapshot */
        }
        put_le64(apsb + 264U, 0x01ULL); /* APFS_FS_UNENCRYPTED */
        strcpy((char *)(apsb + 704U), "TMBackupAPFS");
        put_le16(apsb + 964U, 0x0080U); /* APFS_VOL_ROLE_BACKUP */
        seal_apfs_block(apsb, 100ULL, is_snap ? 10ULL : 20ULL, 0x4000000DU, 0U);
    }

    /* Block 4: Volume OMAP */
    uint8_t *vomap = img + 4U * bsz;
    put_le64(vomap + 48U, 5ULL);
    seal_apfs_block(vomap, 4ULL, 20ULL, 0x0000000BU, 0U);

    /* Block 5: Volume OMAP B-tree with 2 entries: (200, 10)->6 and (200, 20)->7 */
    uint8_t *vot = img + 5U * bsz;
    put_le16(vot + 32U, 0x0001U | 0x0002U | 0x0004U);
    put_le32(vot + 36U, 2U);
    put_le16(vot + 42U, 64U);
    /* Entry 0: (200, 10) -> block 6 */
    put_le16(vot + 56U + 0U, 0U);
    put_le16(vot + 56U + 2U, 16U);
    put_le64(vot + 120U + 0U, 200ULL);
    put_le64(vot + 120U + 8U, 10ULL);
    put_le64(vot + (4056U - 16U) + 8U, 6ULL);
    /* Entry 1: (200, 20) -> block 7 */
    put_le16(vot + 56U + 4U, 16U);
    put_le16(vot + 56U + 6U, 32U);
    put_le64(vot + 120U + 16U, 200ULL);
    put_le64(vot + 120U + 24U, 20ULL);
    put_le64(vot + (4056U - 32U) + 8U, 7ULL);
    seal_apfs_block(vot, 5ULL, 20ULL, 0x40000002U, 0x0000000BU);

    /* Blocks 6 & 7: Snapshot FS B-tree (xid 10) and Live FS B-tree (xid 20) */
    const char *v1_str = "Snapshot v1 content";
    const char *v2_str = "Live v2 updated content";
    memcpy(img + 10U * bsz, v1_str, strlen(v1_str));
    memcpy(img + 11U * bsz, v2_str, strlen(v2_str));

    for (int pass = 0; pass < 2; pass++) {
        uint8_t *fblk = img + (pass == 0 ? 6U : 7U) * bsz;
        const char *txt = (pass == 0) ? v1_str : v2_str;
        uint64_t dblk = (pass == 0) ? 10ULL : 11ULL;
        apfs_leaf_builder_t lb;
        apfs_leaf_init(&lb, fblk);

        /* Record 0: Root inode (oid=2, type=3 INODE) */
        uint8_t ik[8], iv[92];
        put_le64(ik, (3ULL << 60) | 2ULL);
        memset(iv, 0, sizeof(iv));
        put_le64(iv + 0U, 1ULL);
        put_le64(iv + 8U, 2ULL);
        put_le32(iv + 56U, 1U);
        put_le16(iv + 80U, 0040755);
        apfs_leaf_add(&lb, ik, 8U, iv, sizeof(iv));

        /* Record 1: Root dir_rec "note.txt" -> ino 16 (oid=2, type=9 DIR_REC) */
        uint8_t dk[21], dv[18];
        put_le64(dk, (9ULL << 60) | 2ULL);
        put_le32(dk + 8U, 9U); /* hashed drec key: nlen=9 including NUL */
        memcpy(dk + 12U, "note.txt", 9U);
        memset(dv, 0, sizeof(dv));
        put_le64(dv + 0U, 16ULL);
        put_le16(dv + 16U, 8U); /* DT_REG */
        apfs_leaf_add(&lb, dk, sizeof(dk), dv, sizeof(dv));

        /* Record 2: File inode 16 with INO_EXT_TYPE_DSTREAM (oid=16, type=3 INODE) */
        uint8_t fik[8], fiv[92 + 4 + 4 + 40];
        put_le64(fik, (3ULL << 60) | 16ULL);
        memset(fiv, 0, sizeof(fiv));
        put_le64(fiv + 0U, 2ULL);
        put_le64(fiv + 8U, 16ULL);
        put_le32(fiv + 56U, 1U);
        put_le16(fiv + 80U, 0100644);
        put_le16(fiv + 92U, 1U);  /* xf_num_exts = 1 */
        put_le16(fiv + 94U, 40U);
        fiv[96] = 8U;             /* INO_EXT_TYPE_DSTREAM */
        put_le16(fiv + 98U, 40U);
        put_le64(fiv + 100U, strlen(txt)); /* dstream.size */
        put_le64(fiv + 108U, 4096ULL);
        apfs_leaf_add(&lb, fik, 8U, fiv, sizeof(fiv));

        /* Record 3: File extent for private_id=16 (oid=16, type=8 FILE_EXTENT) */
        uint8_t ek[16], ev[24];
        put_le64(ek + 0U, (8ULL << 60) | 16ULL);
        put_le64(ek + 8U, 0ULL);
        put_le64(ev + 0U, 4096ULL);
        put_le64(ev + 8U, dblk);
        put_le64(ev + 16U, 0ULL);
        apfs_leaf_add(&lb, ek, sizeof(ek), ev, sizeof(ev));

        seal_apfs_block(fblk, 200ULL, pass == 0 ? 10ULL : 20ULL, 0x00000002U, 0x0000000EU);
    }

    /* Block 8: Snapshot Metadata B-tree (oid=10, type=1 SNAP_METADATA) */
    uint8_t *sm = img + 8U * bsz;
    apfs_leaf_builder_t slb;
    apfs_leaf_init(&slb, sm);
    const char *sname = "com.apple.TimeMachine.2026-11-24-103000.backup";
    uint16_t snlen = (uint16_t)(strlen(sname) + 1U);
    uint8_t sk[8];
    uint8_t sv[128];
    put_le64(sk, (1ULL << 60) | 10ULL);
    memset(sv, 0, sizeof(sv));
    put_le64(sv + 8U, 9ULL); /* sblock_oid = block 9 */
    put_le64(sv + 16U, 1732450000ULL * 1000000000ULL);
    put_le16(sv + 48U, snlen);
    memcpy(sv + 50U, sname, snlen);
    apfs_leaf_add(&slb, sk, 8U, sv, (uint16_t)(50U + snlen));
    seal_apfs_block(sm, 8ULL, 20ULL, 0x00000002U, 0x00000010U);
}

static int mem_read_cb(void *ctx, uint64_t off, size_t len, void *buf) {
    const uint8_t *base = (const uint8_t *)ctx;
    memcpy(buf, base + off, len);
    return 0;
}

typedef struct {
    uint8_t *buf;
    size_t   cap;
} rw_mem_t;

static int rw_mem_read_cb(void *ctx, uint64_t off, size_t len, void *buf) {
    const rw_mem_t *m = (const rw_mem_t *)ctx;
    if (off > m->cap || len > m->cap - (size_t)off) return -EIO;
    memcpy(buf, m->buf + (size_t)off, len);
    return 0;
}

static int rw_mem_write_cb(void *ctx, uint64_t off, size_t len, const void *buf) {
    rw_mem_t *m = (rw_mem_t *)ctx;
    if (off > m->cap || len > m->cap - (size_t)off) return -EIO;
    memcpy(m->buf + (size_t)off, buf, len);
    return 0;
}

/* Build a clean unmounted writable HFS+ image with AllocationFile bitmap */
static void build_writable_hfsplus_image(uint8_t *img, size_t img_len) {
    memset(img, 0, img_len);
    const uint32_t bsz = 4096U;
    const uint32_t total_blks = (uint32_t)(img_len / bsz);

    uint8_t *vh = img + 1024U;
    put_be16(vh + 0U, 0x482BU); /* 'H+' */
    put_be16(vh + 2U, 4U);
    put_be32(vh + 4U, 0x00000100U); /* kHFSVolumeUnmountedBit */
    put_be32(vh + 32U, 0U); /* fileCount */
    put_be32(vh + 36U, 0U); /* folderCount */
    put_be32(vh + 40U, bsz);
    put_be32(vh + 44U, total_blks);
    put_be32(vh + 48U, total_blks - 6U); /* blocks 0..4 and last block allocated */
    put_be32(vh + 52U, 5U);  /* nextAllocation */
    put_be32(vh + 64U, 16U); /* nextCatalogID */

    /* AllocationFile at block 1 (4096B = covers up to 32768 blocks) */
    put_be64(vh + 112U + 0U, bsz);
    put_be32(vh + 112U + 12U, 1U);
    put_be32(vh + 112U + 16U, 1U);
    put_be32(vh + 112U + 20U, 1U);

    uint8_t *bm = img + 1U * bsz;
    bm[0] = 0xF8U; /* blocks 0, 1, 2, 3, 4 allocated */
    uint32_t last_blk = total_blks - 1U;
    bm[last_blk >> 3] |= (uint8_t)(0x80U >> (last_blk & 7U));

    /* CatalogFile at blocks 2..3 (2 nodes of 4096B) */
    put_be64(vh + 272U + 0U, 2ULL * bsz);
    put_be32(vh + 272U + 12U, 2U);
    put_be32(vh + 272U + 16U, 2U);
    put_be32(vh + 272U + 20U, 2U);

    /* Catalog Node 0 (Header) */
    uint8_t *cn0 = img + 2U * bsz;
    cn0[8] = 1; /* header */
    put_be16(cn0 + 10U, 1U);
    put_be16(cn0 + 14U + 0U, 1U);     /* treeDepth = 1 */
    put_be32(cn0 + 14U + 2U, 1U);     /* rootNode = 1 */
    put_be32(cn0 + 14U + 6U, 2U);     /* leafRecords = 2 */
    put_be32(cn0 + 14U + 10U, 1U);    /* firstLeafNode = 1 */
    put_be32(cn0 + 14U + 14U, 1U);    /* lastLeafNode = 1 */
    put_be16(cn0 + 14U + 18U, 4096U); /* nodeSize = 4096 */
    put_be16(cn0 + 14U + 20U, 516U);  /* maxKeyLength = 516 */
    put_be32(cn0 + 14U + 22U, 2U);    /* totalNodes = 2 */
    put_be32(cn0 + 14U + 26U, 0U);    /* freeNodes = 0 */
    put_be32(cn0 + 14U + 32U, 0x00000006U); /* kBTBigKeysMask | kBTVariableIndexKeysMask */
    put_be16(cn0 + 4094U, 14U);
    put_be16(cn0 + 4092U, 120U);

    /* Catalog Node 1 (Leaf): root folder (1, "WritableHFS") + root thread (2, "") */
    uint8_t *cn1 = img + 3U * bsz;
    cn1[8] = (uint8_t)-1;
    cn1[9] = 1U;
    put_be16(cn1 + 10U, 2U);

    uint16_t u16[32];
    size_t ulen = ascii_to_u16("WritableHFS", u16);
    size_t r0 = 14U;
    size_t d0 = write_hfsp_cat_key(cn1, r0, 1U, u16, ulen);
    put_be16(cn1 + d0 + 0U, 1U); /* folder */
    put_be32(cn1 + d0 + 8U, 2U); /* CNID 2 */
    put_be16(cn1 + d0 + 42U, 0040755U);
    size_t r1 = (d0 + 88U + 1U) & ~(size_t)1U;

    size_t d1 = write_hfsp_cat_key(cn1, r1, 2U, u16, 0U);
    put_be16(cn1 + d1 + 0U, 3U); /* folder thread */
    put_be32(cn1 + d1 + 4U, 1U); /* parentID = 1 */
    put_be16(cn1 + d1 + 8U, (uint16_t)ulen);
    for (size_t i = 0; i < ulen; i++) put_be16(cn1 + d1 + 10U + i * 2U, u16[i]);
    size_t free_off = (d1 + 10U + ulen * 2U + 1U) & ~(size_t)1U;

    put_be16(cn1 + 4094U, (uint16_t)r0);
    put_be16(cn1 + 4092U, (uint16_t)r1);
    put_be16(cn1 + 4090U, (uint16_t)free_off);

    /* Alternate VolumeHeader at img_len - 1024 */
    memcpy(img + img_len - 1024U, vh, 512U);
}

/* Base64 encoder for synthetic UDIF .dmg test */
static void b64_encode(const uint8_t *in, size_t len, char *out) {
    static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t p = 0;
    for (size_t i = 0; i < len; i += 3U) {
        uint32_t v = ((uint32_t)in[i]) << 16;
        if (i + 1U < len) v |= ((uint32_t)in[i + 1U]) << 8;
        if (i + 2U < len) v |= in[i + 2U];
        out[p++] = t[(v >> 18) & 63U];
        out[p++] = t[(v >> 12) & 63U];
        out[p++] = (i + 1U < len) ? t[(v >> 6) & 63U] : '=';
        out[p++] = (i + 2U < len) ? t[v & 63U] : '=';
    }
    out[p] = '\0';
}

int main(void) {
    printf("==> Running apple-explorer v%s test suite...\n", aex_version());

    /* 1. Classic HFS + Resource Fork */
    {
        size_t sz = 65536U;
        uint8_t *img = (uint8_t *)malloc(sz);
        build_classic_hfs_image(img, sz);

        aex_t *fs = NULL;
        assert(aex_open_io(mem_read_cb, img, sz, NULL, &fs) == 0);
        assert(aex_fs_kind(fs) == AEX_FS_HFS);
        assert(strcmp(aex_volume_name(fs), "RetroMac9") == 0);

        uint64_t ino = 0;
        assert(aex_lookup_path(fs, "/ReadMe.txt", &ino) == 0);
        char buf[64] = "";
        size_t got = 0;
        assert(aex_read(fs, ino, 0, sizeof(buf), buf, &got) == 0);
        assert(strcmp(buf, "Welcome to Classic HFS!") == 0);

        char rbuf[64] = "";
        assert(aex_read_rsrc(fs, ino, 0, sizeof(rbuf), rbuf, &got) == 0);
        assert(strcmp(rbuf, "RSRC_FORK_BYTES") == 0);
        aex_close(fs);

        /* Wrap Classic HFS inside a UDIF .dmg ('koly' + 'mish' blkx) and test container unwrapping */
        const char *dmg_path = "test_udif_tmp.dmg";
        uint8_t mish[204 + 80];
        memset(mish, 0, sizeof(mish));
        put_be32(mish + 0U, 0x6D697368U);
        put_be64(mish + 16U, sz / 512U);
        put_be32(mish + 200U, 2U);
        put_be32(mish + 204U, 0x00000001U); /* raw run */
        put_be64(mish + 204U + 16U, sz / 512U);
        put_be64(mish + 204U + 32U, sz);
        put_be32(mish + 244U, 0xFFFFFFFFU); /* end */

        char mish_b64[1024];
        b64_encode(mish, sizeof(mish), mish_b64);
        char xml[2048];
        int xlen = snprintf(xml, sizeof(xml),
            "<?xml version=\"1.0\"?><plist><dict><key>resource-fork</key><dict>"
            "<key>blkx</key><array><dict><key>Data</key><data>%s</data></dict></array>"
            "</dict></dict></plist>", mish_b64);

        uint8_t koly[512];
        memset(koly, 0, sizeof(koly));
        memcpy(koly, "koly", 4U);
        put_be64(koly + 216U, sz);
        put_be64(koly + 224U, (uint64_t)xlen);
        put_be64(koly + 492U, sz / 512U);

        FILE *dfp = fopen(dmg_path, "wb");
        assert(dfp != NULL);
        assert(fwrite(img, 1U, sz, dfp) == sz);
        assert(fwrite(xml, 1U, (size_t)xlen, dfp) == (size_t)xlen);
        assert(fwrite(koly, 1U, 512U, dfp) == 512U);
        fclose(dfp);

        aex_probe_info_t pinfo;
        assert(aex_probe_path(dmg_path, NULL, &pinfo) == 0);
        assert(pinfo.container_kind == AEX_CONTAINER_UDIF_DMG);
        assert(pinfo.primary_fs == AEX_FS_HFS);
        remove(dmg_path);
        free(img);
        printf("  [PASS] Classic HFS + Resource Fork + UDIF .dmg container\n");
    }

    /* 2. HFS+ Backups.backupdb Directory Hard Links + decmpfs + .sparsebundle Container */
    {
        size_t sz = 65536U;
        uint8_t *img = (uint8_t *)malloc(sz);
        build_hfsplus_time_machine_image(img, sz);

        /* Write as a .sparsebundle directory (band-size = 16384, bands/0 and bands/1, omitting bands/2..3) */
        const char *sb_dir = "test_tm_tmp.sparsebundle";
        const char *bands_dir = "test_tm_tmp.sparsebundle/bands";
        MKDIR_P(sb_dir);
        MKDIR_P(bands_dir);

        FILE *pf = fopen("test_tm_tmp.sparsebundle/Info.plist", "wb");
        assert(pf != NULL);
        fprintf(pf,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<plist version=\"1.0\"><dict>\n"
            "  <key>band-size</key><integer>16384</integer>\n"
            "  <key>size</key><integer>%zu</integer>\n"
            "</dict></plist>\n", sz);
        fclose(pf);

        FILE *b0 = fopen("test_tm_tmp.sparsebundle/bands/0", "wb");
        assert(b0 != NULL);
        assert(fwrite(img, 1U, 16384U, b0) == 16384U);
        fclose(b0);
        FILE *b1 = fopen("test_tm_tmp.sparsebundle/bands/1", "wb");
        assert(b1 != NULL);
        assert(fwrite(img + 16384U, 1U, 16384U, b1) == 16384U);
        fclose(b1);

        aex_probe_info_t pinfo;
        assert(aex_probe_path(sb_dir, NULL, &pinfo) == 0);
        assert(pinfo.container_kind == AEX_CONTAINER_SPARSEBUNDLE);
        assert(pinfo.primary_fs == AEX_FS_HFSPLUS);
        assert(pinfo.has_backups_db == 1);

        aex_t *fs = NULL;
        assert(aex_open_path(sb_dir, NULL, &fs) == 0);

        uint64_t bfile_ino = 0;
        assert(aex_lookup_path(fs, "/Backups.backupdb/MacBookPro/2026-11-24-090000/Documents/budget.txt", &bfile_ino) == 0);

        char out[128] = "";
        size_t got = 0;
        assert(aex_read(fs, bfile_ino, 0, sizeof(out), out, &got) == 0);
        assert(strcmp(out, "Recovered Time Machine Q4 Budget: $42,000") == 0);

        assert(aex_extract_path(fs, "/Backups.backupdb/MacBookPro/2026-11-24-090000/Documents/budget.txt", "extracted_budget_tmp.txt") == 0);
        FILE *ef = fopen("extracted_budget_tmp.txt", "rb");
        assert(ef != NULL);
        char ebuf[128] = "";
        size_t er = fread(ebuf, 1U, sizeof(ebuf) - 1U, ef);
        fclose(ef);
        assert(er == strlen("Recovered Time Machine Q4 Budget: $42,000"));
        assert(strcmp(ebuf, "Recovered Time Machine Q4 Budget: $42,000") == 0);

        aex_close(fs);
        remove("extracted_budget_tmp.txt");
        remove("test_tm_tmp.sparsebundle/bands/0");
        remove("test_tm_tmp.sparsebundle/bands/1");
        remove("test_tm_tmp.sparsebundle/Info.plist");
        rmdir(bands_dir);
        rmdir(sb_dir);
        free(img);
        printf("  [PASS] HFS+ Backups.backupdb hard-link resolution + decmpfs + .sparsebundle\n");
    }

    /* 3. APFS Container + Snapshot Metadata B-tree + Time Machine /Backups Timeline */
    {
        size_t sz = 16U * 4096U;
        uint8_t *img = (uint8_t *)malloc(sz);
        build_apfs_snapshot_image(img, sz);

        aex_t *fs = NULL;
        assert(aex_open_io(mem_read_cb, img, sz, NULL, &fs) == 0);
        assert(aex_fs_kind(fs) == AEX_FS_APFS);
        assert(strcmp(aex_volume_name(fs), "TMBackupAPFS") == 0);

        aex_snapshot_desc_t snaps[8];
        size_t scnt = 0;
        assert(aex_list_snapshots(fs, snaps, 8U, &scnt) == 0);
        assert(scnt == 1U);

        uint64_t live_ino = 0, snap_ino = 0;
        assert(aex_lookup_path(fs, "/note.txt", &live_ino) == 0);
        assert(aex_lookup_path(fs, "/Backups/2026-11-24-103000/note.txt", &snap_ino) == 0);

        char lbuf[64] = "", sbuf[64] = "";
        size_t got = 0;
        assert(aex_read(fs, live_ino, 0, sizeof(lbuf), lbuf, &got) == 0);
        assert(strcmp(lbuf, "Live v2 updated content") == 0);

        assert(aex_read(fs, snap_ino, 0, sizeof(sbuf), sbuf, &got) == 0);
        assert(strcmp(sbuf, "Snapshot v1 content") == 0);
        aex_close(fs);
        free(img);
        printf("  [PASS] APFS Fletcher-64 checkpoints + snap_meta_tree + /Backups timeline\n");
    }

    /* 3b. Security regression: aex_extract_path must not follow pre-existing or extracted directory symlinks outside dest */
    {
        size_t sz = 65536U;
        uint8_t *img = (uint8_t *)malloc(sz);
        build_classic_hfs_image(img, sz);

        aex_t *fs = NULL;
        assert(aex_open_io(mem_read_cb, img, sz, NULL, &fs) == 0);

        const char *tbase = "/tmp/aex_sec_extract_test";
        char cmd[512];
        snprintf(cmd, sizeof(cmd), "rm -rf %s && mkdir -p %s/outside && ln -s outside %s/dest_link", tbase, tbase, tbase);
        assert(system(cmd) == 0);

        /* Extracting "/" into a symlink pointing to ../outside must NOT traverse through the symlink */
        char dest_link[256];
        snprintf(dest_link, sizeof(dest_link), "%s/dest_link", tbase);
        (void)aex_extract_path(fs, "/", dest_link);

        char escaped_file[256];
        snprintf(escaped_file, sizeof(escaped_file), "%s/outside/ReadMe.txt", tbase);
        struct stat st;
        assert(stat(escaped_file, &st) != 0);

        snprintf(cmd, sizeof(cmd), "rm -rf %s", tbase);
        (void)system(cmd);
        aex_close(fs);
        free(img);
        printf("  [PASS] Extraction symlink/directory traversal hardening\n");
    }

    /* 4. Audit Regressions: HFSX Case-Sensitive KeyCompareType (chdr[51]) & Fail-Closed RW Guards */
    {
        size_t sz = 128U * 4096U;
        uint8_t *img = (uint8_t *)malloc(sz);
        build_writable_hfsplus_image(img, sz);

        /* Convert to HFSX ('HX' = 0x4858) with binary case-sensitive keyCompareType = 0xBC at chdr[51] */
        put_be16(img + 1024U, 0x4858U);
        img[2U * 4096U + 50U] = 0x00U; /* btreeType = 0 */
        img[2U * 4096U + 51U] = 0xBCU; /* kHFSBinaryCompare */
        memcpy(img + sz - 1024U, img + 1024U, 512U);

        rw_mem_t rwm = { img, sz };
        aex_open_options_t rw_opts;
        memset(&rw_opts, 0, sizeof(rw_opts));
        rw_opts.writable = 1;

        aex_t *fs = NULL;
        assert(aex_open_io_rw(rw_mem_read_cb, rw_mem_write_cb, &rwm, sz, &rw_opts, &fs) == 0);
        uint64_t rino = aex_root_ino(fs);
        uint64_t lower_ino = 0, upper_ino = 0;
        assert(aex_create(fs, rino, "readme.txt", 0644, &lower_ino) == 0);
        /* On case-sensitive HFSX, README.txt must NOT collide with readme.txt */
        assert(aex_create(fs, rino, "README.txt", 0644, &upper_ino) == 0);
        assert(lower_ino != upper_ino);
        aex_close(fs);

        /* Fail-closed -EROFS checks on APFS, Classic HFS, Backups.backupdb, and dirty-journaled HFS+ */
        size_t apfs_sz = 16U * 4096U;
        uint8_t *apfs_img = (uint8_t *)malloc(apfs_sz);
        build_apfs_snapshot_image(apfs_img, apfs_sz);
        rw_mem_t apfs_rwm = { apfs_img, apfs_sz };
        assert(aex_open_io_rw(rw_mem_read_cb, rw_mem_write_cb, &apfs_rwm, apfs_sz, &rw_opts, &fs) == -EROFS);
        free(apfs_img);

        size_t chfs_sz = 65536U;
        uint8_t *chfs_img = (uint8_t *)malloc(chfs_sz);
        build_classic_hfs_image(chfs_img, chfs_sz);
        rw_mem_t chfs_rwm = { chfs_img, chfs_sz };
        assert(aex_open_io_rw(rw_mem_read_cb, rw_mem_write_cb, &chfs_rwm, chfs_sz, &rw_opts, &fs) == -EROFS);
        free(chfs_img);

        size_t tm_sz = 65536U;
        uint8_t *tm_img = (uint8_t *)malloc(tm_sz);
        build_hfsplus_time_machine_image(tm_img, tm_sz);
        rw_mem_t tm_rwm = { tm_img, tm_sz };
        assert(aex_open_io_rw(rw_mem_read_cb, rw_mem_write_cb, &tm_rwm, tm_sz, &rw_opts, &fs) == -EROFS);
        free(tm_img);

        /* Dirty journaled HFS+ (kHFSVolumeJournaledBit set, journal start != end) must fail with -EROFS */
        build_writable_hfsplus_image(img, sz);
        put_be32(img + 1024U + 4U, 0x00002100U); /* Journaled + Unmounted */
        put_be32(img + 1024U + 12U, 4U);         /* journalInfoBlock = block 4 */
        put_be32(img + 4U * 4096U + 0U, 0x00000001U); /* kJIJournalInFSMask */
        put_be64(img + 4U * 4096U + 36U, 5ULL * 4096ULL); /* journal header at block 5 */
        put_le32(img + 5U * 4096U + 0U, 0x4a4e4c78U);
        put_le32(img + 5U * 4096U + 4U, 0x12345678U);
        put_le64(img + 5U * 4096U + 8U, 4096ULL);  /* jstart = 4096 */
        put_le64(img + 5U * 4096U + 16U, 8192ULL); /* jend = 8192 (dirty!) */
        assert(aex_open_io_rw(rw_mem_read_cb, rw_mem_write_cb, &rwm, sz, &rw_opts, &fs) == -EROFS);

        /* Clean journaled HFS+ (kHFSVolumeJournaledBit set, even with jstart == jend) MUST fail closed with -EROFS */
        put_le64(img + 5U * 4096U + 16U, 4096ULL); /* jend == jstart */
        assert(aex_open_io_rw(rw_mem_read_cb, rw_mem_write_cb, &rwm, sz, &rw_opts, &fs) == -EROFS);

        /* Zero-attribute HFS+ (missing kHFSVolumeUnmountedBit) MUST fail closed with -EROFS */
        put_be32(img + 1024U + 4U, 0x00000000U);
        assert(aex_open_io_rw(rw_mem_read_cb, rw_mem_write_cb, &rwm, sz, &rw_opts, &fs) == -EROFS);

        /* Clean unjournaled HFS+ (kHFSVolumeUnmountedBit set, journal bit clear) MUST succeed */
        put_be32(img + 1024U + 4U, 0x00000100U);
        assert(aex_open_io_rw(rw_mem_read_cb, rw_mem_write_cb, &rwm, sz, &rw_opts, &fs) == 0);
        assert(aex_is_writable(fs) == 1);
        aex_close(fs);
        free(img);
        printf("  [PASS] HFSX binary keyCompareType + fail-closed journal/container RW guards\n");
    }

    /* 5. Opt-in HFS+ Read-Write Support + Catalog B-Tree Leaf Split & Index Root Creation */
    {
        size_t sz = 128U * 4096U;
        uint8_t *img = (uint8_t *)malloc(sz);
        build_writable_hfsplus_image(img, sz);

        rw_mem_t rwm = { img, sz };
        aex_open_options_t rw_opts;
        memset(&rw_opts, 0, sizeof(rw_opts));
        rw_opts.writable = 1;

        aex_t *fs = NULL;
        assert(aex_open_io_rw(rw_mem_read_cb, rw_mem_write_cb, &rwm, sz, &rw_opts, &fs) == 0);
        assert(aex_is_writable(fs) == 1);

        uint64_t root_ino = aex_root_ino(fs);
        uint64_t docs_ino = 0, hello_ino = 0, sym_ino = 0, moved_ino = 0, many_ino = 0;
        assert(aex_mkdir(fs, root_ino, "docs", 0755, &docs_ino) == 0);
        assert(aex_create(fs, docs_ino, "hello.txt", 0644, &hello_ino) == 0);

        /* Multi-block write (9000 bytes = 3 x 4096B blocks) */
        size_t plen = 9000U;
        uint8_t *payload = (uint8_t *)malloc(plen);
        for (size_t i = 0; i < plen; i++) payload[i] = (uint8_t)((i * 37U + 11U) & 0xFFU);
        size_t written = 0;
        assert(aex_write(fs, hello_ino, 0ULL, plen, payload, &written) == 0);
        assert(written == plen);

        /* Truncate shrink to 4096B then grow to 6000B (verifying zero fill) */
        assert(aex_truncate(fs, hello_ino, 4096ULL) == 0);
        assert(aex_truncate(fs, hello_ino, 6000ULL) == 0);

        /* Symlink, chmod, utimens, cross-directory rename, unlink, rmdir */
        assert(aex_symlink(fs, docs_ino, "sym_target", "../moved/renamed.txt", &sym_ino) == 0);
        assert(aex_chmod(fs, hello_ino, 0600U) == 0);
        assert(aex_utimens(fs, hello_ino, 1700000000LL, 1700001234LL) == 0);
        assert(aex_mkdir(fs, root_ino, "moved", 0755, &moved_ino) == 0);
        assert(aex_rename(fs, docs_ino, "hello.txt", moved_ino, "renamed.txt") == 0);
        assert(aex_rmdir(fs, root_ino, "docs") == -ENOTEMPTY);
        assert(aex_unlink(fs, docs_ino, "sym_target") == 0);
        assert(aex_rmdir(fs, root_ino, "docs") == 0);

        /* Create /many + 35 files to force Catalog B-tree leaf splits & index root creation */
        assert(aex_mkdir(fs, root_ino, "many", 0755, &many_ino) == 0);
        for (int i = 0; i < 35; i++) {
            char fname[32], fbody[64];
            snprintf(fname, sizeof(fname), "item_%02d.txt", i);
            int blen = snprintf(fbody, sizeof(fbody), "B-tree split payload #%02d", i);
            uint64_t fino = 0;
            assert(aex_create(fs, many_ino, fname, 0644, &fino) == 0);
            size_t fw = 0;
            assert(aex_write(fs, fino, 0ULL, (size_t)blen, fbody, &fw) == 0);
            assert(fw == (size_t)blen);
        }

        assert(aex_symlink(fs, moved_ino, "shortcut", "renamed.txt", &sym_ino) == 0);
        assert(aex_sync(fs) == 0);
        aex_close(fs);

        /* Reopen read-only and verify persisted Catalog B-tree, data fork, permissions, and symlinks */
        assert(aex_open_io(mem_read_cb, img, sz, NULL, &fs) == 0);
        assert(aex_is_writable(fs) == 0);
        uint64_t check_ino = 0;
        assert(aex_lookup_path(fs, "/docs", &check_ino) == -ENOENT);
        assert(aex_lookup_path(fs, "/moved/renamed.txt", &check_ino) == 0);

        aex_attr_t attr;
        assert(aex_getattr(fs, check_ino, &attr) == 0);
        assert(attr.size == 6000ULL);
        assert((attr.mode & 0777U) == 0400U); /* read-only open masks write bits (0600 -> 0400) */
        assert(attr.mtime_sec == 1700001234LL);

        uint8_t *readback = (uint8_t *)calloc(1, 6000U);
        size_t got = 0;
        assert(aex_read(fs, check_ino, 0ULL, 6000U, readback, &got) == 0);
        assert(got == 6000U);
        assert(memcmp(readback, payload, 4096U) == 0);
        for (size_t i = 4096U; i < 6000U; i++) assert(readback[i] == 0U);
        free(readback);

        uint64_t sc_ino = 0;
        char ltarget[128] = "";
        assert(aex_lookup_path(fs, "/moved/shortcut", &sc_ino) == 0);
        assert(aex_readlink(fs, sc_ino, ltarget, sizeof(ltarget), &got) == 0);
        assert(strcmp(ltarget, "renamed.txt") == 0);

        for (int i = 0; i < 35; i++) {
            char fpath[64], expected[64], actual[64] = "";
            snprintf(fpath, sizeof(fpath), "/many/item_%02d.txt", i);
            snprintf(expected, sizeof(expected), "B-tree split payload #%02d", i);
            uint64_t fino = 0;
            assert(aex_lookup_path(fs, fpath, &fino) == 0);
            assert(aex_read(fs, fino, 0ULL, sizeof(actual) - 1U, actual, &got) == 0);
            actual[got] = '\0';
            assert(strcmp(actual, expected) == 0);
        }

        aex_close(fs);
        free(payload);
        free(img);
        printf("  [PASS] HFS+ RW mutations + Catalog B-tree split + read-only verification\n");
    }

    /* 5b. Phase 2 Spec & Performance Tests: MacRoman, decmpfs Multi-Chunk Cache, .sparsebundle LRU Band Cache */
    {
        /* MacRoman -> UTF-8 lookup table verification */
        const uint8_t mac_in[4] = { 0x80U, 0xA9U, 0xDBU, 0xF0U };
        char u8[32] = "";
        size_t u8len = aex_macroman_to_utf8(mac_in, sizeof(mac_in), u8, sizeof(u8));
        /* 0x80 -> U+00C4 (C3 84), 0xA9 -> U+00A9 (C2 A9), 0xDB -> U+20AC (E2 82 AC), 0xF0 -> U+F8FF (EF A3 BF) */
        const uint8_t expected_u8[10] = { 0xC3,0x84, 0xC2,0xA9, 0xE2,0x82,0xAC, 0xEF,0xA3,0xBF };
        assert(u8len == sizeof(expected_u8));
        assert(memcmp(u8, expected_u8, sizeof(expected_u8)) == 0);

        /* 3DES-EDE-CBC decrypt verification against OpenSSL vector */
        const uint8_t tdes_key[24] = {
            0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF,
            0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF,0x01,
            0x45,0x67,0x89,0xAB,0xCD,0xEF,0x01,0x23
        };
        const uint8_t tdes_iv[8] = { 0x12,0x34,0x56,0x78,0x90,0xAB,0xCD,0xEF };
        const uint8_t tdes_ct[24] = {
            0x57,0xDB,0x1F,0xFD,0x36,0x6B,0x14,0x31,
            0x7A,0x90,0x79,0x17,0xD7,0x51,0xA4,0x52,
            0x46,0x78,0x52,0xA7,0xCC,0x6C,0x9F,0xE0
        };
        const char tdes_expected[25] = "AppleExplorer3DESTest!!\x01";
        uint8_t tdes_out[24] = { 0 };
        assert(aex_3des_ede_cbc_decrypt(tdes_key, tdes_iv, tdes_ct, tdes_out, sizeof(tdes_ct)) == 0);
        assert(memcmp(tdes_out, tdes_expected, 24U) == 0);

        /* decmpfs multi-chunk cached read (exercises cache populate + repeated slice reads + EOF) */
        size_t sz = 65536U;
        uint8_t *img = (uint8_t *)malloc(sz);
        build_hfsplus_time_machine_image(img, sz);
        aex_t *fs = NULL;
        assert(aex_open_io(mem_read_cb, img, sz, NULL, &fs) == 0);
        uint64_t bino = 0;
        assert(aex_lookup_path(fs, "/Backups.backupdb/MacBookPro/2026-11-24-090000/Documents/budget.txt", &bino) == 0);

        const char *want = "Recovered Time Machine Q4 Budget: $42,000";
        size_t wlen = strlen(want);
        char assembled[128] = "";
        size_t off = 0;
        while (off < wlen) {
            size_t got = 0;
            assert(aex_read(fs, bino, off, 7U, assembled + off, &got) == 0);
            assert(got > 0);
            off += got;
        }
        assembled[off] = '\0';
        assert(strcmp(assembled, want) == 0);
        /* Read past EOF returns 0 bytes */
        size_t eof_got = 99U;
        assert(aex_read(fs, bino, wlen + 10U, 16U, assembled, &eof_got) == 0);
        assert(eof_got == 0U);
        aex_close(fs);
        free(img);

        /* .sparsebundle repeated reads across 10 bands (exercises 8-slot LRU band FD cache + eviction) */
        const char *sb_dir = "test_lru_tmp.sparsebundle";
        const char *bands_dir = "test_lru_tmp.sparsebundle/bands";
        MKDIR_P(sb_dir);
        MKDIR_P(bands_dir);
        FILE *pf = fopen("test_lru_tmp.sparsebundle/Info.plist", "wb");
        assert(pf != NULL);
        fprintf(pf,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<plist version=\"1.0\"><dict>\n"
            "  <key>band-size</key><integer>4096</integer>\n"
            "  <key>size</key><integer>40960</integer>\n"
            "</dict></plist>\n");
        fclose(pf);
        for (int b = 0; b < 10; b++) {
            char bp[128];
            snprintf(bp, sizeof(bp), "test_lru_tmp.sparsebundle/bands/%x", b);
            FILE *bf = fopen(bp, "wb");
            assert(bf != NULL);
            uint8_t blk[4096];
            memset(blk, (uint8_t)(0x30 + b), sizeof(blk));
            assert(fwrite(blk, 1U, sizeof(blk), bf) == sizeof(blk));
            fclose(bf);
        }

        aex_stream_t *st = NULL;
        assert(aex_stream_open_path(sb_dir, NULL, &st) == 0);
        for (int pass = 0; pass < 3; pass++) {
            for (int b = 0; b < 10; b++) {
                uint8_t rbuf[16];
                assert(aex_stream_read(st, (uint64_t)b * 4096ULL + 128ULL, sizeof(rbuf), rbuf) == 0);
                for (size_t k = 0; k < sizeof(rbuf); k++) assert(rbuf[k] == (uint8_t)(0x30 + b));
            }
        }
        aex_stream_close(st);

        for (int b = 0; b < 10; b++) {
            char bp[128];
            snprintf(bp, sizeof(bp), "test_lru_tmp.sparsebundle/bands/%x", b);
            remove(bp);
        }
        remove("test_lru_tmp.sparsebundle/Info.plist");
        rmdir(bands_dir);
        rmdir(sb_dir);
        printf("  [PASS] MacRoman table + decmpfs multi-chunk cache + .sparsebundle LRU band FD cache\n");
    }

    /* 5b. Real Apple LZFSE bvx2 (compressed FSE tables) & bvx1 decompression verification */
    {
        /* Generated by macOS /usr/bin/compression_tool -encode -a lzfse */
        static const uint8_t real_apple_bvx2[261] = {
            0x62, 0x76, 0x78, 0x32, 0x0C, 0x21, 0x00, 0x00, 0x64, 0x00, 0x10, 0x04, 0x00, 0x05, 0x00, 0x30,
            0x85, 0x7D, 0x0D, 0x77, 0xBC, 0x12, 0x00, 0x00, 0xAE, 0x00, 0x00, 0x00, 0x2E, 0xBC, 0x40, 0x0F,
            0x1F, 0x00, 0xC0, 0x15, 0x00, 0x00, 0xC0, 0x0B, 0xC0, 0x15, 0x00, 0x00, 0x00, 0x00, 0xFC, 0x06,
            0x2F, 0xC8, 0x6F, 0x00, 0x00, 0x00, 0xF0, 0x1B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x70, 0x0C, 0x00, 0xC0, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4F, 0xC6,
            0x09, 0x00, 0x00, 0xC0, 0x31, 0x7F, 0xC0, 0xC9, 0x1F, 0x70, 0x72, 0x7C, 0x72, 0x7C, 0x7C, 0x7C,
            0x0C, 0x00, 0x9C, 0x00, 0xC7, 0x7F, 0x00, 0x00, 0x27, 0x27, 0x70, 0x02, 0xC7, 0x27, 0x9C, 0x00,
            0x27, 0x00, 0xF0, 0x11, 0x9C, 0x1C, 0x1F, 0x3F, 0x0C, 0x27, 0x9C, 0xFC, 0x01, 0xF0, 0x1B, 0x1C,
            0x9F, 0x1C, 0xFF, 0x06, 0x1C, 0x1F, 0xFF, 0x01, 0x27, 0xC7, 0x1C, 0x9F, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0, 0x18, 0xD0, 0x4D, 0xE9, 0xAF, 0xEF, 0xCD, 0xE8, 0x51, 0x55, 0x35, 0xDC, 0x46, 0xEE, 0x68,
            0x6E, 0x7C, 0xC8, 0x78, 0x59, 0x42, 0x3E, 0xD3, 0xFD, 0x4A, 0x4F, 0xBC, 0x58, 0x16, 0x0C, 0xC6,
            0x31, 0x93, 0x6F, 0xBA, 0x0B, 0x4B, 0x07, 0x71, 0x2B, 0x56, 0xEB, 0xA5, 0x82, 0x40, 0x31, 0xD0,
            0x5C, 0x30, 0x19, 0x20, 0x41, 0xF9, 0x9E, 0x9F, 0x73, 0x0E, 0x21, 0xAC, 0xAC, 0xD2, 0x02, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x06, 0xFA, 0x7F, 0xF9, 0xF7, 0x1D, 0xFF, 0x9F,
            0x00, 0x62, 0x76, 0x78, 0x24
        };
        const char *p1 = "Apple Explorer v0.4.0 LZFSE bvx2 test payload! ";
        const char *p2 = "APFS FileVault2 TimeMachine decmpfs 0123456789\n";
        size_t l1 = strlen(p1), l2 = strlen(p2);
        size_t expected_len = l1 * 100U + l2 * 80U;
        uint8_t *expected = (uint8_t *)malloc(expected_len);
        uint8_t *decoded = (uint8_t *)calloc(1, expected_len + 64U);
        assert(expected && decoded);
        for (size_t i = 0; i < 100U; i++) memcpy(expected + i * l1, p1, l1);
        for (size_t i = 0; i < 80U; i++) memcpy(expected + 100U * l1 + i * l2, p2, l2);

        size_t got = 0;
        assert(aex_lzfse_decompress(real_apple_bvx2, sizeof(real_apple_bvx2), decoded, expected_len, &got) == 0);
        assert(got == expected_len);
        assert(memcmp(decoded, expected, expected_len) == 0);

        /* Truncated & corrupted bvx2 must fail cleanly without OOB access */
        assert(aex_lzfse_decompress(real_apple_bvx2, 16U, decoded, expected_len, &got) != 0);
        assert(aex_lzfse_decompress(real_apple_bvx2, sizeof(real_apple_bvx2), decoded, 64U, &got) != 0);
        uint8_t bad_bvx2[sizeof(real_apple_bvx2)];
        memcpy(bad_bvx2, real_apple_bvx2, sizeof(real_apple_bvx2));
        bad_bvx2[34] ^= 0xFFU; /* corrupt frequency table sum */
        assert(aex_lzfse_decompress(bad_bvx2, sizeof(bad_bvx2), decoded, expected_len, &got) != 0);

        free(expected);
        free(decoded);
        printf("  [PASS] Real Apple LZFSE bvx2 decompression + bounds-checked error handling\n");
    }

#ifdef __APPLE__
    /* 6. Live Interoperability Check Against Real macOS hdiutil APFS & Journaled HFS+ (fsck_hfs -fn) */
    {
        char cmd[1024];
        const char *apfs_dmg = "/tmp/aex_real_apfs_test.dmg";
        unlink(apfs_dmg);
        snprintf(cmd, sizeof(cmd),
                 "rm -rf /tmp/aex_src_dir && mkdir -p /tmp/aex_src_dir/sub && "
                 "printf 'Hello from real macOS APFS!' > /tmp/aex_src_dir/sub/real.txt && "
                 "hdiutil create -size 16m -fs APFS -volname RealAPFS -srcfolder /tmp/aex_src_dir -format UDRW -ov %s >/dev/null 2>&1 && "
                 "rm -rf /tmp/aex_src_dir",
                 apfs_dmg);
        if (system(cmd) == 0) {
            aex_t *fs = NULL;
            assert(aex_open_path(apfs_dmg, NULL, &fs) == 0);
            uint64_t rino = 0;
            assert(aex_lookup_path(fs, "/sub/real.txt", &rino) == 0);
            char rbuf[64] = "";
            size_t got = 0;
            assert(aex_read(fs, rino, 0, sizeof(rbuf), rbuf, &got) == 0);
            assert(strcmp(rbuf, "Hello from real macOS APFS!") == 0);
            aex_close(fs);
            unlink(apfs_dmg);
            printf("  [PASS] Real macOS hdiutil-formatted GPT + APFS image verification\n");
        }

        const char *hfs_dmg = "/tmp/aex_real_hfs_rw_test.dmg";
        unlink(hfs_dmg);
        snprintf(cmd, sizeof(cmd),
                 "hdiutil create -size 16m -layout NONE -fs HFS+ -volname RealHFSPlus -type UDIF -ov %s >/dev/null 2>&1",
                 hfs_dmg);
        if (system(cmd) == 0) {
            aex_probe_info_t pinfo;
            assert(aex_probe_path(hfs_dmg, NULL, &pinfo) == 0);
            assert(pinfo.primary_fs == AEX_FS_HFSPLUS);
            assert(pinfo.can_mount_rw == 1);

            aex_open_options_t rw_opts;
            memset(&rw_opts, 0, sizeof(rw_opts));
            rw_opts.writable = 1;

            aex_t *fs = NULL;
            assert(aex_open_path(hfs_dmg, &rw_opts, &fs) == 0);
            assert(aex_is_writable(fs) == 1);

            uint64_t rino = aex_root_ino(fs);
            uint64_t dir_ino = 0, f_ino = 0, sym_ino = 0;
            assert(aex_mkdir(fs, rino, "Projects", 0755, &dir_ino) == 0);
            assert(aex_create(fs, dir_ino, "notes.txt", 0644, &f_ino) == 0);
            const char *msg = "Verified clean by macOS /sbin/fsck_hfs -fn!";
            size_t written = 0;
            assert(aex_write(fs, f_ino, 0ULL, strlen(msg), msg, &written) == 0);
            assert(written == strlen(msg));
            assert(aex_symlink(fs, dir_ino, "latest.txt", "notes.txt", &sym_ino) == 0);

            for (int i = 0; i < 25; i++) {
                char p[32], b[64];
                snprintf(p, sizeof(p), "doc_%02d.txt", i);
                int bl = snprintf(b, sizeof(b), "Entry %02d in real HFS+", i);
                uint64_t xino = 0;
                assert(aex_create(fs, dir_ino, p, 0644, &xino) == 0);
                assert(aex_write(fs, xino, 0ULL, (size_t)bl, b, &written) == 0);
            }
            assert(aex_unlink(fs, dir_ino, "doc_12.txt") == 0);
            assert(aex_rename(fs, dir_ino, "doc_13.txt", dir_ino, "doc_13_renamed.txt") == 0);
            assert(aex_sync(fs) == 0);
            aex_close(fs);

            snprintf(cmd, sizeof(cmd),
                     "DEV=$(hdiutil attach -nomount %s | awk '{print $1}' | head -n1) && "
                     "/sbin/fsck_hfs -fn \"$DEV\" >/dev/null 2>&1 ; RC=$? ; "
                     "hdiutil detach \"$DEV\" >/dev/null 2>&1 ; exit $RC",
                     hfs_dmg);
            int fsck_rc = system(cmd);
            assert(fsck_rc == 0);

            assert(aex_open_path(hfs_dmg, NULL, &fs) == 0);
            uint64_t check_ino = 0;
            char rbuf[128] = "";
            size_t got = 0;
            assert(aex_lookup_path(fs, "/Projects/notes.txt", &check_ino) == 0);
            assert(aex_read(fs, check_ino, 0ULL, sizeof(rbuf) - 1U, rbuf, &got) == 0);
            assert(strcmp(rbuf, msg) == 0);
            assert(aex_lookup_path(fs, "/Projects/doc_12.txt", &check_ino) == -ENOENT);
            assert(aex_lookup_path(fs, "/Projects/doc_13_renamed.txt", &check_ino) == 0);
            aex_close(fs);
            unlink(hfs_dmg);
            printf("  [PASS] Real macOS Unjournaled HFS+ RW verified clean by /sbin/fsck_hfs -fn\n");
        }

        const char *jhfs_dmg = "/tmp/aex_real_jhfs_ro_test.dmg";
        unlink(jhfs_dmg);
        snprintf(cmd, sizeof(cmd),
                 "hdiutil create -size 16m -layout NONE -fs JHFS+ -volname RealJHFSPlus -type UDIF -ov %s >/dev/null 2>&1",
                 jhfs_dmg);
        if (system(cmd) == 0) {
            aex_probe_info_t pinfo;
            assert(aex_probe_path(jhfs_dmg, NULL, &pinfo) == 0);
            assert(pinfo.primary_fs == AEX_FS_HFSPLUS);
            assert(pinfo.can_mount_rw == 0);

            aex_open_options_t rw_opts;
            memset(&rw_opts, 0, sizeof(rw_opts));
            rw_opts.writable = 1;

            aex_t *fs = NULL;
            assert(aex_open_path(jhfs_dmg, &rw_opts, &fs) == -EROFS);
            assert(fs == NULL);

            /* Read-only open on JHFS+ still succeeds */
            assert(aex_open_path(jhfs_dmg, NULL, &fs) == 0);
            assert(aex_is_writable(fs) == 0);
            aex_close(fs);
            unlink(jhfs_dmg);
            printf("  [PASS] Real macOS Journaled HFS+ (JHFS+) refused in RW mode (-EROFS)\n");
        }
    }
#endif

    printf("==> All apple-explorer tests PASSED.\n");
    return 0;
}
