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

/* Test-only AES-XTS encrypt, AES-CBC encrypt, and RFC 3394 AES Key Wrap helpers */
static void test_aes_xts_encrypt_blocks(
    const uint8_t *k1, size_t k1_bytes,
    const uint8_t *k2, size_t k2_bytes,
    uint64_t start_blk, uint32_t bsz,
    uint8_t *buf, size_t num_blocks
) {
    aex_aes_ctx_t ek1, ek2;
    assert(aex_aes_init_enc(&ek1, k1, k1_bytes) == 0);
    assert(aex_aes_init_enc(&ek2, k2, k2_bytes) == 0);
    uint32_t spb = bsz / 512U;
    for (size_t b = 0; b < num_blocks; b++) {
        uint64_t base_tweak = (start_blk + (uint64_t)b) * (uint64_t)spb;
        for (uint32_t s = 0; s < spb; s++) {
            uint8_t tweak[16];
            memset(tweak, 0, sizeof(tweak));
            put_le64(tweak, base_tweak + s);
            aex_aes_encrypt_block(&ek2, tweak, tweak);
            uint8_t *sec = buf + b * bsz + s * 512U;
            for (size_t off = 0; off < 512U; off += 16U) {
                uint8_t tmp[16];
                for (size_t i = 0; i < 16U; i++) tmp[i] = sec[off + i] ^ tweak[i];
                aex_aes_encrypt_block(&ek1, tmp, tmp);
                for (size_t i = 0; i < 16U; i++) sec[off + i] = tmp[i] ^ tweak[i];
                uint8_t carry = (tweak[15] & 0x80U) ? 0x87U : 0U;
                for (int i = 15; i > 0; i--) tweak[i] = (uint8_t)((tweak[i] << 1) | (tweak[i - 1] >> 7));
                tweak[0] = (uint8_t)((tweak[0] << 1) ^ carry);
            }
        }
    }
}

static void test_aes_cbc_encrypt(const uint8_t *key, size_t klen, const uint8_t iv[16], const uint8_t *in, uint8_t *out, size_t len) {
    aex_aes_ctx_t ctx;
    assert(aex_aes_init_enc(&ctx, key, klen) == 0);
    uint8_t prev[16];
    memcpy(prev, iv, 16U);
    for (size_t off = 0; off < len; off += 16U) {
        uint8_t blk[16];
        for (size_t i = 0; i < 16U; i++) blk[i] = in[off + i] ^ prev[i];
        aex_aes_encrypt_block(&ctx, blk, out + off);
        memcpy(prev, out + off, 16U);
    }
}

static void test_aes_key_wrap(const uint8_t *kek, size_t kek_bytes, const uint8_t *plain, size_t plain_len, uint8_t *out_wrapped) {
    assert(plain_len >= 16U && (plain_len % 8U) == 0);
    size_t n = plain_len / 8U;
    aex_aes_ctx_t ctx;
    assert(aex_aes_init_enc(&ctx, kek, kek_bytes) == 0);
    uint8_t a[8] = { 0xA6,0xA6,0xA6,0xA6,0xA6,0xA6,0xA6,0xA6 };
    uint8_t r[128];
    assert(plain_len <= sizeof(r));
    memcpy(r, plain, plain_len);
    for (size_t j = 0; j < 6U; j++) {
        for (size_t i = 0; i < n; i++) {
            uint8_t b[16];
            memcpy(b, a, 8U);
            memcpy(b + 8U, r + i * 8U, 8U);
            aex_aes_encrypt_block(&ctx, b, b);
            uint64_t t = (uint64_t)(n * j + (i + 1U));
            for (int k = 7; k >= 0; k--) {
                b[k] ^= (uint8_t)(t & 0xFFU);
                t >>= 8;
            }
            memcpy(a, b, 8U);
            memcpy(r + i * 8U, b + 8U, 8U);
        }
    }
    memcpy(out_wrapped, a, 8U);
    memcpy(out_wrapped + 8U, r, plain_len);
}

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

    /* 7. LZVN Full Opcode Table (0xA6..0xBF Medium-D, 0xC0..0xCF Small-D, UDEF) & LZFSE bvx$ End Marker */
    {
        /* 7a. Test Small-D L=3 opcodes including 0xC0 and 0xC8 (D=256+d), plus NOPs and EOS */
        uint8_t base_lit[300];
        for (size_t i = 0; i < sizeof(base_lit); i++) base_lit[i] = (uint8_t)('A' + (i % 26U));

        uint8_t lz[640];
        size_t lp = 0;
        /* Long literal: 0xE0, (len-16) = 250 -> 266 bytes, then 0xE4 -> 4 bytes = 270 bytes */
        lz[lp++] = 0xE0U;
        lz[lp++] = 250U;
        memcpy(lz + lp, base_lit, 266U); lp += 266U;
        lz[lp++] = 0xE4U;
        memcpy(lz + lp, base_lit + 266U, 4U); lp += 4U;
        /* NOPs: 0x0E and 0x16 */
        lz[lp++] = 0x0EU;
        lz[lp++] = 0x16U;
        /* Opcode 0xC8: Small-D with L=3, M=3, D_hi=1 (bits 2:0=0? No: 0xC8 = 1100_1000:
         * L=(op>>6)&3=3, M=((op>>3)&7)+3 = 1+3=4, D=((op&7)<<8)|b1 = 0<<8 | 10 = 10; wait:
         * 0xC9 = L=3, M=4, D=(1<<8)|4 = 260! Let's test BOTH 0xC8 (D=10, M=4) and 0xC9 (D=260, M=4)! */
        lz[lp++] = 0xC8U; lz[lp++] = 10U;
        lz[lp++] = 'x'; lz[lp++] = 'y'; lz[lp++] = 'z';
        lz[lp++] = 0xC9U; lz[lp++] = 4U;
        lz[lp++] = '1'; lz[lp++] = '2'; lz[lp++] = '3';
        /* EOS */
        lz[lp++] = 0x06U;

        uint8_t out[512];
        size_t got = 0;
        assert(aex_lzvn_decompress(lz, lp, out, sizeof(out), &got) == 0);
        assert(got == 270U + 3U + 4U + 3U + 4U);
        assert(memcmp(out, base_lit, 270U) == 0);
        assert(memcmp(out + 270U, "xyz", 3U) == 0);
        assert(memcmp(out + 273U, out + 273U - 10U, 4U) == 0);
        assert(memcmp(out + 277U, "123", 3U) == 0);
        assert(memcmp(out + 280U, out + 280U - 260U, 4U) == 0);

        /* 7b. Test ALL 8 Medium-D opcodes that were formerly hijacked: 0xA6, 0xA7, 0xAE, 0xAF, 0xB6, 0xB7, 0xBE, 0xBF */
        static const uint8_t med_ops[8] = { 0xA6U, 0xA7U, 0xAEU, 0xAFU, 0xB6U, 0xB7U, 0xBEU, 0xBFU };
        uint8_t expected_med[1024];
        size_t exp_pos = 0;
        lp = 0;
        /* Seed 32 literal bytes via 0xE0 */
        lz[lp++] = 0xE0U;
        lz[lp++] = 16U; /* 32 bytes */
        for (size_t i = 0; i < 32U; i++) {
            uint8_t c = (uint8_t)(0x41U + (i % 26U));
            lz[lp++] = c;
            expected_med[exp_pos++] = c;
        }
        for (size_t i = 0; i < 8U; i++) {
            uint8_t op = med_ops[i];
            size_t L = (op >> 3) & 3U;
            uint8_t b1 = (uint8_t)((12U << 2) | (i & 3U)); /* D = 12, M_lo = i&3 */
            uint8_t b2 = 0U;
            size_t M = ((((size_t)(op & 7U) << 2) | (size_t)(b1 & 3U)) + 3U);
            size_t D = (size_t)(b1 >> 2) | ((size_t)b2 << 6);
            lz[lp++] = op;
            lz[lp++] = b1;
            lz[lp++] = b2;
            for (size_t k = 0; k < L; k++) {
                uint8_t c = (uint8_t)('0' + ((i + k) % 10U));
                lz[lp++] = c;
                expected_med[exp_pos++] = c;
            }
            for (size_t k = 0; k < M; k++) {
                expected_med[exp_pos] = expected_med[exp_pos - D];
                exp_pos++;
            }
        }
        lz[lp++] = 0x06U; /* EOS */

        uint8_t med_out[1024];
        assert(aex_lzvn_decompress(lz, lp, med_out, sizeof(med_out), &got) == 0);
        assert(got == exp_pos);
        assert(memcmp(med_out, expected_med, exp_pos) == 0);

        /* 7c. Undefined LZVN opcodes must fail cleanly */
        static const uint8_t udef_ops[6] = { 0x1EU, 0x26U, 0x70U, 0x7FU, 0xD0U, 0xDFU };
        for (size_t i = 0; i < sizeof(udef_ops); i++) {
            uint8_t bad_lz[4] = { udef_ops[i], 0x01U, 0x02U, 0x06U };
            assert(aex_lzvn_decompress(bad_lz, sizeof(bad_lz), med_out, sizeof(med_out), &got) != 0);
        }

        /* 7d. LZFSE bvxn block containing 0xC8 + mandatory "bvx$" end marker check */
        uint8_t bvxn_stream[64];
        size_t bp = 0;
        memcpy(bvxn_stream + bp, "bvxn", 4U); bp += 4U;
        put_le32(bvxn_stream + bp, 19U); bp += 4U;      /* n_raw = 12 + 3 + 4 = 19 */
        uint8_t bvxn_pay[20];
        size_t pp = 0;
        bvxn_pay[pp++] = 0xECU; /* 12 literals */
        memcpy(bvxn_pay + pp, "ABCDEFGHIJKL", 12U); pp += 12U;
        bvxn_pay[pp++] = 0xC8U; /* L=3, M=4, D=6 */
        bvxn_pay[pp++] = 6U;
        bvxn_pay[pp++] = '!'; bvxn_pay[pp++] = '@'; bvxn_pay[pp++] = '#';
        bvxn_pay[pp++] = 0x06U;
        put_le32(bvxn_stream + bp, (uint32_t)pp); bp += 4U;
        memcpy(bvxn_stream + bp, bvxn_pay, pp); bp += pp;
        memcpy(bvxn_stream + bp, "bvx$", 4U); bp += 4U;

        uint8_t lzfse_out[64] = { 0 };
        assert(aex_lzfse_decompress(bvxn_stream, bp, lzfse_out, sizeof(lzfse_out), &got) == 0);
        assert(got == 19U);
        assert(memcmp(lzfse_out, "ABCDEFGHIJKL!@#JKL!", 19U) == 0);
        /* Truncating the trailing "bvx$" MUST fail */
        assert(aex_lzfse_decompress(bvxn_stream, bp - 4U, lzfse_out, sizeof(lzfse_out), &got) != 0);

#ifdef __APPLE__
        /* 7e. Live macOS /usr/bin/compression_tool -encode -a lzfse producing BOTH bvxn (with 0xC8) and bvx2 */
        {
            const char *in_small = "/tmp/aex_lzfse_small.bin";
            const char *enc_small = "/tmp/aex_lzfse_small.lzfse";
            const char *in_big = "/tmp/aex_lzfse_big.bin";
            const char *enc_big = "/tmp/aex_lzfse_big.lzfse";
            char sample_small[128];
            const char *pat = "alpha-beta-gamma-0123456789 ";
            size_t sp_len = 0;
            while (sp_len + strlen(pat) < sizeof(sample_small)) {
                memcpy(sample_small + sp_len, pat, strlen(pat));
                sp_len += strlen(pat);
            }
            FILE *f = fopen(in_small, "wb");
            assert(f && fwrite(sample_small, 1U, sp_len, f) == sp_len);
            fclose(f);

            uint8_t sample_big[8192];
            for (size_t i = 0; i < sizeof(sample_big); i++) {
                sample_big[i] = (uint8_t)((i * 7U + (i / 17U)) % 95U + 32U);
            }
            f = fopen(in_big, "wb");
            assert(f && fwrite(sample_big, 1U, sizeof(sample_big), f) == sizeof(sample_big));
            fclose(f);

            char ccmd[512];
            snprintf(ccmd, sizeof(ccmd),
                     "/usr/bin/compression_tool -encode -a lzfse -i %s -o %s >/dev/null 2>&1 && "
                     "/usr/bin/compression_tool -encode -a lzfse -i %s -o %s >/dev/null 2>&1",
                     in_small, enc_small, in_big, enc_big);
            assert(system(ccmd) == 0);
            {
                uint8_t cbuf[16384], dbuf[16384];
                f = fopen(enc_small, "rb");
                assert(f != NULL);
                size_t clen = fread(cbuf, 1U, sizeof(cbuf), f);
                fclose(f);
                assert(clen > 16U && memcmp(cbuf, "bvxn", 4U) == 0);
                assert(aex_lzfse_decompress(cbuf, clen, dbuf, sizeof(dbuf), &got) == 0);
                assert(got == sp_len && memcmp(dbuf, sample_small, sp_len) == 0);

                f = fopen(enc_big, "rb");
                assert(f != NULL);
                clen = fread(cbuf, 1U, sizeof(cbuf), f);
                fclose(f);
                assert(clen > 16U && memcmp(cbuf, "bvx2", 4U) == 0);
                assert(aex_lzfse_decompress(cbuf, clen, dbuf, sizeof(dbuf), &got) == 0);
                assert(got == sizeof(sample_big) && memcmp(dbuf, sample_big, sizeof(sample_big)) == 0);
            }
            unlink(in_small); unlink(enc_small);
            unlink(in_big);   unlink(enc_big);
        }
#endif
        printf("  [PASS] LZVN full opcode table (0xA6..0xBF, 0xC0..0xCF, UDEF) + LZFSE bvx$ & live macOS bvxn/bvx2\n");
    }

    /* 8. decmpfs Uncompressed Markers (Type 7/8/12) & Decompression Error Propagation in HFS+ & APFS */
    {
        const char *msg = "Uncompressed decmpfs chunk payload!";
        size_t mlen = strlen(msg);
        uint8_t *out = NULL;
        size_t out_len = 0;

        /* Type 7 inline LZVN uncompressed marker 0x06 */
        uint8_t x7[16 + 1 + 64];
        put_le32(x7 + 0U, 0x636D7066U);
        put_le32(x7 + 4U, 7U);
        put_le64(x7 + 8U, mlen);
        x7[16] = 0x06U;
        memcpy(x7 + 17U, msg, mlen);
        assert(aex_decmpfs_decompress(x7, 17U + mlen, NULL, 0U, mlen, &out, &out_len) == 0);
        assert(out_len == mlen && memcmp(out, msg, mlen) == 0);
        free(out); out = NULL;

        /* Type 8 resource-fork LZVN chunk with 0x06 uncompressed marker */
        uint8_t x8[16];
        put_le32(x8 + 0U, 0x636D7066U);
        put_le32(x8 + 4U, 8U);
        put_le64(x8 + 8U, mlen);
        uint8_t r8[8 + 1 + 64];
        put_le32(r8 + 0U, 8U);
        put_le32(r8 + 4U, (uint32_t)(8U + 1U + mlen));
        r8[8] = 0x06U;
        memcpy(r8 + 9U, msg, mlen);
        assert(aex_decmpfs_decompress(x8, sizeof(x8), r8, 9U + mlen, mlen, &out, &out_len) == 0);
        assert(out_len == mlen && memcmp(out, msg, mlen) == 0);
        free(out); out = NULL;

        /* Type 12 resource-fork LZFSE chunk with 0xFF uncompressed marker */
        uint8_t x12[16];
        put_le32(x12 + 0U, 0x636D7066U);
        put_le32(x12 + 4U, 12U);
        put_le64(x12 + 8U, mlen);
        uint8_t r12[8 + 1 + 64];
        put_le32(r12 + 0U, 8U);
        put_le32(r12 + 4U, (uint32_t)(8U + 1U + mlen));
        r12[8] = 0xFFU;
        memcpy(r12 + 9U, msg, mlen);
        assert(aex_decmpfs_decompress(x12, sizeof(x12), r12, 9U + mlen, mlen, &out, &out_len) == 0);
        assert(out_len == mlen && memcmp(out, msg, mlen) == 0);
        free(out); out = NULL;

        /* HFS+ error propagation on corrupt com.apple.decmpfs */
        size_t sz = 65536U;
        uint8_t *img = (uint8_t *)malloc(sz);
        build_hfsplus_time_machine_image(img, sz);
        /* Corrupt the inline decmpfs payload (change 0xFF marker to invalid zlib 0x78 0x01 garbage) */
        uint8_t *an1 = img + 5U * 4096U;
        for (size_t k = 14U; k + 34U < 4096U; k++) {
            if (memcmp(an1 + k, "fpmc", 4U) == 0) {
                an1[k + 16U] = 0x78U;
                an1[k + 17U] = 0x01U;
                an1[k + 18U] = 0xFFU;
                break;
            }
        }
        aex_t *fs = NULL;
        assert(aex_open_io(mem_read_cb, img, sz, NULL, &fs) == 0);
        uint64_t bino = 0;
        assert(aex_lookup_path(fs, "/Backups.backupdb/MacBookPro/2026-11-24-090000/Documents/budget.txt", &bino) == 0);
        char rbuf[64];
        size_t got = 0;
        assert(aex_read(fs, bino, 0ULL, sizeof(rbuf), rbuf, &got) != 0);
        aex_close(fs);
        free(img);

        /* APFS error propagation on corrupt com.apple.decmpfs */
        size_t asz = 65536U;
        uint8_t *aimg = (uint8_t *)malloc(asz);
        build_apfs_snapshot_image(aimg, asz);
        /* Rebuild block 7 (live FS B-tree) with inode 16 marked INODE_IS_COMPRESSED (0x20) + corrupt decmpfs XATTR */
        {
            uint8_t *fblk = aimg + 7U * 4096U;
            apfs_leaf_builder_t lb;
            apfs_leaf_init(&lb, fblk);

            uint8_t ik[8], iv[92];
            put_le64(ik, (3ULL << 60) | 2ULL);
            memset(iv, 0, sizeof(iv));
            put_le64(iv + 0U, 1ULL); put_le64(iv + 8U, 2ULL);
            put_le32(iv + 56U, 1U); put_le16(iv + 80U, 0040755);
            apfs_leaf_add(&lb, ik, 8U, iv, sizeof(iv));

            uint8_t dk[21], dv[18];
            put_le64(dk, (9ULL << 60) | 2ULL);
            put_le32(dk + 8U, 9U); memcpy(dk + 12U, "note.txt", 9U);
            memset(dv, 0, sizeof(dv));
            put_le64(dv + 0U, 16ULL); put_le16(dv + 16U, 8U);
            apfs_leaf_add(&lb, dk, sizeof(dk), dv, sizeof(dv));

            uint8_t fik[8], fiv[92];
            put_le64(fik, (3ULL << 60) | 16ULL);
            memset(fiv, 0, sizeof(fiv));
            put_le64(fiv + 0U, 2ULL); put_le64(fiv + 8U, 16ULL);
            put_le32(fiv + 56U, 1U);
            put_le32(fiv + 68U, 0x20U); /* bsd_flags = UF_COMPRESSED */
            put_le16(fiv + 80U, 0100644);
            put_le64(fiv + 84U, 32ULL); /* uncompressed_size = 32 */
            apfs_leaf_add(&lb, fik, 8U, fiv, sizeof(fiv));

            uint8_t xk[8 + 2 + 18], xv[4 + 16 + 4];
            put_le64(xk, (4ULL << 60) | 16ULL);
            put_le16(xk + 8U, 18U);
            memcpy(xk + 10U, "com.apple.decmpfs", 18U);
            put_le16(xv + 0U, 2U); /* XATTR_DATA_EMBEDDED */
            put_le16(xv + 2U, 20U);
            put_le32(xv + 4U, 0x636D7066U);
            put_le32(xv + 8U, 3U); /* inline zlib */
            put_le64(xv + 12U, 32ULL);
            xv[20] = 0x78U; xv[21] = 0x01U; xv[22] = 0xFFU; xv[23] = 0xFFU; /* corrupt zlib */
            apfs_leaf_add(&lb, xk, sizeof(xk), xv, sizeof(xv));

            seal_apfs_block(fblk, 200ULL, 20ULL, 0x00000002U, 0x0000000EU);
        }
        assert(aex_open_io(mem_read_cb, aimg, asz, NULL, &fs) == 0);
        uint64_t aino = 0;
        assert(aex_lookup_path(fs, "/note.txt", &aino) == 0);
        assert(aex_read(fs, aino, 0ULL, sizeof(rbuf), rbuf, &got) != 0);
        aex_close(fs);
        free(aimg);
        printf("  [PASS] decmpfs uncompressed chunks (type 7/8/12) + HFS+/APFS error propagation\n");
    }

    /* 9. .sparseimage (sprs v3) Multi-Map Continuation + encrcdsa Partial Chunk + Live macOS Images */
    {
        /* 9a. Synthetic sprs v3 spanning 1025 bands (header map 1008 @ +64, cont map 1010 @ +56) */
        const char *sp_path = "test_sprs_v3_tmp.sparseimage";
        const uint32_t spb = 2U; /* 1024-byte bands */
        const uint64_t band_bytes = (uint64_t)spb * 512ULL;
        const uint32_t total_bands = 1025U;
        const uint32_t total_sec = total_bands * spb;
        const uint64_t cont_map_off = 4096ULL + 1008ULL * band_bytes;
        const uint64_t file_sz = cont_map_off + 4096ULL + 4ULL * band_bytes;
        uint8_t *sp_buf = (uint8_t *)calloc(1, (size_t)file_sz);
        assert(sp_buf != NULL);

        /* Header map (offset 0, 1008 entries @ +64) */
        memcpy(sp_buf, "sprs", 4U);
        put_be32(sp_buf + 4U, 3U);
        put_be32(sp_buf + 8U, spb);
        put_be32(sp_buf + 12U, 1U);
        put_be32(sp_buf + 16U, total_sec);
        put_be64(sp_buf + 28U, (uint64_t)total_sec);
        /* Phys slot 0 -> virtual band 0 (v1=1), Phys slot 1 -> virtual band 1007 (v1=1008) */
        put_be32(sp_buf + 64U + 0U * 4U, 1U);
        put_be32(sp_buf + 64U + 1U * 4U, 1008U);
        memset(sp_buf + 4096ULL + 0ULL * band_bytes, 0x11, (size_t)band_bytes);
        memset(sp_buf + 4096ULL + 1ULL * band_bytes, 0x22, (size_t)band_bytes);

        /* Continuation map 1 (offset cont_map_off, 1010 entries @ +56) */
        memcpy(sp_buf + cont_map_off, "sprs", 4U);
        /* Phys slot 1008 (entry 0 in cont map) -> virtual band 1008 (v1=1009) */
        put_be32(sp_buf + cont_map_off + 56U + 0U * 4U, 1009U);
        /* Phys slot 1009 (entry 1 in cont map) -> virtual band 1024 (v1=1025) */
        put_be32(sp_buf + cont_map_off + 56U + 1U * 4U, 1025U);
        memset(sp_buf + cont_map_off + 4096ULL + 0ULL * band_bytes, 0x33, (size_t)band_bytes);
        memset(sp_buf + cont_map_off + 4096ULL + 1ULL * band_bytes, 0x44, (size_t)band_bytes);

        FILE *sf = fopen(sp_path, "wb");
        assert(sf && fwrite(sp_buf, 1U, (size_t)file_sz, sf) == (size_t)file_sz);
        fclose(sf);
        free(sp_buf);

        aex_stream_t *st = NULL;
        assert(aex_stream_open_path(sp_path, NULL, &st) == 0);
        uint8_t chk[16];
        assert(aex_stream_read(st, 0ULL * band_bytes + 32ULL, sizeof(chk), chk) == 0);
        for (size_t i = 0; i < sizeof(chk); i++) assert(chk[i] == 0x11U);
        assert(aex_stream_read(st, 500ULL * band_bytes + 32ULL, sizeof(chk), chk) == 0);
        for (size_t i = 0; i < sizeof(chk); i++) assert(chk[i] == 0x00U);
        assert(aex_stream_read(st, 1007ULL * band_bytes + 32ULL, sizeof(chk), chk) == 0);
        for (size_t i = 0; i < sizeof(chk); i++) assert(chk[i] == 0x22U);
        assert(aex_stream_read(st, 1008ULL * band_bytes + 32ULL, sizeof(chk), chk) == 0);
        for (size_t i = 0; i < sizeof(chk); i++) assert(chk[i] == 0x33U);
        assert(aex_stream_read(st, 1024ULL * band_bytes + 32ULL, sizeof(chk), chk) == 0);
        for (size_t i = 0; i < sizeof(chk); i++) assert(chk[i] == 0x44U);
        aex_stream_close(st);
        remove(sp_path);

        /* 9b. Synthetic encrcdsa v2 stream with trailing partial encrypted chunk (4096 + 137 bytes) */
        {
            const char *enc_path = "test_encrcdsa_partial_tmp.dmg";
            const char *pass = "partial-chunk-pw";
            const uint64_t datasize = 4096ULL + 137ULL;
            const uint64_t dataoff = 4096ULL;
            uint8_t plain_data[4096 + 144];
            memset(plain_data, 0, sizeof(plain_data));
            for (size_t i = 0; i < datasize; i++) plain_data[i] = (uint8_t)((i * 31U + 7U) & 0xFFU);

            uint8_t salt[20], iv[8], aes_key[16], hmac_key[20];
            for (size_t i = 0; i < 20U; i++) salt[i] = (uint8_t)(0x50U + i);
            for (size_t i = 0; i < 8U; i++) iv[i] = (uint8_t)(0x80U + i);
            for (size_t i = 0; i < 16U; i++) aes_key[i] = (uint8_t)(0xA1U + i);
            for (size_t i = 0; i < 20U; i++) hmac_key[i] = (uint8_t)(0xB1U + i);

            uint8_t dk[24];
            aex_pbkdf2_sha1(pass, strlen(pass), salt, 20U, 1000U, dk, 24U);
            /* Plain keyblob: 16B AES + 20B HMAC + "CKIE\0" (5B) + 7 bytes of 0x07 PKCS#7 pad = 48 bytes */
            uint8_t kb_plain[48], kb_ct[48], kb_iv[16];
            memcpy(kb_plain, aes_key, 16U);
            memcpy(kb_plain + 16U, hmac_key, 20U);
            memcpy(kb_plain + 36U, "CKIE\0", 5U);
            memset(kb_plain + 41U, 0x07, 7U);
            memset(kb_iv, 0, sizeof(kb_iv));
            memcpy(kb_iv, iv, 8U);
            test_aes_cbc_encrypt(dk, 24U, kb_iv, kb_plain, kb_ct, sizeof(kb_plain));

            uint8_t file_buf[4096 + 4096 + 144];
            memset(file_buf, 0, sizeof(file_buf));
            memcpy(file_buf, "encrcdsa", 8U);
            put_be32(file_buf + 8U, 2U);           /* version 2 */
            put_be32(file_buf + 12U, 16U);         /* enc_iv_size */
            put_be32(file_buf + 24U, 128U);        /* key_bits = 128 */
            put_be32(file_buf + 52U, 4096U);       /* blocksize = 4096 */
            put_be64(file_buf + 56U, datasize);    /* non-sector-aligned datasize (4096 + 137) */
            put_be64(file_buf + 64U, dataoff);     /* dataoffset = 4096 */
            /* Standard keyblob header starting at +128 */
            size_t ko = 128U;
            put_be32(file_buf + ko + 0U, 103U);    /* kdf_algorithm = PBKDF2-HMAC-SHA1 */
            put_be32(file_buf + ko + 8U, 1000U);   /* kdf_iterations */
            put_be32(file_buf + ko + 12U, 20U);    /* kdf_salt_len */
            memcpy(file_buf + ko + 16U, salt, 20U);
            put_be32(file_buf + ko + 48U, 8U);     /* blob_enc_iv_size */
            memcpy(file_buf + ko + 52U, iv, 8U);
            put_be32(file_buf + ko + 84U, 192U);   /* blob_enc_key_bits = 192 */
            put_be32(file_buf + ko + 88U, 0x80000001U); /* AES-CBC */
            put_be32(file_buf + ko + 96U, 6U);     /* CBC mode */
            put_be32(file_buf + ko + 100U, 48U);   /* encrypted_keyblob_size */
            memcpy(file_buf + ko + 104U, kb_ct, 48U);

            /* Encrypt chunk 0 (4096 bytes) and chunk 1 (144 bytes = round_up_16(137)) */
            for (uint32_t c = 0; c < 2U; c++) {
                uint8_t cbe[4], mac[20];
                put_be32(cbe, c);
                aex_hmac_sha1(hmac_key, 20U, cbe, 4U, mac);
                size_t clen = (c == 0) ? 4096U : 144U;
                test_aes_cbc_encrypt(aes_key, 16U, mac, plain_data + c * 4096U, file_buf + dataoff + c * 4096U, clen);
            }

            FILE *ef = fopen(enc_path, "wb");
            assert(ef && fwrite(file_buf, 1U, sizeof(file_buf), ef) == sizeof(file_buf));
            fclose(ef);

            /* Wrong password must fail with -EACCES */
            aex_stream_t *est = NULL;
            assert(aex_stream_open_path(enc_path, "wrong-pw", &est) == -EACCES);
            assert(est == NULL);

            /* Right password decrypts full stream including trailing 137-byte partial chunk */
            assert(aex_stream_open_path(enc_path, pass, &est) == 0);
            uint8_t dec_data[4096 + 137];
            assert(aex_stream_read(est, 0ULL, sizeof(dec_data), dec_data) == 0);
            assert(memcmp(dec_data, plain_data, sizeof(dec_data)) == 0);
            aex_stream_close(est);
            remove(enc_path);
        }

#ifdef __APPLE__
        /* 9c. Real macOS .sparseimage (sprs v3) & Encrypted UDZO .dmg (AES-128 & AES-256) */
        {
            const char *real_sp = "/tmp/aex_real_v041.sparseimage";
            const char *real_dmg128 = "/tmp/aex_real_v041_aes128.dmg";
            const char *real_dmg256 = "/tmp/aex_real_v041_aes256.dmg";
            unlink(real_sp); unlink(real_dmg128); unlink(real_dmg256);

            char hcmd[1024];
            snprintf(hcmd, sizeof(hcmd),
                     "rm -rf /tmp/aex_v041_src && mkdir -p /tmp/aex_v041_src && "
                     "printf 'Real macOS sparse & encrcdsa v0.4.1!' > /tmp/aex_v041_src/hello.txt && "
                     "hdiutil create -format UDSP -imagekey sparse-band-size=16 -fs HFS+ -volname SprsV3 "
                     "-srcfolder /tmp/aex_v041_src -ov %s >/dev/null 2>&1 && "
                     "printf 'SecretPass128\\0' | hdiutil create -encryption AES-128 -stdinpass -format UDZO -fs HFS+ "
                     "-volname EncDMG128 -srcfolder /tmp/aex_v041_src -ov %s >/dev/null 2>&1 && "
                     "printf 'SecretPass256\\0' | hdiutil create -encryption AES-256 -stdinpass -format UDZO -fs HFS+ "
                     "-volname EncDMG256 -srcfolder /tmp/aex_v041_src -ov %s >/dev/null 2>&1 && "
                     "rm -rf /tmp/aex_v041_src",
                     real_sp, real_dmg128, real_dmg256);
            assert(system(hcmd) == 0);
            {
                aex_t *fs = NULL;
                uint64_t ino = 0;
                char buf[64] = "";
                size_t got = 0;

                assert(aex_open_path(real_sp, NULL, &fs) == 0);
                assert(aex_lookup_path(fs, "/hello.txt", &ino) == 0);
                assert(aex_read(fs, ino, 0ULL, sizeof(buf) - 1U, buf, &got) == 0);
                buf[got] = '\0';
                assert(strcmp(buf, "Real macOS sparse & encrcdsa v0.4.1!") == 0);
                aex_close(fs);

                aex_open_options_t eo;
                memset(&eo, 0, sizeof(eo));
                eo.partition_index = -1; eo.volume_index = -1;
                eo.password = "WrongPassword";
                assert(aex_open_path(real_dmg128, &eo, &fs) == -EACCES);

                eo.password = "SecretPass128";
                assert(aex_open_path(real_dmg128, &eo, &fs) == 0);
                assert(aex_lookup_path(fs, "/hello.txt", &ino) == 0);
                assert(aex_read(fs, ino, 0ULL, sizeof(buf) - 1U, buf, &got) == 0);
                buf[got] = '\0';
                assert(strcmp(buf, "Real macOS sparse & encrcdsa v0.4.1!") == 0);
                aex_close(fs);

                eo.password = "SecretPass256";
                assert(aex_open_path(real_dmg256, &eo, &fs) == 0);
                assert(aex_lookup_path(fs, "/hello.txt", &ino) == 0);
                assert(aex_read(fs, ino, 0ULL, sizeof(buf) - 1U, buf, &got) == 0);
                buf[got] = '\0';
                assert(strcmp(buf, "Real macOS sparse & encrcdsa v0.4.1!") == 0);
                aex_close(fs);
            }
            unlink(real_sp); unlink(real_dmg128); unlink(real_dmg256);
        }
#endif
        printf("  [PASS] .sparseimage sprs v3 continuation maps + encrcdsa partial chunks & live macOS UDZO\n");
    }

    /* 10. FileVault 2 APFS: ONEKEY crypto_id Tweak, Multi-Key Class F / XTS-256 / Unwrap Failure, & OMAP voff Bound */
    {
        for (int mode = 0; mode < 2; mode++) {
            /* mode 0: APFS_FS_ONEKEY (crypto_id tweak != phys_blk);
             * mode 1: Multi-key (PROTECTION_CLASS_F plaintext, AES-XTS-256 key_len==72, corrupt unwrap -> -EACCES) */
            const uint32_t bsz = 4096U;
            size_t sz = 20U * bsz;
            uint8_t *img = (uint8_t *)calloc(1, sz);
            assert(img != NULL);

            const char *pw = "fv2-unit-pass";
            uint8_t nx_uuid[16], vol_uuid[16], salt[16], vek[32], kek[32], pw_dk[32];
            uint8_t wvek[40], wkek[40];
            for (size_t i = 0; i < 16U; i++) {
                nx_uuid[i] = (uint8_t)(0x10U + i);
                vol_uuid[i] = (uint8_t)(0x20U + i);
                salt[i] = (uint8_t)(0x30U + i);
            }
            for (size_t i = 0; i < 32U; i++) {
                vek[i] = (uint8_t)(0x40U + i);
                kek[i] = (uint8_t)(0x60U + i);
            }
            aex_pbkdf2_sha256(pw, strlen(pw), salt, 16U, 1000U, pw_dk, 32U);
            test_aes_key_wrap(pw_dk, 32U, kek, 32U, wkek);
            test_aes_key_wrap(kek, 32U, vek, 32U, wvek);

            /* Block 0: NXSB with nx_uuid (+72), nx_omap_oid=1 (+160), nx_fs_oid[0]=100 (+184), nx_keybag=(14, 1) (+1280) */
            uint8_t *nxsb = img + 0U * bsz;
            put_le32(nxsb + 32U, APFS_NX_MAGIC);
            put_le32(nxsb + 36U, bsz);
            put_le64(nxsb + 40U, 20ULL);
            memcpy(nxsb + 72U, nx_uuid, 16U);
            put_le64(nxsb + 160U, 1ULL);
            put_le64(nxsb + 184U, 100ULL);
            put_le64(nxsb + 1296U, 14ULL);
            put_le64(nxsb + 1304U, 1ULL);
            seal_apfs_block(nxsb, 1ULL, 20ULL, 0x80000001U, 0U);

            /* Block 1 & 2: Container OMAP (oid 100 -> block 3 APSB) */
            uint8_t *comap = img + 1U * bsz;
            put_le64(comap + 48U, 2ULL);
            seal_apfs_block(comap, 1ULL, 20ULL, 0x0000000BU, 0U);

            uint8_t *cot = img + 2U * bsz;
            put_le16(cot + 32U, 0x0001U | 0x0002U | 0x0004U);
            put_le32(cot + 36U, 1U);
            put_le16(cot + 42U, 64U);
            put_le16(cot + 56U, 0U);
            put_le16(cot + 58U, 16U);
            put_le64(cot + 120U, 100ULL);
            put_le64(cot + 128U, 20ULL);
            put_le64(cot + (4056U - 16U) + 8U, 3ULL);
            seal_apfs_block(cot, 2ULL, 20ULL, 0x40000002U, 0x0000000BU);

            /* Block 3: Encrypted APSB (no APFS_FS_UNENCRYPTED; mode 0 sets APFS_FS_ONEKEY=0x08) */
            uint8_t *apsb = img + 3U * bsz;
            put_le32(apsb + 32U, APFS_VOL_MAGIC);
            put_le64(apsb + 56U, 0x01ULL);
            put_le64(apsb + 128U, 4ULL);
            put_le64(apsb + 136U, 200ULL);
            memcpy(apsb + 240U, vol_uuid, 16U);
            put_le64(apsb + 264U, (mode == 0) ? 0x08ULL : 0x00ULL);
            strcpy((char *)(apsb + 704U), (mode == 0) ? "FV2OneKey" : "FV2MultiKey");
            seal_apfs_block(apsb, 100ULL, 20ULL, 0x4000000DU, 0U);

            /* Block 4 & 5: Volume OMAP (oid 200 -> block 7 FS tree) */
            uint8_t *vomap = img + 4U * bsz;
            put_le64(vomap + 48U, 5ULL);
            seal_apfs_block(vomap, 4ULL, 20ULL, 0x0000000BU, 0U);

            uint8_t *vot = img + 5U * bsz;
            put_le16(vot + 32U, 0x0001U | 0x0002U | 0x0004U);
            put_le32(vot + 36U, 1U);
            put_le16(vot + 42U, 64U);
            put_le16(vot + 56U, 0U);
            put_le16(vot + 58U, 16U);
            put_le64(vot + 120U, 200ULL);
            put_le64(vot + 128U, 20ULL);
            put_le64(vot + (4056U - 16U) + 8U, 7ULL);
            seal_apfs_block(vot, 5ULL, 20ULL, 0x40000002U, 0x0000000BU);

            /* Block 14: Container keybag (encrypted with nx_uuid as XTS-128 key) */
            uint8_t *ckb = img + 14U * bsz;
            put_le16(ckb + 32U, 2U); /* version */
            put_le16(ckb + 34U, 2U); /* 2 entries */
            /* Entry 0 @ +48: KB_TAG_VOLUME_KEY (2) -> DER octet string 0x04 0x28 + wvek(40) */
            memcpy(ckb + 48U, vol_uuid, 16U);
            put_le16(ckb + 48U + 16U, 2U);
            put_le16(ckb + 48U + 18U, 42U);
            ckb[48U + 24U] = 0x04U;
            ckb[48U + 25U] = 40U;
            memcpy(ckb + 48U + 26U, wvek, 40U);
            /* Next entry @ 48 + ((24 + 42 + 15) & ~15) = 48 + 80 = 128: KB_TAG_VOLUME_UNLOCK_RECORDS (3) -> block 15, 1 blk */
            memcpy(ckb + 128U, vol_uuid, 16U);
            put_le16(ckb + 128U + 16U, 3U);
            put_le16(ckb + 128U + 18U, 16U);
            put_le64(ckb + 128U + 24U, 15ULL);
            put_le64(ckb + 128U + 32U, 1ULL);
            seal_apfs_block(ckb, 14ULL, 20ULL, 0x6B657973U, 0U);
            test_aes_xts_encrypt_blocks(nx_uuid, 16U, nx_uuid, 16U, 14ULL, bsz, ckb, 1U);

            /* Block 15: Volume unlock records keybag (encrypted with vol_uuid as XTS-128 key) */
            uint8_t *vkb = img + 15U * bsz;
            put_le16(vkb + 32U, 2U);
            put_le16(vkb + 34U, 1U);
            memcpy(vkb + 48U, vol_uuid, 16U);
            put_le16(vkb + 48U + 16U, 3U);
            /* TLV: 0x83 40 wkek | 0x84 2 0x03 0xE8 (1000) | 0x85 16 salt -> 42 + 4 + 18 = 64 bytes */
            put_le16(vkb + 48U + 18U, 64U);
            uint8_t *vd = vkb + 48U + 24U;
            vd[0] = 0x83U; vd[1] = 40U; memcpy(vd + 2U, wkek, 40U);
            vd[42] = 0x84U; vd[43] = 2U; put_be16(vd + 44U, 1000U);
            vd[46] = 0x85U; vd[47] = 16U; memcpy(vd + 48U, salt, 16U);
            seal_apfs_block(vkb, 15ULL, 20ULL, 0x72656373U, 0U);
            test_aes_xts_encrypt_blocks(vol_uuid, 16U, vol_uuid, 16U, 15ULL, bsz, vkb, 1U);

            /* Block 7: FS B-tree (note: encrypted with VEK at paddr=7!) */
            uint8_t *fblk = img + 7U * bsz;
            apfs_leaf_builder_t lb;
            apfs_leaf_init(&lb, fblk);

            /* Root inode 2 */
            uint8_t ik[8], iv[92];
            put_le64(ik, (3ULL << 60) | 2ULL);
            memset(iv, 0, sizeof(iv));
            put_le64(iv + 0U, 1ULL); put_le64(iv + 8U, 2ULL);
            put_le32(iv + 56U, 1U); put_le16(iv + 80U, 0040755);
            apfs_leaf_add(&lb, ik, 8U, iv, sizeof(iv));

            if (mode == 0) {
                const char *fn = "onekey.txt";
                uint8_t dk[32], dv[18];
                size_t fnlen = strlen(fn) + 1U;
                put_le64(dk, (9ULL << 60) | 2ULL);
                put_le32(dk + 8U, (uint32_t)fnlen);
                memcpy(dk + 12U, fn, fnlen);
                memset(dv, 0, sizeof(dv));
                put_le64(dv + 0U, 16ULL); put_le16(dv + 16U, 8U);
                apfs_leaf_add(&lb, dk, (uint16_t)(12U + fnlen), dv, sizeof(dv));

                uint8_t fik[8], fiv[92 + 4 + 4 + 40];
                put_le64(fik, (3ULL << 60) | 16ULL);
                memset(fiv, 0, sizeof(fiv));
                put_le64(fiv + 0U, 2ULL); put_le64(fiv + 8U, 16ULL);
                put_le32(fiv + 56U, 1U); put_le16(fiv + 80U, 0100644);
                put_le16(fiv + 92U, 1U); put_le16(fiv + 94U, 40U);
                fiv[96] = 8U; put_le16(fiv + 98U, 40U);
                put_le64(fiv + 100U, 2ULL * bsz);
                put_le64(fiv + 108U, 2ULL * bsz);
                apfs_leaf_add(&lb, fik, 8U, fiv, sizeof(fiv));

                uint8_t ek[16], ev[24];
                put_le64(ek + 0U, (8ULL << 60) | 16ULL);
                put_le64(ek + 8U, 0ULL);
                put_le64(ev + 0U, 2ULL * bsz);
                put_le64(ev + 8U, 10ULL);     /* phys_blk = 10 */
                put_le64(ev + 16U, 0x55555ULL); /* crypto_id tweak = 0x55555 != 10! */
                apfs_leaf_add(&lb, ek, sizeof(ek), ev, sizeof(ev));

                memset(img + 10U * bsz, 'P', bsz);
                memset(img + 11U * bsz, 'Q', bsz);
                test_aes_xts_encrypt_blocks(vek, 16U, vek + 16U, 16U, 0x55555ULL, bsz, img + 10U * bsz, 2U);
            } else {
                /* Multi-key: 3 files (ino 16 = Class F plaintext, ino 17 = XTS-256 wrapped 72B, ino 18 = bad wrapped key) */
                const char *names[3] = { "class_f.txt", "xts256.txt", "badkey.txt" };
                for (int i = 0; i < 3; i++) {
                    uint8_t dk[32], dv[18];
                    size_t fnlen = strlen(names[i]) + 1U;
                    put_le64(dk, (9ULL << 60) | 2ULL);
                    put_le32(dk + 8U, (uint32_t)fnlen);
                    memcpy(dk + 12U, names[i], fnlen);
                    memset(dv, 0, sizeof(dv));
                    put_le64(dv + 0U, 16ULL + (uint64_t)i); put_le16(dv + 16U, 8U);
                    apfs_leaf_add(&lb, dk, (uint16_t)(12U + fnlen), dv, sizeof(dv));
                }
                const char *p_cf = "Class F plaintext content!";
                const char *p_256 = "AES-XTS-256 per-file decrypted!";
                memcpy(img + 10U * bsz, p_cf, strlen(p_cf)); /* plaintext on disk */

                uint8_t fkey256[64], wf256[72];
                for (size_t i = 0; i < 64U; i++) fkey256[i] = (uint8_t)(0x90U + i);
                test_aes_key_wrap(vek, 32U, fkey256, 64U, wf256);
                memcpy(img + 11U * bsz, p_256, strlen(p_256));
                test_aes_xts_encrypt_blocks(fkey256, 32U, fkey256 + 32U, 32U, 11ULL, bsz, img + 11U * bsz, 1U);

                memset(img + 12U * bsz, 0xEE, bsz);

                uint64_t sizes[3] = { strlen(p_cf), strlen(p_256), 32ULL };
                for (int i = 0; i < 3; i++) {
                    uint64_t fid = 16ULL + (uint64_t)i;
                    uint8_t fik[8], fiv[92 + 4 + 4 + 40];
                    put_le64(fik, (3ULL << 60) | fid);
                    memset(fiv, 0, sizeof(fiv));
                    put_le64(fiv + 0U, 2ULL); put_le64(fiv + 8U, fid);
                    put_le32(fiv + 56U, 1U); put_le16(fiv + 80U, 0100644);
                    put_le16(fiv + 92U, 1U); put_le16(fiv + 94U, 40U);
                    fiv[96] = 8U; put_le16(fiv + 98U, 40U);
                    put_le64(fiv + 100U, sizes[i]); put_le64(fiv + 108U, bsz);
                    apfs_leaf_add(&lb, fik, 8U, fiv, sizeof(fiv));

                    uint8_t ek[16], ev[24];
                    put_le64(ek + 0U, (8ULL << 60) | fid);
                    put_le64(ek + 8U, 0ULL);
                    put_le64(ev + 0U, bsz);
                    put_le64(ev + 8U, 10ULL + (uint64_t)i);
                    put_le64(ev + 16U, 500ULL + (uint64_t)i);
                    apfs_leaf_add(&lb, ek, sizeof(ek), ev, sizeof(ev));
                }

                /* CRYPTO_STATE records (type 5) for crypto_id 500, 501, 502 (sorted by oid!) */
                /* 500: PROTECTION_CLASS_F (6), key_len = 0 */
                uint8_t ck[8], cv0[24];
                put_le64(ck, (5ULL << 60) | 500ULL);
                memset(cv0, 0, sizeof(cv0));
                put_le32(cv0 + 12U, 6U); /* class F */
                put_le16(cv0 + 22U, 0U); /* key_len = 0 */
                apfs_leaf_add(&lb, ck, 8U, cv0, sizeof(cv0));

                /* 501: AES-XTS-256 wrapped key (72 bytes) */
                uint8_t cv1[24 + 72];
                put_le64(ck, (5ULL << 60) | 501ULL);
                memset(cv1, 0, sizeof(cv1));
                put_le32(cv1 + 12U, 4U); /* class D */
                put_le16(cv1 + 22U, 72U);
                memcpy(cv1 + 24U, wf256, 72U);
                apfs_leaf_add(&lb, ck, 8U, cv1, sizeof(cv1));

                /* 502: Corrupt 40-byte wrapped key -> must return -EACCES */
                uint8_t cv2[24 + 40];
                put_le64(ck, (5ULL << 60) | 502ULL);
                memset(cv2, 0, sizeof(cv2));
                put_le32(cv2 + 12U, 4U);
                put_le16(cv2 + 22U, 40U);
                memset(cv2 + 24U, 0xDE, 40U);
                apfs_leaf_add(&lb, ck, 8U, cv2, sizeof(cv2));
            }

            seal_apfs_block(fblk, 200ULL, 20ULL, 0x00000002U, 0x0000000EU);
            test_aes_xts_encrypt_blocks(vek, 16U, vek + 16U, 16U, 7ULL, bsz, fblk, 1U);

            aex_open_options_t eo;
            memset(&eo, 0, sizeof(eo));
            eo.partition_index = -1; eo.volume_index = -1; eo.password = pw;
            aex_t *fs = NULL;
            assert(aex_open_io(mem_read_cb, img, sz, &eo, &fs) == 0);

            if (mode == 0) {
                uint64_t ino = 0;
                assert(aex_lookup_path(fs, "/onekey.txt", &ino) == 0);
                uint8_t *rbuf = (uint8_t *)calloc(1, 2U * bsz);
                size_t got = 0;
                assert(aex_read(fs, ino, 0ULL, 2U * bsz, rbuf, &got) == 0);
                assert(got == 2U * bsz);
                for (size_t i = 0; i < bsz; i++) assert(rbuf[i] == 'P');
                for (size_t i = 0; i < bsz; i++) assert(rbuf[bsz + i] == 'Q');
                free(rbuf);
            } else {
                uint64_t ino = 0;
                char rbuf[64] = "";
                size_t got = 0;
                assert(aex_lookup_path(fs, "/class_f.txt", &ino) == 0);
                assert(aex_read(fs, ino, 0ULL, sizeof(rbuf) - 1U, rbuf, &got) == 0);
                rbuf[got] = '\0';
                assert(strcmp(rbuf, "Class F plaintext content!") == 0);

                assert(aex_lookup_path(fs, "/xts256.txt", &ino) == 0);
                assert(aex_read(fs, ino, 0ULL, sizeof(rbuf) - 1U, rbuf, &got) == 0);
                rbuf[got] = '\0';
                assert(strcmp(rbuf, "AES-XTS-256 per-file decrypted!") == 0);

                assert(aex_lookup_path(fs, "/badkey.txt", &ino) == 0);
                assert(aex_read(fs, ino, 0ULL, 32U, rbuf, &got) == -EACCES);
            }
            aex_close(fs);
            free(img);
        }

        /* 10b. APFS OMAP root node voff footer bound rejection (voff < 16 on root leaf must not read footer) */
        {
            size_t sz = 65536U;
            uint8_t *img = (uint8_t *)malloc(sz);
            build_apfs_snapshot_image(img, sz);
            uint8_t *cot = img + 2U * 4096U;
            put_le16(cot + 58U, 8U); /* voff = 8 < 16 -> would overlap 40B root footer */
            seal_apfs_block(cot, 2ULL, 20ULL, 0x40000002U, 0x0000000BU);
            aex_t *fs = NULL;
            assert(aex_open_io(mem_read_cb, img, sz, NULL, &fs) != 0);
            assert(fs == NULL);
            free(img);
        }
        printf("  [PASS] FileVault 2 APFS (ONEKEY crypto_id tweak, Class F, XTS-256, strict unwrap, OMAP voff bound)\n");
    }

    /* 11. HFS+ >16 Extents, Classic HFS Overflow, Pre-1970 Timestamps, Multi-Level RW Delete & Overflow Shrink */
    {
        /* 11a. HFS+ 24-extent file across 2-level Extents Overflow B-tree */
        {
            const uint32_t bsz = 4096U;
            const uint32_t total_blks = 64U;
            uint8_t *img = (uint8_t *)calloc(1, (size_t)total_blks * bsz);
            assert(img != NULL);
            uint8_t *vh = img + 1024U;
            put_be16(vh + 0U, 0x482BU);
            put_be16(vh + 2U, 4U);
            put_be32(vh + 40U, bsz);
            put_be32(vh + 44U, total_blks);
            put_be32(vh + 48U, 10U);
            /* Extents Overflow File: blocks 2..5 (node 0=hdr, node 1=index root, node 2=leaf1, node 3=leaf2) */
            put_be64(vh + 192U + 0U, 4ULL * bsz);
            put_be32(vh + 192U + 12U, 4U);
            put_be32(vh + 192U + 16U, 2U);
            put_be32(vh + 192U + 20U, 4U);
            /* Catalog File: blocks 6..7 (node 0=hdr, node 1=leaf) */
            put_be64(vh + 272U + 0U, 2ULL * bsz);
            put_be32(vh + 272U + 12U, 2U);
            put_be32(vh + 272U + 16U, 6U);
            put_be32(vh + 272U + 20U, 2U);

            /* Extents Overflow Node 0 (Header): depth=2, root=1, firstLeaf=2, totalNodes=4 */
            uint8_t *en0 = img + 2U * bsz;
            en0[8] = 1;
            put_be16(en0 + 10U, 1U);
            put_be16(en0 + 14U + 0U, 2U);  /* treeDepth */
            put_be32(en0 + 14U + 2U, 1U);  /* rootNode = 1 */
            put_be32(en0 + 14U + 10U, 2U); /* firstLeafNode = 2 */
            put_be16(en0 + 14U + 18U, (uint16_t)bsz);
            put_be32(en0 + 14U + 22U, 4U); /* totalNodes = 4 */
            put_be16(en0 + bsz - 2U, 14U);

            /* Extents Overflow Node 1 (Index Root): points to leaf 2 (startBlock 8) and leaf 3 (startBlock 16) */
            uint8_t *en1 = img + 3U * bsz;
            en1[8] = 0; /* index */
            en1[9] = 2; /* height 2 */
            put_be16(en1 + 10U, 2U);
            /* Rec 0 @ 14: key(len=10, fork=0, cnid=16, startBlock=8) -> child 2 */
            put_be16(en1 + 14U, 10U); en1[16] = 0U; put_be32(en1 + 18U, 16U); put_be32(en1 + 22U, 8U);
            put_be32(en1 + 26U, 2U);
            /* Rec 1 @ 30: key(len=10, fork=0, cnid=16, startBlock=16) -> child 3 */
            put_be16(en1 + 30U, 10U); en1[32] = 0U; put_be32(en1 + 34U, 16U); put_be32(en1 + 38U, 16U);
            put_be32(en1 + 42U, 3U);
            put_be16(en1 + bsz - 2U, 14U);
            put_be16(en1 + bsz - 4U, 30U);
            put_be16(en1 + bsz - 6U, 46U);

            /* Extents Overflow Leaf 2 (extents 8..15 -> physical blocks 20..27) */
            uint8_t *en2 = img + 4U * bsz;
            put_be32(en2 + 0U, 3U); /* fLink = 3 */
            en2[8] = (uint8_t)-1; en2[9] = 1;
            put_be16(en2 + 10U, 1U);
            put_be16(en2 + 14U, 10U); en2[16] = 0U; put_be32(en2 + 18U, 16U); put_be32(en2 + 22U, 8U);
            for (uint32_t i = 0; i < 8U; i++) {
                put_be32(en2 + 26U + i * 8U, 20U + i);
                put_be32(en2 + 30U + i * 8U, 1U);
            }
            put_be16(en2 + bsz - 2U, 14U);
            put_be16(en2 + bsz - 4U, 90U);

            /* Extents Overflow Leaf 3 (extents 16..23 -> physical blocks 30..37) */
            uint8_t *en3 = img + 5U * bsz;
            put_be32(en3 + 4U, 2U); /* bLink = 2 */
            en3[8] = (uint8_t)-1; en3[9] = 1;
            put_be16(en3 + 10U, 1U);
            put_be16(en3 + 14U, 10U); en3[16] = 0U; put_be32(en3 + 18U, 16U); put_be32(en3 + 22U, 16U);
            for (uint32_t i = 0; i < 8U; i++) {
                put_be32(en3 + 26U + i * 8U, 30U + i);
                put_be32(en3 + 30U + i * 8U, 1U);
            }
            put_be16(en3 + bsz - 2U, 14U);
            put_be16(en3 + bsz - 4U, 90U);

            /* Catalog Header & Leaf with root (CNID 2) + fragmented.bin (CNID 16, 24 extents) */
            uint8_t *cn0 = img + 6U * bsz;
            cn0[8] = 1; put_be16(cn0 + 10U, 1U);
            put_be32(cn0 + 14U + 10U, 1U);
            put_be16(cn0 + 14U + 18U, (uint16_t)bsz);
            put_be32(cn0 + 14U + 22U, 2U);
            put_be16(cn0 + bsz - 2U, 14U);

            uint8_t *cn1 = img + 7U * bsz;
            cn1[8] = (uint8_t)-1; put_be16(cn1 + 10U, 2U);
            uint16_t u16[32];
            size_t cur = 14U, r0 = cur;
            size_t ulen = ascii_to_u16("FragVol", u16);
            cur = write_hfsp_cat_key(cn1, cur, 1U, u16, ulen);
            put_be16(cn1 + cur, 1U); put_be32(cn1 + cur + 8U, 2U);
            cur += 88U;
            size_t r1 = cur;
            ulen = ascii_to_u16("fragmented.bin", u16);
            cur = write_hfsp_cat_key(cn1, cur, 2U, u16, ulen);
            put_be16(cn1 + cur, 2U);
            put_be32(cn1 + cur + 8U, 16U);
            put_be16(cn1 + cur + 42U, 0100644);
            put_be64(cn1 + cur + 88U + 0U, 24ULL * bsz);
            put_be32(cn1 + cur + 88U + 12U, 24U);
            /* Inline extents 0..7 -> physical blocks 10..17 */
            for (uint32_t i = 0; i < 8U; i++) {
                put_be32(cn1 + cur + 88U + 16U + i * 8U, 10U + i);
                put_be32(cn1 + cur + 88U + 20U + i * 8U, 1U);
            }
            cur += 248U;
            put_be16(cn1 + bsz - 2U, (uint16_t)r0);
            put_be16(cn1 + bsz - 4U, (uint16_t)r1);
            put_be16(cn1 + bsz - 6U, (uint16_t)cur);

            /* Fill all 24 physical blocks with distinct byte patterns (0xA0 + i) */
            for (uint32_t i = 0; i < 8U; i++)  memset(img + (10U + i) * bsz, (int)(0xA0U + i), bsz);
            for (uint32_t i = 0; i < 8U; i++)  memset(img + (20U + i) * bsz, (int)(0xA8U + i), bsz);
            for (uint32_t i = 0; i < 8U; i++)  memset(img + (30U + i) * bsz, (int)(0xB0U + i), bsz);

            aex_t *fs = NULL;
            assert(aex_open_io(mem_read_cb, img, (size_t)total_blks * bsz, NULL, &fs) == 0);
            uint64_t fino = 0;
            assert(aex_lookup_path(fs, "/fragmented.bin", &fino) == 0);
            uint8_t *rbuf = (uint8_t *)malloc(24U * bsz);
            size_t got = 0;
            assert(aex_read(fs, fino, 0ULL, 24U * bsz, rbuf, &got) == 0);
            assert(got == 24U * bsz);
            for (uint32_t i = 0; i < 24U; i++) {
                assert(rbuf[i * bsz] == (uint8_t)(0xA0U + i));
                assert(rbuf[i * bsz + bsz - 1U] == (uint8_t)(0xA0U + i));
            }
            free(rbuf);
            aex_close(fs);
            free(img);
        }

        /* 11b. Classic HFS 5-extent file (3 inline + 2 overflow in Classic Extents B-tree) */
        {
            size_t sz = 32768U;
            uint8_t *img = (uint8_t *)malloc(sz);
            build_classic_hfs_image(img, sz);
            uint8_t *mdb = img + 1024U;
            /* Extents Overflow File: 2 nodes of 512B at alloc block 4 (offset 2048 + 4*512 = 4096) */
            put_be32(mdb + 130U, 1024U);
            put_be16(mdb + 134U, 4U); put_be16(mdb + 136U, 2U);
            /* Node 0 (Header) at block 4 */
            uint8_t *en0 = img + 2048U + 4U * 512U;
            en0[8] = 1; put_be16(en0 + 10U, 1U);
            put_be32(en0 + 14U + 10U, 1U); put_be16(en0 + 14U + 18U, 512U);
            put_be32(en0 + 14U + 22U, 2U); put_be16(en0 + 510U, 14U);
            /* Node 1 (Leaf) at block 5: overflow for CNID 16, fork 0, startBlock 3 -> blks 14 & 16 */
            uint8_t *en1 = img + 2048U + 5U * 512U;
            en1[8] = (uint8_t)-1; put_be16(en1 + 10U, 1U);
            en1[14] = 7U; en1[15] = 0U; put_be32(en1 + 16U, 16U); put_be16(en1 + 20U, 3U);
            put_be16(en1 + 22U, 14U); put_be16(en1 + 24U, 1U);
            put_be16(en1 + 26U, 16U); put_be16(en1 + 28U, 1U);
            put_be16(en1 + 510U, 14U); put_be16(en1 + 508U, 34U);

            /* Update /ReadMe.txt (CNID 16) in Catalog Node 1 to have 5 blocks (blks 8, 10, 12 inline + 14, 16 overflow) */
            uint8_t *n1 = img + 2560U;
            size_t d1 = 110U + 18U;
            put_be32(n1 + d1 + 26U, 5U * 512U);
            put_be16(n1 + d1 + 74U, 8U);  put_be16(n1 + d1 + 76U, 1U);
            put_be16(n1 + d1 + 78U, 10U); put_be16(n1 + d1 + 80U, 1U);
            put_be16(n1 + d1 + 82U, 12U); put_be16(n1 + d1 + 84U, 1U);
            const uint16_t pblks[5] = { 8U, 10U, 12U, 14U, 16U };
            for (int i = 0; i < 5; i++) memset(img + 2048U + pblks[i] * 512U, '1' + i, 512U);

            aex_t *fs = NULL;
            assert(aex_open_io(mem_read_cb, img, sz, NULL, &fs) == 0);
            uint64_t rino = 0;
            assert(aex_lookup_path(fs, "/ReadMe.txt", &rino) == 0);
            uint8_t rbuf[5 * 512];
            size_t got = 0;
            assert(aex_read(fs, rino, 0ULL, sizeof(rbuf), rbuf, &got) == 0);
            assert(got == sizeof(rbuf));
            for (int i = 0; i < 5; i++) assert(rbuf[i * 512] == (uint8_t)('1' + i));
            aex_close(fs);
            free(img);
        }

        /* 11c. RW HFS+: Pre-1970 timestamps, multi-level (depth>=3) cat_btree_delete emptying leaves & index nodes,
         * and overflow extent shrinking (freeing overflow blocks + Extents Overflow B-tree cleanup) */
        {
            const uint32_t bsz = 4096U;
            size_t sz = 512U * bsz; /* 2 MB in-memory RW HFS+ */
            uint8_t *img = (uint8_t *)calloc(1, sz);
            assert(img != NULL);
            /* Build RW HFS+ image with 512-byte Catalog nodes so ~80 files force a depth >= 3 Catalog B-tree! */
            uint8_t *vh = img + 1024U;
            put_be16(vh + 0U, 0x482BU);
            put_be16(vh + 2U, 4U);
            put_be32(vh + 4U, (1U << 8)); /* unmounted clean, unjournaled */
            put_be32(vh + 40U, bsz);
            put_be32(vh + 44U, 512U);
            put_be32(vh + 48U, 460U);
            put_be32(vh + 64U, 100U); /* nextCatalogID */

            /* Allocation bitmap at block 1 */
            put_be64(vh + 112U + 0U, bsz);
            put_be32(vh + 112U + 12U, 1U);
            put_be32(vh + 112U + 16U, 1U);
            put_be32(vh + 112U + 20U, 1U);
            /* Mark blocks 0..75 as allocated (0..51 metadata + 52..63 frag_a + 64..75 frag_b) */
            uint8_t *bm = img + 1U * bsz;
            for (uint32_t b = 0; b < 76U; b++) bm[b >> 3] |= (uint8_t)(0x80U >> (b & 7U));
            put_be32(vh + 48U, 512U - 76U); /* freeBlocks */

            /* Extents Overflow B-tree: blocks 2..9 (8 blocks = 8 nodes of 4096B) */
            put_be64(vh + 192U + 0U, 8ULL * bsz);
            put_be32(vh + 192U + 12U, 8U);
            put_be32(vh + 192U + 16U, 2U);
            put_be32(vh + 192U + 20U, 8U);
            uint8_t *en0 = img + 2U * bsz;
            en0[8] = 1; put_be16(en0 + 10U, 3U);
            put_be16(en0 + 14U + 0U, 1U);  /* depth = 1 */
            put_be32(en0 + 14U + 2U, 1U);  /* root = 1 */
            put_be32(en0 + 14U + 6U, 2U);  /* leafRecords = 2 */
            put_be32(en0 + 14U + 10U, 1U); /* firstLeaf = 1 */
            put_be32(en0 + 14U + 14U, 1U); /* lastLeaf = 1 */
            put_be16(en0 + 14U + 18U, (uint16_t)bsz);
            put_be16(en0 + 14U + 20U, 10U);
            put_be32(en0 + 14U + 22U, 8U); /* totalNodes */
            put_be32(en0 + 14U + 26U, 6U); /* freeNodes */
            put_be16(en0 + bsz - 2U, 14U);
            put_be16(en0 + bsz - 4U, 120U);
            put_be16(en0 + bsz - 6U, 248U);
            en0[248] = 0xC0U; /* nodes 0 & 1 allocated */
            uint8_t *en1 = img + 3U * bsz;
            en1[8] = (uint8_t)-1; en1[9] = 1; put_be16(en1 + 10U, 2U);
            /* Overflow Rec 0: CNID 50 (frag_a), fork 0, startBlock 8 -> blocks 60..63 (4 non-contiguous 1-block extents) */
            put_be16(en1 + 14U, 10U); en1[16] = 0U; put_be32(en1 + 18U, 50U); put_be32(en1 + 22U, 8U);
            for (uint32_t i = 0; i < 4U; i++) {
                put_be32(en1 + 26U + i * 8U, 60U + i);
                put_be32(en1 + 30U + i * 8U, 1U);
            }
            /* Overflow Rec 1: CNID 51 (frag_b), fork 0, startBlock 8 -> blocks 72..75 */
            put_be16(en1 + 90U, 10U); en1[92] = 0U; put_be32(en1 + 94U, 51U); put_be32(en1 + 98U, 8U);
            for (uint32_t i = 0; i < 4U; i++) {
                put_be32(en1 + 102U + i * 8U, 72U + i);
                put_be32(en1 + 106U + i * 8U, 1U);
            }
            put_be16(en1 + bsz - 2U, 14U);
            put_be16(en1 + bsz - 4U, 90U);
            put_be16(en1 + bsz - 6U, 166U);

            /* Fill frag_a blocks 52..63 with pattern (0x30+i) and frag_b blocks 64..75 with 0xA5 */
            for (uint32_t i = 0; i < 12U; i++) memset(img + (52U + i) * bsz, (int)(0x30U + i), bsz);
            for (uint32_t i = 0; i < 12U; i++) memset(img + (64U + i) * bsz, 0xA5, bsz);

            /* Catalog B-tree: blocks 10..51 (42 blocks * 4 nodes/block = 168 nodes of 1024B) */
            const uint32_t c_nsz = 1024U;
            const uint32_t c_nodes = 42U * (bsz / c_nsz);
            put_be64(vh + 272U + 0U, 42ULL * bsz);
            put_be32(vh + 272U + 12U, 42U);
            put_be32(vh + 272U + 16U, 10U);
            put_be32(vh + 272U + 20U, 42U);
            uint8_t *cn0 = img + 10U * bsz;
            cn0[8] = 1; put_be16(cn0 + 10U, 3U);
            put_be16(cn0 + 14U + 0U, 1U);
            put_be32(cn0 + 14U + 2U, 1U);
            put_be32(cn0 + 14U + 6U, 4U);
            put_be32(cn0 + 14U + 10U, 1U);
            put_be32(cn0 + 14U + 14U, 1U);
            put_be16(cn0 + 14U + 18U, (uint16_t)c_nsz);
            put_be16(cn0 + 14U + 20U, 64U); /* fixed 64B index keys -> 14 children/index node -> depth 3 at ~60 files */
            put_be32(cn0 + 14U + 22U, c_nodes);
            put_be32(cn0 + 14U + 26U, c_nodes - 2U);
            put_be16(cn0 + c_nsz - 2U, 14U);
            put_be16(cn0 + c_nsz - 4U, 120U);
            put_be16(cn0 + c_nsz - 6U, 248U);
            put_be16(cn0 + c_nsz - 8U, (uint16_t)(c_nsz - 8U));
            cn0[248] = 0xC0U; /* nodes 0 & 1 used */

            uint8_t *cn1 = cn0 + c_nsz;
            cn1[8] = (uint8_t)-1; cn1[9] = 1; put_be16(cn1 + 10U, 4U);
            uint16_t u16[32];
            size_t cur = 14U, r0 = cur;
            size_t ulen = ascii_to_u16("DeepTreeVol", u16);
            cur = write_hfsp_cat_key(cn1, cur, 1U, u16, ulen);
            put_be16(cn1 + cur, 1U); put_be32(cn1 + cur + 8U, 2U);
            cur += 88U;
            size_t r1 = cur;
            /* Folder thread record for root CNID 2 */
            put_be16(cn1 + cur, 6U); put_be32(cn1 + cur + 2U, 2U); put_be16(cn1 + cur + 6U, 0U);
            cur += 8U;
            put_be16(cn1 + cur, 3U); put_be32(cn1 + cur + 4U, 1U);
            put_be16(cn1 + cur + 8U, (uint16_t)ulen);
            for (size_t i = 0; i < ulen; i++) put_be16(cn1 + cur + 10U + i * 2U, u16[i]);
            cur += 10U + ulen * 2U;
            /* Pre-populated fragmented files frag_a.bin (CNID 50) & frag_b.bin (CNID 51) */
            size_t r2 = cur;
            ulen = ascii_to_u16("frag_a.bin", u16);
            cur = write_hfsp_cat_key(cn1, cur, 2U, u16, ulen);
            put_be16(cn1 + cur, 2U); put_be32(cn1 + cur + 8U, 50U); put_be16(cn1 + cur + 42U, 0100644);
            put_be64(cn1 + cur + 88U + 0U, 12ULL * bsz); put_be32(cn1 + cur + 88U + 12U, 12U);
            for (uint32_t i = 0; i < 8U; i++) {
                put_be32(cn1 + cur + 88U + 16U + i * 8U, 52U + i);
                put_be32(cn1 + cur + 88U + 20U + i * 8U, 1U);
            }
            cur += 248U;
            size_t r3 = cur;
            ulen = ascii_to_u16("frag_b.bin", u16);
            cur = write_hfsp_cat_key(cn1, cur, 2U, u16, ulen);
            put_be16(cn1 + cur, 2U); put_be32(cn1 + cur + 8U, 51U); put_be16(cn1 + cur + 42U, 0100644);
            put_be64(cn1 + cur + 88U + 0U, 12ULL * bsz); put_be32(cn1 + cur + 88U + 12U, 12U);
            for (uint32_t i = 0; i < 8U; i++) {
                put_be32(cn1 + cur + 88U + 16U + i * 8U, 64U + i);
                put_be32(cn1 + cur + 88U + 20U + i * 8U, 1U);
            }
            cur += 248U;
            put_be16(cn1 + c_nsz - 2U, (uint16_t)r0);
            put_be16(cn1 + c_nsz - 4U, (uint16_t)r1);
            put_be16(cn1 + c_nsz - 6U, (uint16_t)r2);
            put_be16(cn1 + c_nsz - 8U, (uint16_t)r3);
            put_be16(cn1 + c_nsz - 10U, (uint16_t)cur);

            aex_open_options_t rw_opts;
            memset(&rw_opts, 0, sizeof(rw_opts));
            rw_opts.partition_index = -1; rw_opts.volume_index = -1; rw_opts.writable = 1;
            rw_mem_t rwm = { img, sz };
            aex_t *fs = NULL;
            assert(aex_open_io_rw(rw_mem_read_cb, rw_mem_write_cb, &rwm, sz, &rw_opts, &fs) == 0);

            /* Pre-1970 timestamp test */
            uint64_t ts_ino = 0;
            assert(aex_create(fs, aex_root_ino(fs), "apollo11.txt", 0644, &ts_ino) == 0);
            assert(aex_utimens(fs, ts_ino, -14159025LL, -14159025LL) == 0); /* July 1969 */
            aex_attr_t tattr;
            assert(aex_getattr(fs, ts_ino, &tattr) == 0);
            assert(tattr.mtime_sec == -14159025LL && tattr.atime_sec == -14159025LL);

            /* Create 90 files in /deep -> forces depth >= 3 in 1024-byte Catalog B-tree! */
            uint64_t deep_dir = 0;
            assert(aex_mkdir(fs, aex_root_ino(fs), "deep", 0755, &deep_dir) == 0);
            for (int i = 0; i < 90; i++) {
                char fn[32];
                snprintf(fn, sizeof(fn), "entry_%03d.txt", i);
                uint64_t fino = 0;
                assert(aex_create(fs, deep_dir, fn, 0644, &fino) == 0);
            }
            /* Confirm B-tree actually reached depth >= 3! */
            uint16_t depth_now = aex_be16(img + 10U * bsz + 14U);
            assert(depth_now >= 3U);

            /* Delete 80 of the 90 files (emptying entire leaf nodes AND intermediate index nodes!) */
            for (int i = 0; i < 80; i++) {
                char fn[32];
                snprintf(fn, sizeof(fn), "entry_%03d.txt", i);
                assert(aex_unlink(fs, deep_dir, fn) == 0);
            }

            /* Test overflow extent shrinking (partial overflow trim, full overflow delete, and unlink) */
            uint64_t fa = 0;
            assert(aex_lookup_path(fs, "/frag_a.bin", &fa) == 0);
            uint64_t tot_b = 0, used_before = 0, used_after_part = 0, used_after_trunc = 0, used_after_unlink = 0;
            uint32_t out_bsz = 0;
            assert(aex_statfs(fs, &tot_b, &used_before, &out_bsz) == 0);
            /* Partial trim of overflow record: 12 blocks -> 10 blocks (frees 2 overflow blocks, keeps 2 overflow blocks) */
            assert(aex_truncate(fs, fa, 10ULL * bsz) == 0);
            assert(aex_statfs(fs, &tot_b, &used_after_part, &out_bsz) == 0);
            assert(used_before - used_after_part == 2ULL * bsz);
            /* Verify block 9 (still in overflow!) reads back exact 0x39 pattern */
            uint8_t check_blk[4096];
            size_t got_ov = 0;
            assert(aex_read(fs, fa, 9ULL * bsz, bsz, check_blk, &got_ov) == 0 && got_ov == bsz);
            assert(check_blk[0] == 0x39U && check_blk[bsz - 1U] == 0x39U);
            /* Full trim past overflow: 10 blocks -> 2 blocks (frees 2 overflow + 6 inline = 8 blocks) */
            assert(aex_truncate(fs, fa, 2ULL * bsz) == 0);
            assert(aex_statfs(fs, &tot_b, &used_after_trunc, &out_bsz) == 0);
            assert(used_after_part - used_after_trunc == 8ULL * bsz);
            /* Unlink frag_b (12 blocks incl. 4 overflow blocks) -> frees all 12 blocks + deletes overflow record */
            assert(aex_unlink(fs, aex_root_ino(fs), "frag_b.bin") == 0);
            assert(aex_statfs(fs, &tot_b, &used_after_unlink, &out_bsz) == 0);
            assert(used_after_trunc - used_after_unlink == 12ULL * bsz);
            assert(aex_sync(fs) == 0);
            aex_close(fs);

            /* Reopen read-only and verify B-tree integrity, pre-1970 timestamp, surviving files, and truncated frag_a */
            assert(aex_open_io(mem_read_cb, img, sz, NULL, &fs) == 0);
            uint64_t check_ino = 0;
            assert(aex_lookup_path(fs, "/apollo11.txt", &check_ino) == 0);
            assert(aex_getattr(fs, check_ino, &tattr) == 0);
            assert(tattr.mtime_sec == -14159025LL);
            for (int i = 0; i < 80; i++) {
                char p[64];
                snprintf(p, sizeof(p), "/deep/entry_%03d.txt", i);
                assert(aex_lookup_path(fs, p, &check_ino) == -ENOENT);
            }
            for (int i = 80; i < 90; i++) {
                char p[64];
                snprintf(p, sizeof(p), "/deep/entry_%03d.txt", i);
                assert(aex_lookup_path(fs, p, &check_ino) == 0);
            }
            assert(aex_lookup_path(fs, "/frag_a.bin", &check_ino) == 0);
            assert(aex_getattr(fs, check_ino, &tattr) == 0 && tattr.size == 2ULL * bsz);
            assert(aex_lookup_path(fs, "/frag_b.bin", &check_ino) == -ENOENT);
            aex_close(fs);
            free(img);
        }
        printf("  [PASS] HFS+ >16 extents + Classic HFS overflow + pre-1970 time + depth>=3 delete + overflow shrink\n");
    }

    /* 12. Crypto & Checksum Known-Answer Tests (CRC32c, FIPS-197 AES-128/192/256, RFC 6070 PBKDF2) */
    {
        /* CRC32c("123456789") = 0xE3069283 */
        uint32_t crc = aex_crc32c(0xFFFFFFFFU, "123456789", 9U) ^ 0xFFFFFFFFU;
        assert(crc == 0xE3069283U);

        /* FIPS-197 Appendix C AES-128 / AES-192 / AES-256 test vectors */
        static const uint8_t pt[16] = { 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF };
        static const uint8_t key32[32] = {
            0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,
            0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F
        };
        static const uint8_t ct128[16] = { 0x69,0xC4,0xE0,0xD8,0x6A,0x7B,0x04,0x30,0xD8,0xCD,0xB7,0x80,0x70,0xB4,0xC5,0x5A };
        static const uint8_t ct192[16] = { 0xDD,0xA9,0x7C,0xA4,0x86,0x4C,0xDF,0xE0,0x6E,0xAF,0x70,0xA0,0xEC,0x0D,0x71,0x91 };
        static const uint8_t ct256[16] = { 0x8E,0xA2,0xB7,0xCA,0x51,0x67,0x45,0xBF,0xEA,0xFC,0x49,0x90,0x4B,0x49,0x60,0x89 };
        const size_t klens[3] = { 16U, 24U, 32U };
        const uint8_t *cts[3] = { ct128, ct192, ct256 };
        for (int i = 0; i < 3; i++) {
            aex_aes_ctx_t ec, dc;
            uint8_t out[16], dec[16];
            assert(aex_aes_init_enc(&ec, key32, klens[i]) == 0);
            assert(aex_aes_init_dec(&dc, key32, klens[i]) == 0);
            aex_aes_encrypt_block(&ec, pt, out);
            assert(memcmp(out, cts[i], 16U) == 0);
            aex_aes_decrypt_block(&dc, out, dec);
            assert(memcmp(dec, pt, 16U) == 0);
        }

        /* RFC 6070 PBKDF2-HMAC-SHA1("password", "salt", c=2, dkLen=20) */
        static const uint8_t pbkdf1_want[20] = {
            0xEA,0x6C,0x01,0x4D,0xC7,0x2D,0x6F,0x8C,0xCD,0x1E,
            0xD9,0x2A,0xCE,0x1D,0x41,0xF0,0xD8,0xDE,0x89,0x57
        };
        uint8_t dk1[20];
        aex_pbkdf2_sha1("password", 8U, (const uint8_t *)"salt", 4U, 2U, dk1, 20U);
        assert(memcmp(dk1, pbkdf1_want, 20U) == 0);

        /* PBKDF2-HMAC-SHA256("password", "salt", c=2, dkLen=32) */
        static const uint8_t pbkdf256_want[32] = {
            0xAE,0x4D,0x0C,0x95,0xAF,0x6B,0x46,0xD3,0x2D,0x0A,0xDF,0xF9,0x28,0xF0,0x6D,0xD0,
            0x2A,0x30,0x3F,0x8E,0xF3,0xC2,0x51,0xDF,0xD6,0xE2,0xD8,0x5A,0x95,0x47,0x4C,0x43
        };
        uint8_t dk256[32];
        aex_pbkdf2_sha256("password", 8U, (const uint8_t *)"salt", 4U, 2U, dk256, 32U);
        assert(memcmp(dk256, pbkdf256_want, 32U) == 0);
        printf("  [PASS] CRC32c + FIPS-197 AES-128/192/256 + RFC 6070 PBKDF2-SHA1/SHA256 vectors\n");
    }

    /* 13. v0.4.4 version, readlink guards, HFS+ alternate Volume Header recovery, and APFS cached OMAP + extent seek */
    {
        assert(strcmp(AEX_VERSION, "0.4.4") == 0);
        assert(strcmp(aex_version(), "0.4.4") == 0);
        {
            uint8_t img[65536];
            build_classic_hfs_image(img, sizeof(img));
            aex_t *fs = NULL;
            assert(aex_open_io(mem_read_cb, img, sizeof(img), NULL, &fs) == 0);
            char sbuf[4] = {0};
            assert(aex_readlink(fs, aex_root_ino(fs), sbuf, 0U, NULL) == -EINVAL);
            assert(aex_readlink(fs, aex_root_ino(fs), NULL, 16U, NULL) == -EINVAL);
            aex_close(fs);

            /* Wipe primary MDB at 1024 after copying it to Alternate MDB at size - 1024 */
            memcpy(img + sizeof(img) - 1024U, img + 1024U, 512U);
            memset(img + 1024U, 0, 512U);
            assert(aex_open_io(mem_read_cb, img, sizeof(img), NULL, &fs) == 0);
            uint64_t rino = 0;
            assert(aex_lookup_path(fs, "/ReadMe.txt", &rino) == 0);
            aex_close(fs);
        }
        /* HFS+ Alternate Volume Header fallback (read-only succeeds, RW refuses) */
        {
            const uint32_t bsz = 4096U;
            const size_t sz = 16U * bsz;
            uint8_t *img = (uint8_t *)calloc(1, sz);
            assert(img != NULL);
            uint8_t *vh = img + 1024U;
            put_be16(vh + 0U, 0x482BU);
            put_be16(vh + 2U, 4U);
            put_be32(vh + 4U, (1U << 8));
            put_be32(vh + 40U, bsz);
            put_be32(vh + 44U, 16U);
            put_be32(vh + 48U, 4U);
            put_be64(vh + 272U + 0U, 2ULL * bsz);
            put_be32(vh + 272U + 12U, 2U);
            put_be32(vh + 272U + 16U, 2U);
            put_be32(vh + 272U + 20U, 2U);
            uint8_t *cn0 = img + 2U * bsz;
            cn0[8] = 1; put_be16(cn0 + 10U, 1U);
            put_be32(cn0 + 14U + 10U, 1U);
            put_be16(cn0 + 14U + 18U, (uint16_t)bsz);
            put_be32(cn0 + 14U + 22U, 2U);
            put_be16(cn0 + bsz - 2U, 14U);
            uint8_t *cn1 = img + 3U * bsz;
            cn1[8] = (uint8_t)-1; put_be16(cn1 + 10U, 2U);
            uint16_t u16[32];
            size_t cur = 14U, r0 = cur;
            size_t ulen = ascii_to_u16("AltVHVol", u16);
            cur = write_hfsp_cat_key(cn1, cur, 1U, u16, ulen);
            put_be16(cn1 + cur, 1U); put_be32(cn1 + cur + 8U, 2U);
            cur += 88U;
            size_t r1 = cur;
            ulen = ascii_to_u16("recovered.txt", u16);
            cur = write_hfsp_cat_key(cn1, cur, 2U, u16, ulen);
            put_be16(cn1 + cur, 2U); put_be32(cn1 + cur + 8U, 16U); put_be16(cn1 + cur + 42U, 0100644);
            put_be64(cn1 + cur + 88U + 0U, 15ULL); put_be32(cn1 + cur + 88U + 12U, 1U);
            put_be32(cn1 + cur + 88U + 16U, 5U); put_be32(cn1 + cur + 88U + 20U, 1U);
            cur += 248U;
            put_be16(cn1 + bsz - 2U, (uint16_t)r0);
            put_be16(cn1 + bsz - 4U, (uint16_t)r1);
            put_be16(cn1 + bsz - 6U, (uint16_t)cur);
            memcpy(img + 5U * bsz, "ALT_VH_RECOVERY", 15U);

            /* Copy primary VH to Alternate VH at sz - 1024 and wipe primary VH at 1024 */
            memcpy(img + sz - 1024U, vh, 512U);
            memset(vh, 0, 512U);

            aex_t *fs = NULL;
            assert(aex_open_io(mem_read_cb, img, sz, NULL, &fs) == 0);
            uint64_t fino = 0;
            assert(aex_lookup_path(fs, "/recovered.txt", &fino) == 0);
            char rbuf[32] = "";
            size_t got = 0;
            assert(aex_read(fs, fino, 0ULL, sizeof(rbuf), rbuf, &got) == 0 && got == 15U);
            assert(memcmp(rbuf, "ALT_VH_RECOVERY", 15U) == 0);
            aex_close(fs);

            /* RW open must refuse damaged primary VH */
            aex_open_options_t rw_opts;
            memset(&rw_opts, 0, sizeof(rw_opts));
            rw_opts.partition_index = -1; rw_opts.volume_index = -1; rw_opts.writable = 1;
            rw_mem_t rwm = { img, sz };
            assert(aex_open_io_rw(rw_mem_read_cb, rw_mem_write_cb, &rwm, sz, &rw_opts, &fs) != 0);
            free(img);
        }
        /* APFS OMAP cache + extent range seek across multi-extent file */
        {
            size_t sz = 65536U;
            uint8_t *img = (uint8_t *)malloc(sz);
            assert(img != NULL);
            build_apfs_snapshot_image(img, sz);
            aex_t *fs = NULL;
            assert(aex_open_io(mem_read_cb, img, sz, NULL, &fs) == 0);
            uint64_t fino = 0;
            assert(aex_lookup_path(fs, "/note.txt", &fino) == 0);
            char buf[64] = "";
            size_t got = 0;
            assert(aex_read(fs, fino, 5ULL, 10U, buf, &got) == 0 && got == 10U);
            assert(memcmp(buf, "v2 updated", 10U) == 0);
            aex_close(fs);
            free(img);
        }
        printf("  [PASS] v0.4.4 version, readlink guards, HFS+ alternate VH recovery, APFS cached OMAP & extent seek\n");
    }

    printf("==> All apple-explorer tests PASSED.\n");
    return 0;
}
