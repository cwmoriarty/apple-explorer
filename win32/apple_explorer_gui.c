#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef _WIN32_IE
#define _WIN32_IE 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shlobj.h>
#include <shellapi.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "../include/apple_explorer.h"

#define AEX_WIDE2(x) L##x
#define AEX_WIDE(x)  AEX_WIDE2(x)

/* Control & Command IDs */
#define ID_BTN_OPEN_IMAGE   101
#define ID_BTN_OPEN_BUNDLE  102
#define ID_BTN_OPEN_DISK    103
#define ID_CMB_VOL_SNAP     104
#define ID_BTN_EXTRACT_SEL  105
#define ID_BTN_EXTRACT_ALL  106
#define ID_TREE_DIRS        107
#define ID_LIST_FILES       108
#define ID_STATUS_BAR       109
#define ID_BTN_MOUNT_DRIVE  110

/* Background Worker Completion Messages */
#define WM_APP_OPEN_DONE    (WM_APP + 1)
#define WM_APP_EXTRACT_DONE (WM_APP + 2)
#define WM_APP_SCAN_DONE    (WM_APP + 3)

typedef struct {
    char     full_path[4096];
    uint64_t ino;
} tree_node_data_t;

typedef struct {
    char        name[256];
    uint64_t    ino;
    aex_ftype_t ftype;
    uint64_t    size;
    uint64_t    rsrc_size;
    int64_t     mtime;
} file_row_t;

typedef struct {
    char                path[4096];
    char                password[256];
    int                 vol_idx;
    char                snap_name[256];
    int                 refresh_combo;
    int                 prompted_pw;

    int                 rc;
    aex_t              *new_fs;
    aex_volume_desc_t   vols[16];
    size_t              vol_count;
    aex_snapshot_desc_t snaps[64];
    size_t              snap_count;
} open_job_t;

typedef struct {
    aex_t *fs;
    char   src[4096];
    char   dst[4096];
    int    is_all;
    int    rc;
} extract_job_t;

typedef struct {
    int  found_count;
    char devs[16][64];
    char labels[16][128];
} scan_job_t;

static struct {
    HWND          hwndMain;
    HWND          hwndTree;
    HWND          hwndList;
    HWND          hwndCombo;
    HWND          hwndStatus;
    HFONT         hFont;

    int           busy;
    volatile LONG shutting_down;
    HANDLE        hWorker;

    char          currentTarget[4096];
    char          currentPassword[256];
    char          currentDirPath[4096];
    int           currentVolIdx;
    char          currentSnapName[256];
    aex_t        *fs;

    aex_volume_desc_t   vols[16];
    size_t              vol_count;
    aex_snapshot_desc_t snaps[64];
    size_t              snap_count;

    file_row_t *rows;
    size_t      row_count;
    size_t      row_cap;
} g_ui;

static void gui_secure_zero(void *ptr, size_t len) {
    if (ptr && len > 0) {
        SecureZeroMemory(ptr, len);
    }
}

static void utf8_to_wide(const char *src, wchar_t *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return;
    dst[0] = L'\0';
    if (!src || !src[0]) return;
    int n = MultiByteToWideChar(CP_UTF8, 0, src, -1, dst, (int)dst_cap);
    if (n > 0) return;
    if (GetLastError() == ERROR_INSUFFICIENT_BUFFER && dst_cap > 1U) {
        int need = MultiByteToWideChar(CP_UTF8, 0, src, -1, NULL, 0);
        if (need > 0) {
            wchar_t *tmp = (wchar_t *)malloc((size_t)need * sizeof(wchar_t));
            if (tmp) {
                if (MultiByteToWideChar(CP_UTF8, 0, src, -1, tmp, need) > 0) {
                    size_t copy = dst_cap - 1U;
                    if (copy > 0 && tmp[copy - 1U] >= 0xD800U && tmp[copy - 1U] <= 0xDBFFU) {
                        copy--;
                    }
                    memcpy(dst, tmp, copy * sizeof(wchar_t));
                    dst[copy] = L'\0';
                }
                free(tmp);
            }
        }
    }
    dst[dst_cap - 1U] = L'\0';
}

static void wide_to_utf8(const wchar_t *src, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return;
    dst[0] = '\0';
    if (!src || !src[0]) return;
    int n = WideCharToMultiByte(CP_UTF8, 0, src, -1, dst, (int)dst_cap, NULL, NULL);
    if (n > 0) return;
    if (GetLastError() == ERROR_INSUFFICIENT_BUFFER && dst_cap > 1U) {
        int need = WideCharToMultiByte(CP_UTF8, 0, src, -1, NULL, 0, NULL, NULL);
        if (need > 0) {
            char *tmp = (char *)malloc((size_t)need);
            if (tmp) {
                if (WideCharToMultiByte(CP_UTF8, 0, src, -1, tmp, need, NULL, NULL) > 0) {
                    size_t copy = dst_cap - 1U;
                    while (copy > 0 && ((unsigned char)tmp[copy] & 0xC0U) == 0x80U) {
                        copy--;
                    }
                    memcpy(dst, tmp, copy);
                    dst[copy] = '\0';
                }
                free(tmp);
            }
        }
    }
    dst[dst_cap - 1U] = '\0';
}

/* Append a Windows CommandLineToArgvW-quoted argument to dst. Returns 1 on success. */
static int append_win_quoted_arg(wchar_t *dst, size_t cap, size_t *pos, const wchar_t *arg) {
    if (!dst || !pos || !arg || *pos >= cap) return 0;
    size_t p = *pos;
    if (p + 1U >= cap) return 0;
    dst[p++] = L'"';
    for (const wchar_t *s = arg; *s; ) {
        size_t bs = 0;
        while (*s == L'\\') {
            bs++;
            s++;
        }
        if (*s == L'\0') {
            /* Double trailing backslashes before closing quote */
            if (p + bs * 2U >= cap) return 0;
            for (size_t k = 0; k < bs * 2U; k++) dst[p++] = L'\\';
            break;
        } else if (*s == L'"') {
            /* Double backslashes + escape the embedded quote */
            if (p + bs * 2U + 2U >= cap) return 0;
            for (size_t k = 0; k < bs * 2U; k++) dst[p++] = L'\\';
            dst[p++] = L'\\';
            dst[p++] = L'"';
            s++;
        } else {
            if (p + bs + 1U >= cap) return 0;
            for (size_t k = 0; k < bs; k++) dst[p++] = L'\\';
            dst[p++] = *s++;
        }
    }
    if (p + 2U > cap) return 0;
    dst[p++] = L'"';
    dst[p] = L'\0';
    *pos = p;
    return 1;
}

static int append_wstr(wchar_t *dst, size_t cap, size_t *pos, const wchar_t *s) {
    if (!dst || !pos || !s || *pos >= cap) return 0;
    size_t len = wcslen(s);
    if (*pos + len + 1U > cap) return 0;
    memcpy(dst + *pos, s, (len + 1U) * sizeof(wchar_t));
    *pos += len;
    return 1;
}

static void sanitize_win_filename(const char *in, char *out, size_t cap) {
    if (!out || cap == 0) return;
    if (!in || !in[0]) {
        snprintf(out, cap, "_");
        return;
    }
    size_t p = 0;
    for (size_t i = 0; in[i] && p + 1U < cap; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c < 0x20U || strchr("<>:\"/\\|?*", (int)c) != NULL) {
            out[p++] = '_';
        } else {
            out[p++] = (char)c;
        }
    }
    while (p > 0 && (out[p - 1U] == ' ' || out[p - 1U] == '.')) p--;
    if (p == 0) out[p++] = '_';
    out[p] = '\0';
}

static void set_status(const char *msg) {
    if (!g_ui.hwndStatus) return;
    wchar_t wmsg[1024];
    utf8_to_wide(msg ? msg : "", wmsg, sizeof(wmsg) / sizeof(wmsg[0]));
    SendMessageW(g_ui.hwndStatus, SB_SETTEXTW, 0, (LPARAM)wmsg);
}

static void set_busy(int busy, const char *status_msg) {
    static const int ctrl_ids[] = {
        ID_BTN_OPEN_IMAGE, ID_BTN_OPEN_BUNDLE, ID_BTN_OPEN_DISK,
        ID_CMB_VOL_SNAP, ID_BTN_MOUNT_DRIVE, ID_BTN_EXTRACT_SEL,
        ID_BTN_EXTRACT_ALL, ID_TREE_DIRS, ID_LIST_FILES
    };
    g_ui.busy = busy;
    BOOL en = busy ? FALSE : TRUE;
    for (size_t i = 0; i < sizeof(ctrl_ids) / sizeof(ctrl_ids[0]); i++) {
        HWND c = GetDlgItem(g_ui.hwndMain, ctrl_ids[i]);
        if (c) EnableWindow(c, en);
    }
    if (status_msg) set_status(status_msg);
}

static void show_msgbox_utf8(HWND owner, const char *text, const char *title, UINT flags) {
    wchar_t wtext[1536], wtitle[256];
    utf8_to_wide(text ? text : "", wtext, sizeof(wtext) / sizeof(wtext[0]));
    utf8_to_wide(title ? title : "Apple Explorer", wtitle, sizeof(wtitle) / sizeof(wtitle[0]));
    MessageBoxW(owner, wtext, wtitle, flags);
}

typedef BOOL (WINAPI *PFN_SHGetPathFromIDListEx)(LPCITEMIDLIST, PWSTR, DWORD, DWORD);

static int browse_for_folder(HWND owner, const wchar_t *title, char *out_path, size_t out_cap) {
    BROWSEINFOW bi;
    memset(&bi, 0, sizeof(bi));
    bi.hwndOwner = owner;
    bi.lpszTitle = title;
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return 0;
    wchar_t wpath[4096];
    wpath[0] = L'\0';
    BOOL ok = FALSE;
    HMODULE hShell = GetModuleHandleW(L"shell32.dll");
    PFN_SHGetPathFromIDListEx pEx = hShell
        ? (PFN_SHGetPathFromIDListEx)(void *)GetProcAddress(hShell, "SHGetPathFromIDListEx")
        : NULL;
    if (pEx) {
        ok = pEx(pidl, wpath, (DWORD)(sizeof(wpath) / sizeof(wpath[0])), 0U);
    } else {
        ok = SHGetPathFromIDListW(pidl, wpath);
    }
    CoTaskMemFree(pidl);
    if (!ok) return 0;
    wide_to_utf8(wpath, out_path, out_cap);
    return out_path[0] ? 1 : 0;
}

/* Simple modal password prompt window for FileVault 2 / encrypted .sparsebundle / .dmg */
typedef struct {
    char out_pw[256];
    int  accepted;
    HWND hEdit;
} pw_prompt_t;

static LRESULT CALLBACK PwWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    pw_prompt_t *st = (pw_prompt_t *)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    switch (msg) {
        case WM_CREATE: {
            CREATESTRUCTW *cs = (CREATESTRUCTW *)lp;
            st = (pw_prompt_t *)cs->lpCreateParams;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)st);
            CreateWindowExW(0, L"STATIC", L"Enter FileVault 2 or Disk Image Passphrase:",
                            WS_CHILD | WS_VISIBLE, 14, 14, 330, 20, hwnd, NULL, cs->hInstance, NULL);
            st->hEdit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                            WS_CHILD | WS_VISIBLE | ES_PASSWORD | ES_AUTOHSCROLL | WS_TABSTOP,
                            14, 38, 330, 24, hwnd, (HMENU)1, cs->hInstance, NULL);
            CreateWindowExW(0, L"BUTTON", L"Unlock",
                            WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON | WS_TABSTOP,
                            176, 74, 80, 26, hwnd, (HMENU)IDOK, cs->hInstance, NULL);
            CreateWindowExW(0, L"BUTTON", L"Cancel",
                            WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                            264, 74, 80, 26, hwnd, (HMENU)IDCANCEL, cs->hInstance, NULL);
            SetFocus(st->hEdit);
            return 0;
        }
        case WM_COMMAND:
            if (LOWORD(wp) == IDOK && st) {
                wchar_t wpw[256];
                wpw[0] = L'\0';
                GetWindowTextW(st->hEdit, wpw, (int)(sizeof(wpw) / sizeof(wpw[0])));
                wide_to_utf8(wpw, st->out_pw, sizeof(st->out_pw));
                gui_secure_zero(wpw, sizeof(wpw));
                SetWindowTextW(st->hEdit, L"");
                st->accepted = 1;
                DestroyWindow(hwnd);
                return 0;
            }
            if (LOWORD(wp) == IDCANCEL) {
                if (st && st->hEdit) SetWindowTextW(st->hEdit, L"");
                DestroyWindow(hwnd);
                return 0;
            }
            break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static int prompt_password(HWND parent, char *out_pw, size_t cap) {
    static int reg = 0;
    if (!reg) {
        WNDCLASSEXW wc;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = PwWndProc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
        wc.lpszClassName = L"AEXPasswordDialog";
        wc.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
        RegisterClassExW(&wc);
        reg = 1;
    }
    pw_prompt_t st;
    memset(&st, 0, sizeof(st));
    EnableWindow(parent, FALSE);
    HWND dlg = CreateWindowExW(
        WS_EX_DLGMODALFRAME, L"AEXPasswordDialog", L"Unlock Encrypted Apple Volume",
        WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        CW_USEDEFAULT, CW_USEDEFAULT, 366, 142, parent, NULL, GetModuleHandleW(NULL), &st
    );
    MSG msg;
    while (IsWindow(dlg) && GetMessageW(&msg, NULL, 0, 0)) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_RETURN) {
            SendMessageW(dlg, WM_COMMAND, IDOK, 0);
            continue;
        }
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(parent, TRUE);
    SetForegroundWindow(parent);
    if (st.accepted) {
        snprintf(out_pw, cap, "%s", st.out_pw);
        gui_secure_zero(st.out_pw, sizeof(st.out_pw));
        return 1;
    }
    gui_secure_zero(st.out_pw, sizeof(st.out_pw));
    return 0;
}

static void format_size(uint64_t bytes, char *out, size_t cap) {
    if (bytes >= (1ULL << 30)) snprintf(out, cap, "%.2f GB", (double)bytes / 1073741824.0);
    else if (bytes >= (1ULL << 20)) snprintf(out, cap, "%.1f MB", (double)bytes / 1048576.0);
    else if (bytes >= 1024ULL) snprintf(out, cap, "%.1f KB", (double)bytes / 1024.0);
    else snprintf(out, cap, "%llu B", (unsigned long long)bytes);
}

static int list_dir_cb(void *user_ctx, const char *name, uint64_t ino, aex_ftype_t ftype) {
    (void)user_ctx;
    if (g_ui.row_count == g_ui.row_cap) {
        size_t ncap = g_ui.row_cap ? g_ui.row_cap * 2U : 128U;
        file_row_t *nr = (file_row_t *)realloc(g_ui.rows, ncap * sizeof(file_row_t));
        if (!nr) return 1;
        g_ui.rows = nr;
        g_ui.row_cap = ncap;
    }
    file_row_t *r = &g_ui.rows[g_ui.row_count++];
    memset(r, 0, sizeof(*r));
    snprintf(r->name, sizeof(r->name), "%s", name);
    r->ino = ino;
    r->ftype = ftype;
    aex_attr_t attr;
    if (aex_getattr(g_ui.fs, ino, &attr) == 0) {
        r->size = attr.size;
        r->rsrc_size = attr.rsrc_size;
        r->mtime = attr.mtime_sec;
    }
    return 0;
}

static void populate_listview(const char *dir_path) {
    SendMessageW(g_ui.hwndList, LVM_DELETEALLITEMS, 0, 0);
    g_ui.row_count = 0;
    if (!g_ui.fs) return;

    uint64_t ino = 0;
    if (aex_lookup_path(g_ui.fs, dir_path, &ino) != 0) return;
    snprintf(g_ui.currentDirPath, sizeof(g_ui.currentDirPath), "%s", dir_path);
    (void)aex_readdir(g_ui.fs, ino, list_dir_cb, NULL);

    for (size_t i = 0; i < g_ui.row_count; i++) {
        wchar_t wname[256];
        utf8_to_wide(g_ui.rows[i].name, wname, sizeof(wname) / sizeof(wname[0]));

        LVITEMW lvi;
        memset(&lvi, 0, sizeof(lvi));
        lvi.mask = LVIF_TEXT | LVIF_PARAM;
        lvi.iItem = (int)i;
        lvi.pszText = wname;
        lvi.lParam = (LPARAM)i;
        int idx = (int)SendMessageW(g_ui.hwndList, LVM_INSERTITEMW, 0, (LPARAM)&lvi);

        const wchar_t *tstr = (g_ui.rows[i].ftype == AEX_FT_DIR) ? L"Folder"
                            : (g_ui.rows[i].ftype == AEX_FT_SYMLINK) ? L"Symlink" : L"File";
        LVITEMW sub;
        memset(&sub, 0, sizeof(sub));
        sub.iSubItem = 1;
        sub.pszText = (LPWSTR)tstr;
        SendMessageW(g_ui.hwndList, LVM_SETITEMTEXTW, (WPARAM)idx, (LPARAM)&sub);

        char sz_buf[64] = "-";
        wchar_t wsz[64];
        if (g_ui.rows[i].ftype == AEX_FT_REG) format_size(g_ui.rows[i].size, sz_buf, sizeof(sz_buf));
        utf8_to_wide(sz_buf, wsz, sizeof(wsz) / sizeof(wsz[0]));
        sub.iSubItem = 2;
        sub.pszText = wsz;
        SendMessageW(g_ui.hwndList, LVM_SETITEMTEXTW, (WPARAM)idx, (LPARAM)&sub);

        char rsrc_buf[64] = "-";
        wchar_t wrsrc[64];
        if (g_ui.rows[i].rsrc_size > 0) format_size(g_ui.rows[i].rsrc_size, rsrc_buf, sizeof(rsrc_buf));
        utf8_to_wide(rsrc_buf, wrsrc, sizeof(wrsrc) / sizeof(wrsrc[0]));
        sub.iSubItem = 3;
        sub.pszText = wrsrc;
        SendMessageW(g_ui.hwndList, LVM_SETITEMTEXTW, (WPARAM)idx, (LPARAM)&sub);
    }

    char st[512];
    snprintf(st, sizeof(st), "%s (%s)  |  %s  |  %zu items",
             aex_volume_name(g_ui.fs),
             (aex_fs_kind(g_ui.fs) == AEX_FS_APFS) ? "APFS" : (aex_fs_kind(g_ui.fs) == AEX_FS_HFSPLUS) ? "HFS+" : "Classic HFS",
             dir_path, g_ui.row_count);
    set_status(st);
}

typedef struct {
    HWND        hwndTree;
    HTREEITEM   parentItem;
    const char *parentPath;
} tree_fill_t;

static int tree_subdir_cb(void *user_ctx, const char *name, uint64_t ino, aex_ftype_t ftype) {
    if (ftype != AEX_FT_DIR) return 0;
    tree_fill_t *tf = (tree_fill_t *)user_ctx;
    tree_node_data_t *nd = (tree_node_data_t *)calloc(1, sizeof(tree_node_data_t));
    if (!nd) return 1;
    nd->ino = ino;
    if (strcmp(tf->parentPath, "/") == 0) snprintf(nd->full_path, sizeof(nd->full_path), "/%s", name);
    else snprintf(nd->full_path, sizeof(nd->full_path), "%s/%s", tf->parentPath, name);

    wchar_t wname[256];
    utf8_to_wide(name, wname, sizeof(wname) / sizeof(wname[0]));

    TVINSERTSTRUCTW tvi;
    memset(&tvi, 0, sizeof(tvi));
    tvi.hParent = tf->parentItem;
    tvi.hInsertAfter = TVI_LAST;
    tvi.item.mask = TVIF_TEXT | TVIF_PARAM | TVIF_CHILDREN;
    tvi.item.pszText = wname;
    tvi.item.lParam = (LPARAM)nd;
    tvi.item.cChildren = 1;
    SendMessageW(tf->hwndTree, TVM_INSERTITEMW, 0, (LPARAM)&tvi);
    return 0;
}

static void rebuild_tree(void) {
    SendMessageW(g_ui.hwndTree, TVM_DELETEITEM, 0, (LPARAM)TVI_ROOT);
    if (!g_ui.fs) return;

    tree_node_data_t *root_nd = (tree_node_data_t *)calloc(1, sizeof(tree_node_data_t));
    if (!root_nd) return;
    snprintf(root_nd->full_path, sizeof(root_nd->full_path), "/");
    root_nd->ino = aex_root_ino(g_ui.fs);

    wchar_t wvol[256];
    utf8_to_wide(aex_volume_name(g_ui.fs), wvol, sizeof(wvol) / sizeof(wvol[0]));

    TVINSERTSTRUCTW tvi;
    memset(&tvi, 0, sizeof(tvi));
    tvi.hParent = TVI_ROOT;
    tvi.hInsertAfter = TVI_FIRST;
    tvi.item.mask = TVIF_TEXT | TVIF_PARAM | TVIF_CHILDREN;
    tvi.item.pszText = wvol;
    tvi.item.lParam = (LPARAM)root_nd;
    tvi.item.cChildren = 1;
    HTREEITEM hRoot = (HTREEITEM)SendMessageW(g_ui.hwndTree, TVM_INSERTITEMW, 0, (LPARAM)&tvi);

    tree_fill_t tf = { g_ui.hwndTree, hRoot, "/" };
    (void)aex_readdir(g_ui.fs, root_nd->ino, tree_subdir_cb, &tf);
    SendMessageW(g_ui.hwndTree, TVM_EXPAND, TVE_EXPAND, (LPARAM)hRoot);
    populate_listview("/");
}

/* ---------------- Background Worker Threads ---------------- */

static DWORD WINAPI open_worker_proc(LPVOID param) {
    open_job_t *job = (open_job_t *)param;
    aex_open_options_t opts = {
        -1,
        job->vol_idx,
        job->snap_name[0] ? job->snap_name : NULL,
        job->password[0] ? job->password : NULL,
        0
    };
    job->rc = aex_open_path(job->path, &opts, &job->new_fs);
    if (job->rc == 0 && job->refresh_combo) {
        (void)aex_list_volumes_path(job->path, opts.password, job->vols, 16U, &job->vol_count);
        (void)aex_list_snapshots(job->new_fs, job->snaps, 64U, &job->snap_count);
    }
    gui_secure_zero(job->password, sizeof(job->password));
    if (InterlockedCompareExchange(&g_ui.shutting_down, 0, 0) != 0 ||
        !PostMessageW(g_ui.hwndMain, WM_APP_OPEN_DONE, 0, (LPARAM)job)) {
        if (job->new_fs) aex_close(job->new_fs);
        free(job);
    }
    return 0;
}

static void start_open_target(const char *path, int vol_idx, const char *snap_name, int refresh_combo, int prompted_pw) {
    if (g_ui.busy) return;
    open_job_t *job = (open_job_t *)calloc(1, sizeof(open_job_t));
    if (!job) return;
    snprintf(job->path, sizeof(job->path), "%s", path);
    snprintf(job->password, sizeof(job->password), "%s", g_ui.currentPassword);
    job->vol_idx = vol_idx;
    if (snap_name && snap_name[0]) snprintf(job->snap_name, sizeof(job->snap_name), "%s", snap_name);
    job->refresh_combo = refresh_combo;
    job->prompted_pw = prompted_pw;

    set_busy(1, "Working...");
    g_ui.hWorker = CreateThread(NULL, 0, open_worker_proc, job, 0, NULL);
    if (!g_ui.hWorker) {
        set_busy(0, "Ready");
        gui_secure_zero(job->password, sizeof(job->password));
        free(job);
    }
}

static DWORD WINAPI extract_worker_proc(LPVOID param) {
    extract_job_t *job = (extract_job_t *)param;
    job->rc = aex_extract_path(job->fs, job->src, job->dst);
    if (InterlockedCompareExchange(&g_ui.shutting_down, 0, 0) != 0 ||
        !PostMessageW(g_ui.hwndMain, WM_APP_EXTRACT_DONE, 0, (LPARAM)job)) {
        free(job);
    }
    return 0;
}

static void start_extract_job(const char *src, const char *dst, int is_all) {
    if (g_ui.busy || !g_ui.fs) return;
    extract_job_t *job = (extract_job_t *)calloc(1, sizeof(extract_job_t));
    if (!job) return;
    job->fs = g_ui.fs;
    snprintf(job->src, sizeof(job->src), "%s", src);
    snprintf(job->dst, sizeof(job->dst), "%s", dst);
    job->is_all = is_all;

    set_busy(1, "Working...");
    g_ui.hWorker = CreateThread(NULL, 0, extract_worker_proc, job, 0, NULL);
    if (!g_ui.hWorker) {
        set_busy(0, "Ready");
        free(job);
    }
}

static DWORD WINAPI scan_worker_proc(LPVOID param) {
    scan_job_t *job = (scan_job_t *)param;
    for (int d = 0; d < 16; d++) {
        char dev[64];
        snprintf(dev, sizeof(dev), "\\\\.\\PhysicalDrive%d", d);
        aex_probe_info_t info;
        if (aex_probe_path(dev, NULL, &info) == 0 && info.primary_fs != AEX_FS_UNKNOWN) {
            int idx = job->found_count++;
            snprintf(job->devs[idx], sizeof(job->devs[idx]), "%s", dev);
            snprintf(job->labels[idx], sizeof(job->labels[idx]), "%s",
                     info.primary_label[0] ? info.primary_label : "Untitled");
        }
    }
    if (InterlockedCompareExchange(&g_ui.shutting_down, 0, 0) != 0 ||
        !PostMessageW(g_ui.hwndMain, WM_APP_SCAN_DONE, 0, (LPARAM)job)) {
        free(job);
    }
    return 0;
}

static void start_scan_physical_drives(void) {
    if (g_ui.busy) return;
    scan_job_t *job = (scan_job_t *)calloc(1, sizeof(scan_job_t));
    if (!job) return;
    set_busy(1, "Working...");
    g_ui.hWorker = CreateThread(NULL, 0, scan_worker_proc, job, 0, NULL);
    if (!g_ui.hWorker) {
        set_busy(0, "Ready");
        free(job);
    }
}

static void finish_worker_handle(void) {
    if (g_ui.hWorker) {
        CloseHandle(g_ui.hWorker);
        g_ui.hWorker = NULL;
    }
}

/* ---------------- Main Window Procedure ---------------- */

static LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE: {
            HINSTANCE hInst = ((LPCREATESTRUCTW)lp)->hInstance;
            g_ui.hFont = (HFONT)GetStockObject(DEFAULT_GUI_FONT);

            struct { int id; const wchar_t *label; int x; int w; } btns[] = {
                { ID_BTN_OPEN_IMAGE,  L"Open .dmg / Image...",       8,   132 },
                { ID_BTN_OPEN_BUNDLE, L"Open .sparsebundle...",      144, 140 },
                { ID_BTN_OPEN_DISK,   L"Open Physical Drive...",     288, 140 },
                { ID_BTN_MOUNT_DRIVE, L"Mount Drive...",             662, 98  },
                { ID_BTN_EXTRACT_SEL, L"Extract Selected...",        764, 122 },
                { ID_BTN_EXTRACT_ALL, L"Extract Volume...",          890, 108 },
            };
            for (size_t i = 0; i < sizeof(btns) / sizeof(btns[0]); i++) {
                HWND b = CreateWindowExW(0, L"BUTTON", btns[i].label, WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                         btns[i].x, 6, btns[i].w, 26, hwnd, (HMENU)(INT_PTR)btns[i].id, hInst, NULL);
                SendMessageW(b, WM_SETFONT, (WPARAM)g_ui.hFont, TRUE);
            }

            g_ui.hwndCombo = CreateWindowExW(0, L"COMBOBOX", L"",
                WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL,
                434, 7, 222, 240, hwnd, (HMENU)ID_CMB_VOL_SNAP, hInst, NULL);
            SendMessageW(g_ui.hwndCombo, WM_SETFONT, (WPARAM)g_ui.hFont, TRUE);

            g_ui.hwndTree = CreateWindowExW(WS_EX_CLIENTEDGE, WC_TREEVIEWW, L"",
                WS_CHILD | WS_VISIBLE | TVS_HASLINES | TVS_LINESATROOT | TVS_HASBUTTONS | TVS_SHOWSELALWAYS,
                0, 38, 280, 500, hwnd, (HMENU)ID_TREE_DIRS, hInst, NULL);

            g_ui.hwndList = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SHOWSELALWAYS,
                284, 38, 700, 500, hwnd, (HMENU)ID_LIST_FILES, hInst, NULL);
            SendMessageW(g_ui.hwndList, LVM_SETEXTENDEDLISTVIEWSTYLE, 0, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);

            const wchar_t *cols[] = { L"Name", L"Type", L"Size", L"Resource Fork" };
            const int widths[] = { 340, 100, 120, 110 };
            for (int c = 0; c < 4; c++) {
                LVCOLUMNW col;
                memset(&col, 0, sizeof(col));
                col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
                col.pszText = (LPWSTR)cols[c];
                col.cx = widths[c];
                col.iSubItem = c;
                SendMessageW(g_ui.hwndList, LVM_INSERTCOLUMNW, c, (LPARAM)&col);
            }

            g_ui.hwndStatus = CreateWindowExW(0, STATUSCLASSNAMEW,
                L"Ready \u2014 Open a .dmg, .sparsebundle, .backupbundle, or physical HFS/HFS+/APFS drive",
                WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP, 0, 0, 0, 0, hwnd, (HMENU)ID_STATUS_BAR, hInst, NULL);
            DragAcceptFiles(hwnd, TRUE);
            return 0;
        }

        case WM_APP_OPEN_DONE: {
            open_job_t *job = (open_job_t *)lp;
            finish_worker_handle();
            set_busy(0, NULL);
            if (!job) return 0;

            if (job->rc == -EACCES && !job->prompted_pw) {
                char path_copy[4096], snap_copy[256];
                int vidx = job->vol_idx;
                int rcombo = job->refresh_combo;
                snprintf(path_copy, sizeof(path_copy), "%s", job->path);
                snprintf(snap_copy, sizeof(snap_copy), "%s", job->snap_name);
                gui_secure_zero(job->password, sizeof(job->password));
                free(job);
                gui_secure_zero(g_ui.currentPassword, sizeof(g_ui.currentPassword));
                if (prompt_password(hwnd, g_ui.currentPassword, sizeof(g_ui.currentPassword))) {
                    start_open_target(path_copy, vidx, snap_copy[0] ? snap_copy : NULL, rcombo, 1);
                } else {
                    set_status("Ready");
                }
                return 0;
            }

            if (job->rc != 0) {
                char msg[4608];
                snprintf(msg, sizeof(msg), "Could not open Apple filesystem on:\n%s\n\nReason: %s",
                         job->path, aex_strerror(job->rc));
                show_msgbox_utf8(hwnd, msg, "Apple Explorer", MB_ICONWARNING | MB_OK);
                set_status("Ready");
                gui_secure_zero(job->password, sizeof(job->password));
                if (job->prompted_pw) gui_secure_zero(g_ui.currentPassword, sizeof(g_ui.currentPassword));
                free(job);
                return 0;
            }

            if (g_ui.fs) {
                aex_close(g_ui.fs);
                g_ui.fs = NULL;
            }
            g_ui.fs = job->new_fs;
            snprintf(g_ui.currentTarget, sizeof(g_ui.currentTarget), "%s", job->path);
            g_ui.currentVolIdx = job->vol_idx;
            snprintf(g_ui.currentSnapName, sizeof(g_ui.currentSnapName), "%s", job->snap_name);

            if (job->refresh_combo) {
                SendMessageW(g_ui.hwndCombo, CB_RESETCONTENT, 0, 0);
                g_ui.vol_count = job->vol_count;
                memcpy(g_ui.vols, job->vols, sizeof(g_ui.vols));
                for (size_t i = 0; i < g_ui.vol_count && i < 16U; i++) {
                    char entry[256];
                    wchar_t wentry[256];
                    snprintf(entry, sizeof(entry), "Volume [%u]: %s (%s)",
                             g_ui.vols[i].index, g_ui.vols[i].name, g_ui.vols[i].role);
                    utf8_to_wide(entry, wentry, sizeof(wentry) / sizeof(wentry[0]));
                    SendMessageW(g_ui.hwndCombo, CB_ADDSTRING, 0, (LPARAM)wentry);
                }
                g_ui.snap_count = job->snap_count;
                memcpy(g_ui.snaps, job->snaps, sizeof(g_ui.snaps));
                for (size_t s = 0; s < g_ui.snap_count && s < 64U; s++) {
                    char entry[320];
                    wchar_t wentry[320];
                    snprintf(entry, sizeof(entry), "Snapshot: %s", g_ui.snaps[s].name);
                    utf8_to_wide(entry, wentry, sizeof(wentry) / sizeof(wentry[0]));
                    SendMessageW(g_ui.hwndCombo, CB_ADDSTRING, 0, (LPARAM)wentry);
                }
                SendMessageW(g_ui.hwndCombo, CB_SETCURSEL, 0, 0);
            }

            gui_secure_zero(job->password, sizeof(job->password));
            free(job);
            rebuild_tree();
            return 0;
        }

        case WM_APP_EXTRACT_DONE: {
            extract_job_t *job = (extract_job_t *)lp;
            finish_worker_handle();
            set_busy(0, NULL);
            if (!job) return 0;
            if (job->rc == 0) {
                MessageBoxW(hwnd,
                            job->is_all ? L"Volume extraction completed." : L"Extraction completed.",
                            L"Apple Explorer", MB_ICONINFORMATION | MB_OK);
            } else {
                show_msgbox_utf8(hwnd, aex_strerror(job->rc), "Extraction Error", MB_ICONERROR | MB_OK);
            }
            free(job);
            populate_listview(g_ui.currentDirPath);
            return 0;
        }

        case WM_APP_SCAN_DONE: {
            scan_job_t *job = (scan_job_t *)lp;
            finish_worker_handle();
            set_busy(0, "Ready");
            if (!job) return 0;

            int opened = 0;
            for (int i = 0; i < job->found_count; i++) {
                char ask[512];
                wchar_t wask[512];
                snprintf(ask, sizeof(ask), "Found Apple volume \"%s\" on %s.\nOpen this drive read-only?",
                         job->labels[i], job->devs[i]);
                utf8_to_wide(ask, wask, sizeof(wask) / sizeof(wask[0]));
                if (MessageBoxW(hwnd, wask, L"Apple Physical Drive Detected", MB_YESNO | MB_ICONQUESTION) == IDYES) {
                    char dev_copy[64];
                    snprintf(dev_copy, sizeof(dev_copy), "%s", job->devs[i]);
                    free(job);
                    gui_secure_zero(g_ui.currentPassword, sizeof(g_ui.currentPassword));
                    start_open_target(dev_copy, -1, NULL, 1, 0);
                    opened = 1;
                    break;
                }
            }
            if (!opened) {
                int none_found = (job->found_count == 0);
                free(job);
                if (none_found) {
                    MessageBoxW(hwnd,
                                L"No HFS, HFS+, or APFS partitions were detected on PhysicalDrive0..15.\n"
                                L"Note: Reading raw physical drives on Windows requires running AppleExplorer.exe as Administrator.",
                                L"Apple Explorer \u2014 Physical Drive Scan", MB_ICONINFORMATION | MB_OK);
                }
            }
            return 0;
        }

        case WM_SIZE: {
            int w = LOWORD(lp), h = HIWORD(lp);
            SendMessageW(g_ui.hwndStatus, WM_SIZE, 0, 0);
            RECT sr;
            GetWindowRect(g_ui.hwndStatus, &sr);
            int sh = sr.bottom - sr.top;
            int body_h = (h > 38 + sh) ? (h - 38 - sh) : 100;
            int tree_w = (w > 600) ? 290 : (w / 3);
            MoveWindow(g_ui.hwndTree, 4, 38, tree_w, body_h, TRUE);
            MoveWindow(g_ui.hwndList, tree_w + 8, 38, w - tree_w - 12, body_h, TRUE);
            return 0;
        }

        case WM_DROPFILES: {
            HDROP hDrop = (HDROP)wp;
            if (!g_ui.busy) {
                wchar_t wdropped[4096];
                wdropped[0] = L'\0';
                if (DragQueryFileW(hDrop, 0, wdropped, (UINT)(sizeof(wdropped) / sizeof(wdropped[0])))) {
                    char dropped[4096];
                    wide_to_utf8(wdropped, dropped, sizeof(dropped));
                    gui_secure_zero(g_ui.currentPassword, sizeof(g_ui.currentPassword));
                    start_open_target(dropped, -1, NULL, 1, 0);
                }
            }
            DragFinish(hDrop);
            return 0;
        }

        case WM_COMMAND: {
            if (g_ui.busy) return 0;
            int id = LOWORD(wp);
            if (id == ID_BTN_OPEN_IMAGE) {
                wchar_t wfile[4096];
                wfile[0] = L'\0';
                OPENFILENAMEW ofn;
                memset(&ofn, 0, sizeof(ofn));
                ofn.lStructSize = sizeof(ofn);
                ofn.hwndOwner = hwnd;
                ofn.lpstrFilter = L"Apple Disk Images (*.dmg;*.sparseimage;*.img;*.raw)\0*.dmg;*.sparseimage;*.img;*.raw;*.cdr\0All Files (*.*)\0*.*\0";
                ofn.lpstrFile = wfile;
                ofn.nMaxFile = (DWORD)(sizeof(wfile) / sizeof(wfile[0]));
                ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
                if (GetOpenFileNameW(&ofn)) {
                    char file[4096];
                    wide_to_utf8(wfile, file, sizeof(file));
                    gui_secure_zero(g_ui.currentPassword, sizeof(g_ui.currentPassword));
                    start_open_target(file, -1, NULL, 1, 0);
                }
            } else if (id == ID_BTN_OPEN_BUNDLE) {
                char dir[4096] = "";
                if (browse_for_folder(hwnd, L"Select a .sparsebundle or .backupbundle folder:", dir, sizeof(dir))) {
                    gui_secure_zero(g_ui.currentPassword, sizeof(g_ui.currentPassword));
                    start_open_target(dir, -1, NULL, 1, 0);
                }
            } else if (id == ID_BTN_OPEN_DISK) {
                start_scan_physical_drives();
            } else if (id == ID_CMB_VOL_SNAP && HIWORD(wp) == CBN_SELCHANGE && g_ui.currentTarget[0]) {
                int sel = (int)SendMessageW(g_ui.hwndCombo, CB_GETCURSEL, 0, 0);
                if (sel >= 0) {
                    if ((size_t)sel < g_ui.vol_count) {
                        start_open_target(g_ui.currentTarget, (int)sel, NULL, 0, 0);
                    } else {
                        size_t sidx = (size_t)sel - g_ui.vol_count;
                        if (sidx < g_ui.snap_count) {
                            start_open_target(g_ui.currentTarget, -1, g_ui.snaps[sidx].name, 0, 0);
                        }
                    }
                }
            } else if (id == ID_BTN_MOUNT_DRIVE && g_ui.fs && g_ui.currentTarget[0]) {
                wchar_t wexe_dir[4096];
                wexe_dir[0] = L'\0';
                DWORD mlen = GetModuleFileNameW(NULL, wexe_dir, (DWORD)(sizeof(wexe_dir) / sizeof(wexe_dir[0])));
                if (mlen == 0 || mlen >= (DWORD)(sizeof(wexe_dir) / sizeof(wexe_dir[0]))) {
                    MessageBoxW(hwnd, L"Could not resolve executable path.", L"Mount Drive", MB_ICONERROR | MB_OK);
                    return 0;
                }
                wchar_t *wslash = wcsrchr(wexe_dir, L'\\');
                if (wslash) *wslash = L'\0';
                wchar_t wcli_exe[4096];
                wcli_exe[0] = L'\0';
                size_t dir_len = wcslen(wexe_dir);
                static const wchar_t k_cli_suffix[] = L"\\apple-explorer.exe";
                size_t suf_len = (sizeof(k_cli_suffix) / sizeof(k_cli_suffix[0]));
                if (dir_len + suf_len > sizeof(wcli_exe) / sizeof(wcli_exe[0])) {
                    MessageBoxW(hwnd, L"Executable path is too long.", L"Mount Drive", MB_ICONERROR | MB_OK);
                    return 0;
                }
                memcpy(wcli_exe, wexe_dir, dir_len * sizeof(wchar_t));
                memcpy(wcli_exe + dir_len, k_cli_suffix, suf_len * sizeof(wchar_t));

                wchar_t wtarget[4096], wsnap[512], wparams[8192];
                utf8_to_wide(g_ui.currentTarget, wtarget, sizeof(wtarget) / sizeof(wtarget[0]));
                wparams[0] = L'\0';
                size_t wp_pos = 0;
                int ok = append_wstr(wparams, sizeof(wparams) / sizeof(wparams[0]), &wp_pos, L"mount ")
                      && append_win_quoted_arg(wparams, sizeof(wparams) / sizeof(wparams[0]), &wp_pos, wtarget)
                      && append_wstr(wparams, sizeof(wparams) / sizeof(wparams[0]), &wp_pos, L" * --backend winfsp");
                if (ok && g_ui.currentVolIdx >= 0) {
                    wchar_t vbuf[64];
                    _snwprintf(vbuf, sizeof(vbuf) / sizeof(vbuf[0]) - 1U, L" --volume %d", g_ui.currentVolIdx);
                    vbuf[sizeof(vbuf) / sizeof(vbuf[0]) - 1U] = L'\0';
                    ok = append_wstr(wparams, sizeof(wparams) / sizeof(wparams[0]), &wp_pos, vbuf);
                }
                if (ok && g_ui.currentSnapName[0]) {
                    utf8_to_wide(g_ui.currentSnapName, wsnap, sizeof(wsnap) / sizeof(wsnap[0]));
                    ok = append_wstr(wparams, sizeof(wparams) / sizeof(wparams[0]), &wp_pos, L" --snapshot ")
                      && append_win_quoted_arg(wparams, sizeof(wparams) / sizeof(wparams[0]), &wp_pos, wsnap);
                }
                if (ok && aex_is_writable(g_ui.fs)) {
                    ok = append_wstr(wparams, sizeof(wparams) / sizeof(wparams[0]), &wp_pos, L" --rw");
                }
                if (!ok) {
                    MessageBoxW(hwnd, L"Mount command line is too long.", L"Mount Drive", MB_ICONERROR | MB_OK);
                    return 0;
                }
                HINSTANCE sh = ShellExecuteW(hwnd, L"open", wcli_exe, wparams, wexe_dir, SW_SHOWNORMAL);
                if ((INT_PTR)sh <= 32) {
                    MessageBoxW(hwnd,
                                L"Place apple-explorer.exe alongside AppleExplorer.exe and install WinFsp ('winget install WinFsp.WinFsp') to mount a drive letter.",
                                L"Mount Drive", MB_ICONINFORMATION | MB_OK);
                }
            } else if (id == ID_BTN_EXTRACT_ALL && g_ui.fs) {
                char out_dir[4096] = "";
                if (browse_for_folder(hwnd, L"Choose destination folder to extract volume:", out_dir, sizeof(out_dir))) {
                    start_extract_job("/", out_dir, 1);
                }
            } else if (id == ID_BTN_EXTRACT_SEL && g_ui.fs) {
                int sel = (int)SendMessageW(g_ui.hwndList, LVM_GETNEXTITEM, (WPARAM)-1, LVNI_SELECTED);
                if (sel < 0 || (size_t)sel >= g_ui.row_count) {
                    MessageBoxW(hwnd, L"Select a file or folder in the right pane first.", L"Apple Explorer", MB_ICONINFORMATION | MB_OK);
                } else {
                    char out_dir[4096] = "";
                    if (browse_for_folder(hwnd, L"Choose destination folder:", out_dir, sizeof(out_dir))) {
                        char src[4096], dst[4096], safe_name[256];
                        if (strcmp(g_ui.currentDirPath, "/") == 0) snprintf(src, sizeof(src), "/%s", g_ui.rows[sel].name);
                        else snprintf(src, sizeof(src), "%s/%s", g_ui.currentDirPath, g_ui.rows[sel].name);
                        sanitize_win_filename(g_ui.rows[sel].name, safe_name, sizeof(safe_name));
                        snprintf(dst, sizeof(dst), "%s\\%s", out_dir, safe_name);
                        start_extract_job(src, dst, 0);
                    }
                }
            }
            return 0;
        }

        case WM_NOTIFY: {
            LPNMHDR nm = (LPNMHDR)lp;
            if (nm->idFrom == ID_TREE_DIRS && nm->code == TVN_DELETEITEMW) {
                LPNMTREEVIEWW pnmtv = (LPNMTREEVIEWW)lp;
                free((void *)pnmtv->itemOld.lParam);
                return 0;
            }
            if (g_ui.busy) return 0;
            if (nm->idFrom == ID_TREE_DIRS && nm->code == TVN_ITEMEXPANDINGW) {
                LPNMTREEVIEWW pnmtv = (LPNMTREEVIEWW)lp;
                if (pnmtv->action == TVE_EXPAND && g_ui.fs) {
                    HTREEITEM hItem = pnmtv->itemNew.hItem;
                    if (!SendMessageW(g_ui.hwndTree, TVM_GETNEXTITEM, TVGN_CHILD, (LPARAM)hItem)) {
                        tree_node_data_t *nd = (tree_node_data_t *)pnmtv->itemNew.lParam;
                        if (nd) {
                            tree_fill_t tf = { g_ui.hwndTree, hItem, nd->full_path };
                            (void)aex_readdir(g_ui.fs, nd->ino, tree_subdir_cb, &tf);
                        }
                    }
                }
            } else if (nm->idFrom == ID_TREE_DIRS && nm->code == TVN_SELCHANGEDW) {
                LPNMTREEVIEWW pnmtv = (LPNMTREEVIEWW)lp;
                tree_node_data_t *nd = (tree_node_data_t *)pnmtv->itemNew.lParam;
                if (nd) populate_listview(nd->full_path);
            } else if (nm->idFrom == ID_LIST_FILES && nm->code == NM_DBLCLK) {
                int sel = (int)SendMessageW(g_ui.hwndList, LVM_GETNEXTITEM, (WPARAM)-1, LVNI_SELECTED);
                if (sel >= 0 && (size_t)sel < g_ui.row_count && g_ui.rows[sel].ftype == AEX_FT_DIR) {
                    char next_dir[4096];
                    if (strcmp(g_ui.currentDirPath, "/") == 0) snprintf(next_dir, sizeof(next_dir), "/%s", g_ui.rows[sel].name);
                    else snprintf(next_dir, sizeof(next_dir), "%s/%s", g_ui.currentDirPath, g_ui.rows[sel].name);
                    populate_listview(next_dir);
                }
            }
            return 0;
        }

        case WM_CLOSE:
            if (g_ui.busy) {
                set_status("Working... Please wait for the current operation to finish.");
                return 0;
            }
            DestroyWindow(hwnd);
            return 0;

        case WM_DESTROY:
            InterlockedExchange(&g_ui.shutting_down, 1);
            if (g_ui.hWorker) {
                WaitForSingleObject(g_ui.hWorker, INFINITE);
                finish_worker_handle();
            }
            if (g_ui.fs) { aex_close(g_ui.fs); g_ui.fs = NULL; }
            gui_secure_zero(g_ui.currentPassword, sizeof(g_ui.currentPassword));
            free(g_ui.rows);
            g_ui.rows = NULL;
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR lpCmdLine, int nShowCmd) {
    (void)hPrev;
    (void)lpCmdLine;
    (void)CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_WIN95_CLASSES | ICC_TREEVIEW_CLASSES | ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES };
    InitCommonControlsEx(&icc);

    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"AppleExplorerMainWnd";
    RegisterClassExW(&wc);

    g_ui.hwndMain = CreateWindowExW(
        0, L"AppleExplorerMainWnd",
        L"Apple Explorer v" AEX_WIDE(AEX_VERSION) L" \u2014 Portable HFS, HFS+, APFS, FileVault 2, and Time Machine Reader",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        CW_USEDEFAULT, CW_USEDEFAULT, 1010, 620, NULL, NULL, hInst, NULL
    );
    ShowWindow(g_ui.hwndMain, nShowCmd);

    g_ui.currentVolIdx = -1;
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv) {
        if (argc > 1 && argv[1] && argv[1][0]) {
            char arg[4096];
            wide_to_utf8(argv[1], arg, sizeof(arg));
            if (arg[0]) start_open_target(arg, -1, NULL, 1, 0);
        }
        LocalFree(argv);
    }

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0)) {
        if (!IsDialogMessageW(g_ui.hwndMain, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    CoUninitialize();
    return 0;
}
#endif
