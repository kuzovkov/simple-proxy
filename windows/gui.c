/*
 * gui.c — интерфейс в стиле v2rayNG на чистом Win32 API.
 *
 * Главный экран: кнопка "+" и список профилей (owner-draw карточки):
 *   - справа: Play (только если профиль заполнен) / Stop, карандаш, корзина;
 *   - активный (запущенный) профиль подсвечен зелёным;
 *   - клик по строке (мимо иконок) открывает форму.
 * Форма профиля: все поля + переключатель режима + Save/Start/Stop + логи + строка статуса.
 * Start неактивного профиля автоматически останавливает текущий (в engine_start).
 */
#include "engine.h"
#include "profile.h"
#include "log.h"
#include "util.h"

#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <wtypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define MAIN_CLASS L"SimpleProxyWinMain"
#define FORM_CLASS L"SimpleProxyWinForm"

/* id элементов */
enum {
    IDC_ADD = 1001,
    IDC_LIST = 1002,
    IDC_STATUS = 1003,
    TIMER_REFRESH = 1,

    IDC_F_BACK = 2001,
    IDC_F_TITLE = 2002,
    IDC_F_NAME = 2010,
    IDC_F_SERVER = 2011,
    IDC_F_SPORT = 2012,
    IDC_F_XOR = 2013,
    IDC_F_LPORT = 2014,
    IDC_F_PASS = 2015,
    IDC_F_MODE_HTTP = 2016,
    IDC_F_MODE_TUN = 2017,
    IDC_F_PWSHOW = 2019,      /* вне диапазона 2016..2017 (CheckRadioButton) */
    IDC_F_SAVE = 2020,
    IDC_F_START = 2021,
    IDC_F_STOP = 2022,
    IDC_F_CLEAR = 2023,
    IDC_F_LOG = 2024,
    IDC_F_STATUS = 2025,
    TIMER_FORM = 2
};

/* зоны иконок в строке списка (от правого края) */
#define ICON_H  40
#define ICON_GAP 6

/* высота карточки профиля в owner-draw списке (WM_MEASUREITEM) */
#define ITEM_H  70

static ProfileStore g_store;
static HWND g_hMain = NULL;
static HWND g_hList = NULL;
static HWND g_hForm = NULL;
static char g_formId[40] = "";     /* id профиля в форме ('' = новый) */
static BOOL g_formDirty = FALSE;
static BOOL g_passShown = FALSE;   /* пароль открыт (кнопка Aa) */
static HFONT g_font = NULL, g_fontBig = NULL;

/* ---------------- утилиты GUI ---------------- */

static void init_fonts(void) {
    NONCLIENTMETRICSW ncm;
    memset(&ncm, 0, sizeof(ncm));
    ncm.cbSize = sizeof(ncm);
    if (SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0)) {
        g_font = CreateFontIndirectW(&ncm.lfMessageFont);
        ncm.lfMessageFont.lfHeight = (LONG)(ncm.lfMessageFont.lfHeight * 1.25);
        ncm.lfMessageFont.lfWeight = FW_SEMIBOLD;
        g_fontBig = CreateFontIndirectW(&ncm.lfMessageFont);
    }
    if (!g_font) g_font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    if (!g_fontBig) g_fontBig = g_font;
}

static void text_utf8(HWND h, char *dst, size_t cap) {
    wchar_t w[512];
    GetWindowTextW(h, w, 512);
    utf16_to_utf8(w, dst, cap);
}

static void text_wide(HWND h, wchar_t *dst, size_t cap) {
    GetWindowTextW(h, dst, (int)cap);
}

/* Обновить строку статуса: перерисовываем только при реальном изменении
 * текста и с обязательной очисткой фона (Wine иначе рисует поверх старого). */
static void set_status_text(HWND owner, int id, const wchar_t *text) {
    HWND st = GetDlgItem(owner, id);
    wchar_t cur[512];
    if (!st) return;
    GetWindowTextW(st, cur, 512);
    if (wcscmp(cur, text) == 0) return;
    SetWindowTextW(st, text);
    InvalidateRect(st, NULL, TRUE);
    UpdateWindow(st);
}

/* "0xAB"/"ab"/"171" → байт. -1 = ошибка. */
static int parse_xor_byte(const wchar_t *s) {
    wchar_t *end;
    long v;
    while (*s == L' ') s++;
    v = wcstol(s, &end, 16);
    if (end == s || v < 0 || v > 255) return -1;
    return (int)v;
}

static int parse_port(const wchar_t *s) {
    wchar_t *end;
    long v;
    v = wcstol(s, &end, 10);
    if (end == s || v < 1 || v > 65535) return -1;
    return (int)v;
}

/* ---------------- список профилей ---------------- */

static void refresh_list(void) {
    int i;
    if (!g_hList) return;
    SendMessageW(g_hList, LB_RESETCONTENT, 0, 0);
    for (i = 0; i < g_store.count; ++i)
        SendMessageW(g_hList, LB_ADDSTRING, 0, (LPARAM)L" ");
    InvalidateRect(g_hList, NULL, TRUE);
}

static void draw_icons(HDC dc, RECT rowRc, const Profile *p, BOOL running) {
    int x;
    RECT r;
    HBRUSH bPlay = CreateSolidBrush(RGB(46, 139, 60));
    HPEN pPlay = CreatePen(PS_SOLID, 1, RGB(46, 139, 60));
    HBRUSH bStop = CreateSolidBrush(RGB(198, 60, 60));
    HPEN pStop = CreatePen(PS_SOLID, 1, RGB(198, 60, 60));
    HPEN pGray = CreatePen(PS_SOLID, 1, RGB(90, 90, 90));
    HBRUSH bGray = CreateSolidBrush(RGB(90, 90, 90));

    /* справа налево: корзина, карандаш, play/stop */
    x = rowRc.right - 10 - ICON_H;

    /* корзина */
    r.left = x; r.right = x + ICON_H; r.top = rowRc.top + ((rowRc.bottom - rowRc.top) - ICON_H) / 2;
    r.bottom = r.top + ICON_H;
    {
        int cx = (r.left + r.right) / 2, cy = (r.top + r.bottom) / 2;
        SelectObject(dc, pGray); SelectObject(dc, GetStockObject(NULL_BRUSH));
        Rectangle(dc, cx - 8, cy - 3, cx + 9, cy + 12);          /* корпус */
        MoveToEx(dc, cx - 11, cy - 5, NULL); LineTo(dc, cx + 12, cy - 5); /* крышка */
        SelectObject(dc, bGray); SelectObject(dc, GetStockObject(NULL_PEN));
        Rectangle(dc, cx - 4, cy - 9, cx + 5, cy - 5);           /* ручка */
        SelectObject(dc, pGray);
        MoveToEx(dc, cx - 3, cy, NULL); LineTo(dc, cx - 3, cy + 8);
        MoveToEx(dc, cx + 3, cy, NULL); LineTo(dc, cx + 3, cy + 8);
    }

    /* карандаш — рисуем GDI-фигурами (шрифтового ✎ может не быть) */
    x -= ICON_H + ICON_GAP;
    r.left = x; r.right = x + ICON_H; r.top = rowRc.top + ((rowRc.bottom - rowRc.top) - ICON_H) / 2;
    r.bottom = r.top + ICON_H;
    {
        int cx = (r.left + r.right) / 2, cy = (r.top + r.bottom) / 2;
        POINT body[4], tip[3];
        HBRUSH bPen = CreateSolidBrush(RGB(130, 130, 130));
        HBRUSH bTip = CreateSolidBrush(RGB(70, 70, 70));
        HPEN outline = CreatePen(PS_SOLID, 1, RGB(90, 90, 90));
        body[0].x = cx - 7; body[0].y = cy + 2;
        body[1].x = cx + 2; body[1].y = cy - 7;
        body[2].x = cx + 8; body[2].y = cy - 1;
        body[3].x = cx - 1; body[3].y = cy + 8;
        tip[0].x = cx - 7; tip[0].y = cy + 2;
        tip[1].x = cx - 1; tip[1].y = cy + 8;
        tip[2].x = cx - 11; tip[2].y = cy + 12;
        SelectObject(dc, bPen); SelectObject(dc, outline);
        Polygon(dc, body, 4);
        SelectObject(dc, bTip); SelectObject(dc, GetStockObject(NULL_PEN));
        Polygon(dc, tip, 3);
        DeleteObject(bPen); DeleteObject(bTip); DeleteObject(outline);
    }

    /* play / stop — только если профиль заполнен или запущен */
    if (profile_is_complete(p) || running) {
        x -= ICON_H + ICON_GAP;
        r.left = x; r.right = x + ICON_H; r.top = rowRc.top + ((rowRc.bottom - rowRc.top) - ICON_H) / 2;
        r.bottom = r.top + ICON_H;
        {
            int cx = (r.left + r.right) / 2, cy = (r.top + r.bottom) / 2;
            if (running) {
                SelectObject(dc, bStop); SelectObject(dc, pStop);
                Rectangle(dc, cx - 9, cy - 9, cx + 10, cy + 10);
            } else {
                POINT tri[3];
                SelectObject(dc, bPlay); SelectObject(dc, pPlay);
                tri[0].x = cx - 7; tri[0].y = cy - 10;
                tri[1].x = cx - 7; tri[1].y = cy + 10;
                tri[2].x = cx + 11; tri[2].y = cy;
                Polygon(dc, tri, 3);
            }
        }
    }

    DeleteObject(bPlay); DeleteObject(pPlay);
    DeleteObject(bStop); DeleteObject(pStop);
    DeleteObject(pGray); DeleteObject(bGray);
}

static void draw_list_item(LPDRAWITEMSTRUCT dis) {
    HDC dc = dis->hDC;
    int idx = (int)dis->itemID;
    const Profile *p;
    RECT rc = dis->rcItem;
    BOOL active, selected;
    wchar_t wname[192], wsub[320];
    char tmp[256];
    HBRUSH bg, border;

    if (idx < 0 || idx >= g_store.count) return;
    p = &g_store.items[idx];
    active = (g_store.items[idx].id[0] && strcmp(p->id, engine_running_id()) == 0);
    selected = (dis->itemState & ODS_SELECTED) != 0;

    rc.left += 6; rc.right -= 6; rc.top += 3; rc.bottom -= 3;

    if (active) bg = CreateSolidBrush(RGB(216, 240, 216));
    else if (selected) bg = CreateSolidBrush(RGB(224, 232, 244));
    else bg = CreateSolidBrush(RGB(252, 252, 252));
    border = CreateSolidBrush(active ? RGB(46, 158, 46) : RGB(205, 205, 205));
    FillRect(dc, &rc, bg);
    FrameRect(dc, &rc, border);
    DeleteObject(bg); DeleteObject(border);

    /* текст */
    utf8_to_utf16(p->name[0] ? p->name : p->serverIp, wname, 192);
    {
        const char *mode = (p->mode == SP_MODE_TUN) ? "TUN" : "HTTP";
        _snprintf(tmp, sizeof(tmp), "%s:%u  \xC2\xB7  %s", p->serverIp,
                  (unsigned)p->serverPort, mode);
        tmp[sizeof(tmp) - 1] = '\0';
        utf8_to_utf16(tmp, wsub, 320);
    }
    SetBkMode(dc, TRANSPARENT);
    {
        RECT tr = rc;
        tr.left += 12; tr.top += 6; tr.right -= (ICON_H * 3 + ICON_GAP * 2 + 24);
        SelectObject(dc, g_fontBig);
        SetTextColor(dc, RGB(30, 30, 30));
        DrawTextW(dc, wname, -1, &tr, DT_LEFT | DT_TOP | DT_END_ELLIPSIS | DT_SINGLELINE);
        tr.top += 24;
        SelectObject(dc, g_font);
        SetTextColor(dc, active ? RGB(30, 100, 40) : RGB(110, 110, 110));
        DrawTextW(dc, wsub, -1, &tr, DT_LEFT | DT_TOP | DT_END_ELLIPSIS | DT_SINGLELINE);
    }

    draw_icons(dc, rc, p, active);
}

/* где находится точка относительно иконок строки */
enum { Z_NONE = 0, Z_PLAY, Z_EDIT, Z_DELETE };

static int hit_icon(RECT rowRc, int x, const Profile *p, BOOL running) {
    int xDel = rowRc.right - 10 - ICON_H;
    int xPen = xDel - ICON_H - ICON_GAP;
    int xPlay = xPen - ICON_H - ICON_GAP;
    if (x >= xDel) return Z_DELETE;
    if (x >= xPen) return Z_EDIT;
    if (x >= xPlay && (profile_is_complete(p) || running)) return Z_PLAY;
    return Z_NONE;
}

static void start_profile_by_index(int idx);
static void open_form(int idx);

static void do_stop(void) {
    engine_stop();
    if (g_hList) InvalidateRect(g_hList, NULL, TRUE);
}

static void on_play_click(int idx) {
    start_profile_by_index(idx);
    InvalidateRect(g_hList, NULL, TRUE);
}

static void on_delete_click(int idx) {
    wchar_t wname[192];
    wchar_t q[288];
    if (idx < 0 || idx >= g_store.count) return;
    utf8_to_utf16(g_store.items[idx].name[0] ? g_store.items[idx].name
                                             : g_store.items[idx].serverIp, wname, 192);
    _snwprintf(q, 288, L"Удалить профиль '%s'?%s", wname,
               strcmp(g_store.items[idx].id, engine_running_id()) == 0
                   ? L"\r\n(он активен — сначала будет остановлен)" : L"?");
    if (MessageBoxW(g_hMain, q, L"Удаление профиля", MB_YESNO | MB_ICONQUESTION) != IDYES)
        return;
    if (strcmp(g_store.items[idx].id, engine_running_id()) == 0)
        engine_stop();
    store_remove(&g_store, g_store.items[idx].id);
    if (store_save(&g_store) != 0)
        MessageBoxW(g_hMain, L"Не удалось сохранить profiles.json", L"Ошибка", MB_ICONERROR);
    if (g_hForm && strcmp(g_formId, g_store.items[idx].id) == 0) {
        DestroyWindow(g_hForm);
        g_hForm = NULL;
    }
    refresh_list();
}

static LRESULT CALLBACK ListProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_LBUTTONDOWN: {
        POINT pt = { GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
        LRESULT r = SendMessageW(h, LB_ITEMFROMPOINT, 0, MAKELPARAM(pt.x, pt.y));
        int idx = (int)LOWORD(r);
        if (HIWORD(r) == 0 && idx >= 0 && idx < g_store.count) {
            RECT rowRc;
            const Profile *p = &g_store.items[idx];
            BOOL running = (strcmp(p->id, engine_running_id()) == 0);
            SendMessageW(h, LB_GETITEMRECT, idx, (LPARAM)&rowRc);
            switch (hit_icon(rowRc, pt.x, p, running)) {
            case Z_PLAY:
                if (running) do_stop();
                else on_play_click(idx);
                return 0;
            case Z_DELETE:
                on_delete_click(idx);
                return 0;
            case Z_EDIT:
            default:
                /* клик по строке (и по карандашу) открывает форму профиля */
                open_form(idx);
                return 0;
            }
        }
        break;
    }
    case WM_KEYDOWN:
        if (wp == VK_RETURN) {
            int idx = (int)SendMessageW(h, LB_GETCURSEL, 0, 0);
            if (idx >= 0 && idx < g_store.count) { open_form(idx); return 0; }
        }
        break;
    }
    return CallWindowProcW((WNDPROC)GetPropW(h, L"OldProc"), h, msg, wp, lp);
}

/* ---------------- форма профиля ---------------- */

static void form_fill_from_profile(const Profile *p, BOOL isNew) {
    wchar_t w[512];
    SetWindowTextW(GetDlgItem(g_hForm, IDC_F_NAME), L"");
    if (p) {
        utf8_to_utf16(p->name, w, 512); SetWindowTextW(GetDlgItem(g_hForm, IDC_F_NAME), w);
        utf8_to_utf16(p->serverIp, w, 512); SetWindowTextW(GetDlgItem(g_hForm, IDC_F_SERVER), w);
    }
    {
        wchar_t num[16];
        _snwprintf(num, 16, L"%u", (unsigned)(p ? p->serverPort : 7000));
        SetWindowTextW(GetDlgItem(g_hForm, IDC_F_SPORT), num);
        _snwprintf(num, 16, L"0x%02X", (unsigned)(p ? p->xorByte : 0xAB));
        SetWindowTextW(GetDlgItem(g_hForm, IDC_F_XOR), num);
        _snwprintf(num, 16, L"%u", (unsigned)(p ? p->localPort : 9000));
        SetWindowTextW(GetDlgItem(g_hForm, IDC_F_LPORT), num);
    }
    if (p) { utf8_to_utf16(p->password, w, 512); SetWindowTextW(GetDlgItem(g_hForm, IDC_F_PASS), w); }
    else SetWindowTextW(GetDlgItem(g_hForm, IDC_F_PASS), L"");
    CheckRadioButton(g_hForm, IDC_F_MODE_HTTP, IDC_F_MODE_TUN,
                     (p && p->mode == SP_MODE_TUN) ? IDC_F_MODE_TUN : IDC_F_MODE_HTTP);
    if (p && p->id[0]) {
        strcpy_s(g_formId, sizeof(g_formId), p->id);
        SetWindowTextW(GetDlgItem(g_hForm, IDC_F_TITLE), L"Профиль");
    } else {
        g_formId[0] = '\0';
        SetWindowTextW(GetDlgItem(g_hForm, IDC_F_TITLE), isNew ? L"Новый профиль" : L"Профиль");
    }
    /* при каждом открытии формы пароль снова скрыт */
    g_passShown = FALSE;
    SendMessageW(GetDlgItem(g_hForm, IDC_F_PASS), EM_SETPASSWORDCHAR, (WPARAM)'*', 0);
    g_formDirty = FALSE;
}

/* Собрать Profile из полей формы. 0 = ок. */
static int form_collect(Profile *out, BOOL isNew, wchar_t *err, size_t errc) {
    const Profile *old = g_formId[0] ? store_find(&g_store, g_formId) : NULL;
    wchar_t w[512];
    Profile p;

    memset(&p, 0, sizeof(p));
    if (old) p = *old;
    else {
        store_new_id(p.id);
        p.serverPort = 7000;
        p.xorByte = 0xAB;
        p.localPort = 9000;
        p.mode = SP_MODE_HTTP;
    }

    text_utf8(GetDlgItem(g_hForm, IDC_F_NAME), p.name, sizeof(p.name));
    text_utf8(GetDlgItem(g_hForm, IDC_F_SERVER), p.serverIp, sizeof(p.serverIp));

    text_wide(GetDlgItem(g_hForm, IDC_F_SPORT), w, 512);
    {
        int v = parse_port(w);
        if (v < 0) { wcscpy_s(err, errc, L"Некорректный порт сервера"); return -1; }
        p.serverPort = (uint16_t)v;
    }
    text_wide(GetDlgItem(g_hForm, IDC_F_XOR), w, 512);
    {
        int v = parse_xor_byte(w);
        if (v < 0) { wcscpy_s(err, errc, L"XOR key: ожидается 0..FF (hex)"); return -1; }
        p.xorByte = (unsigned char)v;
    }
    text_wide(GetDlgItem(g_hForm, IDC_F_LPORT), w, 512);
    {
        int v = parse_port(w);
        if (v < 0) { wcscpy_s(err, errc, L"Некорректный локальный порт"); return -1; }
        p.localPort = (uint16_t)v;
    }
    text_utf8(GetDlgItem(g_hForm, IDC_F_PASS), p.password, sizeof(p.password));
    p.mode = (SendDlgItemMessageW(g_hForm, IDC_F_MODE_HTTP, BM_GETCHECK, 0, 0) != BST_CHECKED &&
              SendDlgItemMessageW(g_hForm, IDC_F_MODE_TUN, BM_GETCHECK, 0, 0) == BST_CHECKED)
                 ? SP_MODE_TUN : SP_MODE_HTTP;

    if (!p.serverIp[0]) { wcscpy_s(err, errc, L"Не заполнен сервер"); return -1; }
    if (!p.password[0]) { wcscpy_s(err, errc, L"Не заполнен пароль"); return -1; }
    if (!p.name[0]) strcpy_s(p.name, sizeof(p.name), p.serverIp);

    *out = p;
    (void)isNew;
    return 0;
}

static int form_save(BOOL silent, wchar_t *err, size_t errc) {
    Profile p;
    if (form_collect(&p, FALSE, err, errc) != 0) return -1;
    store_upsert(&g_store, &p);
    if (store_save(&g_store) != 0) {
        wcscpy_s(err, errc, L"Не удалось записать profiles.json");
        return -1;
    }
    strcpy_s(g_formId, sizeof(g_formId), p.id);
    g_formDirty = FALSE;
    refresh_list();
    if (!silent)
        set_status_text(g_hForm, IDC_F_STATUS, L"Сохранено");
    return 0;
}

static void form_update_buttons(void) {
    BOOL running = engine_is_running();
    BOOL isThis = g_formId[0] && strcmp(g_formId, engine_running_id()) == 0;
    EnableWindow(GetDlgItem(g_hForm, IDC_F_START), !isThis);
    EnableWindow(GetDlgItem(g_hForm, IDC_F_STOP), running);
}

static void form_start(void) {
    Profile p;
    wchar_t err[256] = L"", serr[256] = L"";
    if (form_save(TRUE, serr, 256) != 0) {
        set_status_text(g_hForm, IDC_F_STATUS, serr);
        MessageBoxW(g_hForm, serr, L"Проверьте поля", MB_ICONWARNING);
        return;
    }
    /* профиль уже может быть изменён в сторе — берём сохранённый */
    {
        const Profile *sp = store_find(&g_store, g_formId);
        if (!sp) return;
        p = *sp;
    }
    if (engine_start(&p, err, 256) != 0) {
        wchar_t st[288];
        _snwprintf(st, 288, L"Error: %s", err);
        set_status_text(g_hForm, IDC_F_STATUS, st);
        MessageBoxW(g_hForm, err, L"Ошибка запуска", MB_ICONERROR);
    }
    form_update_buttons();
    InvalidateRect(g_hList, NULL, TRUE);
}

static void form_stop(void) {
    engine_stop();
    form_update_buttons();
    InvalidateRect(g_hList, NULL, TRUE);
}

/* --- логи в форме --- */
static unsigned long long g_logSeq = 0;
static BOOL g_logAutoScroll = TRUE;

static void form_poll_logs(void) {
    static wchar_t acc[16000];
    static size_t accLen = 0;
    static wchar_t chunk[4000];
    size_t n;

    if (!g_hForm) return;
    n = log_fetch(&g_logSeq, chunk, 4000);
    if (n == 0) return;

    if (accLen + wcslen(chunk) + 2 > 15000) {
        size_t keep = 6000;
        memmove(acc, acc + (accLen - keep), (keep + 1) * sizeof(wchar_t));
        accLen = keep;
    }
    wcscat_s(acc, 16000, chunk);
    accLen = wcslen(acc);

    SetWindowTextW(GetDlgItem(g_hForm, IDC_F_LOG), acc);
    if (g_logAutoScroll) {
        HWND hlog = GetDlgItem(g_hForm, IDC_F_LOG);
        SendMessageW(hlog, EM_SETSEL, (WPARAM)-1, 0);
        SendMessageW(hlog, EM_SCROLLCARET, 0, 0);
    }
}

static void clear_log_view(void) {
    HWND hlog = GetDlgItem(g_hForm, IDC_F_LOG);
    SetWindowTextW(hlog, L"");
}

static LRESULT CALLBACK FormProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        struct { int id; const wchar_t *text; int x, y, w, hh; int type; } c[] = {
            { IDC_F_BACK,  L"\x041d\x0430\x0437\x0430\x0434",      10, 10, 76, 30, 0 },
            { IDC_F_TITLE, L"",                                      94, 16, 300, 22, 3 },
            { 0,           L"\x041d\x0430\x0437\x0432\x0430\x043d\x0438\x0435 \x043f\x0440\x043e\x0444\x0438\x043b\x044f", 16, 52, 300, 18, 3 },
            { IDC_F_NAME,  L"",                      16, 72, 524, 24, 1 },
            { 0,           L"\x0421\x0435\x0440\x0432\x0435\x0440 (IP / \x0445\x043e\x0441\x0442)", 16, 108, 300, 18, 3 },
            { IDC_F_SERVER,L"",                      16, 128, 340, 24, 1 },
            { 0,           L"\x041f\x043e\x0440\x0442", 372, 108, 60, 18, 3 },
            { IDC_F_SPORT, L"",                      372, 128, 70, 24, 1 },
            { 0,           L"XOR key (hex)",         16, 164, 120, 18, 3 },
            { IDC_F_XOR,   L"",                      16, 184, 90, 24, 1 },
            { 0,           L"Local port",            122, 164, 100, 18, 3 },
            { IDC_F_LPORT, L"",                      122, 184, 80, 24, 1 },
            { IDC_F_MODE_HTTP, L"HTTP CONNECT only", 216, 162, 160, 26, 2 },
            { IDC_F_MODE_TUN,  L"TUN (Wintun)",      380, 162, 160, 26, 2 },
            { 0,           L"\x041f\x0430\x0440\x043e\x043b\x044c", 16, 220, 100, 18, 3 },
            { IDC_F_PASS,  L"",                      16, 240, 440, 24, 4 },
            { IDC_F_PWSHOW, L"Aa",                   468, 239, 72, 26, 0 },
            { IDC_F_SAVE,  L"\x0421\x043e\x0445\x0440\x0430\x043d\x0438\x0442\x044c", 16, 282, 110, 30, 0 },
            { IDC_F_START, L"\x0417\x0430\x043f\x0443\x0441\x0442\x0438\x0442\x044c",   134, 282, 110, 30, 0 },
            { IDC_F_STOP,  L"\x041e\x0441\x0442\x0430\x043d\x043e\x0432\x0438\x0442\x044c", 252, 282, 110, 30, 0 },
            { IDC_F_CLEAR, L"\x041e\x0447\x0438\x0441\x0442\x0438\x0442\x044c", 430, 282, 110, 30, 0 },
            { 0,           L"\x041b\x043e\x0433\x0438", 16, 322, 60, 18, 3 },
            { IDC_F_LOG,   L"",                      16, 342, 524, 220, 5 },
            { IDC_F_STATUS,L"Stopped",               16, 572, 524, 20, 3 },
        };
        size_t i;
        for (i = 0; i < sizeof(c) / sizeof(c[0]); ++i) {
            const wchar_t *cls = L"EDIT";
            DWORD style;
            switch (c[i].type) {
            case 0: cls = L"BUTTON"; style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON; break;
            case 1: cls = L"EDIT";  style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER |
                                            ES_AUTOHSCROLL; break;
            case 2: cls = L"BUTTON"; style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTORADIOBUTTON; break;
            case 3: cls = L"STATIC"; style = WS_CHILD | WS_VISIBLE; break;
            case 4: cls = L"EDIT";  style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER |
                                            ES_AUTOHSCROLL | ES_PASSWORD; break;
            default: cls = L"EDIT"; style = WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL |
                                           ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL; break;
            }
            /* WS_GROUP ТОЛЬКО на начале групп: иначе каждый радиокнопка — сама
             * себе группа и не снимает соседа (баг переключателя режима) */
            {
                DWORD grp = (c[i].id == IDC_F_NAME || c[i].id == IDC_F_MODE_HTTP ||
                             c[i].id == IDC_F_PASS || c[i].id == IDC_F_SAVE) ? WS_GROUP : 0;
                CreateWindowExW(0, cls, c[i].text, style | grp,
                                c[i].x, c[i].y, c[i].w, c[i].hh,
                                h, (HMENU)(INT_PTR)c[i].id, GetModuleHandleW(NULL), NULL);
            }
        }
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)wp;
        SetBkColor(dc, GetSysColor(COLOR_BTNFACE));
        /* возвращаем реальный brush фона: NULL_BRUSH не стирал старый текст
         * STATIC и строка статуса рисовалась поверх предыдущей */
        return (LRESULT)GetSysColorBrush(COLOR_BTNFACE);
    }
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDC_F_BACK:
            DestroyWindow(h);
            return 0;
        case IDC_F_SAVE: {
            wchar_t err[256] = L"";
            if (form_save(FALSE, err, 256) != 0) {
                set_status_text(h, IDC_F_STATUS, err);
                MessageBoxW(h, err, L"Проверьте поля", MB_ICONWARNING);
            }
            return 0;
        }
        case IDC_F_START: form_start(); return 0;
        case IDC_F_STOP: form_stop(); return 0;
        case IDC_F_CLEAR: clear_log_view(); return 0;
        case IDC_F_PWSHOW: {
            HWND ed = GetDlgItem(h, IDC_F_PASS);
            g_passShown = !g_passShown;
            SendMessageW(ed, EM_SETPASSWORDCHAR,
                         (WPARAM)(g_passShown ? (wchar_t)0 : (wchar_t)'*'), 0);
            InvalidateRect(ed, NULL, TRUE);
            UpdateWindow(ed);
            return 0;
        }
        default:
            if (HIWORD(wp) == EN_CHANGE && g_hForm == h) {
                int id = LOWORD(wp);
                if (id != IDC_F_LOG) g_formDirty = TRUE;
            }
            break;
        }
        break;
    case WM_TIMER:
        if (wp == TIMER_FORM) {
            set_status_text(h, IDC_F_STATUS, engine_status());
            form_poll_logs();
            form_update_buttons();
        }
        return 0;
    case WM_CLOSE:
        if (g_formDirty) {
            if (MessageBoxW(h, L"Есть несохранённые изменения. Закрыть без сохранения?",
                            L"Профиль", MB_YESNO | MB_ICONQUESTION) != IDYES)
                return 0;
        }
        DestroyWindow(h);
        return 0;
    case WM_DESTROY:
        g_hForm = NULL;
        g_formId[0] = '\0';
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static void open_form(int idx) {
    Profile *p = NULL;
    (void)idx;
    if (g_hForm) { SetForegroundWindow(g_hForm); return; }

    g_hForm = CreateWindowExW(WS_EX_DLGMODALFRAME, FORM_CLASS, L"SimpleProxy — профиль",
                              WS_OVERLAPPEDWINDOW & ~(WS_THICKFRAME | WS_MAXIMIZEBOX),
                              CW_USEDEFAULT, CW_USEDEFAULT, 580, 660,
                              g_hMain, NULL, GetModuleHandleW(NULL), NULL);
    if (!g_hForm) return;
    {
        HWND item;
        for (item = GetWindow(g_hForm, GW_CHILD); item; item = GetWindow(item, GW_HWNDNEXT)) {
            SendMessageW(item, WM_SETFONT, (WPARAM)g_font, TRUE);
        }
    }
    CheckRadioButton(g_hForm, IDC_F_MODE_HTTP, IDC_F_MODE_TUN, IDC_F_MODE_HTTP);

    if (idx >= 0 && idx < g_store.count) p = &g_store.items[idx];
    form_fill_from_profile(p, p ? FALSE : TRUE);
    ShowWindow(g_hForm, SW_SHOW);
    UpdateWindow(g_hForm);
    form_update_buttons();
    SetTimer(g_hForm, TIMER_FORM, 400, NULL);
}

/* ---------------- главное окно ---------------- */

static void start_profile_by_index(int idx) {
    wchar_t err[256] = L"";
    Profile p;
    if (idx < 0 || idx >= g_store.count) return;
    p = g_store.items[idx];
    if (engine_start(&p, err, 256) != 0) {
        MessageBoxW(g_hMain, err, L"Ошибка запуска", MB_ICONERROR);
    }
    if (g_hForm) form_update_buttons();
}

static LRESULT CALLBACK MainProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        INITCOMMONCONTROLSEX icc;
        icc.dwSize = sizeof(icc);
        icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES;
        InitCommonControlsEx(&icc);

        CreateWindowExW(0, L"BUTTON", L"+", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                        8, 8, 44, 38, h, (HMENU)IDC_ADD, GetModuleHandleW(NULL), NULL);
        CreateWindowExW(0, L"STATIC", L"Профили",
                        WS_CHILD | WS_VISIBLE | SS_LEFTNOWORDWRAP, 64, 8, 300, 38, h,
                        (HMENU)IDC_STATUS, GetModuleHandleW(NULL), NULL);

        /* owner-draw LISTBOX: нет шапки/горизонтального скролла, высота строки
         * из WM_MEASUREITEM (ListView LVM_SETITEMHEIGHT под Wine ненадёжен) */
        g_hList = CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", L"",
                                  WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL |
                                      LBS_OWNERDRAWFIXED | LBS_NOINTEGRALHEIGHT | LBS_NOTIFY,
                                  8, 56, 520, 420, h, (HMENU)IDC_LIST,
                                  GetModuleHandleW(NULL), NULL);
        SetPropW(g_hList, L"OldProc", (HANDLE)(LONG_PTR)GetWindowLongPtrW(g_hList, GWLP_WNDPROC));
        SetWindowLongPtrW(g_hList, GWLP_WNDPROC, (LONG_PTR)ListProc);

        CreateWindowExW(0, L"STATIC", L"Stopped", WS_CHILD | WS_VISIBLE | SS_LEFTNOWORDWRAP,
                        8, 486, 520, 20, h, (HMENU)1004, GetModuleHandleW(NULL), NULL);

        {
            HWND item;
            for (item = GetWindow(h, GW_CHILD); item; item = GetWindow(item, GW_HWNDNEXT))
                SendMessageW(item, WM_SETFONT, (WPARAM)g_font, TRUE);
        }
        SetTimer(h, TIMER_REFRESH, 1000, NULL);
        refresh_list();
        return 0;
    }
    case WM_MEASUREITEM: {
        LPMEASUREITEMSTRUCT mis = (LPMEASUREITEMSTRUCT)lp;
        if (mis->CtlID == IDC_LIST) { mis->itemHeight = ITEM_H; mis->itemWidth = 200; return TRUE; }
        break;
    }
    case WM_DRAWITEM: {
        LPDRAWITEMSTRUCT dis = (LPDRAWITEMSTRUCT)lp;
        if (dis->hwndItem == g_hList) { draw_list_item(dis); return TRUE; }
        break;
    }
    case WM_SIZE: {
        int w = LOWORD(lp), hh = HIWORD(lp);
        if (g_hList) MoveWindow(g_hList, 8, 56, w - 16, hh - 56 - 34, TRUE);
        {
            HWND st = GetDlgItem(h, 1004);
            if (st) MoveWindow(st, 8, hh - 30, w - 16, 22, TRUE);
        }
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)wp;
        SetBkColor(dc, GetSysColor(COLOR_BTNFACE));
        return (LRESULT)GetSysColorBrush(COLOR_BTNFACE);
    }
    case WM_COMMAND:
        if (LOWORD(wp) == IDC_ADD) { open_form(-1); return 0; }
        if (LOWORD(wp) == IDC_LIST && HIWORD(wp) == LBN_DBLCLK) {
            int idx = (int)SendMessageW(g_hList, LB_GETCURSEL, 0, 0);
            if (idx >= 0 && idx < g_store.count) { open_form(idx); return 0; }
        }
        break;
    case WM_TIMER:
        if (wp == TIMER_REFRESH) {
            static char lastId[40] = "";
            const char *nowId = engine_running_id();
            set_status_text(h, 1004, engine_status());
            if (strcmp(lastId, nowId) != 0) {
                strcpy_s(lastId, sizeof(lastId), nowId);
                if (g_hList) InvalidateRect(g_hList, NULL, TRUE);
            }
        }
        return 0;
    case WM_CLOSE:
        DestroyWindow(h);
        return 0;
    case WM_DESTROY:
        engine_stop();
        g_hMain = NULL;
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

/* ---------------- вход ---------------- */

int gui_run(void) {
    WNDCLASSEXW wc;
    MSG m;

    init_fonts();

    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = MainProc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = MAIN_CLASS;
    wc.hIcon = LoadIconW(NULL, IDI_APPLICATION);
    RegisterClassExW(&wc);

    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = FormProc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = FORM_CLASS;
    RegisterClassExW(&wc);

    g_hMain = CreateWindowExW(0, MAIN_CLASS, L"SimpleProxy",
                              WS_OVERLAPPEDWINDOW,
                              CW_USEDEFAULT, CW_USEDEFAULT, 560, 600,
                              NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (!g_hMain) return -1;
    ShowWindow(g_hMain, SW_SHOW);
    UpdateWindow(g_hMain);

    while (GetMessageW(&m, NULL, 0, 0)) {
        HWND dlg = g_hForm ? g_hForm : g_hMain;
        if (!dlg || !IsDialogMessageW(dlg, &m)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    return 0;
}

/* загрузка хранилища для main.c */
int gui_load_store(void) { return store_load(&g_store); }
int gui_store_count(void) { return g_store.count; }
const Profile *gui_store_get(int i) { return (i >= 0 && i < g_store.count) ? &g_store.items[i] : NULL; }
