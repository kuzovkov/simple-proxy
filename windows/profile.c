#include "profile.h"
#include "util.h"
#include "log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

/* ---------------- basics ---------------- */

int profile_is_complete(const Profile *p) {
    if (!p) return 0;
    if (!p->serverIp[0]) return 0;
    if (p->serverPort == 0) return 0;
    if (!p->password[0]) return 0;
    if (p->localPort == 0) return 0;
    if (p->name[0] && !p->name[0]) return 0; /* name может быть пустым — подставится serverIp */
    return 1;
}

void store_new_id(char out[40]) {
    static LONG counter = 0;
    LONG c = InterlockedIncrement(&counter);
    _snprintf(out, 40, "p%08lx%04lx", (unsigned long)(GetTickCount64() & 0xffffffffu), (unsigned long)(c & 0xffff));
    out[39] = '\0';
}

/* ---------------- JSON writer ---------------- */

typedef struct {
    char *buf;
    size_t cap;
    size_t pos;
    int overflow;
} Jw;

static void jw_putc(Jw *w, char c) {
    if (w->pos + 1 < w->cap) w->buf[w->pos++] = c;
    else w->overflow = 1;
}

static void jw_puts(Jw *w, const char *s) {
    while (*s) jw_putc(w, *s++);
}

static void jw_json_string(Jw *w, const char *s) {
    jw_putc(w, '"');
    for (; *s; ++s) {
        unsigned char c = (unsigned char)*s;
        switch (c) {
        case '"':  jw_puts(w, "\\\""); break;
        case '\\': jw_puts(w, "\\\\"); break;
        case '\n': jw_puts(w, "\\n"); break;
        case '\r': jw_puts(w, "\\r"); break;
        case '\t': jw_puts(w, "\\t"); break;
        default:
            if (c < 0x20) {
                char esc[8];
                _snprintf(esc, sizeof(esc), "\\u%04x", c);
                jw_puts(w, esc);
            } else {
                jw_putc(w, (char)c);
            }
        }
    }
    jw_putc(w, '"');
}

static void jw_kv_string(Jw *w, const char *key, const char *val, int comma) {
    if (comma) jw_putc(w, ',');
    jw_json_string(w, key);
    jw_putc(w, ':');
    jw_json_string(w, val);
}

static void jw_kv_number(Jw *w, const char *key, long val, int comma) {
    char num[32];
    if (comma) jw_putc(w, ',');
    jw_json_string(w, key);
    jw_putc(w, ':');
    _snprintf(num, sizeof(num), "%ld", val);
    jw_puts(w, num);
}

/* ---------------- JSON parser (минималистичный) ---------------- */

typedef struct { const char *p; const char *end; } Jp;

static void jp_ws(Jp *j) {
    while (j->p < j->end) {
        char c = *j->p;
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') j->p++;
        else break;
    }
}

static char jp_peek(Jp *j) {
    jp_ws(j);
    return (j->p < j->end) ? *j->p : '\0';
}

static void jutf8_put(char **dst, char *dstEnd, unsigned cp) {
    char *d = *dst;
    if (cp < 0x80) {
        if (d + 1 > dstEnd) return;
        *d++ = (char)cp;
    } else if (cp < 0x800) {
        if (d + 2 > dstEnd) return;
        *d++ = (char)(0xC0 | (cp >> 6));
        *d++ = (char)(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
        if (d + 3 > dstEnd) return;
        *d++ = (char)(0xE0 | (cp >> 12));
        *d++ = (char)(0x80 | ((cp >> 6) & 0x3F));
        *d++ = (char)(0x80 | (cp & 0x3F));
    } else {
        if (d + 4 > dstEnd) return;
        *d++ = (char)(0xF0 | (cp >> 18));
        *d++ = (char)(0x80 | ((cp >> 12) & 0x3F));
        *d++ = (char)(0x80 | ((cp >> 6) & 0x3F));
        *d++ = (char)(0x80 | (cp & 0x3F));
    }
    *dst = d;
}

static int jp_hex4(Jp *j, unsigned *out) {
    unsigned v = 0;
    int i;
    for (i = 0; i < 4; ++i) {
        char c;
        if (j->p >= j->end) return -1;
        c = *j->p++;
        if (c >= '0' && c <= '9') v = v * 16 + (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') v = v * 16 + (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v = v * 16 + (unsigned)(c - 'A' + 10);
        else return -1;
    }
    *out = v;
    return 0;
}

/* Прочитать JSON-строку в out (UTF-8). out==NULL — просто пропустить. */
static int jp_string(Jp *j, char *out, size_t outc) {
    char *d = out;
    char *dEnd = out ? (out + outc - 1) : NULL;
    if (out && outc) out[0] = '\0';
    if (jp_peek(j) != '"') return -1;
    j->p++; /* открывающая кавычка */
    while (j->p < j->end) {
        char c = *j->p++;
        if (c == '"') {
            if (out) *d = '\0';
            return 0;
        }
        if (c != '\\') {
            if (out) {
                if (d >= dEnd) return -1;
                *d++ = c;
            }
            continue;
        }
        if (j->p >= j->end) return -1;
        c = *j->p++;
        switch (c) {
        case '"':  if (out && d < dEnd) *d++ = '"'; break;
        case '\\': if (out && d < dEnd) *d++ = '\\'; break;
        case '/':  if (out && d < dEnd) *d++ = '/'; break;
        case 'b':  if (out && d < dEnd) *d++ = '\b'; break;
        case 'f':  if (out && d < dEnd) *d++ = '\f'; break;
        case 'n':  if (out && d < dEnd) *d++ = '\n'; break;
        case 'r':  if (out && d < dEnd) *d++ = '\r'; break;
        case 't':  if (out && d < dEnd) *d++ = '\t'; break;
        case 'u': {
            unsigned cp;
            if (jp_hex4(j, &cp) != 0) return -1;
            if (cp >= 0xD800 && cp <= 0xDBFF) {
                unsigned lo = 0;
                if (j->p + 1 < j->end && j->p[0] == '\\' && j->p[1] == 'u') {
                    j->p += 2;
                    if (jp_hex4(j, &lo) != 0) return -1;
                }
                if (lo >= 0xDC00 && lo <= 0xDFFF)
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            }
            if (out) jutf8_put(&d, dEnd, cp);
            break;
        }
        default: return -1;
        }
    }
    return -1;
}

static int jp_skip_value(Jp *j);

static int jp_skip_object(Jp *j) {
    if (jp_peek(j) != '{') return -1;
    j->p++;
    if (jp_peek(j) == '}') { j->p++; return 0; }
    for (;;) {
        if (jp_string(j, NULL, 0) != 0) return -1;
        if (jp_peek(j) != ':') return -1;
        j->p++;
        if (jp_skip_value(j) != 0) return -1;
        if (jp_peek(j) == ',') { j->p++; continue; }
        if (jp_peek(j) == '}') { j->p++; return 0; }
        return -1;
    }
}

static int jp_skip_array(Jp *j) {
    if (jp_peek(j) != '[') return -1;
    j->p++;
    if (jp_peek(j) == ']') { j->p++; return 0; }
    for (;;) {
        if (jp_skip_value(j) != 0) return -1;
        if (jp_peek(j) == ',') { j->p++; continue; }
        if (jp_peek(j) == ']') { j->p++; return 0; }
        return -1;
    }
}

static int jp_number(Jp *j, long *out) {
    char *endp;
    char *tmpEnd;
    unsigned long long v;
    char *save = (char *)j->p;
    /* безопасное извлечение числа */
    char numbuf[32];
    size_t n = 0;
    const char *s = j->p;
    while (s < j->end && n + 1 < sizeof(numbuf) &&
           (*s == '-' || *s == '+' || *s == '.' || (*s >= '0' && *s <= '9') ||
            *s == 'e' || *s == 'E')) {
        numbuf[n++] = *s++;
    }
    numbuf[n] = '\0';
    if (n == 0) return -1;
    v = strtoull(numbuf, &endp, 10);
    if (endp == numbuf && strchr(numbuf, '.') == NULL) {
        /* не целое (например float) — парсим как double */
        double dv = strtod(numbuf, NULL);
        *out = (long)dv;
    } else {
        *out = (long)v;
    }
    j->p = save + (long)n;
    (void)tmpEnd;
    return 0;
}

static int jp_skip_value(Jp *j) {
    char c = jp_peek(j);
    switch (c) {
    case '"': return jp_string(j, NULL, 0);
    case '{': return jp_skip_object(j);
    case '[': return jp_skip_array(j);
    default: {
        long dummy;
        if (c == 't' || c == 'f' || c == 'n') { /* true/false/null */
            while (j->p < j->end && *j->p >= 'a' && *j->p <= 'z') j->p++;
            return 0;
        }
        return jp_number(j, &dummy);
    }
    }
}

static int jp_profile(Jp *j, Profile *p) {
    char key[64];
    if (jp_peek(j) != '{') return -1;
    j->p++;
    memset(p, 0, sizeof(*p));
    p->serverPort = 7000;
    p->xorByte = 0xAB;
    p->localPort = 9000;
    store_new_id(p->id);
    if (jp_peek(j) == '}') { j->p++; return 0; }
    for (;;) {
        if (jp_string(j, key, sizeof(key)) != 0) return -1;
        if (jp_peek(j) != ':') return -1;
        j->p++;
        if (strcmp(key, "id") == 0) {
            if (jp_string(j, p->id, sizeof(p->id)) != 0) return -1;
        } else if (strcmp(key, "name") == 0) {
            if (jp_string(j, p->name, sizeof(p->name)) != 0) return -1;
        } else if (strcmp(key, "server_ip") == 0) {
            if (jp_string(j, p->serverIp, sizeof(p->serverIp)) != 0) return -1;
        } else if (strcmp(key, "password") == 0) {
            if (jp_string(j, p->password, sizeof(p->password)) != 0) return -1;
        } else if (strcmp(key, "mode") == 0) {
            char mode[16];
            if (jp_string(j, mode, sizeof(mode)) != 0) return -1;
            p->mode = (strcmp(mode, "tun") == 0) ? SP_MODE_TUN : SP_MODE_HTTP;
        } else if (strcmp(key, "server_port") == 0 || strcmp(key, "local_port") == 0 ||
                   strcmp(key, "xor_byte") == 0) {
            long v = 0;
            if (jp_number(j, &v) != 0) return -1;
            if (v < 0 || v > 65535) v = 0;
            if (strcmp(key, "server_port") == 0) p->serverPort = (uint16_t)v;
            else if (strcmp(key, "local_port") == 0) p->localPort = (uint16_t)v;
            else p->xorByte = (unsigned char)v;
        } else {
            if (jp_skip_value(j) != 0) return -1;
        }
        if (jp_peek(j) == ',') { j->p++; continue; }
        if (jp_peek(j) == '}') { j->p++; break; }
        return -1;
    }
    if (!p->id[0]) store_new_id(p->id);
    return 0;
}

/* ---------------- store ---------------- */

int store_load(ProfileStore *st) {
    wchar_t path[MAX_PATH];
    FILE *f;
    long fsize;
    char *buf;
    Jp jp;
    size_t i;

    st->count = 0;
    if (sp_appdata_file(L"profiles.json", path, MAX_PATH) != 0) return -1;
    f = _wfopen(path, L"rb");
    if (!f) return 0; /* нет файла — пустое хранилище, это не ошибка */

    fseek(f, 0, SEEK_END);
    fsize = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (fsize < 0 || fsize > 4 * 1024 * 1024) { fclose(f); return -1; }
    buf = (char *)malloc((size_t)fsize + 1);
    if (!buf) { fclose(f); return -1; }
    if (fread(buf, 1, (size_t)fsize, f) != (size_t)fsize) {
        fclose(f);
        free(buf);
        return -1;
    }
    fclose(f);
    buf[fsize] = '\0';

    jp.p = buf;
    jp.end = buf + fsize;

    /* {"profiles":[ {...}, ... ]} */
    if (jp_peek(&jp) != '{') { free(buf); return 0; }
    jp.p++;
    if (jp_peek(&jp) == '}') { free(buf); return 0; }
    for (;;) {
        char key[64];
        if (jp_string(&jp, key, sizeof(key)) != 0) break;
        if (jp_peek(&jp) != ':') break;
        jp.p++;
        if (strcmp(key, "profiles") == 0) {
            if (jp_peek(&jp) != '[') break;
            jp.p++;
            if (jp_peek(&jp) == ']') { jp.p++; break; }
            for (;;) {
                if (st->count < SP_MAX_PROFILES) {
                    if (jp_profile(&jp, &st->items[st->count]) != 0) goto perr;
                    if (!profile_is_complete(&st->items[st->count]) &&
                        st->items[st->count].serverIp[0]) {
                        /* частичный профиль тоже сохраняем — пользователь может доработать */
                    }
                    st->count++;
                } else {
                    if (jp_skip_value(&jp) != 0) goto perr;
                }
                if (jp_peek(&jp) == ',') { jp.p++; continue; }
                if (jp_peek(&jp) == ']') { jp.p++; break; }
                goto perr;
            }
        } else {
            if (jp_skip_value(&jp) != 0) break;
        }
        if (jp_peek(&jp) == ',') { jp.p++; continue; }
        if (jp_peek(&jp) == '}') break;
        break;
    }
perr:
    free(buf);
    /* уникализация id на случай дублей */
    for (i = 0; i < (size_t)st->count; ++i) {
        size_t k;
        for (k = 0; k < i; ++k) {
            if (strcmp(st->items[i].id, st->items[k].id) == 0) {
                store_new_id(st->items[i].id);
                break;
            }
        }
    }
    return 0;
}

int store_save(const ProfileStore *st) {
    wchar_t path[MAX_PATH], tmpPath[MAX_PATH];
    size_t cap = 64 + (size_t)st->count * 1024;
    char *buf = (char *)malloc(cap);
    Jw w;
    FILE *f;
    int i;

    if (!buf) return -1;
    w.buf = buf;
    w.cap = cap;
    w.pos = 0;
    w.overflow = 0;

    jw_puts(&w, "{\n  \"profiles\": [\n");
    for (i = 0; i < st->count; ++i) {
        const Profile *p = &st->items[i];
        if (i) jw_puts(&w, ",\n");
        jw_puts(&w, "    {");
        jw_kv_string(&w, "id", p->id, 0);
        jw_kv_string(&w, "name", p->name, 1);
        jw_kv_string(&w, "server_ip", p->serverIp, 1);
        jw_kv_number(&w, "server_port", p->serverPort, 1);
        jw_kv_number(&w, "xor_byte", p->xorByte, 1);
        jw_kv_string(&w, "password", p->password, 1);
        jw_kv_number(&w, "local_port", p->localPort, 1);
        jw_kv_string(&w, "mode", (p->mode == SP_MODE_TUN) ? "tun" : "http", 1);
        jw_putc(&w, '}');
    }
    jw_puts(&w, "\n  ]\n}\n");

    if (w.overflow) { free(buf); return -1; }

    if (sp_appdata_file(L"profiles.json", path, MAX_PATH) != 0) { free(buf); return -1; }
    _snwprintf(tmpPath, MAX_PATH, L"%s.tmp", path);
    tmpPath[MAX_PATH - 1] = L'\0';

    f = _wfopen(tmpPath, L"wb");
    if (!f) { free(buf); return -1; }
    if (fwrite(buf, 1, w.pos, f) != w.pos) {
        fclose(f);
        free(buf);
        return -1;
    }
    fclose(f);
    free(buf);

    if (!MoveFileExW(tmpPath, path, MOVEFILE_REPLACE_EXISTING)) {
        DeleteFileW(tmpPath);
        return -1;
    }
    return 0;
}

const Profile *store_find(const ProfileStore *st, const char *id) {
    int i;
    if (!id || !id[0]) return NULL;
    for (i = 0; i < st->count; ++i)
        if (strcmp(st->items[i].id, id) == 0) return &st->items[i];
    return NULL;
}

Profile *store_find_mut(ProfileStore *st, const char *id) {
    int i;
    if (!id || !id[0]) return NULL;
    for (i = 0; i < st->count; ++i)
        if (strcmp(st->items[i].id, id) == 0) return &st->items[i];
    return NULL;
}

int store_upsert(ProfileStore *st, const Profile *p) {
    Profile *dst = store_find_mut(st, p->id);
    if (dst) {
        *dst = *p;
        return 0;
    }
    if (st->count >= SP_MAX_PROFILES) return -1;
    st->items[st->count++] = *p;
    return 0;
}

int store_remove(ProfileStore *st, const char *id) {
    Profile *dst = store_find_mut(st, id);
    int idx;
    if (!dst) return -1;
    idx = (int)(dst - st->items);
    memmove(dst, dst + 1, (size_t)(st->count - idx - 1) * sizeof(Profile));
    st->count--;
    return 0;
}
