/*
 * profile.h — модель и хранилище профилей (JSON в %LOCALAPPDATA%\SimpleProxyWin\profiles.json,
 * атомарное сохранение: временный файл + rename).
 */
#ifndef SP_PROFILE_H
#define SP_PROFILE_H

#include <stdint.h>
#include <stddef.h>

#define SP_MAX_PROFILES 128

enum { SP_MODE_HTTP = 0, SP_MODE_TUN = 1 };

typedef struct {
    char id[40];            /* стабильный идентификатор (генерируется при создании) */
    char name[160];         /* название конфига; по умолчанию = serverIp (UTF-8) */
    char serverIp[256];     /* IPv4/IPv6/хост */
    uint16_t serverPort;    /* default 7000 */
    unsigned char xorByte;  /* default 0xAB */
    char password[160];
    uint16_t localPort;     /* default 9000, bind 127.0.0.1 (HTTP-режим) */
    int mode;               /* SP_MODE_HTTP / SP_MODE_TUN */
} Profile;

typedef struct {
    Profile items[SP_MAX_PROFILES];
    int count;
} ProfileStore;

/* Все обязательные поля заполнены => профиль можно запустить. */
int profile_is_complete(const Profile *p);

void store_new_id(char out[40]);

/* 0 = успех (файла может не быть — это пустое хранилище). */
int store_load(ProfileStore *st);

/* 0 = успех. Атомарно: profiles.json.tmp -> profiles.json */
int store_save(const ProfileStore *st);

const Profile *store_find(const ProfileStore *st, const char *id);
Profile *store_find_mut(ProfileStore *st, const char *id);

/* Обновить по id или добавить. 0 = успех, -1 = нет места. */
int store_upsert(ProfileStore *st, const Profile *p);

/* 0 = удалено, -1 = не найдено. */
int store_remove(ProfileStore *st, const char *id);

#endif /* SP_PROFILE_H */
