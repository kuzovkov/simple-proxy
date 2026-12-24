# Makefile — кросс-сборка simpleproxy_win.exe с Linux (mingw-w64).
#
#   make            -> build/simpleproxy_win.exe  (x86_64, статический, GUI subsystem)
#   make win32      -> build/simpleproxy_win.exe  (i686, 32-bit, опционально)
#   make icon       -> регенерация app.ico
#   make clean
#
# Требуется: gcc-mingw-w64 (x86_64-w64-mingw32-gcc, -windres), python3 (только для иконки).
#
# wintun.dll (0.14.1, https://www.wintun.net, Apache-2.0) лежит в wintun/<abi>/ и
# копируется рядом с exe при сборке (нужен только для TUN-режима на реальном Windows).

CROSS   ?= x86_64-w64-mingw32
CC       = $(CROSS)-gcc
WINDRES  = $(CROSS)-windres

BUILD   := build
TARGET  := $(BUILD)/simpleproxy_win.exe
RES     := $(BUILD)/simpleproxy_win_res.o
WINTUN  ?= wintun/x64/wintun.dll

# sha256/hmac — общие с desktop-версией simple-proxy (../), не дублируем.
SRCS := main.c gui.c engine.c http_proxy.c tun.c tcpstack.c proto.c profile.c log.c util.c \
        ../sha256.c ../hmac.c
OBJS := $(addprefix $(BUILD)/,$(notdir $(SRCS:.c=.o)))

CPPFLAGS := -DUNICODE -D_UNICODE -DWIN32_LEAN_AND_MEAN \
            -DWINVER=0x0601 -D_WIN32_WINNT=0x0601
CFLAGS   := -O2 -g -Wall -Wextra -std=gnu11
LDFLAGS  := -static -static-libgcc -mwindows -municode
LIBS     := -lws2_32 -liphlpapi -lcomctl32 -ladvapi32 -lshell32 -lgdi32 -luuid

.PHONY: all win32 clean icon

all: $(TARGET) $(BUILD)/wintun.dll

$(BUILD)/wintun.dll: $(WINTUN) | $(BUILD)
	cp -f $< $@

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/%.o: %.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -I.. -c $< -o $@

$(BUILD)/sha256.o: ../sha256.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -Wno-everything -c $< -o $@

$(BUILD)/hmac.o: ../hmac.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -Wno-everything -c $< -o $@

$(RES): simpleproxy_win.rc app.manifest app.ico | $(BUILD)
	$(WINDRES) simpleproxy_win.rc $@

$(TARGET): $(OBJS) $(RES)
	$(CC) $(LDFLAGS) -o $@ $(OBJS) $(RES) $(LIBS)

win32:
	$(MAKE) CROSS=i686-w64-mingw32 BUILD=build32 WINTUN=wintun/x86/wintun.dll

icon:
	python3 gen_icon.py app.ico

app.ico: gen_icon.py
	python3 gen_icon.py app.ico

clean:
	rm -rf $(BUILD)
