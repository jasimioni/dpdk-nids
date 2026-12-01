CC      := gcc
CFLAGS  := -Wall -Wextra -O2 -fPIC
MAP     := keylog.map
LDFLAGS := -shared -Wl,--version-script=$(MAP)
LDLIBS  := -ldl -lssl

TARGET  := libquic_keylog.so
SRC     := keylog_hook.c

.PHONY: all test clean

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

clean:
	rm -f $(TARGET)

install:
	lxc exec c1 -- cp /hostdir/dpdk-nids/src/nginx_wrapper/libquic_keylog.so /usr/local/lib/
	lxc exec c1 -- systemctl restart nginx
