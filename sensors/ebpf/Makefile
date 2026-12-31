OUT := $(abspath ../../build/ebpf)
CLANG ?= clang
CC ?= cc
WARN := -Wall -Wextra -Werror
CFLAGS ?= -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong
LDFLAGS ?= -Wl,-z,relro,-z,now,-z,noexecstack

.PHONY: all test
all: $(OUT)/nps-tcp22

$(OUT):
	mkdir -p "$@"

$(OUT)/connect.bpf.o: connect.bpf.c filter.h sample.h | $(OUT)
	$(CLANG) -O2 -g -fdebug-prefix-map=$(CURDIR)=. $(WARN) -target bpfel -I/usr/include/x86_64-linux-gnu -c $< -o "$@"

$(OUT)/embedded.o: $(OUT)/connect.bpf.o
	cd "$(OUT)" && objcopy -I binary -O elf64-x86-64 -B i386:x86-64 --rename-section .data=.rodata,alloc,load,readonly,data,contents connect.bpf.o embedded.o

$(OUT)/nps-tcp22: observer.c record.c record.h sample.h $(OUT)/embedded.o
	$(CC) $(WARN) $(CFLAGS) $(LDFLAGS) -o "$@" observer.c record.c "$(OUT)/embedded.o" -lbpf -lelf -lz

$(OUT)/test-record: test_record.c record.c record.h filter.h sample.h | $(OUT)
	$(CC) $(WARN) $(CFLAGS) $(LDFLAGS) -o "$@" test_record.c record.c

test: all $(OUT)/test-record
	readelf -WS "$(OUT)/connect.bpf.o" | grep -F 'tracepoint/sock/inet_sock_set_state'
	readelf -WS "$(OUT)/connect.bpf.o" | grep -F '.BTF.ext'
	python3 test.py "$(OUT)/test-record"
