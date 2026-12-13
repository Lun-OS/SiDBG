# Makefile for SiDBG KPM module
# Toolchain: aarch64-none-elf- (freestanding cross compiler)

ifneq ($(MAKECMDGOALS),clean)
ifndef TARGET_COMPILE
    $(error TARGET_COMPILE not set. Example: make TARGET_COMPILE=aarch64-none-elf-)
endif
endif

ifndef KP_DIR
    KP_DIR = ../KernelPatch
endif

CC = $(TARGET_COMPILE)gcc

INCLUDE_DIRS := include patch/include linux/include linux/arch/arm64/include
INCLUDE_FLAGS := -I. $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))

CFLAGS = -Wall -Wextra -O2 -nostdlib -ffreestanding -fno-builtin \
         -mgeneral-regs-only -fno-stack-protector -fno-omit-frame-pointer \
         -fvisibility=hidden -fmerge-constants

TARGET = SiDBG

SRCS = SiDBG_main.c \
       meta/meta.c \
       core/log.c \
       core/state.c \
       core/inflight.c \
       core/channel.c \
       reboot/reboot.c
OBJS = $(SRCS:.c=.o)

all: $(TARGET).kpm

$(TARGET).kpm: $(OBJS)
	$(CC) -r -o $@ $(OBJS) -T$(TARGET).lds
	@if $(TARGET_COMPILE)nm -u $@ | grep -E '(__aarch64_|__atomic_|__sync_)'; then \
		echo "ERROR: libgcc dependency in $@"; exit 1; \
	else \
		echo "OK: no libgcc symbols in $@"; \
	fi

%.o: %.c
	$(CC) $(CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<

.PHONY: clean
clean:
	rm -f $(OBJS) $(TARGET).kpm
