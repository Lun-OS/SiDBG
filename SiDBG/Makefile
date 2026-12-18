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

# DEBUG=1 keeps the dbg-level log lines; the default build removes them.
ifneq ($(DEBUG),)
    CFLAGS += -DSIDBG_LOG_DEBUG
endif

TARGET = SiDBG

SRCS = SiDBG_main.c \
       meta/meta.c \
       core/log.c \
       core/state.c \
       core/inflight.c \
       core/uaccess.c \
       core/ksyms.c \
       core/channel.c \
       core/modbus.c \
       core/extcmd.c \
       ioctl/dispatch.c \
       ioctl/status.c \
       ioctl/mem.c \
       ioctl/kcmd.c \
       ioctl/bp.c \
       mem/walk/va_params.c \
       mem/walk/walk.c \
       mem/walk/proc.c \
       mem/phys/layout.c \
       mem/phys/guard.c \
       mem/phys/cache.c \
       mem/dma/dma.c \
       mem/dma/map.c \
       mem/dma/wb.c \
       mem/text/text.c \
       bp/bp.c \
       bp/halt.c \
       bp/trace.c \
       bp/arm.c \
       bp/step.c \
       bp/syscall.c \
       bp/kfunc.c \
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
