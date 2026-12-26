CFLAGS ?= -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -fno-stack-protector -Wall -Wextra
LDFLAGS ?= -ldl

CC_ARM    ?= arm-linux-gnueabi-gcc
CC_ARMEB  ?= armeb-linux-gnueabi-gcc
CC_MIPS   ?= mips-linux-gnu-gcc
CC_MIPSEL ?= mipsel-linux-gnu-gcc
CC_I386   ?= i686-linux-gnu-gcc
CC_PPC    ?= powerpc-linux-gnu-gcc
CC_X86_64 ?= gcc

TARGETS := dlopen_trampoline_arm dlopen_trampoline_mips dlopen_trampoline_mipsel dlopen_trampoline_i386 dlopen_trampoline_ppc dlopen_trampoline_x86_64

all:
	@for spec in \
		"arm:$(CC_ARM):" \
		"armeb:$(CC_ARMEB):-mbig-endian" \
		"mips:$(CC_MIPS):-EB" \
		"mipsel:$(CC_MIPSEL):-EL" \
		"i386:$(CC_I386):-m32" \
		"ppc:$(CC_PPC):" \
		"x86_64:$(CC_X86_64):"; do \
		arch=$${spec%%:*}; rest=$${spec#*:}; \
		cc=$${rest%%:*}; extra=$${rest#*:}; \
		if command -v "$$cc" >/dev/null 2>&1; then \
			echo "[shims] building dlopen_trampoline_$$arch with $$cc"; \
			"$$cc" $(CFLAGS) $$extra -o "dlopen_trampoline_$$arch" dlopen_trampoline.c $(LDFLAGS) || exit 1; \
		else \
			echo "[shims] skipping dlopen_trampoline_$$arch (compiler $$cc not found)"; \
		fi; \
	done

dlopen_trampoline_arm: dlopen_trampoline.c
	$(CC_ARM) $(CFLAGS) -o $@ $< $(LDFLAGS)

dlopen_trampoline_armeb: dlopen_trampoline.c
	$(CC_ARMEB) $(CFLAGS) -mbig-endian -o $@ $< $(LDFLAGS)

dlopen_trampoline_mips: dlopen_trampoline.c
	$(CC_MIPS) $(CFLAGS) -EB -o $@ $< $(LDFLAGS)

dlopen_trampoline_mipsel: dlopen_trampoline.c
	$(CC_MIPSEL) $(CFLAGS) -EL -o $@ $< $(LDFLAGS)

dlopen_trampoline_i386: dlopen_trampoline.c
	$(CC_I386) $(CFLAGS) -m32 -o $@ $< $(LDFLAGS)

dlopen_trampoline_ppc: dlopen_trampoline.c
	$(CC_PPC) $(CFLAGS) -o $@ $< $(LDFLAGS)

dlopen_trampoline_x86_64: dlopen_trampoline.c
	$(CC_X86_64) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -f dlopen_trampoline_*

.PHONY: all clean
