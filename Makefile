CC      = musl-gcc
CFLAGS  = -O2 -Wall -Wextra -std=c11 -fPIE -fstack-protector-strong
LIBS    = -ljansson

# Static PIE: one self-contained binary that is loaded at a random
# address (ASLR).  The musl-gcc wrapper script ignores -static-pie and
# would quietly link a dynamic binary, so for it the static-PIE start
# file (musl's rcrt1.o) is named here; other compilers get -static-pie.
# The check after each link refuses a binary that is not a static PIE.
MUSL_LIB := $(shell sed -n 's|.*-specs "\(.*\)/musl-gcc\.specs".*|\1|p' "$$(command -v $(CC))" 2>/dev/null)
ifneq ($(MUSL_LIB),)
PIE     = -nostartfiles -static -Wl,-pie,--no-dynamic-linker,-z,text
START   = $(MUSL_LIB)/rcrt1.o $(MUSL_LIB)/crti.o $(shell $(CC) -print-file-name=crtbeginS.o)
END     = -lc $(shell $(CC) -print-libgcc-file-name) $(shell $(CC) -print-file-name=crtendS.o) $(MUSL_LIB)/crtn.o
else
PIE     = -static-pie
endif
LDFLAGS = $(PIE) -Wl,-z,relro,-z,now,-z,noexecstack

CHECK   = command -v readelf >/dev/null || exit 0; \
          if readelf -lW $@ | grep -q 'program interpreter'; then \
              echo "$@: dynamically linked, not a static PIE" >&2; rm -f $@; exit 1; fi; \
          if ! readelf -hW $@ | grep -q 'Type: *DYN'; then \
              echo "$@: not position-independent (no ASLR)" >&2; rm -f $@; exit 1; fi

all: corehttpd corehttpd-acme

corehttpd: corehttpd.c tls.c corehttpd.h
	$(CC) $(CFLAGS) -o $@ $(START) corehttpd.c tls.c $(LIBS) $(LDFLAGS) $(END)
	@$(CHECK)

corehttpd-acme: acme.c
	$(CC) $(CFLAGS) -o $@ $(START) acme.c $(LIBS) $(LDFLAGS) $(END)
	@$(CHECK)

clean:
	rm -f corehttpd corehttpd-acme
