CC      ?= cc
CFLAGS  = -O2 -Wall -Wextra -std=c11 -fPIE -fstack-protector-strong
LIBS    = -ljansson
HOSTCC  = cc

# Static PIE: one self-contained binary that is loaded at a random
# address (ASLR).  On a native musl system (Alpine, Void, ...) the
# compiler already targets musl and plain -static-pie does the right
# thing, so that is the default.  Only Debian/Ubuntu's musl-gcc wrapper
# needs special handling: it ignores -static-pie and would quietly link
# a dynamic binary, so for it the static-PIE start file (musl's rcrt1.o)
# is named here; its directory is taken from the -specs path inside the
# wrapper script (build with "make CC=musl-gcc").  The check after each
# link refuses a binary that is not a static PIE.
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

corehttpd: corehttpd.c tls.c mlkem.c corehttpd.h mlkem.h
	$(CC) $(CFLAGS) -o $@ $(START) corehttpd.c tls.c mlkem.c $(LIBS) $(LDFLAGS) $(END)
	@$(CHECK)

corehttpd-acme: acme.c
	$(CC) $(CFLAGS) -o $@ $(START) acme.c $(LIBS) $(LDFLAGS) $(END)
	@$(CHECK)

# Development harness for mlkem.c (not part of "all"): self-tests, plus
# the NIST/C2SP vectors when given (see the comment in mlkem_test.c).
# Built with the host compiler; it needs libjansson for the ACVP files.
mlkem_test: mlkem_test.c mlkem.c mlkem.h
	$(HOSTCC) -O2 -Wall -Wextra -std=c11 -o $@ mlkem_test.c -ljansson

clean:
	rm -f corehttpd corehttpd-acme mlkem_test
