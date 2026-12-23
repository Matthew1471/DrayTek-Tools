CC       ?= gcc
TARGET   := dsl_status
SRCS     := main.c
LDLIBS   := -lcrypto
DEBUG    ?= 0

# Portable baseline flags (compatible with GCC and Clang across distros)
BASE_CFLAGS := -O2 -Wall -Wextra -pedantic -DDEBUG=$(DEBUG)
BASE_LDFLAGS := -s

# Maximum static warnings + analyzer + ELF hardening (GCC 13+)
STRICT_CFLAGS := -O2 -DDEBUG=$(DEBUG) -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 \
	-Wall -Wextra -pedantic -Werror \
	-fanalyzer -Wanalyzer-too-complex \
	-Waggregate-return -Walloc-zero -Warith-conversion \
	-Warray-bounds=2 -Wattribute-alias=2 -Wbad-function-cast -Wbidi-chars=any \
	-Wcalloc-transposed-args -Wcast-align=strict -Wcast-qual -Wconversion \
	-Wdangling-pointer=2 -Wdate-time -Wdisabled-optimization -Wdouble-promotion \
	-Wduplicated-branches -Wduplicated-cond -Wflex-array-member-not-at-end \
	-Wfloat-equal -Wformat=2 -Wformat-overflow=2 -Wformat-signedness \
	-Wformat-truncation=2 -Wimplicit-fallthrough=5 -Winline \
	-Wjump-misses-init -Wlogical-op -Wmissing-declarations -Wmissing-prototypes \
	-Wnested-externs -Wnull-dereference -Wold-style-definition -Wpacked -Wpadded \
	-Wpointer-arith -Wredundant-decls -Wshadow -Wshift-overflow=2 -Wsign-conversion \
	-Wstack-usage=4096 -Wstrict-aliasing=3 -Wstrict-overflow=5 -Wstrict-prototypes \
	-Wstringop-overflow=4 -Wstringop-truncation -Wsuggest-attribute=cold \
	-Wsuggest-attribute=const -Wsuggest-attribute=format -Wsuggest-attribute=malloc \
	-Wsuggest-attribute=noreturn -Wsuggest-attribute=pure -Wswitch-default \
	-Wswitch-enum -Wtrampolines -Wundef -Wunsuffixed-float-constants \
	-Wuse-after-free=3 -Wvla -Wwrite-strings \
	-fcf-protection=full -fno-delete-null-pointer-checks -fno-strict-overflow \
	-fPIE -fstack-clash-protection -fstack-protector-strong -fstrict-flex-arrays=3 \
	-ftrivial-auto-var-init=zero -fzero-call-used-regs=used-gpr

STRICT_LDFLAGS := -pie -Wl,-z,noexecstack -Wl,-z,now -Wl,-z,relro -Wl,-z,separate-code -s

# Runtime Address + Undefined Behavior Sanitizers (for packet fuzzing/testing)
SAN_CFLAGS := -O1 -g -DDEBUG=1 \
	-Wall -Wextra -pedantic -Werror -fanalyzer -Wanalyzer-too-complex \
	-fsanitize=address,undefined,bounds-strict -fsanitize-address-use-after-scope \
	-fno-omit-frame-pointer

.PHONY: all debug strict sanitize clean

all:
	$(CC) $(BASE_CFLAGS) $(SRCS) -o $(TARGET) $(BASE_LDFLAGS) $(LDLIBS)

debug:
	$(MAKE) DEBUG=1

strict:
	$(CC) $(STRICT_CFLAGS) $(SRCS) -o $(TARGET) $(STRICT_LDFLAGS) $(LDLIBS)

sanitize:
	$(CC) $(SAN_CFLAGS) $(SRCS) -o $(TARGET)_sanitized $(LDLIBS)

clean:
	rm -f $(TARGET) $(TARGET)_sanitized *.o