PS5_HOST ?= ps5
PS5_PORT ?= 9021

ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif

ELF := ps5-app-dumper.elf

CFLAGS := -Werror -pthread -O2 -Wall -Iinclude
LDLIBS := -lsqlite3 -larchive -llzma -lzstd -lbz2 -lz


# The web UI is compiled into the payload so it works no matter how the
# ELF was delivered to the console.
WEB_PAGE := web/index.html
WEB_GEN  := source/web_assets.c

all: $(ELF)

CFILES := $(filter-out $(WEB_GEN),$(wildcard source/*.c)) $(WEB_GEN) build/gpudec_elf.c
HEADERS := $(wildcard include/*.h)

build/gpudec.elf: $(wildcard tools/selfprobe/*.c tools/selfprobe/*.h) source/selfpager.c include/selfpager.h include/gpudec.h
	@mkdir -p build
	$(CC) $(CFLAGS) -Wno-unused-function -o $@ tools/selfprobe/gpuall.c

build/gpudec_elf.c: build/gpudec.elf tools/bin2c.sh
	@set -e; tmp=$@.tmp; trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
		./tools/bin2c.sh $< gpudec_elf > "$$tmp"; \
		mv "$$tmp" $@; trap - EXIT HUP INT TERM

$(WEB_GEN): $(WEB_PAGE) tools/bin2c.sh
	@set -e; tmp=$@.tmp; trap 'rm -f "$$tmp"' EXIT HUP INT TERM; \
		./tools/bin2c.sh $(WEB_PAGE) web_index_html > "$$tmp"; \
		mv "$$tmp" $@; trap - EXIT HUP INT TERM

$(ELF): $(CFILES) $(HEADERS)
	$(CC) $(CFLAGS) -o $@ $(CFILES) $(LDLIBS)
	strip $@

clean:
	rm -f $(ELF) $(WEB_GEN) build/gpudec.elf build/gpudec_elf.c

test: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $^
