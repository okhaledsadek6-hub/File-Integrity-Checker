CC      ?= gcc
# OPT is the part you may change from the command line (optimisation / debug / sanitizers);
# the warning flags always stay on.
OPT     ?= -O2
CFLAGS  = $(OPT) -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion
BUILD   ?= build
EXE     :=
LDLIBS  :=

# Windows (MinGW / w64devkit): .exe suffix, Winsock, C99-style printf
ifeq ($(OS),Windows_NT)
EXE     := .exe
LDLIBS  := -lws2_32
CFLAGS  += -D__USE_MINGW_ANSI_STDIO=1
else
LDLIBS  := -lpthread
endif

CORE_OBJS := $(BUILD)/sha256.o $(BUILD)/fic.o $(BUILD)/platform.o

all: $(BUILD)/fic$(EXE) $(BUILD)/fic-gui$(EXE)

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/%.o: src/%.c src/*.h | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/fic$(EXE): $(BUILD)/main.o $(CORE_OBJS)
	$(CC) $(CFLAGS) $^ -o $@ $(LDLIBS)

# --- GUI: a small localhost HTTP server; the page is embedded into the binary
$(BUILD)/embed$(EXE): tools/embed.c | $(BUILD)
	$(CC) $(CFLAGS) $< -o $@

$(BUILD)/index_html.h: web/index.html $(BUILD)/embed$(EXE)
	$(BUILD)/embed$(EXE) index_html < $< > $@

$(BUILD)/gui_server.o: src/gui_server.c src/*.h $(BUILD)/index_html.h | $(BUILD)
	$(CC) $(CFLAGS) -I$(BUILD) -c $< -o $@

$(BUILD)/fic-gui$(EXE): $(BUILD)/gui_server.o $(CORE_OBJS)
	$(CC) $(CFLAGS) $^ -o $@ $(LDLIBS)

# --- tests
$(BUILD)/test_sha256: tests/test_sha256.c $(BUILD)/sha256.o | $(BUILD)
	$(CC) $(CFLAGS) -Isrc $^ -o $@

test: all $(BUILD)/test_sha256
	$(BUILD)/test_sha256
	sh tests/run_tests.sh

# Debug build (no optimisation, symbols) in its own folder, for the VS Code debugger
debug:
	$(MAKE) BUILD=build-debug OPT="-O0 -g"

# Rebuild everything with AddressSanitizer + UBSan and run the whole suite
asan:
	$(MAKE) clean
	$(MAKE) OPT="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer" test

clean:
	rm -rf build build-debug

.PHONY: all test debug asan clean
