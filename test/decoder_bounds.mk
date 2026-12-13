# make -f test/decoder_bounds.mk    build the decoder tests and a speederv2 with the address and UB
#                                   sanitizers, run both, and remove the builds
CXX ?= g++
BIN ?= /tmp/udpspeeder_decoder_bounds_test
SPEEDER ?= /tmp/udpspeeder_sanitized
SAN = -std=c++11 -g -O1 -w -fsanitize=address,undefined -fno-sanitize-recover=all -I. -isystem libev
SRC = log.cpp common.cpp lib/fec.cpp lib/rs.cpp crc32/Crc32.cpp packet.cpp delay_manager.cpp fd_manager.cpp \
      connection.cpp fec_manager.cpp misc.cpp tunnel_client.cpp tunnel_server.cpp my_ev.cpp
run: git_version.h
	$(CXX) $(SAN) test/decoder_bounds_test.cpp $(SRC) -o $(BIN) -lrt
	$(CXX) $(SAN) main.cpp $(SRC) -o $(SPEEDER) -lrt
	$(BIN); rc=$$?; python3 test/fifo_test.py $(SPEEDER) || rc=1; rm -f $(BIN) $(SPEEDER); exit $$rc

# main.cpp includes this generated header; the main makefile's git_version target writes it too
git_version.h:
	echo "const char *gitversion = \"$$(git rev-parse --verify -q HEAD 2>/dev/null || echo unknown)\";" > $@
