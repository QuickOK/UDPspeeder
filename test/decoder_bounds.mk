# make -f test/decoder_bounds.mk            build and run the decoder tests with the address and UB sanitizers
CXX ?= g++
BIN ?= /tmp/udpspeeder_decoder_bounds_test
SRC = log.cpp common.cpp lib/fec.cpp lib/rs.cpp crc32/Crc32.cpp packet.cpp delay_manager.cpp fd_manager.cpp \
      connection.cpp fec_manager.cpp misc.cpp tunnel_client.cpp tunnel_server.cpp my_ev.cpp
run:
	$(CXX) -std=c++11 -g -O1 -w -fsanitize=address,undefined -fno-sanitize-recover=address -I. -isystem libev \
	  test/decoder_bounds_test.cpp $(SRC) -o $(BIN) -lrt
	$(BIN); rc=$$?; rm -f $(BIN); exit $$rc
