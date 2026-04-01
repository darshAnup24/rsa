CC = gcc
CFLAGS = -Wall -Wextra -Wpedantic -O2
LDFLAGS = -lssl -lcrypto -lpthread

all: test_handshake

test_handshake: key_exchange.o test_handshake.o
	$(CC) $(CFLAGS) -o $@ key_exchange.o test_handshake.o $(LDFLAGS)

key_exchange.o: key_exchange.c key_exchange.h
	$(CC) $(CFLAGS) -c key_exchange.c

test_handshake.o: test_handshake.c key_exchange.h
	$(CC) $(CFLAGS) -c test_handshake.c

clean:
	rm -f *.o test_handshake

.PHONY: all clean
