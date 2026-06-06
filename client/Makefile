CC = g++
CFLAGS = -Wall -Wextra -pthread -O3 -std=c++17

all: client

client: client.cpp security.cpp security.h
	$(CC) $(CFLAGS) client.cpp security.cpp -o client

clean:
	rm -f client
