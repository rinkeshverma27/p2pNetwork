CC = g++
CFLAGS = -Wall -Wextra -pthread -O3 -std=c++17

all: tracker

tracker: tracker.cpp security.cpp security.h
	$(CC) $(CFLAGS) tracker.cpp security.cpp -o tracker

clean:
	rm -f tracker tracker1_users.txt tracker1_groups.txt tracker2_users.txt tracker2_groups.txt
