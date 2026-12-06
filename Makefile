CC := gcc
CFLAGS := -Wall -Wextra -Werror -O2 -std=c17

OBJS := mlkem1024.o pq_tls.o
BINS := test server client

.PHONY: all clean check

all: $(BINS)

mlkem1024.o: mlkem1024.c mlkem1024.h
	$(CC) $(CFLAGS) -c $< -o $@

pq_tls.o: pq_tls.c pq_tls.h mlkem1024.h
	$(CC) $(CFLAGS) -c $< -o $@

test: test.c $(OBJS)
	$(CC) $(CFLAGS) $< $(OBJS) -o $@

server: server.c $(OBJS)
	$(CC) $(CFLAGS) $< $(OBJS) -o $@

client: client.c $(OBJS)
	$(CC) $(CFLAGS) $< $(OBJS) -o $@

run-test: test
	./test

clean:
	rm -f $(OBJS) $(BINS)
