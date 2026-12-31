/* A single-threaded server that says where its memory is. One line in, one line out, any number of connections. */
#include <arpa/inet.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static long *cell, *other;

static void write_cell(long value) { cell[0] = value; }
static void write_other(long value) { other[0] = value; }

static void answer(int to, char *line) {
    char out[400];
    long number = atol(line + 1);
    int size = 0;
    switch (line[0]) {
    case 'P': size = sprintf(out, "pong\n"); break;
    case 'I':
        size = sprintf(out, "%d %p ", getpid(), (void *)cell);
        for (int at = 0; at < 64; at++) size += sprintf(out + size, "%02x", ((unsigned char *)cell)[at]);
        size += sprintf(out + size, "\n");
        break;
    case 'A': {                                     /* allocate, and say where */
        char *block = malloc(number);
        memset(block, 1, number);
        size = sprintf(out, "%p\n", (void *)block);
        break;
    }
    case 'W': write_cell(number); size = sprintf(out, "ok\n"); break;
    case 'N': write_other(number); size = sprintf(out, "ok\n"); break;
    case 'D': {                                     /* dirty that many MiB with bytes that do not compress */
        static unsigned long *block, seed = 88172645463325252UL;
        block = realloc(block, number << 20);
        for (long at = 0; at < number << 17; at++) {
            seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
            block[at] = seed;
        }
        size = sprintf(out, "ok\n");
        break;
    }
    default: size = sprintf(out, "what\n");
    }
    if (write(to, out, size) < 0) perror("write");
}

int main(void) {
    static struct pollfd from[64];
    static char lines[64][100];
    static int had[64];
    int count = 1, yes = 1;
    signal(SIGPIPE, SIG_IGN);
    cell = malloc(64);
    other = malloc(64);
    /* Random, so that a second start cannot have the same bytes: only the same memory can. */
    FILE *random = fopen("/dev/urandom", "r");
    if (!random || fread(cell, 1, 64, random) != 64) return 1;
    fclose(random);
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_port = htons(getenv("PORT") ? atoi(getenv("PORT")) : 7000)};
    from[0].fd = socket(AF_INET, SOCK_STREAM, 0);
    from[0].events = POLLIN;
    setsockopt(from[0].fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    if (bind(from[0].fd, (void *)&at, sizeof at) || listen(from[0].fd, 16)) return perror("listen"), 1;
    while (poll(from, count, -1) > 0) {
        for (int n = count - 1; n > 0; n--) {
            if (!from[n].revents) continue;
            char c;
            if (read(from[n].fd, &c, 1) <= 0) {
                close(from[n].fd);
                count--;
                from[n] = from[count];
                memcpy(lines[n], lines[count], sizeof lines[n]);
                had[n] = had[count];
            } else if (c == '\n') {
                lines[n][had[n]] = 0;
                had[n] = 0;
                answer(from[n].fd, lines[n]);
            } else if (had[n] < 99) {
                lines[n][had[n]++] = c;
            }
        }
        if (from[0].revents && count < 64) {
            from[count].fd = accept(from[0].fd, 0, 0);
            from[count].events = POLLIN;
            from[count].revents = had[count] = 0;
            count++;
        }
    }
}
