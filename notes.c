/* notes: a small single-threaded server that speaks RESP. It keeps everything in memory and writes no file.
 *
 *     cc -g -O0 -U_FORTIFY_SOURCE notes.c -o notes && ./notes 7000
 *
 * PING · SET key value · GET key · INCR key · NOTE key text · SUM key [key ...] (adds up the numbers in the notes)
 *
 * PLANTED BUG 1, on purpose: NOTE copies its text into 24 bytes without checking the length. A longer text runs over
 * the pointer behind it. Nothing happens then; a later SUM of that key follows the pointer. With -DFIXED the length is
 * checked: another build, for the tests.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MOST_CLIENTS 2000
#define MOST_WORDS 64
#define BUCKETS 65536

struct note { long size; char text[24]; long *total; long value; };
struct word { char *at; long size; };
struct entry { struct entry *next; struct word key, value; struct note *note; };
struct client { char *in, *out; long had, room, ready, out_room; };

static struct entry *table[BUCKETS];
static struct pollfd from[MOST_CLIENTS];
static struct client clients[MOST_CLIENTS];

static struct word copy(const char *at, long size) {
    struct word made = {malloc(size + 1), size};
    memcpy(made.at, at, size);
    made.at[size] = 0;
    return made;
}

static struct entry *find(struct word key, int make) {
    unsigned long hash = 14695981039346656037UL;
    for (long at = 0; at < key.size; at++) hash = (hash ^ (unsigned char)key.at[at]) * 1099511628211UL;
    struct entry **head = &table[hash % BUCKETS], *each;
    for (each = *head; each; each = each->next)
        if (each->key.size == key.size && !memcmp(each->key.at, key.at, key.size)) return each;
    if (!make) return NULL;
    each = calloc(1, sizeof *each);
    each->key = copy(key.at, key.size);
    each->next = *head;
    return *head = each;
}

static void say(struct client *to, const char *bytes, long size) {
    if (to->ready + size > to->out_room) to->out = realloc(to->out, to->out_room = 2 * (to->ready + size));
    memcpy(to->out + to->ready, bytes, size);
    to->ready += size;
}

static void say_text(struct client *to, const char *text) { say(to, text, strlen(text)); }

static void say_number(struct client *to, long number) {
    char line[32];
    say(to, line, sprintf(line, ":%ld\r\n", number));
}

static void say_bulk(struct client *to, const char *bytes, long size) {
    char line[32];
    say(to, line, sprintf(line, "$%ld\r\n", size));
    say(to, bytes, size);
    say(to, "\r\n", 2);
}

static void take_note(struct word key, struct word text) {
    struct entry *entry = find(key, 1);
    struct note *note = calloc(1, sizeof *note);
    char *spare = copy(text.at, text.size).at;
    for (char *part = strtok(spare, " "); part; part = strtok(NULL, " ")) note->value += atol(part);
    free(spare);
    note->total = &note->value;
    note->size = text.size;
    memcpy(note->text, text.at, text.size);     /* the planted bug: text.size may be more than 24 */
    free(entry->note);
    entry->note = note;
}

static long sum(struct note *note) { return *note->total; }     /* where a corrupted note kills the server */

static int is(struct word word, const char *name) {
    return word.size == (long)strlen(name) && !strncasecmp(word.at, name, word.size);
}

static void answer(struct client *to, struct word *said, int count) {
    struct entry *entry;
    if (is(said[0], "PING") && count == 1) {
        say_text(to, "+PONG\r\n");
    } else if (is(said[0], "SET") && count == 3) {
        entry = find(said[1], 1);
        free(entry->value.at);
        free(entry->note);
        entry->note = NULL;
        entry->value = copy(said[2].at, said[2].size);
        say_text(to, "+OK\r\n");
    } else if (is(said[0], "GET") && count == 2) {
        entry = find(said[1], 0);
        if (entry && entry->note) say_bulk(to, entry->note->text, entry->note->size);
        else if (entry && entry->value.at) say_bulk(to, entry->value.at, entry->value.size);
        else say_text(to, "$-1\r\n");
    } else if (is(said[0], "INCR") && count == 2) {
        entry = find(said[1], 1);
        char line[32], *end = "";
        long number = entry->value.at ? strtol(entry->value.at, &end, 10) : 0;
        if (entry->note || *end) {
            say_text(to, "-ERR value is not an integer or out of range\r\n");
            return;
        }
        free(entry->value.at);
        entry->value = copy(line, sprintf(line, "%ld", number + 1));
        say_number(to, number + 1);
    } else if (is(said[0], "NOTE") && count == 3) {
#ifdef FIXED
        if (said[2].size > (long)sizeof entry->note->text) {
            say_text(to, "-ERR the text is too long\r\n");
            return;
        }
#endif
        take_note(said[1], said[2]);
        say_text(to, "+OK\r\n");
    } else if (is(said[0], "SUM") && count >= 2) {
        long total = 0;
        for (int at = 1; at < count; at++)
            if ((entry = find(said[at], 0)) && entry->note) total += sum(entry->note);
        say_number(to, total);
    } else {
        say_text(to, "-ERR unknown command or wrong number of arguments\r\n");
    }
}

/* A number after `kind` and before CRLF. 1: read, 0: not all here yet, -1: not RESP. */
static int number(char **at, char *end, char kind, long *read) {
    char *stop = memchr(*at, '\n', end - *at);
    if (!stop) return end - *at > 32 ? -1 : 0;
    if (**at != kind) return -1;
    *read = strtol(*at + 1, NULL, 10);
    *at = stop + 1;
    return *read < 0 || *read > 1 << 26 ? -1 : 1;
}

/* Answers every whole request that has arrived. 0 when what came is not RESP. */
static int serve(struct client *client) {
    char *start = client->in, *end = client->in + client->had;
    while (start < end) {
        struct word said[MOST_WORDS];
        char *at = start;
        long count;
        int state = number(&at, end, '*', &count);
        if (state < 0 || (state && (count < 1 || count > MOST_WORDS))) return 0;
        for (long n = 0; state > 0 && n < count; n++) {
            if ((state = number(&at, end, '$', &said[n].size)) <= 0) break;
            said[n].at = at;
            if (end - at < said[n].size + 2) state = 0;
            at += said[n].size + 2;
        }
        if (state < 0) return 0;
        if (!state) break;
        answer(client, said, count);
        start = at;
    }
    client->had = end - start;
    memmove(client->in, start, client->had);
    return 1;
}

static int send_all(int to, struct client *client) {
    for (long sent = 0; sent < client->ready;) {
        long now = write(to, client->out + sent, client->ready - sent);
        if (now < 0 && errno == EINTR) continue;
        if (now <= 0) return 0;
        sent += now;
    }
    client->ready = 0;
    return 1;
}

static int hear(int n) {
    struct client *client = &clients[n];
    if (client->room - client->had < 65536) client->in = realloc(client->in, client->room = 2 * client->room + 65536);
    long got = read(from[n].fd, client->in + client->had, client->room - client->had);
    if (got <= 0) return 0;
    client->had += got;
    return serve(client) && send_all(from[n].fd, client);
}

int main(int count_of, char **given) {
    int count = 1, yes = 1;
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_port = htons(count_of > 1 ? atoi(given[1]) : 7000)};
    signal(SIGPIPE, SIG_IGN);
    from[0].fd = socket(AF_INET, SOCK_STREAM, 0);
    from[0].events = POLLIN;
    setsockopt(from[0].fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    if (bind(from[0].fd, (void *)&at, sizeof at) || listen(from[0].fd, 1024)) return perror("notes"), 1;
    while (poll(from, count, -1) >= 0 || errno == EINTR) {
        for (int n = count - 1; n > 0; n--) {
            if (!from[n].revents || hear(n)) continue;
            close(from[n].fd);
            free(clients[n].in);
            free(clients[n].out);
            count--;
            from[n] = from[count];
            clients[n] = clients[count];
            memset(&clients[count], 0, sizeof clients[count]);
        }
        if (from[0].revents && count < MOST_CLIENTS) {
            from[count] = (struct pollfd){.fd = accept(from[0].fd, 0, 0), .events = POLLIN};
            if (from[count].fd >= 0) count++;
        }
    }
}
