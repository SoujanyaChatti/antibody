/* What the watch tests watch: a single-threaded line server whose cells are globals, so that two
 * processes of this program (built -static -no-pie) have them at the same virtual addresses.
 *
 *   P          pong                                     I     pid, and the addresses of cell, bytes and marked()
 *   W n        cell = n, in write_cell()               R     read cell, no write
 *   N n        next = n (the 8 bytes after cell)        X     call marked()
 *   B i n      bytes[i] = n, one byte                   H i n / F i n   two / four bytes at bytes + i
 *   C k        go on processor k, and stay there        L n   write cell n times in a loop
 *   T          single-step one instruction by the trap flag, as a debugger does, and say how many
 *              SIGTRAPs came (1 on a processor that hands the guest its own debug exceptions)
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <ucontext.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

volatile long cell __attribute__((aligned(64)));
volatile long next;
volatile unsigned char bytes[16] __attribute__((aligned(16)));
volatile long sink;

__attribute__((noinline)) void write_cell(long value) { cell = value; }
__attribute__((noinline)) void marked(void) { sink++; }

static volatile int traps;
static void on_trap(int signal, siginfo_t *info, void *context) {
    (void)signal;
    (void)info;
    traps++;
    ((ucontext_t *)context)->uc_mcontext.gregs[REG_EFL] &= ~0x100L;   /* one step, not every one after */
}

static void answer(int to, char *line) {
    char out[200];
    char what = line[0];
    long a = 0, b = 0;
    sscanf(line + 1, "%ld %ld", &a, &b);
    int size = sprintf(out, "ok\n");
    switch (what) {
    case 'P': size = sprintf(out, "pong\n"); break;
    case 'I': size = sprintf(out, "%d %p %p %p\n", getpid(), (void *)&cell, (void *)bytes, (void *)marked); break;
    case 'W': write_cell(a); break;
    case 'R': size = sprintf(out, "%ld\n", cell); break;
    case 'N': next = a; break;
    case 'X': marked(); break;
    case 'B': bytes[a] = (unsigned char)b; break;
    case 'H': *(volatile uint16_t *)(bytes + a) = (uint16_t)b; break;
    case 'F': *(volatile uint32_t *)(bytes + a) = (uint32_t)b; break;
    case 'C': {
        cpu_set_t one;
        CPU_ZERO(&one);
        CPU_SET(a, &one);
        if (sched_setaffinity(0, sizeof one, &one)) size = sprintf(out, "no\n");
        else size = sprintf(out, "on %d\n", sched_getcpu());
        break;
    }
    case 'T': {
        struct sigaction on = {.sa_sigaction = on_trap, .sa_flags = SA_SIGINFO};
        sigaction(SIGTRAP, &on, NULL);
        traps = 0;
        __asm__ volatile("pushfq\n\torq $0x100, (%%rsp)\n\tpopfq\n\tnop\n\tnop" ::: "memory", "cc");
        size = sprintf(out, "traps %d\n", traps);
        break;
    }
    case 'L': for (long n = 0; n < a; n++) write_cell(n); break;
    default: size = sprintf(out, "what\n");
    }
    if (write(to, out, size) < 0) perror("write");
}

int main(void) {
    static struct pollfd from[16];
    static char lines[16][100];
    static int had[16];
    int count = 1, yes = 1;
    signal(SIGPIPE, SIG_IGN);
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
        if (from[0].revents && count < 16) {
            from[count].fd = accept(from[0].fd, 0, 0);
            from[count].events = POLLIN;
            from[count].revents = had[count] = 0;
            count++;
        }
    }
}
