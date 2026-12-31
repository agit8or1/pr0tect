/* Copy exactly the specified byte count to stdout; progress is stderr only.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <limits.h>

static unsigned char buffer[1024 * 1024];

static void progress(const char *label, uint64_t done, uint64_t total)
{
    unsigned pct = (unsigned)(done * 100 / total);
    const int terminal = isatty(STDERR_FILENO);
    if (terminal) fputs("\r\033[2K", stderr);
    fprintf(stderr, "  %-16s [", label);
    for (unsigned i = 0; i < 20; ++i) fputc(i < pct / 5 ? '=' : '.', stderr);
    fprintf(stderr, "] %3u%%  %" PRIu64 " / %" PRIu64 " MiB%s",
            pct, (uint64_t)((done == total ? (done + (1ULL << 20) - 1) : done) >> 20),
            (uint64_t)((total + (1ULL << 20) - 1) >> 20),
            terminal && done < total ? "" : "\n");
    fflush(stderr);
}

int main(int argc, char **argv)
{
    if (argc != 3 || !argv[1][0] || argv[1][0] < '0' || argv[1][0] > '9') return 2;
    char *end;
    errno = 0;
    uint64_t total = strtoull(argv[1], &end, 10);
    /* Bound the transfer and multiplication used to compute progress. */
    if (errno || *end || !total || total > (16ULL << 30)) return 2;
    uint64_t done = 0, last = 0;
    time_t last_time = time(NULL);
    progress(argv[2], 0, total);
    while (done < total) {
        size_t want = total - done < sizeof buffer ? (size_t)(total - done) : sizeof buffer;
        ssize_t n;
        do { n = read(STDIN_FILENO, buffer, want); } while (n < 0 && errno == EINTR);
        if (n <= 0) {
            fputs("\n  Image transfer stopped before the expected byte count.\n", stderr);
            return 1;
        }
        ssize_t written = 0;
        while (written < n) {
            ssize_t w = write(STDOUT_FILENO, buffer + written, (size_t)(n - written));
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) { perror("Image transfer"); return 1; }
            written += w;
        }
        done += (uint64_t)n;
        time_t now = time(NULL);
        if (done < total && (done - last >= (64ULL << 20) || now - last_time >= 2)) {
            progress(argv[2], done, total);
            last = done; last_time = now;
        }
    }
    /* Never silently accept an oversized stream. Do not write the excess. */
    ssize_t extra;
    do { extra = read(STDIN_FILENO, buffer, 1); } while (extra < 0 && errno == EINTR);
    if (extra != 0) {
        fputs("\n  Image transfer length mismatch.\n", stderr);
        return 1;
    }
    progress(argv[2], total, total);
    return 0;
}
