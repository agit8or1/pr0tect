/* Read-only scan of the exact installer overwrite range and disk tail.
 * Chunked reads and word comparisons avoid slow byte-at-a-time cmp on TCG.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#define _FILE_OFFSET_BITS 64
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/fs.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

static uint64_t buffer[1024 * 1024 / sizeof(uint64_t)];
static int scan(int fd, uint64_t offset, uint64_t bytes, int progress)
{
    if (lseek(fd, (off_t)offset, SEEK_SET) < 0) return -1;
    uint64_t done = 0;
    while (done < bytes) {
        size_t want = bytes - done > sizeof buffer ? sizeof buffer : (size_t)(bytes - done);
        size_t got = 0;
        while (got < want) {
            if (got >= sizeof buffer || want > sizeof buffer) return -1;
            size_t remaining = want - got;
            if (remaining > sizeof buffer - got) return -1;
            ssize_t n = read(fd, (char *)buffer + got, remaining);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0 || (size_t)n > remaining) return -1;
            got += (size_t)n;
        }
        uint64_t nonzero = 0;
        for (size_t i = 0; i < want / sizeof(uint64_t); ++i) nonzero |= buffer[i];
        if (nonzero) return 1;
        done += want;
        if (progress && done % (64 * 1024 * 1024) == 0) {
            printf("  Checked %" PRIu64 " / %" PRIu64 " MiB\n", done >> 20, bytes >> 20);
            fflush(stdout);
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    const uint64_t prefix = 385ULL << 20, tail = 65536;
    if (argc != 2) return 2;
    int fd = open(argv[1], O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) { perror("Cannot open target read-only"); return 2; }
    struct stat st;
    uint64_t size = 0;
    if (fstat(fd, &st) < 0) { perror("Cannot inspect target"); close(fd); return 2; }
    if (S_ISBLK(st.st_mode)) {
        if (ioctl(fd, BLKGETSIZE64, &size) < 0) { perror("Cannot read disk size"); close(fd); return 2; }
    } else if (S_ISREG(st.st_mode)) {
        /* Regular files permit safe regression testing; installer insists on a block device. */
        size = (uint64_t)st.st_size;
    } else { close(fd); return 2; }
    if (size < (512ULL << 20) || size % 512) { close(fd); return 2; }
    int result = 0;
    if (!result) result = scan(fd, 0, prefix, 1);
    if (!result) result = scan(fd, size-tail, tail, 0);
    close(fd);
    if (result < 0) { fputs("  Disk read failed. No changes made.\n", stderr); return 2; }
    if (result) { puts("  Existing data detected. No changes made."); return 1; }
    puts("  Overwrite range and final 64 KiB are blank.");
    return 0;
}
