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
        /* The only ranges scanned are whole MiB blocks and one 64 KiB
         * tail. A short read is a failed safety scan, never an empty disk.
         * Use fixed object-size reads so fortify can prove the buffer bound.
         */
        size_t want = bytes - done >= sizeof buffer ? sizeof buffer : 65536;
        if (bytes - done < want) return -1;
        ssize_t n;
        do {
            n = want == sizeof buffer ? read(fd, buffer, sizeof buffer)
                                      : read(fd, buffer, 65536);
        } while (n < 0 && errno == EINTR);
        if (n != (ssize_t)want) return -1;
        uint64_t nonzero = 0;
        for (size_t i = 0; i < want / sizeof(uint64_t); ++i) nonzero |= buffer[i];
        if (nonzero) return 1;
        done += want;
        if (progress && done % (64 * 1024 * 1024) == 0) {
            unsigned pct = (unsigned)(done * 100 / bytes);
            if (isatty(STDOUT_FILENO)) fputs("\r\033[2K", stdout);
            printf("  Checking target  [");
            for (unsigned i = 0; i < 20; ++i) putchar(i < pct / 5 ? '=' : '.');
            printf("] %3u%%  %" PRIu64 " / %" PRIu64 " MiB%s", pct, done >> 20, bytes >> 20,
                   isatty(STDOUT_FILENO) ? "" : "\n");
            fflush(stdout);
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    const uint64_t prefix = 1281ULL << 20, tail = 65536;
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
    if (size < (2048ULL << 20) || size % 512) { close(fd); return 2; }
    int result = 0;
    if (!result) result = scan(fd, 0, prefix, 1);
    if (!result) result = scan(fd, size-tail, tail, 0);
    close(fd);
    if (result < 0) { fputs("  Disk read failed. No changes made.\n", stderr); return 2; }
    if (result) { puts("\n  Existing data detected. No changes made."); return 1; }
    if (isatty(STDOUT_FILENO)) fputs("\r\033[2K", stdout);
    puts("  Checking target  [====================] 100%  Overwrite range and disk tail are blank.");
    return 0;
}
