#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <dirent.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <linux/perf_event.h>

#define HW_BP_X 4
#define HW_BP_LEN_4 4
#define CORE_MIN 0x80000
#define CORE_MAX 0xc0000

/* If a future DexProtector build changes the ChaCha8 prologue, update
   FUNC_PAT and rebuild with tools/build-capture.sh. */
static const uint8_t FUNC_PAT[16] = {
    0xff, 0x43, 0x04, 0xd1, 0xfd, 0x6b, 0x00, 0xf9,
    0xfe, 0x5f, 0x0e, 0xa9, 0xf6, 0x57, 0x0f, 0xa9,
};

struct target {
    int pid;
    int mem;
    uint64_t base;
    uint8_t *image;
    size_t size;
};

static int peopen(struct perf_event_attr *a, pid_t p) {
    return (int)syscall(__NR_perf_event_open, a, p, -1, -1, 0);
}

static int core_map(int pid, int mem, uint64_t *base, uint8_t **image, size_t *size) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;

    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        unsigned long long a, b;
        char perms[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &a, &b, perms) != 3) continue;
        if (perms[0] != 'r' || perms[2] != 'x') continue;
        if (strchr(line, '/')) continue;
        unsigned long long len = b - a;
        if (len < CORE_MIN || len > CORE_MAX) continue;

        uint8_t head[0x40];
        if (pread(mem, head, sizeof(head), (off_t)a) != sizeof(head)) continue;
        if (head[0] || head[1] || head[2] || head[3]) continue;
        if (head[0xb] != 0x0b || head[0x3f] != 0x0e) continue;

        uint8_t *buf = malloc(len);
        if (!buf) continue;
        if (pread(mem, buf, len, (off_t)a) != (ssize_t)len) {
            free(buf);
            continue;
        }
        *base = a;
        *image = buf;
        *size = len;
        fclose(f);
        return 0;
    }
    fclose(f);
    return -1;
}

static int find_target(const char *package, struct target *out) {
    DIR *dir = opendir("/proc");
    if (!dir) return -1;
    size_t plen = strlen(package);
    struct dirent *entry;

    while ((entry = readdir(dir))) {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9') continue;

        char path[64];
        snprintf(path, sizeof(path), "/proc/%s/cmdline", entry->d_name);
        int fd = open(path, O_RDONLY);
        if (fd < 0) continue;

        char cmd[256];
        ssize_t n = read(fd, cmd, sizeof(cmd) - 1);
        close(fd);
        if (n <= 0) continue;
        cmd[n] = 0;

        if (strncmp(cmd, package, plen) != 0) continue;
        if (cmd[plen] != 0 && cmd[plen] != ':') continue;

        int pid = atoi(entry->d_name);
        char mempath[64];
        snprintf(mempath, sizeof(mempath), "/proc/%d/mem", pid);
        int mem = open(mempath, O_RDONLY);
        if (mem < 0) continue;

        uint64_t base;
        uint8_t *image;
        size_t size;
        if (core_map(pid, mem, &base, &image, &size) == 0) {
            out->pid = pid;
            out->mem = mem;
            out->base = base;
            out->image = image;
            out->size = size;
            closedir(dir);
            return 0;
        }
        close(mem);
    }

    closedir(dir);
    return -1;
}

static long find_pattern(const uint8_t *data, size_t size) {
    for (size_t i = 0; i + sizeof(FUNC_PAT) <= size; i++) {
        if (!memcmp(data + i, FUNC_PAT, sizeof(FUNC_PAT))) return (long)i;
    }
    return -1;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s <package> <wait_ms> <capture_ms>\n", argv[0]);
        return 2;
    }

    const char *package = argv[1];
    int wait_ms = atoi(argv[2]);
    int capture_ms = atoi(argv[3]);

    struct target t;
    memset(&t, 0, sizeof(t));
    t.mem = -1;

    for (int waited = 0; waited <= wait_ms; waited += 5) {
        if (find_target(package, &t) == 0) break;
        usleep(5000);
    }
    if (t.mem < 0) {
        printf("error no-core\n");
        fflush(stdout);
        return 1;
    }

    long offset = find_pattern(t.image, t.size);
    if (offset < 0) {
        printf("error no-pattern\n");
        fflush(stdout);
        return 1;
    }
    printf("core %llx %lx %d\n", (unsigned long long)t.base, offset, t.pid);
    fflush(stdout);

    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT;
    attr.size = sizeof(attr);
    attr.bp_type = HW_BP_X;
    attr.bp_addr = t.base + offset;
    attr.bp_len = HW_BP_LEN_4;
    attr.sample_period = 1;
    attr.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_REGS_USER;
    attr.sample_regs_user = 0x3f;
    attr.exclude_kernel = 1;
    attr.exclude_hv = 1;
    attr.disabled = 1;

    int fd = peopen(&attr, t.pid);
    if (fd < 0) {
        printf("error perf %d\n", errno);
        fflush(stdout);
        return 1;
    }

    size_t page = 4096, data_size = page * 16;
    void *mapping = mmap(NULL, page + data_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (mapping == MAP_FAILED) {
        printf("error mmap %d\n", errno);
        fflush(stdout);
        return 1;
    }

    struct perf_event_mmap_page *meta = mapping;
    ioctl(fd, PERF_EVENT_IOC_RESET, 0);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);

    char *data = (char *)mapping + page;
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    int hits = 0;

    for (;;) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        long long elapsed = (now.tv_sec - start.tv_sec) * 1000LL
                          + (now.tv_nsec - start.tv_nsec) / 1000000;
        if (elapsed > capture_ms) break;

        __sync_synchronize();
        uint64_t head = meta->data_head;
        uint64_t tail = meta->data_tail;
        while (tail < head) {
            struct perf_event_header *rec = (struct perf_event_header *)(data + (tail % data_size));
            if (rec->size < 8 || rec->size > data_size) break;
            if (rec->type == PERF_RECORD_SAMPLE) {
                uint8_t *p = (uint8_t *)rec + sizeof(*rec);
                uint64_t ip = *(uint64_t *)p; p += 8; p += 8;
                uint64_t x0 = *(uint64_t *)p; p += 8;
                uint64_t x1 = *(uint64_t *)p; p += 8;
                uint64_t x2 = *(uint64_t *)p; p += 8;
                uint64_t x3 = *(uint64_t *)p; p += 8;
                uint64_t x4 = *(uint64_t *)p; p += 8;
                uint64_t x5 = *(uint64_t *)p;

                uint8_t key[32] = {0}, nonce[12] = {0};
                if (pread(t.mem, key, sizeof(key), (off_t)x0) != sizeof(key)
                        || pread(t.mem, nonce, sizeof(nonce), (off_t)x1) != sizeof(nonce)) {
                    tail += rec->size;
                    continue;
                }

                printf("hit ");
                for (int i = 0; i < 32; i++) printf("%02x", key[i]);
                for (int i = 0; i < 12; i++) printf("%02x", nonce[i]);
                printf(" %llu %llx %llx %llx\n",
                       (unsigned long long)x3,
                       (unsigned long long)x4,
                       (unsigned long long)x5,
                       (unsigned long long)ip);
                fflush(stdout);
                hits++;
            }
            tail += rec->size;
        }
        meta->data_tail = head;
        usleep(100);
    }

    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    printf("done %d\n", hits);
    fflush(stdout);
    return 0;
}
