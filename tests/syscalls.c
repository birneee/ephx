// Makes the system calls behind ephx's shims itself, as programs in other languages do, and
// uses what the session's socket hands out
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/ethtool.h>
#include <linux/if_xdp.h>
#include <linux/io_uring.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#define MODULE_INIT_COMPRESSED_FILE 4

static int fail(const char *what) {
    fprintf(stderr, "%s: %s (errno %d)\n", what, strerror(errno), errno);
    return 1;
}

static int ends_with(const char *s, const char *suffix) {
    size_t n = strlen(s), m = strlen(suffix);
    return n >= m && strcmp(s + n - m, suffix) == 0;
}

static int load(const char *path, const char *params) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return fail("open");
    int compressed = ends_with(path, ".xz") || ends_with(path, ".zst") || ends_with(path, ".gz");
    int flags = compressed ? MODULE_INIT_COMPRESSED_FILE : 0;
    if (syscall(SYS_finit_module, fd, params, flags) != 0)
        return fail("finit_module");
    return 0;
}

static int unload(const char *name) {
    if (syscall(SYS_delete_module, name, O_NONBLOCK) != 0)
        return fail("delete_module");
    return 0;
}

// one write, then a read of the same descriptor, which must show the new value
static int write_file(const char *path, const char *value) {
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return fail("open");
    size_t len = strlen(value);
    if (write(fd, value, len) != (ssize_t)len)
        return fail("write");
    char read_back[64] = {0};
    if (pread(fd, read_back, sizeof read_back - 1, 0) < 0)
        return fail("pread");
    if (strncmp(read_back, value, len) != 0) {
        fprintf(stderr, "read back %s\n", read_back);
        return 1;
    }
    return close(fd) == 0 ? 0 : fail("close");
}

struct file_write {
    const char *path, *value;
    int result;
};

static void *write_file_in_thread(void *argument) {
    struct file_write *write = argument;
    write->result = write_file(write->path, write->value);
    return NULL;
}

// the same from a thread that isn't the process's first, as runtimes with worker threads do
static int thread_write(const char *path, const char *value) {
    struct file_write write = {path, value, 1};
    pthread_t thread;
    if (pthread_create(&thread, NULL, write_file_in_thread, &write) != 0)
        return fail("pthread_create");
    pthread_join(thread, NULL);
    return write.result;
}

// the ethtool ioctl with `data` on `dev`, by which ephx lets nothing be set
static int ethtool(const char *dev, void *data) {
    int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sock < 0)
        return -1;
    struct ifreq ifr = {0};
    strncpy(ifr.ifr_name, dev, IFNAMSIZ - 1);
    ifr.ifr_data = data;
    int rc = ioctl(sock, SIOCETHTOOL, &ifr);
    close(sock);
    return rc;
}

static int rings(const char *dev, unsigned rx) {
    struct ethtool_ringparam ring = {.cmd = ETHTOOL_GRINGPARAM};
    if (ethtool(dev, &ring) != 0)
        return fail("ETHTOOL_GRINGPARAM");
    ring.cmd = ETHTOOL_SRINGPARAM;
    ring.rx_pending = rx;
    if (ethtool(dev, &ring) != 0)
        return fail("ETHTOOL_SRINGPARAM");
    return 0;
}

// a no-op io_uring request run with the caller's credentials registered as a personality,
// as a process outside the session could run it with a session's
static int personality(void) {
    struct io_uring_params params = {0};
    int ring = syscall(SYS_io_uring_setup, 1, &params);
    if (ring < 0)
        return fail("io_uring_setup");
    size_t sq_size = params.sq_off.array + params.sq_entries * sizeof(unsigned);
    size_t cq_size = params.cq_off.cqes + params.cq_entries * sizeof(struct io_uring_cqe);
    char *sq = mmap(NULL, sq_size, PROT_READ | PROT_WRITE, MAP_SHARED, ring, IORING_OFF_SQ_RING);
    char *cq = mmap(NULL, cq_size, PROT_READ | PROT_WRITE, MAP_SHARED, ring, IORING_OFF_CQ_RING);
    struct io_uring_sqe *sqes = mmap(NULL, sizeof *sqes, PROT_READ | PROT_WRITE, MAP_SHARED,
                                     ring, IORING_OFF_SQES);
    if (sq == MAP_FAILED || cq == MAP_FAILED || sqes == MAP_FAILED)
        return fail("mmap");
    int id = syscall(SYS_io_uring_register, ring, IORING_REGISTER_PERSONALITY, NULL, 0);
    if (id < 0)
        return fail("IORING_REGISTER_PERSONALITY");
    memset(sqes, 0, sizeof *sqes);
    sqes->opcode = IORING_OP_NOP;
    sqes->personality = id;
    ((unsigned *)(sq + params.sq_off.array))[0] = 0;
    __atomic_store_n((unsigned *)(sq + params.sq_off.tail), 1, __ATOMIC_RELEASE);
    if (syscall(SYS_io_uring_enter, ring, 1, 1, IORING_ENTER_GETEVENTS, NULL, 0) < 0)
        return fail("io_uring_enter");
    struct io_uring_cqe *cqe = (struct io_uring_cqe *)(cq + params.cq_off.cqes);
    if (cqe->res < 0) {
        errno = -cqe->res;
        return fail("personality");
    }
    return 0;
}

// asks the session's socket for `what`, and returns the descriptor it hands out
static int ask(const char *what) {
    int conn = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un address = {.sun_family = AF_UNIX, .sun_path = "/run/ephx/socket"};
    if (conn < 0 || connect(conn, (struct sockaddr *)&address, sizeof address) != 0)
        return fail("connect");
    if (dprintf(conn, "%s\n", what) < 0)
        return fail("write");
    char reply[512] = {0}, control[CMSG_SPACE(sizeof(int))] = {0};
    struct iovec iov = {reply, sizeof reply - 1};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control,
                         .msg_controllen = sizeof control};
    if (recvmsg(conn, &msg, MSG_CMSG_CLOEXEC) < 0)
        return fail("recvmsg");
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_type != SCM_RIGHTS) {
        fprintf(stderr, "%s: %s\n", what, reply);
        return -1;
    }
    int fd;
    memcpy(&fd, CMSG_DATA(cmsg), sizeof fd);
    return fd;
}

// binds an AF_XDP socket of the session to `dev`; without a UMEM, which binding to an allowed
// device then fails for
static int xsk_bind(const char *dev) {
    int xsk = ask("af_xdp");
    if (xsk < 0)
        return 1;
    struct sockaddr_xdp address = {.sxdp_family = AF_XDP, .sxdp_ifindex = if_nametoindex(dev)};
    if (bind(xsk, (struct sockaddr *)&address, sizeof address) == 0 || errno != EPERM)
        return 0;
    return fail("bind");
}

// asks for an AF_XDP socket with busy poll budget `budget`, and prints its options; the kernel
// doesn't read the budget back, but refuses raising it above the socket's without CAP_NET_ADMIN
static int busy_poll(const char *budget) {
    char what[64];
    snprintf(what, sizeof what, "af_xdp busy_poll_budget=%s", budget);
    int xsk = ask(what);
    if (xsk < 0)
        return 1;
    int prefer = 0, granted = atoi(budget), above = granted + 1;
    socklen_t len = sizeof prefer;
    if (getsockopt(xsk, SOL_SOCKET, SO_PREFER_BUSY_POLL, &prefer, &len) != 0)
        return fail("getsockopt");
    if (setsockopt(xsk, SOL_SOCKET, SO_BUSY_POLL_BUDGET, &granted, sizeof granted) != 0)
        return fail("setsockopt");
    int raised = setsockopt(xsk, SOL_SOCKET, SO_BUSY_POLL_BUDGET, &above, sizeof above);
    if (raised == 0 || errno != EPERM)
        return fail("raising the budget");
    printf("budget %d prefer %d\n", granted, prefer);
    return 0;
}

static long bpf(int cmd, union bpf_attr *attr) {
    return syscall(SYS_bpf, cmd, attr, sizeof *attr);
}

// attaches an XDP program, loaded with a token of the session, to `dev`
static int xdp_link(const char *dev) {
    uid_t uid = getuid();
    gid_t gid = getgid();
    if (unshare(CLONE_NEWUSER) != 0)
        return fail("unshare");
    char map[64];
    int maps[3];
    maps[0] = open("/proc/self/uid_map", O_WRONLY);
    maps[1] = open("/proc/self/setgroups", O_WRONLY);
    maps[2] = open("/proc/self/gid_map", O_WRONLY);
    snprintf(map, sizeof map, "%u %u 1", uid, uid);
    if (write(maps[0], map, strlen(map)) < 0 || write(maps[1], "deny", 4) < 0)
        return fail("uid_map");
    snprintf(map, sizeof map, "%u %u 1", gid, gid);
    if (write(maps[2], map, strlen(map)) < 0)
        return fail("gid_map");
    int mount = ask("token");
    if (mount < 0)
        return 1;
    union bpf_attr attr = {0};
    attr.token_create.bpffs_fd = openat(mount, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int token = bpf(BPF_TOKEN_CREATE, &attr);
    if (token < 0)
        return fail("BPF_TOKEN_CREATE");
    // return XDP_PASS
    struct bpf_insn insns[] = {
        {.code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0, .imm = XDP_PASS},
        {.code = BPF_JMP | BPF_EXIT},
    };
    memset(&attr, 0, sizeof attr);
    attr.prog_type = BPF_PROG_TYPE_XDP;
    attr.expected_attach_type = BPF_XDP;
    attr.insns = (unsigned long)insns;
    attr.insn_cnt = 2;
    attr.license = (unsigned long)"GPL";
    attr.prog_flags = BPF_F_TOKEN_FD;
    attr.prog_token_fd = token;
    int prog = bpf(BPF_PROG_LOAD, &attr);
    if (prog < 0)
        return fail("BPF_PROG_LOAD");
    memset(&attr, 0, sizeof attr);
    attr.link_create.prog_fd = prog;
    attr.link_create.target_ifindex = if_nametoindex(dev);
    attr.link_create.attach_type = BPF_XDP;
    if (bpf(BPF_LINK_CREATE, &attr) < 0)
        return fail("BPF_LINK_CREATE");
    return 0;
}

int main(int argc, char **argv) {
    const char *command = argc > 1 ? argv[1] : "";
    if (strcmp(command, "load") == 0 && (argc == 3 || argc == 4))
        return load(argv[2], argc == 4 ? argv[3] : "");
    if (strcmp(command, "unload") == 0 && argc == 3)
        return unload(argv[2]);
    if (strcmp(command, "write") == 0 && argc == 4)
        return write_file(argv[2], argv[3]);
    if (strcmp(command, "rings") == 0 && argc == 4)
        return rings(argv[2], strtoul(argv[3], NULL, 10));
    if (strcmp(command, "thread-write") == 0 && argc == 4)
        return thread_write(argv[2], argv[3]);
    if (strcmp(command, "personality") == 0 && argc == 2)
        return personality();
    if (strcmp(command, "xsk-bind") == 0 && argc == 3)
        return xsk_bind(argv[2]);
    if (strcmp(command, "xdp-link") == 0 && argc == 3)
        return xdp_link(argv[2]);
    if (strcmp(command, "busy-poll") == 0 && argc == 3)
        return busy_poll(argv[2]);
    fprintf(stderr,
            "usage: %s load PATH [PARAMS] | unload NAME | write PATH VALUE"
            " | thread-write PATH VALUE | rings DEV RX | personality | xsk-bind DEV"
            " | xdp-link DEV | busy-poll BUDGET\n",
            argv[0]);
    return 2;
}
