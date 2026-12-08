// Confines the CAP_NET_ADMIN a session's processes get to the netlink requests the policy
// allows, of links, ethtool and NAPIs: a thread making one is marked until the call returns,
// and only a marked thread passes a check of the capability. Netlink alone, as the kernel
// copies a message before the hook sees it; an ioctl's arguments it reads again after any hook,
// so a second thread could swap them. Each allowed request is reported to the guardian when it
// returned, with the kernel's answer, and each refused one when the capability was refused, so
// that the guardian journals what it changed. Kernel struct offsets come from the loader, which
// reads them from the running kernel's BTF, so no kernel headers are needed.
//
// What the session's socket hands out reaches devices too, so it is confined to the policy's
// as well: the AF_XDP sockets it created bind only where `af_xdp` allows, and the session's
// user attaches XDP programs, as a BPF token lets it, only where `xdp` allows.

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef int s32;
typedef unsigned long long u64;

#define SEC(name) __attribute__((section(name), used))
#define INLINE static inline __attribute__((always_inline))

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, u64 flags) = (void *)2;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *)3;
static u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static u64 (*bpf_get_current_task)(void) = (void *)35;
static u64 (*bpf_get_current_cgroup_id)(void) = (void *)80;
static long (*bpf_probe_read_kernel)(void *dst, u32 size, const void *src) = (void *)113;
static long (*bpf_ringbuf_output)(void *ringbuf, void *data, u64 size, u64 flags) = (void *)130;

// a request is copied whole, offsets into it are masked to stay inside
#define MAX_REQUEST 256
#define MASK (MAX_REQUEST - 1)

struct config {
    u64 cgroup;
    u32 skb_data, skb_len, sk_protocol, ns_level, cred_euid;
    u32 ethtool_family, netdev_family;
    u32 uid;       // the session's user
    u32 host_net;  // the inode number of the host's network namespace
    u32 cred_caps, cred_user_ns, sk_net, net_inum, socket_sk, sk_cookie, task_nsproxy,
        nsproxy_net;
};

// values a setting may take, inclusive; empty where min > max
struct range {
    u32 min, max;
};

// what a program may change of a network device: the policy's netdev rule, within what the
// guardian found can change without losing what it couldn't restore
struct device {
    u32 flags; // DEVICE_*
    struct range mtu, txqlen;
    struct range rings[4]; // rx, rx-mini, rx-jumbo, tx
};

// a request of a thread, and what it came to, as the guardian reads it from `reports`
struct record {
    u32 outcome;  // REPORT_*, once reported
    u32 len;
    u16 protocol; // of netlink
    u8 allowed;
    u8 padding;
    s32 error;    // the kernel's answer
    u8 message[MAX_REQUEST];
};

// the maps, which the loader creates and puts in place of these symbols
char config SEC("maps");   // array, one struct config
char devices SEC("maps");  // hash, ifindex -> struct device
char names SEC("maps");    // hash, name[16] -> ifindex
char requests SEC("maps"); // hash, pid_tgid -> struct record, while the call runs
char empty SEC("maps");    // array, one struct record of zeros, too large for the stack
char reports SEC("maps");  // ring buffer of struct record
char xsks SEC("maps");     // hash, cookie -> u8, of the AF_XDP sockets the session created
char napis SEC("maps");    // hash, NAPI id -> u8, of the NAPIs whose settings may change

char _license[] SEC("license") = "Dual MIT/GPL";

#define DEVICE_UP 1
// it has no addresses or routes going down would drop
#define DEVICE_DOWN 2
#define DEVICE_PROMISC 4
#define DEVICE_ALLMULTI 8
// it has no rules recreating its queues would lose
#define DEVICE_CHANNELS 16
#define DEVICE_COALESCE 32
#define DEVICE_PAUSE 64
#define DEVICE_FEATURES 128
#define DEVICE_PRIVFLAGS 256
// its driver shows the FEC encoding it is set to, so that it can be restored
#define DEVICE_FEC 512
#define DEVICE_AF_XDP 1024
#define DEVICE_XDP 2048

#define REPORT_DONE 1
#define REPORT_REFUSED 2

#define CAP_NET_ADMIN 12
#define EPERM 1
#define AF_XDP 44
#define BPF_PROG_ATTACH 8
#define BPF_LINK_CREATE 28
#define BPF_XDP 37
#define BPF_TCX_INGRESS 46
#define BPF_TCX_EGRESS 47
#define BPF_NETKIT_PRIMARY 54
#define BPF_NETKIT_PEER 55
#define NETLINK_ROUTE 0
#define NETLINK_GENERIC 16
#define RTM_NEWLINK 16
#define RTM_SETLINK 19
#define NLM_F_NEW (0x100 | 0x200 | 0x400)
#define IFLA_IFNAME 3
#define IFLA_MTU 4
#define IFLA_TXQLEN 13
#define IFF_UP 0x1
#define IFF_PROMISC 0x100
#define IFF_ALLMULTI 0x200
#define NLA_TYPE_MASK 0x3fff
#define ETHTOOL_A_HEADER 1
#define ETHTOOL_A_HEADER_DEV_INDEX 1
#define ETHTOOL_A_HEADER_DEV_NAME 2
#define ETHTOOL_A_HEADER_FLAGS 3
#define ETHTOOL_MSG_FEATURES_SET 12
#define ETHTOOL_MSG_PRIVFLAGS_SET 14
#define ETHTOOL_MSG_RINGS_SET 16
#define ETHTOOL_MSG_CHANNELS_SET 18
#define ETHTOOL_MSG_COALESCE_SET 20
#define ETHTOOL_MSG_PAUSE_SET 22
#define ETHTOOL_MSG_FEC_SET 30
#define ETHTOOL_A_RINGS_RX 6
#define ETHTOOL_A_RINGS_TX 9
#define ETHTOOL_A_CHANNELS_RX_COUNT 6
#define ETHTOOL_A_CHANNELS_COMBINED_COUNT 9
#define ETHTOOL_A_COALESCE_RX_USECS 2
#define ETHTOOL_A_COALESCE_RATE_SAMPLE_INTERVAL 23
#define ETHTOOL_A_PAUSE_AUTONEG 2
#define ETHTOOL_A_PAUSE_TX 4
#define ETHTOOL_A_FEATURES_WANTED 3
#define ETHTOOL_A_PRIVFLAGS_FLAGS 2
#define ETHTOOL_A_FEC_MODES 2
#define ETHTOOL_A_FEC_AUTO 3
#define NETDEV_CMD_NAPI_SET 14
#define NETDEV_A_NAPI_ID 2
// defer-hard-irqs, gro-flush-timeout and irq-suspend-timeout
#define NETDEV_A_NAPI_DEFER_HARD_IRQS 5
#define NETDEV_A_NAPI_IRQ_SUSPEND_TIMEOUT 7

#define NLA_ALIGN(len) (((len) + 3) & ~3)
#define LINK_ATTRIBUTES 4
#define HEADER_ATTRIBUTES 3
#define SETTING_ATTRIBUTES 8
#define NAPI_ATTRIBUTES 4

INLINE u16 get16(const u8 *m, u32 off) {
    return m[off & MASK] | m[(off + 1) & MASK] << 8;
}

INLINE u32 get32(const u8 *m, u32 off) {
    return get16(m, off) | (u32)get16(m, off + 2) << 16;
}

// the kernel's value at `address`, 0 where it can't be read
#define READ(name, type)                                                                           \
    INLINE type name(u64 address) {                                                                \
        type value = 0;                                                                            \
        bpf_probe_read_kernel(&value, sizeof value, (void *)address);                              \
        return value;                                                                              \
    }
READ(read16, u16)
READ(read32, u32)
READ(read64, u64)

// a pointer argument as a plain address, which the verifier lets the offsets the loader read
// be added to
INLINE u64 argument(u64 *ctx, u32 index) {
    return read64((u64)&ctx[index]);
}

// the config, for any process
INLINE struct config *loaded_config(void) {
    u32 zero = 0;
    return bpf_map_lookup_elem(&config, &zero);
}

// the config, for the processes of the session's cgroup
INLINE struct config *session_config(void) {
    struct config *c = loaded_config();
    if (!c || bpf_get_current_cgroup_id() != c->cgroup)
        return 0;
    return c;
}

INLINE struct record *empty_record(void) {
    u32 zero = 0;
    return bpf_map_lookup_elem(&empty, &zero);
}

// whether the network namespace at `net` is the host's
INLINE int host_net(const struct config *c, u64 net) {
    return read32(net + c->net_inum) == c->host_net;
}

// the device whose name of at most `len` bytes starts at `off`, copied without a branch out
// of the loop, so that it unrolls into straight code the verifier checks once
INLINE struct device *device_by_name(const u8 *m, u32 off, u32 len) {
    char name[16] = {};
    u8 ended = 0;
#pragma unroll
    for (u32 i = 0; i < 15; i++) {
        char c = i < len ? m[(off + i) & MASK] : 0;
        ended |= !c;
        name[i] = ended ? 0 : c;
    }
    u32 *index = bpf_map_lookup_elem(&names, name);
    return index ? bpf_map_lookup_elem(&devices, index) : 0;
}

INLINE struct device *device_by_index(u32 index) {
    return bpf_map_lookup_elem(&devices, &index);
}

INLINE int in_range(const struct range *r, u32 value) {
    return value >= r->min && value <= r->max;
}

// whether the device has all of `needed`
INLINE int has(const struct device *device, u32 needed) {
    return device && (device->flags & needed) == needed;
}

// RTM_NEWLINK or RTM_SETLINK of an existing link, setting only what its device allows of its
// mtu, txqlen and the up, promisc and allmulti flags
INLINE int link_allowed(const u8 *m, u32 len) {
    // of no address family, whose requests others handle
    if (get16(m, 6) & NLM_F_NEW || len < 32 || m[16])
        return 0;
    u32 index = get32(m, 20), flags = get32(m, 24), change = get32(m, 28);
    if (change & ~(IFF_UP | IFF_PROMISC | IFF_ALLMULTI))
        return 0;
    // the kernel takes no change mask as all flags changing to `flags`
    if (!change && flags)
        return 0;
    struct device *device = index ? device_by_index(index) : 0;
    u32 mtu = 0, txqlen = 0;
    u8 has_mtu = 0, has_txqlen = 0;
    u32 off = 32;
#pragma unroll
    for (int i = 0; i < LINK_ATTRIBUTES; i++) {
        if (off + 4 > len)
            break;
        u16 alen = get16(m, off), kind = get16(m, off + 2) & NLA_TYPE_MASK;
        if (alen < 4 || off + alen > len)
            return 0;
        if (kind == IFLA_IFNAME && !index)
            device = device_by_name(m, off + 4, alen - 4);
        else if (kind == IFLA_MTU && alen >= 8)
            mtu = get32(m, off + 4), has_mtu = 1;
        else if (kind == IFLA_TXQLEN && alen >= 8)
            txqlen = get32(m, off + 4), has_txqlen = 1;
        else
            return 0;
        off += NLA_ALIGN(alen);
    }
    // more attributes than ip sends are not allowed
    if (off < len || !device)
        return 0;
    u32 needed = 0;
    if (change & IFF_UP)
        needed |= flags & IFF_UP ? DEVICE_UP : DEVICE_UP | DEVICE_DOWN;
    if (change & IFF_PROMISC)
        needed |= DEVICE_PROMISC;
    if (change & IFF_ALLMULTI)
        needed |= DEVICE_ALLMULTI;
    if (!has(device, needed))
        return 0;
    if (has_mtu && !in_range(&device->mtu, mtu))
        return 0;
    return !has_txqlen || in_range(&device->txqlen, txqlen);
}

// the device an ethtool request's header names
INLINE struct device *header_device(const u8 *m, u32 off, u32 end) {
    struct device *device = 0;
#pragma unroll
    for (int i = 0; i < HEADER_ATTRIBUTES; i++) {
        if (off + 4 > end)
            break;
        u16 alen = get16(m, off), kind = get16(m, off + 2) & NLA_TYPE_MASK;
        if (alen < 4 || off + alen > end)
            return 0;
        if (kind == ETHTOOL_A_HEADER_DEV_INDEX && alen >= 8)
            device = device_by_index(get32(m, off + 4));
        else if (kind == ETHTOOL_A_HEADER_DEV_NAME)
            device = device_by_name(m, off + 4, alen - 4);
        else if (kind != ETHTOOL_A_HEADER_FLAGS)
            return 0;
        off += NLA_ALIGN(alen);
    }
    return off >= end ? device : 0;
}

// an ethtool *_SET request of settings the session's journal holds, the attributes from
// `first` to `last`, of a kind its device allows; ring sizes each within their range
INLINE int ethtool_allowed(const u8 *m, u32 len) {
    u8 cmd = m[16];
    u32 needed = 0;
    u16 first, last;
    if (cmd == ETHTOOL_MSG_RINGS_SET) {
        // rx, rx-mini, rx-jumbo and tx, which ethtool -g shows wherever the driver has them
        first = ETHTOOL_A_RINGS_RX, last = ETHTOOL_A_RINGS_TX;
    } else if (cmd == ETHTOOL_MSG_CHANNELS_SET) {
        first = ETHTOOL_A_CHANNELS_RX_COUNT, last = ETHTOOL_A_CHANNELS_COMBINED_COUNT;
        needed = DEVICE_CHANNELS;
    } else if (cmd == ETHTOOL_MSG_COALESCE_SET) {
        // what ethtool -c shows
        first = ETHTOOL_A_COALESCE_RX_USECS, last = ETHTOOL_A_COALESCE_RATE_SAMPLE_INTERVAL;
        needed = DEVICE_COALESCE;
    } else if (cmd == ETHTOOL_MSG_PAUSE_SET) {
        first = ETHTOOL_A_PAUSE_AUTONEG, last = ETHTOOL_A_PAUSE_TX, needed = DEVICE_PAUSE;
    } else if (cmd == ETHTOOL_MSG_FEATURES_SET) {
        first = last = ETHTOOL_A_FEATURES_WANTED, needed = DEVICE_FEATURES;
    } else if (cmd == ETHTOOL_MSG_PRIVFLAGS_SET) {
        first = last = ETHTOOL_A_PRIVFLAGS_FLAGS, needed = DEVICE_PRIVFLAGS;
    } else if (cmd == ETHTOOL_MSG_FEC_SET) {
        first = ETHTOOL_A_FEC_MODES, last = ETHTOOL_A_FEC_AUTO, needed = DEVICE_FEC;
    } else {
        // todo: ETHTOOL_MSG_RSS_SET, once ethtool sets -X by netlink: today it uses the ioctl,
        // which the guardian emulates
        return 0;
    }
    // the header comes first, as ethtool and libmnl send it
    u16 alen = get16(m, 20), kind = get16(m, 22) & NLA_TYPE_MASK;
    if (kind != ETHTOOL_A_HEADER || alen < 4 || 20 + alen > len)
        return 0;
    struct device *device = header_device(m, 24, 20 + alen);
    if (!has(device, needed))
        return 0;
    u32 off = 20 + NLA_ALIGN(alen);
#pragma unroll
    for (int i = 0; i < SETTING_ATTRIBUTES; i++) {
        if (off + 4 > len)
            break;
        u16 alen = get16(m, off), kind = get16(m, off + 2) & NLA_TYPE_MASK;
        if (alen < 4 || off + alen > len || kind < first || kind > last)
            return 0;
        if (cmd == ETHTOOL_MSG_RINGS_SET &&
            (alen < 8 || !in_range(&device->rings[(kind - first) & 3], get32(m, off + 4))))
            return 0;
        off += NLA_ALIGN(alen);
    }
    return off >= len;
}

// a napi-set of the settings the session's journal holds, of a NAPI in `napis`: one an allowed
// device had when the session started
INLINE int napi_allowed(const u8 *m, u32 len) {
    if (m[16] != NETDEV_CMD_NAPI_SET)
        return 0;
    u8 known = 0;
    u32 off = 20;
#pragma unroll
    for (int i = 0; i < NAPI_ATTRIBUTES; i++) {
        if (off + 4 > len)
            break;
        u16 alen = get16(m, off), kind = get16(m, off + 2) & NLA_TYPE_MASK;
        if (alen < 4 || off + alen > len)
            return 0;
        // the kernel takes the last of repeated attributes
        if (kind == NETDEV_A_NAPI_ID && alen >= 8) {
            u32 id = get32(m, off + 4);
            known = bpf_map_lookup_elem(&napis, &id) != 0;
        } else if (kind < NETDEV_A_NAPI_DEFER_HARD_IRQS || kind > NETDEV_A_NAPI_IRQ_SUSPEND_TIMEOUT) {
            return 0;
        }
        off += NLA_ALIGN(alen);
    }
    return off >= len && known;
}

INLINE void report(struct record *r, u32 outcome) {
    r->outcome = outcome;
    bpf_ringbuf_output(&reports, r, sizeof *r, 0);
}

SEC("lsm/netlink_send")
int netlink_send(u64 *ctx) {
    struct config *c = session_config();
    struct record *empty = empty_record();
    if (!c || !empty)
        return 0;
    u64 sk = argument(ctx, 0), skb = argument(ctx, 1);
    u16 protocol = read16(sk + c->sk_protocol);
    u32 len = read32(skb + c->skb_len);
    if (protocol != NETLINK_ROUTE && protocol != NETLINK_GENERIC)
        return 0;
    if (len < 20 || len >= MAX_REQUEST)
        return 0;
    // parsed in the thread's own entry: a program may be preempted, and another thread on
    // the same CPU run it in between
    u64 thread = bpf_get_current_pid_tgid();
    if (bpf_map_update_elem(&requests, &thread, empty, 0))
        return 0;
    struct record *r = bpf_map_lookup_elem(&requests, &thread);
    if (!r)
        return 0;
    // masked again, as the compiler may reload it from the stack, where it has no bounds
    if (bpf_probe_read_kernel(r->message, len & MASK, (void *)read64(skb + c->skb_data))) {
        bpf_map_delete_elem(&requests, &thread);
        return 0;
    }
    r->len = len, r->protocol = protocol;
    // a single request, of which the kernel refuses what is not allowed, to a device of the
    // host: the devices are known by their indexes and names there
    u8 allowed = 0;
    u16 kind = get16(r->message, 4);
    if (host_net(c, read64(sk + c->sk_net)) &&
        NLA_ALIGN(get32(r->message, 0)) == NLA_ALIGN(len)) {
        if (protocol == NETLINK_ROUTE && (kind == RTM_NEWLINK || kind == RTM_SETLINK))
            allowed = link_allowed(r->message, len);
        else if (protocol == NETLINK_GENERIC && kind == c->ethtool_family)
            allowed = ethtool_allowed(r->message, len);
        else if (protocol == NETLINK_GENERIC && kind == c->netdev_family)
            allowed = napi_allowed(r->message, len);
    }
    r->allowed = allowed;
    return 0;
}

// the kernel's answer to a request, built in the same thread
SEC("fentry/netlink_ack")
int netlink_ack(u64 *ctx) {
    u64 thread = bpf_get_current_pid_tgid();
    struct record *r = bpf_map_lookup_elem(&requests, &thread);
    if (r && r->allowed)
        r->error = (s32)ctx[2];
    return 0;
}

SEC("fexit/netlink_sendmsg")
int netlink_sendmsg_exit(u64 *ctx) {
    u64 thread = bpf_get_current_pid_tgid();
    struct record *r = bpf_map_lookup_elem(&requests, &thread);
    if (!r)
        return 0;
    if (r->allowed)
        report(r, REPORT_DONE);
    bpf_map_delete_elem(&requests, &thread);
    return 0;
}

SEC("lsm/capable")
int capable(u64 *ctx) {
    if ((s32)ctx[2] != CAP_NET_ADMIN)
        return 0;
    struct config *c = session_config();
    if (!c)
        return 0;
    u64 cred = argument(ctx, 0), ns = argument(ctx, 1);
    u32 euid = read32(cred + c->cred_euid);
    s32 level = read32(ns + c->ns_level);
    // root's processes are ephx's shims and the tools they run; in a user namespace of its
    // own, as for a BPF token, a process has every capability anyway
    if (euid == 0 || level != 0)
        return 0;
    u64 thread = bpf_get_current_pid_tgid();
    struct record *r = bpf_map_lookup_elem(&requests, &thread);
    if (r && r->allowed)
        return 0;
    // reported once, as the kernel may check twice for one request
    if (r && !r->outcome)
        report(r, REPORT_REFUSED);
    return -EPERM;
}

// io_uring runs a request with the credentials registered as a personality, also for a
// process outside the session's cgroup, where `capable` doesn't look: refused for the
// session's capability, credentials of its user with CAP_NET_ADMIN in the host's user
// namespace, which no other process of the user has
SEC("lsm/uring_override_creds")
int uring_override_creds(u64 *ctx) {
    struct config *c = loaded_config();
    if (!c)
        return 0;
    u64 cred = argument(ctx, 0);
    u32 euid = read32(cred + c->cred_euid), caps = read32(cred + c->cred_caps);
    s32 level = read32(read64(cred + c->cred_user_ns) + c->ns_level);
    return euid == c->uid && level == 0 && caps & 1 << CAP_NET_ADMIN ? -EPERM : 0;
}

// an AF_XDP socket the session created binds only to a device whose rule allows `af_xdp`;
// the kernel copied the address before
SEC("lsm/socket_bind")
int socket_bind(u64 *ctx) {
    u64 sock = argument(ctx, 0), address = argument(ctx, 1);
    struct config *c = loaded_config();
    if (read16(address) != AF_XDP || !c)
        return 0;
    u64 cookie = read64(read64(sock + c->socket_sk) + c->sk_cookie);
    if (!cookie || !bpf_map_lookup_elem(&xsks, &cookie))
        return 0;
    // struct sockaddr_xdp's sxdp_ifindex
    return has(device_by_index(read32(address + 4)), DEVICE_AF_XDP) ? 0 : -EPERM;
}

// the session's user attaches a BPF program to a device of the host, as a token lets it,
// only an XDP program to a device whose rule allows `xdp`; the kernel copied the attributes
// before
SEC("lsm/bpf")
int bpf(u64 *ctx) {
    s32 cmd = ctx[0];
    if (cmd != BPF_LINK_CREATE && cmd != BPF_PROG_ATTACH)
        return 0;
    struct config *c = loaded_config();
    if (!c || (u32)bpf_get_current_uid_gid() != c->uid)
        return 0;
    // link_create's target_ifindex follows its prog_fd; prog_attach's comes first
    u64 attr = argument(ctx, 1);
    u32 index = read32(attr + (cmd == BPF_LINK_CREATE ? 4 : 0)), type = read32(attr + 8);
    if (type != BPF_XDP && type != BPF_TCX_INGRESS && type != BPF_TCX_EGRESS &&
        type != BPF_NETKIT_PRIMARY && type != BPF_NETKIT_PEER)
        return 0;
    // the devices of other network namespaces, like a container's, are none of the policy's
    u64 nsproxy = read64(bpf_get_current_task() + c->task_nsproxy);
    if (!host_net(c, read64(nsproxy + c->nsproxy_net)))
        return 0;
    return type == BPF_XDP && has(device_by_index(index), DEVICE_XDP) ? 0 : -EPERM;
}
