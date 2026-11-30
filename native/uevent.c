/* Kernel device events and their announcement to libudev clients. */

#define _GNU_SOURCE

#include <errno.h>
#include <linux/filter.h>
#include <linux/netlink.h>
#include <net/if.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "foundation/library.h"

#define UEVENT_KERNEL 1u
#define UEVENT_UDEV 2u
#define UEVENT_HEADER 40u
#define UEVENT_LIMIT 65536u

/* Opens a socket for device events. A listening one hears the kernel and
 * asks for the credentials of every sender; the other only sends. */
int32_t linux_uevent_open(uint32_t listening, int32_t *descriptor) {
    struct sockaddr_nl address;
    const int opened = socket(AF_NETLINK,
                              SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK,
                              NETLINK_KOBJECT_UEVENT);
    *descriptor = -1;
    if (opened < 0) {
        return errno;
    }
    memset(&address, 0, sizeof(address));
    address.nl_family = AF_NETLINK;
    if (listening != 0) {
        const int size = 128 * 1024 * 1024;
        const int on = 1;
        (void)setsockopt(opened, SOL_SOCKET, SO_RCVBUFFORCE, &size, sizeof(size));
        (void)setsockopt(opened, SOL_SOCKET, SO_PASSCRED, &on, sizeof(on));
        address.nl_groups = UEVENT_KERNEL;
    }
    if (bind(opened, (struct sockaddr *)&address, sizeof(address)) != 0) {
        const int code = errno;
        close(opened);
        return code;
    }
    *descriptor = opened;
    return 0;
}

static int uevent_from_root(struct msghdr *message) {
    struct cmsghdr *control;
    for (control = CMSG_FIRSTHDR(message); control != NULL;
         control = CMSG_NXTHDR(message, control)) {
        if (control->cmsg_level == SOL_SOCKET &&
            control->cmsg_type == SCM_CREDENTIALS &&
            control->cmsg_len >= CMSG_LEN(sizeof(struct ucred))) {
            struct ucred who;
            memcpy(&who, CMSG_DATA(control), sizeof(who));
            return who.uid == 0;
        }
    }
    return 0;
}

/* Replaces what is not UTF-8 with a question mark; NUL bytes stay, they
 * part the lines of an event. */
static void uevent_clean(unsigned char *data, size_t length) {
    size_t index = 0;
    while (index < length) {
        const unsigned char first = data[index];
        size_t width = 0;
        size_t more;
        if (first < 0x80) {
            width = 1;
        } else if (first >= 0xc2 && first <= 0xdf) {
            width = 2;
        } else if (first >= 0xe0 && first <= 0xef) {
            width = 3;
        } else if (first >= 0xf0 && first <= 0xf4) {
            width = 4;
        }
        if (width == 0 || index + width > length) {
            data[index] = '?';
            index += 1;
            continue;
        }
        for (more = 1; more < width; ++more) {
            if ((data[index + more] & 0xc0) != 0x80) {
                width = 0;
                break;
            }
        }
        if (width == 0) {
            data[index] = '?';
            index += 1;
        } else {
            index += width;
        }
    }
}

/* Takes one event the kernel sent, without waiting: messages from other
 * senders are passed over. EAGAIN tells that none is waiting. */
fdn_string linux_uevent_next(int32_t descriptor, int32_t *code) {
    char *buffer = fdn_alloc(UEVENT_LIMIT + 1);
    fdn_string result = fdn_string_static("", 0);
    *code = 0;
    for (;;) {
        struct sockaddr_nl from;
        struct iovec part;
        struct msghdr message;
        char control[CMSG_SPACE(sizeof(struct ucred))];
        ssize_t got;
        memset(&message, 0, sizeof(message));
        part.iov_base = buffer;
        part.iov_len = UEVENT_LIMIT;
        message.msg_name = &from;
        message.msg_namelen = sizeof(from);
        message.msg_iov = &part;
        message.msg_iovlen = 1;
        message.msg_control = control;
        message.msg_controllen = sizeof(control);
        got = recvmsg(descriptor, &message, MSG_DONTWAIT);
        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (got < 0) {
            *code = errno;
            fdn_dealloc(buffer);
            return result;
        }
        if (message.msg_namelen < sizeof(from) || from.nl_pid != 0 ||
            !uevent_from_root(&message)) {
            continue;
        }
        uevent_clean((unsigned char *)buffer, (size_t)got);
        buffer[got] = '\0';
        result.data = buffer;
        result.length = (size_t)got;
        result.owned = 1;
        return result;
    }
}

static uint32_t uevent_murmur(const unsigned char *key, size_t length) {
    const uint32_t m = 0x5bd1e995u;
    uint32_t h = (uint32_t)length;
    while (length >= 4) {
        uint32_t k = (uint32_t)key[0] | ((uint32_t)key[1] << 8) |
                     ((uint32_t)key[2] << 16) | ((uint32_t)key[3] << 24);
        k *= m;
        k ^= k >> 24;
        k *= m;
        h *= m;
        h ^= k;
        key += 4;
        length -= 4;
    }
    if (length == 3) {
        h ^= (uint32_t)key[2] << 16;
    }
    if (length >= 2) {
        h ^= (uint32_t)key[1] << 8;
    }
    if (length >= 1) {
        h ^= (uint32_t)key[0];
        h *= m;
    }
    h ^= h >> 13;
    h *= m;
    h ^= h >> 15;
    return h;
}

static void uevent_big(unsigned char *out, uint32_t value) {
    out[0] = (unsigned char)(value >> 24);
    out[1] = (unsigned char)(value >> 16);
    out[2] = (unsigned char)(value >> 8);
    out[3] = (unsigned char)value;
}

static void uevent_little(unsigned char *out, uint32_t value) {
    out[0] = (unsigned char)value;
    out[1] = (unsigned char)(value >> 8);
    out[2] = (unsigned char)(value >> 16);
    out[3] = (unsigned char)(value >> 24);
}

/* Writes an event the way libudev clients read one: a header that names
 * the subsystem, the type and the tags by their hashes, then the body.
 * Tags have a NUL byte after each. Returns the length, or zero when the
 * buffer is too small. */
static size_t uevent_write(unsigned char *out, size_t limit,
                           const fdn_string *body,
                           const fdn_string *subsystem,
                           const fdn_string *type, const fdn_string *tags) {
    uint64_t bloom = 0;
    size_t offset = 0;
    if (limit < UEVENT_HEADER + body->length) {
        return 0;
    }
    while (offset < tags->length) {
        const size_t size = strnlen(tags->data + offset, tags->length - offset);
        const uint32_t hash =
            uevent_murmur((const unsigned char *)tags->data + offset, size);
        bloom |= (uint64_t)1 << (hash & 63);
        bloom |= (uint64_t)1 << ((hash >> 6) & 63);
        bloom |= (uint64_t)1 << ((hash >> 12) & 63);
        bloom |= (uint64_t)1 << ((hash >> 18) & 63);
        offset += size + 1;
    }
    memset(out, 0, UEVENT_HEADER);
    memcpy(out, "libudev", 8);
    uevent_big(out + 8, 0xfeedcafeu);
    uevent_little(out + 12, UEVENT_HEADER);
    uevent_little(out + 16, UEVENT_HEADER);
    uevent_little(out + 20, (uint32_t)body->length);
    if (subsystem->length > 0) {
        uevent_big(out + 24,
                   uevent_murmur((const unsigned char *)subsystem->data,
                                 subsystem->length));
    }
    if (type->length > 0) {
        uevent_big(out + 28, uevent_murmur((const unsigned char *)type->data,
                                           type->length));
    }
    uevent_big(out + 32, (uint32_t)(bloom >> 32));
    uevent_big(out + 36, (uint32_t)bloom);
    memcpy(out + UEVENT_HEADER, body->data, body->length);
    return UEVENT_HEADER + body->length;
}

int32_t linux_uevent_encode(const fdn_string *body, const fdn_string *subsystem,
                            const fdn_string *type, const fdn_string *tags,
                            uint8_t *buffer, uint64_t limit, uint64_t *count) {
    const size_t size =
        uevent_write(buffer, (size_t)limit, body, subsystem, type, tags);
    *count = size;
    return size == 0 ? EMSGSIZE : 0;
}

/* Announces a device to the programs that listen through libudev.
 * Nobody listening is not an error. */
int32_t linux_uevent_broadcast(int32_t descriptor, const fdn_string *body,
                               const fdn_string *subsystem,
                               const fdn_string *type,
                               const fdn_string *tags) {
    struct sockaddr_nl to;
    const size_t limit = UEVENT_HEADER + body->length;
    unsigned char *message = fdn_alloc(limit > 0 ? limit : 1);
    const size_t size = uevent_write(message, limit, body, subsystem, type, tags);
    ssize_t sent;
    int code = 0;
    memset(&to, 0, sizeof(to));
    to.nl_family = AF_NETLINK;
    to.nl_groups = UEVENT_UDEV;
    sent = sendto(descriptor, message, size, 0, (struct sockaddr *)&to,
                  sizeof(to));
    if (sent < 0 && errno != ECONNREFUSED && errno != ESRCH) {
        code = errno;
    }
    fdn_dealloc(message);
    return code;
}

/* Gives a network interface another name. */
#define UEVENT_MAGIC 0xfeedcafeu
#define UEVENT_MATCHES 16

/* Finds the value of a property among `NAME=value` entries that each end
 * with a NUL byte. */
static const char *uevent_property(const char *props, size_t length,
                                   const char *name, size_t *size) {
    const size_t wanted = strlen(name);
    size_t at = 0;
    while (at < length) {
        const char *entry = props + at;
        const size_t entry_size = strnlen(entry, length - at);
        if (entry_size > wanted && entry[wanted] == '=' &&
            memcmp(entry, name, wanted) == 0) {
            *size = entry_size - wanted - 1;
            return entry + wanted + 1;
        }
        at += entry_size + 1;
    }
    *size = 0;
    return NULL;
}

/* Reports whether an event is of a subsystem, and of a device type when
 * one is asked for, among pairs of the two that each end with a NUL. */
static int uevent_wanted(const fdn_string *matches, const char *props,
                         size_t length) {
    size_t subsystem_size = 0;
    size_t type_size = 0;
    const char *subsystem =
        uevent_property(props, length, "SUBSYSTEM", &subsystem_size);
    const char *type = uevent_property(props, length, "DEVTYPE", &type_size);
    size_t at = 0;
    if (matches->length == 0) {
        return 1;
    }
    while (at < matches->length) {
        const char *want = matches->data + at;
        const size_t want_size = strnlen(want, matches->length - at);
        const char *kind;
        size_t kind_size;
        at += want_size + 1;
        if (at > matches->length) {
            break;
        }
        kind = matches->data + at;
        kind_size = at < matches->length ? strnlen(kind, matches->length - at) : 0;
        at += kind_size + 1;
        if (subsystem == NULL || want_size != subsystem_size ||
            memcmp(want, subsystem, want_size) != 0) {
            continue;
        }
        if (kind_size == 0 || (type != NULL && kind_size == type_size &&
                               memcmp(kind, type, kind_size) == 0)) {
            return 1;
        }
    }
    return 0;
}

/* Has the kernel drop the events of other subsystems before they wake
 * anyone, by the hashes the device manager puts in every message. */
static int uevent_filter(int descriptor, const fdn_string *matches) {
    struct sock_filter program[3 + UEVENT_MATCHES * 5];
    struct sock_fprog attached;
    size_t count = 2;
    size_t at = 0;
    while (at < matches->length) {
        const char *want = matches->data + at;
        const size_t want_size = strnlen(want, matches->length - at);
        const char *kind;
        size_t kind_size;
        at += want_size + 1;
        if (at > matches->length || count + 6 > sizeof(program) / sizeof(program[0])) {
            return EINVAL;
        }
        kind = matches->data + at;
        kind_size = at < matches->length ? strnlen(kind, matches->length - at) : 0;
        at += kind_size + 1;
        program[count++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 24);
        if (kind_size == 0) {
            program[count++] = (struct sock_filter)BPF_JUMP(
                BPF_JMP | BPF_JEQ | BPF_K,
                uevent_murmur((const unsigned char *)want, want_size), 0, 1);
            program[count++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, 0xffffffffu);
            continue;
        }
        program[count++] = (struct sock_filter)BPF_JUMP(
            BPF_JMP | BPF_JEQ | BPF_K,
            uevent_murmur((const unsigned char *)want, want_size), 0, 3);
        program[count++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 28);
        program[count++] = (struct sock_filter)BPF_JUMP(
            BPF_JMP | BPF_JEQ | BPF_K,
            uevent_murmur((const unsigned char *)kind, kind_size), 0, 1);
        program[count++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, 0xffffffffu);
    }
    program[0] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 8);
    program[1] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, UEVENT_MAGIC, 0,
                                              (unsigned char)(count - 2));
    program[count++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, 0);
    attached.len = (unsigned short)count;
    attached.filter = program;
    if (setsockopt(descriptor, SOL_SOCKET, SO_ATTACH_FILTER, &attached,
                   sizeof(attached)) != 0) {
        return errno;
    }
    return 0;
}

/* Opens a socket for the events of some devices. Where a device manager
 * runs, its events are taken and the kernel does the choosing; elsewhere
 * the kernel's own are. `managed` tells which. */
int32_t linux_device_watch(const fdn_string *matches, int32_t *descriptor,
                           int32_t *managed) {
    struct sockaddr_nl address;
    const int size = 1024 * 1024;
    const int on = 1;
    const int opened = socket(AF_NETLINK,
                              SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK,
                              NETLINK_KOBJECT_UEVENT);
    *descriptor = -1;
    *managed = access("/run/udev/control", F_OK) == 0;
    if (opened < 0) {
        return errno;
    }
    (void)setsockopt(opened, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    (void)setsockopt(opened, SOL_SOCKET, SO_PASSCRED, &on, sizeof(on));
    memset(&address, 0, sizeof(address));
    address.nl_family = AF_NETLINK;
    address.nl_groups = *managed ? UEVENT_UDEV : UEVENT_KERNEL;
    if (*managed && matches->length > 0) {
        const int code = uevent_filter(opened, matches);
        if (code != 0) {
            close(opened);
            return code;
        }
    }
    if (bind(opened, (struct sockaddr *)&address, sizeof(address)) != 0) {
        const int code = errno;
        close(opened);
        return code;
    }
    *descriptor = opened;
    return 0;
}

/* Takes one matching event, without waiting, as `NAME=value` lines.
 * EAGAIN tells that none is waiting and ENOBUFS that some were lost. */
fdn_string linux_device_event(int32_t descriptor, int32_t managed,
                              const fdn_string *matches, int32_t *code) {
    char *buffer = fdn_alloc(UEVENT_LIMIT + 1);
    fdn_string result = fdn_string_static("", 0);
    *code = 0;
    for (;;) {
        struct sockaddr_nl from;
        struct iovec part;
        struct msghdr message;
        char control[CMSG_SPACE(sizeof(struct ucred))];
        ssize_t got;
        size_t start = 0;
        size_t length;
        size_t index;
        memset(&message, 0, sizeof(message));
        part.iov_base = buffer;
        part.iov_len = UEVENT_LIMIT;
        message.msg_name = &from;
        message.msg_namelen = sizeof(from);
        message.msg_iov = &part;
        message.msg_iovlen = 1;
        message.msg_control = control;
        message.msg_controllen = sizeof(control);
        got = recvmsg(descriptor, &message, MSG_DONTWAIT);
        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (got < 0) {
            *code = errno;
            fdn_dealloc(buffer);
            return result;
        }
        if (message.msg_namelen < sizeof(from) || !uevent_from_root(&message)) {
            continue;
        }
        if (managed) {
            uint32_t offset;
            uint32_t size;
            if (from.nl_pid == 0 || (size_t)got < UEVENT_HEADER ||
                memcmp(buffer, "libudev", 8) != 0) {
                continue;
            }
            memcpy(&offset, buffer + 16, 4);
            memcpy(&size, buffer + 20, 4);
            if (offset < UEVENT_HEADER || (uint64_t)offset + size > (uint64_t)got) {
                continue;
            }
            start = offset;
            length = size;
        } else {
            const char *head = memchr(buffer, 0, (size_t)got);
            if (from.nl_pid != 0 || head == NULL ||
                memchr(buffer, '@', (size_t)(head - buffer)) == NULL) {
                continue;
            }
            start = (size_t)(head - buffer) + 1;
            length = (size_t)got - start;
        }
        if (!uevent_wanted(matches, buffer + start, length)) {
            continue;
        }
        uevent_clean((unsigned char *)buffer + start, length);
        memmove(buffer, buffer + start, length);
        for (index = 0; index < length; index++) {
            if (buffer[index] == '\0') {
                buffer[index] = '\n';
            }
        }
        buffer[length] = '\0';
        result.data = buffer;
        result.length = length;
        result.owned = 1;
        return result;
    }
}

int32_t linux_rename_interface(const fdn_string *from, const fdn_string *to) {
    struct ifreq request;
    int handle;
    int code = 0;
    if (from->length == 0 || from->length >= IFNAMSIZ || to->length == 0 ||
        to->length >= IFNAMSIZ) {
        return ENAMETOOLONG;
    }
    memset(&request, 0, sizeof(request));
    memcpy(request.ifr_name, from->data, from->length);
    memcpy(request.ifr_newname, to->data, to->length);
    handle = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (handle < 0) {
        return errno;
    }
    if (ioctl(handle, SIOCSIFNAME, &request) != 0) {
        code = errno;
    }
    close(handle);
    return code;
}

uint64_t linux_monotonic_microseconds(void) {
    struct timespec moment;
    if (clock_gettime(CLOCK_MONOTONIC, &moment) != 0) {
        return 0;
    }
    return (uint64_t)moment.tv_sec * 1000000u + (uint64_t)moment.tv_nsec / 1000u;
}
