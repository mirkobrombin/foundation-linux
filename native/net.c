#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "foundation/library.h"

#define NET_MAX_DESCRIPTORS 28

union net_address {
    struct sockaddr any;
    struct sockaddr_in four;
    struct sockaddr_in6 six;
    struct sockaddr_storage storage;
};

static int net_port(const char *text, size_t length, uint16_t *port) {
    uint32_t value = 0;
    size_t index;
    if (length == 0 || length > 5) {
        return EINVAL;
    }
    for (index = 0; index < length; index++) {
        if (text[index] < '0' || text[index] > '9') {
            return EINVAL;
        }
        value = value * 10 + (uint32_t)(text[index] - '0');
    }
    if (value > 65535) {
        return EINVAL;
    }
    *port = (uint16_t)value;
    return 0;
}

/* Reads `address:port` or `[address]:port` with a numeric address. */
static int net_parse(const fdn_string *where, union net_address *out,
                     socklen_t *size) {
    char host[INET6_ADDRSTRLEN + 1];
    size_t colon;
    size_t start = 0;
    size_t end;
    uint16_t port = 0;
    if (where == NULL || where->length == 0) {
        return EINVAL;
    }
    colon = where->length;
    while (colon > 0 && where->data[colon - 1] != ':') {
        colon--;
    }
    if (colon == 0 || net_port(where->data + colon, where->length - colon,
                               &port) != 0) {
        return EINVAL;
    }
    end = colon - 1;
    if (end > 1 && where->data[0] == '[' && where->data[end - 1] == ']') {
        start = 1;
        end--;
    }
    if (end - start == 0 || end - start >= sizeof(host)) {
        return EINVAL;
    }
    memcpy(host, where->data + start, end - start);
    host[end - start] = '\0';
    memset(out, 0, sizeof(*out));
    if (inet_pton(AF_INET, host, &out->four.sin_addr) == 1) {
        out->four.sin_family = AF_INET;
        out->four.sin_port = htons(port);
        *size = sizeof(out->four);
        return 0;
    }
    if (inet_pton(AF_INET6, host, &out->six.sin6_addr) == 1) {
        out->six.sin6_family = AF_INET6;
        out->six.sin6_port = htons(port);
        *size = sizeof(out->six);
        return 0;
    }
    return EINVAL;
}

/* Writes an address the way Go's net.Addr.String does: `a.b.c.d:port`, or
 * `[v6]:port`, with an IPv4 address mapped into IPv6 written as IPv4.
 * Returns the length, or 0 for a family that is not an Internet one. */
static size_t net_write(const union net_address *address, char *out,
                        size_t limit) {
    char host[INET6_ADDRSTRLEN];
    int written;
    if (address->any.sa_family == AF_INET) {
        if (inet_ntop(AF_INET, &address->four.sin_addr, host, sizeof(host)) == NULL) {
            return 0;
        }
        written = snprintf(out, limit, "%s:%u", host, ntohs(address->four.sin_port));
    } else if (address->any.sa_family == AF_INET6) {
        if (IN6_IS_ADDR_V4MAPPED(&address->six.sin6_addr)) {
            if (inet_ntop(AF_INET, &address->six.sin6_addr.s6_addr[12], host,
                          sizeof(host)) == NULL) {
                return 0;
            }
            written = snprintf(out, limit, "%s:%u", host, ntohs(address->six.sin6_port));
        } else {
            if (inet_ntop(AF_INET6, &address->six.sin6_addr, host, sizeof(host)) == NULL) {
                return 0;
            }
            written = snprintf(out, limit, "[%s]:%u", host, ntohs(address->six.sin6_port));
        }
    } else {
        return 0;
    }
    if (written < 0 || (size_t)written >= limit) {
        return 0;
    }
    return (size_t)written;
}

/* Starts a TCP connection that does not wait: the descriptor becomes
 * writable once it is up or has failed, and linux_net_outcome tells which. */
int32_t linux_net_connect(const fdn_string *where, int32_t *out) {
    union net_address address;
    socklen_t size = 0;
    int descriptor;
    int one = 1;
    const int code = net_parse(where, &address, &size);
    *out = -1;
    if (code != 0) {
        return code;
    }
    descriptor = socket(address.any.sa_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (descriptor < 0) {
        return errno;
    }
    (void)setsockopt(descriptor, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (connect(descriptor, &address.any, size) != 0 && errno != EINPROGRESS) {
        const int failed = errno;
        close(descriptor);
        return failed;
    }
    *out = descriptor;
    return 0;
}

int32_t linux_net_outcome(int32_t descriptor) {
    int failed = 0;
    socklen_t length = sizeof(failed);
    if (getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &failed, &length) != 0) {
        return errno;
    }
    return failed;
}

/* Writes the local (`which` 0) or remote (1) address of a socket. */
int32_t linux_net_address(int32_t descriptor, int32_t which, uint8_t *out,
                          uint64_t limit, uint64_t *count) {
    union net_address address;
    socklen_t size = sizeof(address);
    int code;
    *count = 0;
    memset(&address, 0, sizeof(address));
    code = which == 0 ? getsockname(descriptor, &address.any, &size)
                      : getpeername(descriptor, &address.any, &size);
    if (code != 0) {
        return errno;
    }
    *count = net_write(&address, (char *)out, (size_t)limit);
    return *count == 0 ? EAFNOSUPPORT : 0;
}

int32_t linux_net_broadcast(int32_t descriptor) {
    int one = 1;
    return setsockopt(descriptor, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one)) == 0 ? 0 : errno;
}

int32_t linux_net_send_to(int32_t descriptor, const fdn_string *where,
                          const uint8_t *data, uint64_t size) {
    union net_address address;
    socklen_t length = 0;
    ssize_t sent;
    const int code = net_parse(where, &address, &length);
    if (code != 0) {
        return code;
    }
    if (address.any.sa_family == AF_INET) {
        union net_address own;
        socklen_t own_size = sizeof(own);
        if (getsockname(descriptor, &own.any, &own_size) == 0 &&
            own.any.sa_family == AF_INET6) {
            struct in_addr four = address.four.sin_addr;
            uint16_t port = address.four.sin_port;
            memset(&address, 0, sizeof(address));
            address.six.sin6_family = AF_INET6;
            address.six.sin6_port = port;
            address.six.sin6_addr.s6_addr[10] = 0xff;
            address.six.sin6_addr.s6_addr[11] = 0xff;
            memcpy(&address.six.sin6_addr.s6_addr[12], &four, 4);
            length = sizeof(address.six);
        }
    }
    do {
        sent = sendto(descriptor, data, (size_t)size, MSG_NOSIGNAL, &address.any, length);
    } while (sent < 0 && errno == EINTR);
    return sent < 0 ? errno : 0;
}

/* Receives one datagram and writes its sender into `from`. */
int32_t linux_net_receive_from(int32_t descriptor, uint8_t *data, uint64_t limit,
                               uint64_t *count, uint8_t *from, uint64_t from_limit,
                               uint64_t *from_count) {
    union net_address address;
    socklen_t size = sizeof(address);
    ssize_t got;
    *count = 0;
    *from_count = 0;
    memset(&address, 0, sizeof(address));
    do {
        got = recvfrom(descriptor, data, (size_t)limit, 0, &address.any, &size);
    } while (got < 0 && errno == EINTR);
    if (got < 0) {
        return errno;
    }
    *count = (uint64_t)got;
    *from_count = net_write(&address, (char *)from, (size_t)from_limit);
    return 0;
}

/* Lists the addresses of the network interfaces that are up, one per
 * line: name, tab, address, tab, prefix length. */
int32_t linux_net_interfaces(uint8_t *out, uint64_t limit, uint64_t *count) {
    struct ifaddrs *list;
    struct ifaddrs *entry;
    size_t used = 0;
    *count = 0;
    if (getifaddrs(&list) != 0) {
        return errno;
    }
    for (entry = list; entry != NULL; entry = entry->ifa_next) {
        char host[INET6_ADDRSTRLEN];
        unsigned prefix = 0;
        const uint8_t *mask;
        size_t width;
        size_t index;
        int written;
        if (entry->ifa_addr == NULL || (entry->ifa_flags & IFF_UP) == 0) {
            continue;
        }
        if (entry->ifa_addr->sa_family == AF_INET) {
            const struct sockaddr_in *four = (const struct sockaddr_in *)entry->ifa_addr;
            if (inet_ntop(AF_INET, &four->sin_addr, host, sizeof(host)) == NULL) {
                continue;
            }
            mask = entry->ifa_netmask == NULL ? NULL
                   : (const uint8_t *)&((const struct sockaddr_in *)entry->ifa_netmask)->sin_addr;
            width = 4;
        } else if (entry->ifa_addr->sa_family == AF_INET6) {
            const struct sockaddr_in6 *six = (const struct sockaddr_in6 *)entry->ifa_addr;
            if (inet_ntop(AF_INET6, &six->sin6_addr, host, sizeof(host)) == NULL) {
                continue;
            }
            mask = entry->ifa_netmask == NULL ? NULL
                   : (const uint8_t *)&((const struct sockaddr_in6 *)entry->ifa_netmask)->sin6_addr;
            width = 16;
        } else {
            continue;
        }
        for (index = 0; mask != NULL && index < width; index++) {
            prefix += (unsigned)__builtin_popcount(mask[index]);
        }
        written = snprintf((char *)out + used, (size_t)limit - used, "%s\t%s\t%u\n",
                           entry->ifa_name, host, prefix);
        if (written < 0 || (size_t)written >= (size_t)limit - used) {
            freeifaddrs(list);
            return ENOBUFS;
        }
        used += (size_t)written;
    }
    freeifaddrs(list);
    *count = used;
    return 0;
}

/* Receives bytes from a Unix socket and the descriptors sent along. */
int32_t linux_net_receive_descriptors(int32_t descriptor, uint8_t *data,
                                      uint64_t limit, uint64_t *count,
                                      int32_t *passed, uint64_t *passed_count) {
    union {
        char bytes[CMSG_SPACE(sizeof(int) * NET_MAX_DESCRIPTORS)];
        struct cmsghdr align;
    } control;
    struct iovec part;
    struct msghdr message;
    struct cmsghdr *header;
    ssize_t got;
    *count = 0;
    *passed_count = 0;
    memset(&message, 0, sizeof(message));
    part.iov_base = data;
    part.iov_len = (size_t)limit;
    message.msg_iov = &part;
    message.msg_iovlen = 1;
    message.msg_control = control.bytes;
    message.msg_controllen = sizeof(control.bytes);
    do {
        got = recvmsg(descriptor, &message, MSG_CMSG_CLOEXEC);
    } while (got < 0 && errno == EINTR);
    if (got < 0) {
        return errno;
    }
    *count = (uint64_t)got;
    for (header = CMSG_FIRSTHDR(&message); header != NULL;
         header = CMSG_NXTHDR(&message, header)) {
        size_t bytes;
        size_t index;
        if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS) {
            continue;
        }
        bytes = header->cmsg_len - CMSG_LEN(0);
        for (index = 0; index + sizeof(int) <= bytes; index += sizeof(int)) {
            int one;
            memcpy(&one, CMSG_DATA(header) + index, sizeof(one));
            if (*passed_count < NET_MAX_DESCRIPTORS) {
                passed[*passed_count] = one;
                *passed_count += 1;
            } else {
                close(one);
            }
        }
    }
    return 0;
}

/* Makes an anonymous file in memory of the given size. */
int32_t linux_memory_file(const fdn_string *name, uint64_t size, int32_t *out) {
    char label[64];
    size_t length = name == NULL ? 0 : name->length;
    int descriptor;
    *out = -1;
    if (length >= sizeof(label)) {
        length = sizeof(label) - 1;
    }
    if (length > 0) {
        memcpy(label, name->data, length);
    }
    label[length] = '\0';
    descriptor = memfd_create(label, MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (descriptor < 0) {
        return errno;
    }
    if (ftruncate(descriptor, (off_t)size) != 0) {
        const int code = errno;
        close(descriptor);
        return code;
    }
    *out = descriptor;
    return 0;
}

int32_t linux_memory_resize(int32_t descriptor, uint64_t size) {
    return ftruncate(descriptor, (off_t)size) == 0 ? 0 : errno;
}

/* Maps `size` bytes of a descriptor from `offset`, shared with every other
 * mapping of it. `access` is 1 to read, 2 to write, 3 for both. */
int32_t linux_memory_map(int32_t descriptor, uint64_t offset, uint64_t size,
                         int32_t access, uint64_t *out) {
    int protection = 0;
    void *mapped;
    *out = 0;
    if (size == 0) {
        return EINVAL;
    }
    if ((access & 1) != 0) {
        protection |= PROT_READ;
    }
    if ((access & 2) != 0) {
        protection |= PROT_WRITE;
    }
    mapped = mmap(NULL, (size_t)size, protection, MAP_SHARED, descriptor, (off_t)offset);
    if (mapped == MAP_FAILED) {
        return errno;
    }
    *out = (uint64_t)(uintptr_t)mapped;
    return 0;
}

int32_t linux_memory_unmap(uint64_t address, uint64_t size) {
    return munmap((void *)(uintptr_t)address, (size_t)size) == 0 ? 0 : errno;
}

void linux_memory_read(uint64_t address, uint64_t offset, uint8_t *out, uint64_t size) {
    memcpy(out, (const uint8_t *)(uintptr_t)address + offset, (size_t)size);
}

void linux_memory_write(uint64_t address, uint64_t offset, const uint8_t *data,
                        uint64_t size) {
    memcpy((uint8_t *)(uintptr_t)address + offset, data, (size_t)size);
}
