#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_packet.h>
#include <linux/netlink.h>
#include <net/ethernet.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "foundation/library.h"

enum {
    LINUX_SOCKET_LOCAL = 1,
    LINUX_SOCKET_PACKET = 2,
    LINUX_SOCKET_ROUTE = 3
};

static int linux_local_address(const fdn_string *path, struct sockaddr_un *address) {
    memset(address, 0, sizeof(*address));
    address->sun_family = AF_UNIX;
    if (path == NULL || path->length == 0 || path->length >= sizeof(address->sun_path) ||
        memchr(path->data, '\0', path->length) != NULL) {
        return ENAMETOOLONG;
    }
    memcpy(address->sun_path, path->data, path->length);
    return 0;
}

/* Opens a datagram socket of one of three kinds: a Unix one, a packet one
 * that carries IPv4 without the link header, or a route netlink one.
 * Returns the descriptor, or a negative errno. */
int32_t linux_socket_open(int32_t kind) {
    int descriptor = -1;
    if (kind == LINUX_SOCKET_LOCAL) {
        descriptor = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    } else if (kind == LINUX_SOCKET_PACKET) {
        descriptor = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, htons(ETH_P_IP));
    } else if (kind == LINUX_SOCKET_ROUTE) {
        descriptor = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    } else {
        return -EINVAL;
    }
    return descriptor < 0 ? -errno : descriptor;
}

void linux_socket_close(int32_t descriptor) {
    if (descriptor >= 0) {
        close(descriptor);
    }
}

int32_t linux_socket_bind_local(int32_t descriptor, const fdn_string *path) {
    struct sockaddr_un address;
    const int invalid = linux_local_address(path, &address);
    if (invalid != 0) {
        return invalid;
    }
    return bind(descriptor, (struct sockaddr *)&address, sizeof(address)) == 0 ? 0 : errno;
}

int32_t linux_socket_connect_local(int32_t descriptor, const fdn_string *path) {
    struct sockaddr_un address;
    const int invalid = linux_local_address(path, &address);
    if (invalid != 0) {
        return invalid;
    }
    return connect(descriptor, (struct sockaddr *)&address, sizeof(address)) == 0 ? 0 : errno;
}

/* Binds a packet socket to one interface, for IPv4 frames. */
int32_t linux_socket_bind_packet(int32_t descriptor, int32_t interface_index) {
    struct sockaddr_ll address;
    memset(&address, 0, sizeof(address));
    address.sll_family = AF_PACKET;
    address.sll_protocol = htons(ETH_P_IP);
    address.sll_ifindex = interface_index;
    return bind(descriptor, (struct sockaddr *)&address, sizeof(address)) == 0 ? 0 : errno;
}

int32_t linux_socket_bind_route(int32_t descriptor) {
    struct sockaddr_nl address;
    memset(&address, 0, sizeof(address));
    address.nl_family = AF_NETLINK;
    return bind(descriptor, (struct sockaddr *)&address, sizeof(address)) == 0 ? 0 : errno;
}

/* Sends one datagram: to the connected peer of a Unix socket, to the kernel
 * on a netlink socket, or to every station of the interface on a packet
 * socket. */
int32_t linux_socket_send(int32_t descriptor, int32_t kind, int32_t interface_index,
                          const uint8_t *data, uint64_t length) {
    ssize_t sent;
    if (kind == LINUX_SOCKET_PACKET) {
        struct sockaddr_ll address;
        memset(&address, 0, sizeof(address));
        address.sll_family = AF_PACKET;
        address.sll_protocol = htons(ETH_P_IP);
        address.sll_ifindex = interface_index;
        address.sll_halen = 6;
        memset(address.sll_addr, 0xff, 6);
        sent = sendto(descriptor, data, (size_t)length, 0, (struct sockaddr *)&address,
                      sizeof(address));
    } else if (kind == LINUX_SOCKET_ROUTE) {
        struct sockaddr_nl address;
        memset(&address, 0, sizeof(address));
        address.nl_family = AF_NETLINK;
        sent = sendto(descriptor, data, (size_t)length, 0, (struct sockaddr *)&address,
                      sizeof(address));
    } else {
        sent = send(descriptor, data, (size_t)length, 0);
    }
    if (sent < 0) {
        return errno;
    }
    return (uint64_t)sent == length ? 0 : EIO;
}

/* Waits up to timeout_ms for one datagram and copies at most limit bytes
 * of it into data. Returns 0 and sets *count, or ETIMEDOUT, or an errno. */
int32_t linux_socket_receive(int32_t descriptor, uint8_t *data, uint64_t limit,
                             uint64_t timeout_ms, uint64_t *count) {
    struct pollfd waiting;
    ssize_t got;
    int ready;
    *count = 0;
    waiting.fd = descriptor;
    waiting.events = POLLIN;
    waiting.revents = 0;
    do {
        ready = poll(&waiting, 1, timeout_ms > 2147483647u ? 2147483647 : (int)timeout_ms);
    } while (ready < 0 && errno == EINTR);
    if (ready < 0) {
        return errno;
    }
    if (ready == 0) {
        return ETIMEDOUT;
    }
    got = recv(descriptor, data, (size_t)limit, 0);
    if (got < 0) {
        return errno;
    }
    *count = (uint64_t)got;
    return 0;
}
