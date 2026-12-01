#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "foundation/library.h"

#define LISTEN_STREAM 1
#define LISTEN_DATAGRAM 2
#define LISTEN_PACKETS 3

static int listen_type(int32_t kind) {
    int type = SOCK_STREAM;
    if (kind == LISTEN_DATAGRAM) {
        type = SOCK_DGRAM;
    }
    if (kind == LISTEN_PACKETS) {
        type = SOCK_SEQPACKET;
    }
    return type | SOCK_CLOEXEC | SOCK_NONBLOCK;
}

static int32_t listen_finish(int descriptor, int32_t kind, int32_t backlog,
                             int32_t *out) {
    if (kind != LISTEN_DATAGRAM && listen(descriptor, backlog) != 0) {
        const int code = errno;
        close(descriptor);
        return code;
    }
    *out = descriptor;
    return 0;
}

/* Binds a Unix socket to a path, or to an abstract name written with a
 * leading '@', and for a stream socket starts listening. */
int32_t linux_listen_local(const fdn_string *path, int32_t kind,
                           int32_t backlog, int32_t *out) {
    struct sockaddr_un address;
    socklen_t length;
    int descriptor;
    if (path == NULL || path->length == 0 ||
        path->length >= sizeof(address.sun_path) ||
        memchr(path->data, '\0', path->length) != NULL) {
        return ENAMETOOLONG;
    }
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    memcpy(address.sun_path, path->data, path->length);
    length = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + path->length);
    if (path->data[0] == '@') {
        address.sun_path[0] = '\0';
    } else {
        length += 1;
    }
    descriptor = socket(AF_UNIX, listen_type(kind), 0);
    if (descriptor < 0) {
        return errno;
    }
    if (bind(descriptor, (struct sockaddr *)&address, length) != 0) {
        const int code = errno;
        close(descriptor);
        return code;
    }
    return listen_finish(descriptor, kind, backlog, out);
}

static int listen_port(const char *text, size_t length, uint16_t *port) {
    unsigned long value = 0;
    size_t index;
    if (length == 0 || length > 5) {
        return -1;
    }
    for (index = 0; index < length; index++) {
        if (text[index] < '0' || text[index] > '9') {
            return -1;
        }
        value = value * 10 + (unsigned long)(text[index] - '0');
    }
    if (value > 65535) {
        return -1;
    }
    *port = (uint16_t)value;
    return 0;
}

/* Binds an internet socket to `host:port`, `[v6]:port` or `:port` for every
 * address, and for a stream socket starts listening. */
int32_t linux_listen_internet(const fdn_string *where, int32_t kind,
                              int32_t backlog, int32_t *out) {
    char host[128];
    struct sockaddr_in6 six;
    struct sockaddr_in four;
    const struct sockaddr *address = (const struct sockaddr *)&six;
    socklen_t size = sizeof(six);
    size_t colon;
    size_t start = 0;
    size_t end;
    uint16_t port = 0;
    int family = AF_INET6;
    int descriptor;
    int one = 1;
    int zero = 0;
    if (where == NULL || where->length == 0 || where->length >= sizeof(host)) {
        return EINVAL;
    }
    colon = where->length;
    while (colon > 0 && where->data[colon - 1] != ':') {
        colon--;
    }
    if (colon == 0 || listen_port(where->data + colon, where->length - colon,
                                  &port) != 0) {
        return EINVAL;
    }
    end = colon - 1;
    if (end > 1 && where->data[0] == '[' && where->data[end - 1] == ']') {
        start = 1;
        end--;
    }
    memcpy(host, where->data + start, end - start);
    host[end - start] = '\0';
    memset(&six, 0, sizeof(six));
    memset(&four, 0, sizeof(four));
    six.sin6_family = AF_INET6;
    six.sin6_port = htons(port);
    four.sin_family = AF_INET;
    four.sin_port = htons(port);
    if (host[0] != '\0' && inet_pton(AF_INET, host, &four.sin_addr) == 1) {
        family = AF_INET;
    } else if (host[0] != '\0' &&
               inet_pton(AF_INET6, host, &six.sin6_addr) != 1) {
        return EINVAL;
    }
    descriptor = socket(family, listen_type(kind), 0);
    if (descriptor < 0 && family == AF_INET6 && host[0] == '\0') {
        family = AF_INET;
        descriptor = socket(family, listen_type(kind), 0);
    }
    if (descriptor < 0) {
        return errno;
    }
    if (family == AF_INET) {
        address = (const struct sockaddr *)&four;
        size = sizeof(four);
    } else if (host[0] == '\0') {
        (void)setsockopt(descriptor, IPPROTO_IPV6, IPV6_V6ONLY, &zero,
                         sizeof(zero));
    }
    (void)setsockopt(descriptor, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(descriptor, address, size) != 0) {
        const int code = errno;
        close(descriptor);
        return code;
    }
    return listen_finish(descriptor, kind, backlog, out);
}

/* Takes one waiting connection and tells who is at the other end of a Unix
 * one; `known` is zero when the kernel does not say. */
int32_t linux_listen_accept(int32_t descriptor, int32_t *connection,
                            int32_t *process, uint32_t *user, uint32_t *group,
                            int32_t *known) {
    struct ucred peer;
    socklen_t length = sizeof(peer);
    int accepted;
    *connection = -1;
    *process = 0;
    *user = 0;
    *group = 0;
    *known = 0;
    do {
        accepted = accept4(descriptor, NULL, NULL, SOCK_CLOEXEC);
    } while (accepted < 0 && errno == EINTR);
    if (accepted < 0) {
        return errno;
    }
    if (getsockopt(accepted, SOL_SOCKET, SO_PEERCRED, &peer, &length) == 0 &&
        length == sizeof(peer)) {
        *process = (int32_t)peer.pid;
        *user = (uint32_t)peer.uid;
        *group = (uint32_t)peer.gid;
        *known = 1;
    }
    *connection = accepted;
    return 0;
}

int32_t linux_listen_credentials(int32_t descriptor) {
    int one = 1;
    return setsockopt(descriptor, SOL_SOCKET, SO_PASSCRED, &one,
                      sizeof(one)) == 0 ? 0 : errno;
}

/* Receives one datagram with the identity of its sender, when the socket
 * asked for it. Descriptors sent along are closed. */
int32_t linux_listen_receive(int32_t descriptor, uint8_t *data, uint64_t limit,
                             uint64_t *count, int32_t *process, uint32_t *user,
                             uint32_t *group, int32_t *known) {
    union {
        char bytes[1024];
        struct cmsghdr align;
    } control;
    struct iovec part;
    struct msghdr message;
    struct cmsghdr *header;
    ssize_t got;
    *count = 0;
    *process = 0;
    *user = 0;
    *group = 0;
    *known = 0;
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
        if (header->cmsg_level != SOL_SOCKET) {
            continue;
        }
        if (header->cmsg_type == SCM_CREDENTIALS &&
            header->cmsg_len >= CMSG_LEN(sizeof(struct ucred))) {
            struct ucred peer;
            memcpy(&peer, CMSG_DATA(header), sizeof(peer));
            *process = (int32_t)peer.pid;
            *user = (uint32_t)peer.uid;
            *group = (uint32_t)peer.gid;
            *known = 1;
        } else if (header->cmsg_type == SCM_RIGHTS) {
            const size_t bytes = header->cmsg_len - CMSG_LEN(0);
            size_t index;
            for (index = 0; index + sizeof(int) <= bytes; index += sizeof(int)) {
                int passed;
                memcpy(&passed, CMSG_DATA(header) + index, sizeof(passed));
                close(passed);
            }
        }
    }
    return 0;
}

/* Makes this process the parent of every descendant whose own parent ends. */
int32_t linux_adopt_orphans(void) {
    return prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0 ? 0 : errno;
}

/* Keeps every page of this process, present and future, in memory. With
 * on_demand, a page is kept from the moment it is first touched. */
int32_t linux_lock_memory(uint32_t on_demand) {
    int flags = MCL_CURRENT | MCL_FUTURE;
    if (on_demand != 0) {
        flags |= MCL_ONFAULT;
    }
    return mlockall(flags) == 0 ? 0 : errno;
}

/* Makes Ctrl+Alt+Del send a signal to the first process instead of
 * restarting the machine. */
int32_t linux_keep_ctrl_alt_del(void) {
    return reboot(RB_DISABLE_CAD) == 0 ? 0 : errno;
}

/* Breaks a time down in the time zone of the system; the day of the week
 * counts from Sunday and the offset from UTC is in seconds. */
int32_t linux_local_time(int64_t seconds, int64_t *year, int64_t *month,
                         int64_t *day, int64_t *hour, int64_t *minute,
                         int64_t *second, int64_t *weekday, int64_t *offset) {
    struct tm broken;
    const time_t stamp = (time_t)seconds;
    tzset();
    if (localtime_r(&stamp, &broken) == NULL) {
        return errno != 0 ? errno : EINVAL;
    }
    *year = broken.tm_year + 1900;
    *month = broken.tm_mon + 1;
    *day = broken.tm_mday;
    *hour = broken.tm_hour;
    *minute = broken.tm_min;
    *second = broken.tm_sec;
    *weekday = broken.tm_wday;
    *offset = broken.tm_gmtoff;
    return 0;
}

/* Returns the time a local date and clock stand for; a day past the end
 * of its month counts on into the next. */
int32_t linux_local_stamp(int64_t year, int64_t month, int64_t day,
                          int64_t hour, int64_t minute, int64_t second,
                          int64_t *seconds) {
    struct tm broken;
    time_t stamp;
    memset(&broken, 0, sizeof(broken));
    broken.tm_year = (int)(year - 1900);
    broken.tm_mon = (int)(month - 1);
    broken.tm_mday = (int)day;
    broken.tm_hour = (int)hour;
    broken.tm_min = (int)minute;
    broken.tm_sec = (int)second;
    broken.tm_isdst = -1;
    tzset();
    errno = 0;
    stamp = mktime(&broken);
    if (stamp == (time_t)-1 && errno != 0) {
        return errno;
    }
    *seconds = (int64_t)stamp;
    return 0;
}

/* Connects a blocking Unix stream socket to a path, or to an abstract name
 * written with a leading '@'. Every read and write on it gives up after the
 * given number of milliseconds; zero waits without limit. */
int32_t linux_connect_local(const fdn_string *path, uint64_t milliseconds,
                            int32_t *out) {
    struct sockaddr_un address;
    struct timeval limit;
    socklen_t length;
    int descriptor;
    if (path == NULL || path->length == 0 ||
        path->length >= sizeof(address.sun_path) ||
        memchr(path->data, '\0', path->length) != NULL) {
        return ENAMETOOLONG;
    }
    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    memcpy(address.sun_path, path->data, path->length);
    length = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + path->length);
    if (path->data[0] == '@') {
        address.sun_path[0] = '\0';
    } else {
        length += 1;
    }
    descriptor = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (descriptor < 0) {
        return errno;
    }
    limit.tv_sec = (time_t)(milliseconds / 1000);
    limit.tv_usec = (suseconds_t)((milliseconds % 1000) * 1000);
    if (setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit)) != 0 ||
        setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit)) != 0 ||
        connect(descriptor, (struct sockaddr *)&address, length) != 0) {
        const int code = errno;
        close(descriptor);
        return code;
    }
    *out = descriptor;
    return 0;
}

/* Fills a Unix address from a path, or from an abstract name written with
 * a leading '@'. */
static int listen_local_address(const fdn_string *path, struct sockaddr_un *address,
                                socklen_t *length) {
    if (path == NULL || path->length == 0 ||
        path->length >= sizeof(address->sun_path) ||
        memchr(path->data, '\0', path->length) != NULL) {
        return ENAMETOOLONG;
    }
    memset(address, 0, sizeof(*address));
    address->sun_family = AF_UNIX;
    memcpy(address->sun_path, path->data, path->length);
    *length = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + path->length);
    if (path->data[0] == '@') {
        address->sun_path[0] = '\0';
    } else {
        *length += 1;
    }
    return 0;
}

/* Sends one datagram from a Unix socket to a path or an abstract name. */
int32_t linux_listen_send_local(int32_t descriptor, const fdn_string *path,
                                const uint8_t *data, uint64_t size) {
    struct sockaddr_un address;
    socklen_t length = 0;
    ssize_t sent;
    const int code = listen_local_address(path, &address, &length);
    if (code != 0) {
        return code;
    }
    do {
        sent = sendto(descriptor, data, (size_t)size, MSG_NOSIGNAL,
                      (struct sockaddr *)&address, length);
    } while (sent < 0 && errno == EINTR);
    return sent < 0 ? errno : 0;
}

/* Receives one datagram on a Unix socket and writes where it came from:
 * a path, an abstract name with a leading '@', or nothing for a sender
 * with no name. */
int32_t linux_listen_receive_local(int32_t descriptor, uint8_t *data, uint64_t limit,
                                   uint64_t *count, uint8_t *from, uint64_t from_limit,
                                   uint64_t *from_count) {
    struct sockaddr_un address;
    socklen_t size = sizeof(address);
    size_t named;
    ssize_t got;
    *count = 0;
    *from_count = 0;
    memset(&address, 0, sizeof(address));
    do {
        got = recvfrom(descriptor, data, (size_t)limit, 0, (struct sockaddr *)&address, &size);
    } while (got < 0 && errno == EINTR);
    if (got < 0) {
        return errno;
    }
    *count = (uint64_t)got;
    if (size <= offsetof(struct sockaddr_un, sun_path)) {
        return 0;
    }
    named = (size_t)size - offsetof(struct sockaddr_un, sun_path);
    if (address.sun_path[0] == '\0') {
        if (named > from_limit) {
            named = (size_t)from_limit;
        }
        if (named > 0) {
            from[0] = '@';
            memcpy(from + 1, address.sun_path + 1, named - 1);
        }
        *from_count = named;
        return 0;
    }
    named = strnlen(address.sun_path, named);
    if (named > from_limit) {
        named = (size_t)from_limit;
    }
    memcpy(from, address.sun_path, named);
    *from_count = named;
    return 0;
}
