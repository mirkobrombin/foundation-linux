/* Runs a tool and waits for it, with a time limit. */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "foundation/library.h"

#define TOOL_TEXT 4096
#define TOOL_GRACE 5000

static uint64_t tool_now(void) {
    struct timespec moment;
    clock_gettime(CLOCK_MONOTONIC, &moment);
    return (uint64_t)moment.tv_sec * 1000u + (uint64_t)moment.tv_nsec / 1000000u;
}

static void tool_close(int *descriptor) {
    if (*descriptor >= 0) {
        close(*descriptor);
        *descriptor = -1;
    }
}

/* Returns how many bytes of valid UTF-8 start at a position, or zero. */
static size_t tool_rune(const unsigned char *data, size_t left) {
    size_t width;
    size_t index;
    if (data[0] == 0) {
        return 0;
    }
    if (data[0] < 0x80) {
        return 1;
    }
    if (data[0] >= 0xc2 && data[0] <= 0xdf) {
        width = 2;
    } else if (data[0] >= 0xe0 && data[0] <= 0xef) {
        width = 3;
    } else if (data[0] >= 0xf0 && data[0] <= 0xf4) {
        width = 4;
    } else {
        return 0;
    }
    if (width > left) {
        return 0;
    }
    for (index = 1; index < width; ++index) {
        if ((data[index] & 0xc0) != 0x80) {
            return 0;
        }
    }
    if (width == 3 && data[0] == 0xe0 && data[1] < 0xa0) {
        return 0;
    }
    if (width == 3 && data[0] == 0xed && data[1] > 0x9f) {
        return 0;
    }
    if (width == 4 && data[0] == 0xf0 && data[1] < 0x90) {
        return 0;
    }
    if (width == 4 && data[0] == 0xf4 && data[1] > 0x8f) {
        return 0;
    }
    return width;
}

/* Replaces every byte that is not part of valid UTF-8 with a question
 * mark, so that what a tool printed can be kept as text. */
static void tool_clean(unsigned char *data, size_t length) {
    size_t index = 0;
    while (index < length) {
        const size_t width = tool_rune(data + index, length - index);
        if (width == 0) {
            data[index] = '?';
            index += 1;
        } else {
            index += width;
        }
    }
}

static void tool_drain(int *descriptor, unsigned char *buffer, uint64_t limit,
                       uint64_t *count) {
    unsigned char spill[4096];
    for (;;) {
        const int room = *count < limit;
        const size_t want = room ? (size_t)(limit - *count) : sizeof(spill);
        const ssize_t got = read(*descriptor, room ? buffer + *count : spill,
                                 want > 65536 ? 65536 : want);
        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return;
        }
        if (got <= 0) {
            tool_close(descriptor);
            return;
        }
        if (room) {
            *count += (uint64_t)got;
        }
    }
}

static void tool_nonblocking(int descriptor) {
    const int flags = fcntl(descriptor, F_GETFL);
    if (flags >= 0) {
        (void)fcntl(descriptor, F_SETFL, flags | O_NONBLOCK);
    }
}

/* Runs a program, feeds it input, keeps what it prints and waits for it.
 * A bare name is looked up in PATH. After the time limit the program is
 * killed. Returns standard output followed by standard error as one text,
 * with the length of the first in output_length. */
fdn_string linux_run_tool(const fdn_string *path, const fdn_string *arguments,
                          const fdn_string *environment,
                          const fdn_string *input, uint64_t limit,
                          uint64_t timeout, uint32_t split,
                          uint64_t *output_length, int32_t *exit_status,
                          uint32_t *timed_out, int32_t *status,
                          int32_t *signal_number) {
    char program[TOOL_TEXT];
    char *vector[256];
    char *variables[1024];
    char *copy;
    char *held;
    unsigned char *printed;
    unsigned char *complained;
    fdn_string result;
    size_t offset = 0;
    size_t entries = 0;
    int feed[2] = {-1, -1};
    int out[2] = {-1, -1};
    int err[2] = {-1, -1};
    int report[2] = {-1, -1};
    pid_t child;
    int waited = 0;
    int failure = 0;
    int ended = 0;
    uint64_t fed = 0;
    uint64_t printed_count = 0;
    uint64_t complained_count = 0;
    uint64_t deadline = 0;
    struct sigaction ignore;
    struct sigaction before;
    *output_length = 0;
    *exit_status = 0;
    *signal_number = 0;
    *timed_out = 0;
    *status = 0;
    result = fdn_string_static("", 0);
    if (path->length == 0 || path->length >= sizeof(program) ||
        memchr(path->data, 0, path->length) != NULL) {
        *status = EINVAL;
        return result;
    }
    memcpy(program, path->data, path->length);
    program[path->length] = '\0';
    if (pipe2(feed, O_CLOEXEC) != 0 || pipe2(out, O_CLOEXEC) != 0 ||
        pipe2(report, O_CLOEXEC) != 0 ||
        (split != 0 && pipe2(err, O_CLOEXEC) != 0)) {
        *status = errno;
        tool_close(&feed[0]);
        tool_close(&feed[1]);
        tool_close(&out[0]);
        tool_close(&out[1]);
        tool_close(&report[0]);
        tool_close(&report[1]);
        tool_close(&err[0]);
        tool_close(&err[1]);
        return result;
    }
    copy = fdn_alloc(arguments->length + 1);
    memcpy(copy, arguments->data, arguments->length);
    copy[arguments->length] = '\0';
    while (offset < arguments->length && entries < 255) {
        vector[entries++] = copy + offset;
        offset += strlen(copy + offset) + 1;
    }
    vector[entries] = NULL;
    held = fdn_alloc(environment->length + 1);
    memcpy(held, environment->data, environment->length);
    held[environment->length] = '\0';
    offset = 0;
    entries = 0;
    while (offset < environment->length && entries < 1023) {
        variables[entries++] = held + offset;
        offset += strlen(held + offset) + 1;
    }
    variables[entries] = NULL;
    child = fork();
    if (child == 0) {
        int code;
        if (dup2(feed[0], 0) < 0 || dup2(out[1], 1) < 0 ||
            dup2(split != 0 ? err[1] : out[1], 2) < 0) {
            _exit(127);
        }
        if (environment->length > 0) {
            (void)execvpe(program, vector, variables);
        } else {
            (void)execvp(program, vector);
        }
        code = errno;
        (void)!write(report[1], &code, sizeof(code));
        _exit(127);
    }
    failure = child < 0 ? errno : 0;
    fdn_dealloc(copy);
    fdn_dealloc(held);
    tool_close(&feed[0]);
    tool_close(&out[1]);
    tool_close(&err[1]);
    tool_close(&report[1]);
    if (child < 0) {
        tool_close(&feed[1]);
        tool_close(&out[0]);
        tool_close(&err[0]);
        tool_close(&report[0]);
        *status = failure;
        return result;
    }
    memset(&ignore, 0, sizeof(ignore));
    ignore.sa_handler = SIG_IGN;
    (void)sigaction(SIGPIPE, &ignore, &before);
    tool_nonblocking(feed[1]);
    tool_nonblocking(out[0]);
    if (err[0] >= 0) {
        tool_nonblocking(err[0]);
    }
    printed = fdn_alloc(limit > 0 ? (size_t)limit : 1);
    complained = fdn_alloc(limit > 0 ? (size_t)limit : 1);
    if (timeout > 0) {
        deadline = tool_now() + timeout;
    }
    if (input->length == 0) {
        tool_close(&feed[1]);
    }
    while (ended == 0) {
        struct pollfd watched[3];
        int count = 0;
        int wait_for = 20;
        if (feed[1] >= 0) {
            const ssize_t put = write(feed[1], input->data + fed,
                                      (size_t)(input->length - fed));
            if (put > 0) {
                fed += (uint64_t)put;
            }
            if (fed >= input->length ||
                (put < 0 && errno != EAGAIN && errno != EINTR)) {
                tool_close(&feed[1]);
            }
        }
        if (out[0] >= 0) {
            tool_drain(&out[0], printed, limit, &printed_count);
        }
        if (err[0] >= 0) {
            tool_drain(&err[0], complained, limit, &complained_count);
        }
        if (waited == 0) {
            int state = 0;
            const pid_t got = waitpid(child, &state, WNOHANG);
            if (got == child) {
                waited = 1;
                if (WIFEXITED(state)) {
                    *exit_status = WEXITSTATUS(state);
                } else if (WIFSIGNALED(state)) {
                    *exit_status = 128 + WTERMSIG(state);
                    *signal_number = WTERMSIG(state);
                }
                if (deadline == 0 || *timed_out == 0) {
                    deadline = tool_now() + TOOL_GRACE;
                }
            }
        }
        if (waited != 0 && out[0] < 0 && err[0] < 0) {
            ended = 1;
            break;
        }
        if (deadline != 0 && tool_now() >= deadline) {
            if (waited != 0) {
                ended = 1;
                break;
            }
            if (*timed_out == 0) {
                *timed_out = 1;
                (void)kill(child, SIGKILL);
                deadline = tool_now() + TOOL_GRACE;
            }
        }
        if (feed[1] >= 0) {
            watched[count].fd = feed[1];
            watched[count].events = POLLOUT;
            count += 1;
        }
        if (out[0] >= 0) {
            watched[count].fd = out[0];
            watched[count].events = POLLIN;
            count += 1;
        }
        if (err[0] >= 0) {
            watched[count].fd = err[0];
            watched[count].events = POLLIN;
            count += 1;
        }
        if (waited != 0 && count > 0) {
            wait_for = 100;
        }
        (void)poll(watched, (nfds_t)count, wait_for);
    }
    tool_close(&feed[1]);
    tool_close(&out[0]);
    tool_close(&err[0]);
    (void)sigaction(SIGPIPE, &before, NULL);
    if (read(report[0], &failure, sizeof(failure)) == (ssize_t)sizeof(failure)) {
        *status = failure != 0 ? failure : ENOENT;
    }
    tool_close(&report[0]);
    if (*status == 0) {
        const size_t total = (size_t)(printed_count + complained_count);
        char *joined = fdn_alloc(total + 1);
        memcpy(joined, printed, (size_t)printed_count);
        memcpy(joined + printed_count, complained, (size_t)complained_count);
        tool_clean((unsigned char *)joined, (size_t)printed_count);
        tool_clean((unsigned char *)joined + printed_count,
                   (size_t)complained_count);
        joined[total] = '\0';
        result.data = joined;
        result.length = total;
        result.owned = 1;
        *output_length = printed_count;
    }
    fdn_dealloc(printed);
    fdn_dealloc(complained);
    return result;
}

/* Returns the file a bare program name stands for in PATH, or the empty
 * text. A name with a slash stands for itself when it can be run. */
fdn_string linux_find_program(const fdn_string *name) {
    char wanted[TOOL_TEXT];
    char candidate[TOOL_TEXT * 2];
    const char *path = getenv("PATH");
    struct stat status;
    fdn_string result;
    char *copy;
    size_t length;
    if (name->length == 0 || name->length >= sizeof(wanted) ||
        memchr(name->data, 0, name->length) != NULL) {
        return fdn_string_static("", 0);
    }
    memcpy(wanted, name->data, name->length);
    wanted[name->length] = '\0';
    candidate[0] = '\0';
    if (strchr(wanted, '/') != NULL) {
        if (access(wanted, X_OK) == 0 && stat(wanted, &status) == 0 &&
            S_ISREG(status.st_mode)) {
            strcpy(candidate, wanted);
        }
    } else {
        if (path == NULL) {
            path = "/usr/sbin:/sbin:/usr/bin:/bin";
        }
        while (*path != '\0' && candidate[0] == '\0') {
            const char *end = strchr(path, ':');
            const size_t size = end != NULL ? (size_t)(end - path) : strlen(path);
            if (size > 0 && size < TOOL_TEXT) {
                memcpy(candidate, path, size);
                candidate[size] = '/';
                strcpy(candidate + size + 1, wanted);
                if (access(candidate, X_OK) != 0 ||
                    stat(candidate, &status) != 0 ||
                    !S_ISREG(status.st_mode)) {
                    candidate[0] = '\0';
                }
            }
            path += size;
            if (*path == ':') {
                path += 1;
            }
        }
    }
    length = strlen(candidate);
    if (length == 0) {
        return fdn_string_static("", 0);
    }
    copy = fdn_alloc(length + 1);
    memcpy(copy, candidate, length + 1);
    tool_clean((unsigned char *)copy, length);
    result.data = copy;
    result.length = length;
    result.owned = 1;
    return result;
}

int32_t linux_set_environment(const fdn_string *name,
                              const fdn_string *value) {
    char key[TOOL_TEXT];
    char *held;
    int code;
    if (name->length == 0 || name->length >= sizeof(key) ||
        memchr(name->data, 0, name->length) != NULL ||
        memchr(name->data, '=', name->length) != NULL ||
        memchr(value->data, 0, value->length) != NULL) {
        return EINVAL;
    }
    memcpy(key, name->data, name->length);
    key[name->length] = '\0';
    held = fdn_alloc(value->length + 1);
    memcpy(held, value->data, value->length);
    held[value->length] = '\0';
    code = setenv(key, held, 1) != 0 ? errno : 0;
    fdn_dealloc(held);
    return code;
}

extern char **environ;

/* Returns the environment of this program as it is now, each entry
 * followed by a NUL byte. */
fdn_string linux_environment(void) {
    fdn_string result;
    size_t total = 0;
    size_t offset = 0;
    char **entry;
    char *copy;
    for (entry = environ; entry != NULL && *entry != NULL; ++entry) {
        total += strlen(*entry) + 1;
    }
    copy = fdn_alloc(total + 1);
    for (entry = environ; entry != NULL && *entry != NULL; ++entry) {
        const size_t length = strlen(*entry);
        memcpy(copy + offset, *entry, length);
        tool_clean((unsigned char *)copy + offset, length);
        offset += length;
        copy[offset] = '\0';
        offset += 1;
    }
    copy[total] = '\0';
    result.data = copy;
    result.length = total;
    result.owned = 1;
    return result;
}
