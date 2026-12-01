#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/sched.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "foundation/library.h"

#define PROCESS_NUMBERS 64
#define PROCESS_SPARE 4

/* A NUL-separated text turned into a NULL-terminated vector. */
struct process_vector {
    char *text;
    char **items;
    size_t count;
};

static void process_vector_free(struct process_vector *vector) {
    free(vector->text);
    free(vector->items);
    vector->text = NULL;
    vector->items = NULL;
    vector->count = 0;
}

static int process_vector_from(const fdn_string *value,
                               struct process_vector *vector) {
    size_t entries = 0;
    size_t index;
    size_t start = 0;
    const size_t length = value == NULL ? 0 : value->length;
    vector->text = malloc(length + 1);
    if (vector->text == NULL) {
        return ENOMEM;
    }
    if (length > 0) {
        memcpy(vector->text, value->data, length);
    }
    vector->text[length] = '\0';
    for (index = 0; index < length; index++) {
        if (vector->text[index] == '\0') {
            entries++;
        }
    }
    if (length > 0 && vector->text[length - 1] != '\0') {
        entries++;
    }
    vector->items = calloc(entries + PROCESS_SPARE + 1, sizeof(char *));
    if (vector->items == NULL) {
        free(vector->text);
        vector->text = NULL;
        return ENOMEM;
    }
    vector->count = 0;
    for (index = 0; index <= length && vector->count < entries; index++) {
        if (vector->text[index] == '\0') {
            vector->items[vector->count++] = vector->text + start;
            start = index + 1;
        }
    }
    return 0;
}

/* Reads decimal numbers separated by spaces. Returns how many, or -1. */
static int process_numbers(const fdn_string *value, long *out, int limit) {
    int count = 0;
    size_t index = 0;
    const size_t length = value == NULL ? 0 : value->length;
    while (index < length) {
        long number = 0;
        int negative = 0;
        int digits = 0;
        while (index < length && value->data[index] == ' ') {
            index++;
        }
        if (index >= length) {
            break;
        }
        if (value->data[index] == '-') {
            negative = 1;
            index++;
        }
        while (index < length && value->data[index] >= '0' &&
               value->data[index] <= '9') {
            number = number * 10 + (value->data[index] - '0');
            digits++;
            index++;
        }
        if (digits == 0 || count >= limit ||
            (index < length && value->data[index] != ' ')) {
            return -1;
        }
        out[count++] = negative ? -number : number;
    }
    return count;
}

struct process_plan {
    const char *path;
    char **arguments;
    char **environment;
    const char *directory;
    int streams[3];
    int cgroup;
    int new_session;
    int has_identity;
    uid_t user;
    gid_t group;
    gid_t groups[PROCESS_NUMBERS];
    int group_count;
    int passed[PROCESS_NUMBERS];
    int passed_count;
    char *listen_process;
    int has_nice;
    int nice;
    int policy;
    int priority;
    int io_priority;
    int report;
};

static void process_fail(int report, int code) {
    const int32_t value = code;
    ssize_t written;
    do {
        written = write(report, &value, sizeof(value));
    } while (written < 0 && errno == EINTR);
    _exit(127);
}

static void process_reset_signals(void) {
    struct sigaction action;
    sigset_t none;
    int number;
    memset(&action, 0, sizeof(action));
    action.sa_handler = SIG_DFL;
    for (number = 1; number < NSIG; number++) {
        if (number != SIGKILL && number != SIGSTOP) {
            (void)sigaction(number, &action, NULL);
        }
    }
    sigemptyset(&none);
    (void)sigprocmask(SIG_SETMASK, &none, NULL);
}

struct process_sched {
    int nice;
    int io_priority;
    int policy;
    int priority;
};

static int process_sched_read(struct process_sched *sched) {
    struct sched_param param;
    long value;
    errno = 0;
    sched->nice = getpriority(PRIO_PROCESS, 0);
    if (errno != 0) {
        return -1;
    }
    value = syscall(SYS_ioprio_get, 1, 0);
    if (value < 0) {
        return -1;
    }
    sched->io_priority = (int)value;
    value = sched_getscheduler(0);
    if (value < 0 || sched_getparam(0, &param) != 0) {
        return -1;
    }
    sched->policy = (int)value & ~SCHED_RESET_ON_FORK;
    sched->priority = param.sched_priority;
    return 0;
}

static int process_sched_write(const struct process_sched *sched) {
    struct sched_param param;
    memset(&param, 0, sizeof(param));
    param.sched_priority = sched->priority;
    if (sched_setscheduler(0, sched->policy, &param) != 0 ||
        setpriority(PRIO_PROCESS, 0, sched->nice) != 0 ||
        syscall(SYS_ioprio_set, 1, 0, sched->io_priority) != 0) {
        return -1;
    }
    return 0;
}

/* Applies the scheduling asked for; a kernel that refuses any part of it
 * leaves the program with the scheduling it would have had. */
static void process_schedule(const struct process_plan *plan) {
    struct process_sched original;
    struct process_sched wanted;
    if (!plan->has_nice && plan->policy < 0 && plan->io_priority < 0) {
        return;
    }
    if (process_sched_read(&original) != 0) {
        return;
    }
    wanted = original;
    if (plan->has_nice) {
        wanted.nice = plan->nice;
    }
    if (plan->io_priority >= 0) {
        wanted.io_priority = plan->io_priority;
    }
    if (plan->policy >= 0) {
        wanted.policy = plan->policy;
        wanted.priority = plan->priority;
        if (plan->policy == SCHED_FIFO || plan->policy == SCHED_RR) {
            wanted.policy |= SCHED_RESET_ON_FORK;
        }
    }
    if (process_sched_write(&wanted) != 0) {
        (void)process_sched_write(&original);
    }
}

static void process_number_text(char *out, long value) {
    char digits[24];
    int count = 0;
    if (value == 0) {
        digits[count++] = '0';
    }
    while (value > 0) {
        digits[count++] = (char)('0' + value % 10);
        value /= 10;
    }
    while (count > 0) {
        *out++ = digits[--count];
    }
    *out = '\0';
}

static void process_keep_only(int first) {
    int descriptor;
    if (syscall(SYS_close_range, (unsigned int)first, ~0U, 4U) == 0) {
        return;
    }
    for (descriptor = first; descriptor < 4096; descriptor++) {
        const int flags = fcntl(descriptor, F_GETFD);
        if (flags >= 0) {
            (void)fcntl(descriptor, F_SETFD, flags | FD_CLOEXEC);
        }
    }
}

/* Runs in the new process, where only system calls are safe. */
static void process_child(struct process_plan *plan) {
    const int above = 3 + plan->passed_count + 8;
    int sources[3 + PROCESS_NUMBERS];
    int index;
    int report;
    process_reset_signals();
    report = fcntl(plan->report, F_DUPFD_CLOEXEC, above);
    if (report < 0) {
        _exit(127);
    }
    process_schedule(plan);
    if (plan->new_session) {
        (void)setsid();
    }
    if (plan->has_identity) {
        if (setgroups((size_t)plan->group_count, plan->groups) != 0 ||
            setgid(plan->group) != 0 || setuid(plan->user) != 0) {
            process_fail(report, errno);
        }
    }
    if (plan->directory[0] != '\0' && chdir(plan->directory) != 0) {
        process_fail(report, errno);
    }
    for (index = 0; index < 3; index++) {
        int source = plan->streams[index];
        if (source < 0) {
            source = open("/dev/null", O_RDWR | O_CLOEXEC);
        } else {
            source = fcntl(source, F_DUPFD_CLOEXEC, above);
        }
        if (source < 0) {
            process_fail(report, errno);
        }
        sources[index] = source;
    }
    for (index = 0; index < plan->passed_count; index++) {
        const int source = fcntl(plan->passed[index], F_DUPFD_CLOEXEC, above);
        if (source < 0) {
            process_fail(report, errno);
        }
        sources[3 + index] = source;
    }
    for (index = 0; index < 3 + plan->passed_count; index++) {
        if (dup2(sources[index], index) < 0) {
            process_fail(report, errno);
        }
    }
    process_keep_only(3 + plan->passed_count);
    if (plan->listen_process != NULL) {
        process_number_text(plan->listen_process, (long)getpid());
    }
    execve(plan->path, plan->arguments, plan->environment);
    process_fail(report, errno);
}

static pid_t process_fork(int cgroup) {
    struct clone_args arguments;
    if (cgroup < 0) {
        return fork();
    }
    memset(&arguments, 0, sizeof(arguments));
    arguments.flags = CLONE_INTO_CGROUP;
    arguments.exit_signal = SIGCHLD;
    arguments.cgroup = (uint64_t)cgroup;
    return (pid_t)syscall(SYS_clone3, &arguments, sizeof(arguments));
}

static char *process_setting(const char *name, const char *value,
                             size_t length, size_t room) {
    const size_t prefix = strlen(name);
    char *text = malloc(prefix + length + room + 1);
    if (text == NULL) {
        return NULL;
    }
    memcpy(text, name, prefix);
    if (length > 0) {
        memcpy(text + prefix, value, length);
    }
    text[prefix + length] = '\0';
    return text;
}

/* Starts a program. `streams` is "input output error cgroup", each a
 * descriptor or -1; `identity` is empty or "user group supplementary...";
 * `passed` lists the descriptors the program finds from 3 on, announced the
 * way socket activation does; `scheduling` is "hasnice nice policy priority
 * iopriority". Returns 0 and the process id, or an errno value. */
int32_t linux_process_start(const fdn_string *path,
                            const fdn_string *arguments,
                            const fdn_string *environment,
                            const fdn_string *directory,
                            const fdn_string *streams,
                            const fdn_string *identity,
                            const fdn_string *passed,
                            const fdn_string *passed_names,
                            const fdn_string *scheduling,
                            uint32_t new_session, int32_t *process) {
    struct process_plan plan;
    struct process_vector argv;
    struct process_vector envp;
    long numbers[PROCESS_NUMBERS + 2];
    char program[PATH_MAX];
    char folder[PATH_MAX];
    char count_text[24];
    char *listen[3] = {NULL, NULL, NULL};
    int report[2];
    int32_t failure = 0;
    ssize_t got;
    pid_t child;
    int count;
    int index;
    int status = 0;

    *process = 0;
    memset(&plan, 0, sizeof(plan));
    if (path == NULL || path->length == 0 || path->length >= sizeof(program) ||
        memchr(path->data, '\0', path->length) != NULL ||
        directory->length >= sizeof(folder) ||
        memchr(directory->data, '\0', directory->length) != NULL) {
        return EINVAL;
    }
    memcpy(program, path->data, path->length);
    program[path->length] = '\0';
    memcpy(folder, directory->data, directory->length);
    folder[directory->length] = '\0';
    plan.path = program;
    plan.directory = folder;
    plan.new_session = new_session != 0;

    if (process_numbers(streams, numbers, 4) != 4) {
        return EINVAL;
    }
    plan.streams[0] = (int)numbers[0];
    plan.streams[1] = (int)numbers[1];
    plan.streams[2] = (int)numbers[2];
    plan.cgroup = (int)numbers[3];

    count = process_numbers(identity, numbers, PROCESS_NUMBERS + 2);
    if (count < 0 || count == 1) {
        return EINVAL;
    }
    if (count >= 2) {
        plan.has_identity = 1;
        plan.user = (uid_t)numbers[0];
        plan.group = (gid_t)numbers[1];
        plan.group_count = count - 2;
        for (index = 2; index < count; index++) {
            plan.groups[index - 2] = (gid_t)numbers[index];
        }
    }

    count = process_numbers(passed, numbers, PROCESS_NUMBERS);
    if (count < 0) {
        return EINVAL;
    }
    plan.passed_count = count;
    for (index = 0; index < count; index++) {
        plan.passed[index] = (int)numbers[index];
    }

    if (process_numbers(scheduling, numbers, 5) != 5) {
        return EINVAL;
    }
    plan.has_nice = numbers[0] != 0;
    plan.nice = (int)numbers[1];
    plan.policy = (int)numbers[2];
    plan.priority = (int)numbers[3];
    plan.io_priority = (int)numbers[4];

    if (process_vector_from(arguments, &argv) != 0) {
        return ENOMEM;
    }
    if (argv.count == 0) {
        process_vector_free(&argv);
        return EINVAL;
    }
    if (process_vector_from(environment, &envp) != 0) {
        process_vector_free(&argv);
        return ENOMEM;
    }
    if (plan.passed_count > 0) {
        process_number_text(count_text, plan.passed_count);
        listen[0] = process_setting("LISTEN_PID=", "", 0, 24);
        listen[1] = process_setting("LISTEN_FDS=", count_text,
                                    strlen(count_text), 0);
        listen[2] = process_setting("LISTEN_FDNAMES=", passed_names->data,
                                    passed_names->length, 0);
        if (listen[0] == NULL || listen[1] == NULL || listen[2] == NULL) {
            failure = ENOMEM;
        } else {
            plan.listen_process = listen[0] + strlen("LISTEN_PID=");
            envp.items[envp.count++] = listen[0];
            envp.items[envp.count++] = listen[1];
            envp.items[envp.count++] = listen[2];
        }
    }
    plan.arguments = argv.items;
    plan.environment = envp.items;

    if (failure == 0 && pipe2(report, O_CLOEXEC) != 0) {
        failure = errno;
    }
    if (failure == 0) {
        plan.report = report[1];
        child = process_fork(plan.cgroup);
        if (child == 0) {
            process_child(&plan);
            _exit(127);
        }
        if (child < 0) {
            failure = errno;
            close(report[0]);
            close(report[1]);
        } else {
            int32_t reported = 0;
            close(report[1]);
            do {
                got = read(report[0], &reported, sizeof(reported));
            } while (got < 0 && errno == EINTR);
            close(report[0]);
            if (got == (ssize_t)sizeof(reported)) {
                while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
                }
                failure = reported != 0 ? reported : EIO;
            } else {
                *process = (int32_t)child;
            }
        }
    }
    free(listen[0]);
    free(listen[1]);
    free(listen[2]);
    process_vector_free(&argv);
    process_vector_free(&envp);
    return failure;
}

static void process_status(int status, int32_t *code, int32_t *signal_number) {
    *code = 0;
    *signal_number = 0;
    if (WIFSIGNALED(status)) {
        *signal_number = WTERMSIG(status);
    } else if (WIFEXITED(status)) {
        *code = WEXITSTATUS(status);
    }
}

/* Collects one child that ended. `process` is a child, or -1 for any; a zero
 * process id on return means none has ended yet, or none is left. */
int32_t linux_process_wait(int32_t process, uint32_t block, int32_t *ended,
                           int32_t *code, int32_t *signal_number) {
    int status = 0;
    pid_t found;
    *ended = 0;
    *code = 0;
    *signal_number = 0;
    do {
        found = waitpid((pid_t)process, &status, block != 0 ? 0 : WNOHANG);
    } while (found < 0 && errno == EINTR);
    if (found < 0) {
        return errno == ECHILD ? 0 : errno;
    }
    if (found > 0) {
        *ended = (int32_t)found;
        process_status(status, code, signal_number);
    }
    return 0;
}

int32_t linux_process_signal(int32_t process, int32_t number) {
    return kill((pid_t)process, number) == 0 ? 0 : errno;
}

/* Ends a process at once and hands its memory back without waiting for
 * it to be collected. */
int32_t linux_process_end(int32_t process) {
    const int descriptor = (int)syscall(SYS_pidfd_open, (pid_t)process, 0);
    int code = 0;
    if (descriptor < 0) {
        return kill((pid_t)process, SIGKILL) == 0 ? 0 : errno;
    }
    if (syscall(SYS_pidfd_send_signal, descriptor, SIGKILL, NULL, 0) != 0) {
        code = errno;
    } else {
        (void)syscall(SYS_process_mrelease, descriptor, 0);
    }
    close(descriptor);
    return code;
}

int32_t linux_process_group(int32_t process, int32_t *group) {
    const pid_t found = getpgid((pid_t)process);
    if (found < 0) {
        return errno;
    }
    *group = (int32_t)found;
    return 0;
}

int32_t linux_poller_open(int32_t *poller) {
    const int descriptor = epoll_create1(EPOLL_CLOEXEC);
    if (descriptor < 0) {
        return errno;
    }
    *poller = descriptor;
    return 0;
}

int32_t linux_poller_watch(int32_t poller, int32_t descriptor, uint64_t token) {
    struct epoll_event event;
    memset(&event, 0, sizeof(event));
    event.events = EPOLLIN;
    event.data.u64 = token;
    return epoll_ctl(poller, EPOLL_CTL_ADD, descriptor, &event) == 0 ? 0 : errno;
}

/* Watches a descriptor for an exceptional condition, as a pressure
 * trigger of the kernel raises. */
int32_t linux_poller_watch_urgent(int32_t poller, int32_t descriptor,
                                  uint64_t token) {
    struct epoll_event event;
    memset(&event, 0, sizeof(event));
    event.events = EPOLLPRI;
    event.data.u64 = token;
    return epoll_ctl(poller, EPOLL_CTL_ADD, descriptor, &event) == 0 ? 0 : errno;
}

/* Changes a watched descriptor to also report when it can take writes,
 * or to stop doing so. */
int32_t linux_poller_writable(int32_t poller, int32_t descriptor,
                              uint64_t token, int32_t on) {
    struct epoll_event event;
    memset(&event, 0, sizeof(event));
    event.events = on != 0 ? EPOLLIN | EPOLLOUT : EPOLLIN;
    event.data.u64 = token;
    return epoll_ctl(poller, EPOLL_CTL_MOD, descriptor, &event) == 0 ? 0 : errno;
}

int32_t linux_poller_forget(int32_t poller, int32_t descriptor) {
    return epoll_ctl(poller, EPOLL_CTL_DEL, descriptor, NULL) == 0 ? 0 : errno;
}

/* Waits for one watched descriptor. `ready` is 0 when the time ran out, 1
 * when there is something to read, 2 when the other side went away and 3
 * when it can take writes. */
int32_t linux_poller_wait(int32_t poller, int64_t milliseconds,
                          uint64_t *token, int32_t *ready) {
    struct epoll_event event;
    int count;
    int wait = -1;
    *token = 0;
    *ready = 0;
    if (milliseconds >= 0) {
        wait = milliseconds > INT_MAX ? INT_MAX : (int)milliseconds;
    }
    count = epoll_wait(poller, &event, 1, wait);
    if (count < 0) {
        return errno == EINTR ? 0 : errno;
    }
    if (count == 1) {
        *token = event.data.u64;
        if ((event.events & (EPOLLIN | EPOLLPRI)) != 0) {
            *ready = 1;
        } else if ((event.events & (EPOLLERR | EPOLLHUP)) == 0 &&
                   (event.events & EPOLLOUT) != 0) {
            *ready = 3;
        } else {
            *ready = 2;
        }
    }
    return 0;
}

/* Blocks the listed signals for the whole process and returns a descriptor
 * that becomes readable when one arrives. Call it before any thread starts. */
int32_t linux_signals_watch(const fdn_string *numbers, int32_t *descriptor) {
    long list[PROCESS_NUMBERS];
    sigset_t set;
    int index;
    int opened;
    const int count = process_numbers(numbers, list, PROCESS_NUMBERS);
    if (count <= 0) {
        return EINVAL;
    }
    sigemptyset(&set);
    for (index = 0; index < count; index++) {
        if (sigaddset(&set, (int)list[index]) != 0) {
            return EINVAL;
        }
    }
    if (sigprocmask(SIG_BLOCK, &set, NULL) != 0) {
        return errno;
    }
    opened = signalfd(-1, &set, SFD_CLOEXEC | SFD_NONBLOCK);
    if (opened < 0) {
        return errno;
    }
    *descriptor = opened;
    return 0;
}

/* Takes one pending signal; a zero number means none is waiting. */
int32_t linux_signals_next(int32_t descriptor, int32_t *number,
                           int32_t *sender) {
    struct signalfd_siginfo info;
    ssize_t got;
    *number = 0;
    *sender = 0;
    do {
        got = read(descriptor, &info, sizeof(info));
    } while (got < 0 && errno == EINTR);
    if (got < 0) {
        return errno == EAGAIN ? 0 : errno;
    }
    if (got == (ssize_t)sizeof(info)) {
        *number = (int32_t)info.ssi_signo;
        *sender = (int32_t)info.ssi_pid;
    }
    return 0;
}

int32_t linux_descriptor_pipe(int32_t *reader, int32_t *writer) {
    int ends[2];
    if (pipe2(ends, O_CLOEXEC) != 0) {
        return errno;
    }
    *reader = ends[0];
    *writer = ends[1];
    return 0;
}

int32_t linux_descriptor_socket_pair(int32_t *first, int32_t *second) {
    int ends[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, ends) != 0) {
        return errno;
    }
    *first = ends[0];
    *second = ends[1];
    return 0;
}

/* Opens a path as a descriptor. `access` is 0 to read, 1 to append creating
 * the file, 2 to read and write, 3 for a directory, 4 to write what is
 * already there, 5 to write a file emptied or created first. */
int32_t linux_descriptor_open(const fdn_string *path, int32_t access,
                              int32_t *descriptor) {
    char name[PATH_MAX];
    int flags = O_CLOEXEC;
    int opened;
    if (path->length >= sizeof(name) ||
        memchr(path->data, '\0', path->length) != NULL) {
        return ENAMETOOLONG;
    }
    memcpy(name, path->data, path->length);
    name[path->length] = '\0';
    if (access == 0) {
        flags |= O_RDONLY;
    } else if (access == 1) {
        flags |= O_WRONLY | O_APPEND | O_CREAT;
    } else if (access == 2) {
        flags |= O_RDWR;
    } else if (access == 3) {
        flags |= O_RDONLY | O_DIRECTORY;
    } else if (access == 4) {
        flags |= O_WRONLY;
    } else if (access == 5) {
        flags |= O_WRONLY | O_CREAT | O_TRUNC;
    } else {
        return EINVAL;
    }
    opened = open(name, flags, 0644);
    if (opened < 0) {
        return errno;
    }
    *descriptor = opened;
    return 0;
}

int32_t linux_descriptor_unblock(int32_t descriptor) {
    const int flags = fcntl(descriptor, F_GETFL);
    if (flags < 0 || fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) != 0) {
        return errno;
    }
    return 0;
}

int32_t linux_descriptor_block(int32_t descriptor) {
    const int flags = fcntl(descriptor, F_GETFL);
    if (flags < 0 || fcntl(descriptor, F_SETFL, flags & ~O_NONBLOCK) != 0) {
        return errno;
    }
    return 0;
}

/* Reads what is there, at most limit bytes. A count of zero with no error
 * is the end of the stream. */
int32_t linux_descriptor_read(int32_t descriptor, uint8_t *data,
                              uint64_t limit, uint64_t *count) {
    ssize_t got;
    *count = 0;
    do {
        got = read(descriptor, data, (size_t)limit);
    } while (got < 0 && errno == EINTR);
    if (got < 0) {
        return errno;
    }
    *count = (uint64_t)got;
    return 0;
}

int32_t linux_descriptor_write(int32_t descriptor, const uint8_t *data,
                               uint64_t length, uint64_t *count) {
    ssize_t put;
    *count = 0;
    do {
        put = write(descriptor, data, (size_t)length);
    } while (put < 0 && errno == EINTR);
    if (put < 0) {
        return errno;
    }
    *count = (uint64_t)put;
    return 0;
}

/* Writes bytes to a socket and hands one descriptor over with them. */
int32_t linux_descriptor_write_with(int32_t descriptor, const uint8_t *data,
                                    uint64_t length, int32_t passed,
                                    uint64_t *count) {
    struct iovec part;
    struct msghdr message;
    union {
        char bytes[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } control;
    struct cmsghdr *header;
    ssize_t put;
    *count = 0;
    memset(&message, 0, sizeof(message));
    memset(&control, 0, sizeof(control));
    part.iov_base = (void *)data;
    part.iov_len = (size_t)length;
    message.msg_iov = &part;
    message.msg_iovlen = 1;
    message.msg_control = control.bytes;
    message.msg_controllen = sizeof(control.bytes);
    header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), &passed, sizeof(int));
    do {
        put = sendmsg(descriptor, &message, MSG_NOSIGNAL);
    } while (put < 0 && errno == EINTR);
    if (put < 0) {
        return errno;
    }
    *count = (uint64_t)put;
    return 0;
}

/* Reads bytes from a socket and takes the first descriptor that came with
 * them; any other is closed. `passed` is -1 when none came. */
int32_t linux_descriptor_read_with(int32_t descriptor, uint8_t *data,
                                   uint64_t limit, int32_t *passed,
                                   uint64_t *count) {
    struct iovec part;
    struct msghdr message;
    union {
        char bytes[CMSG_SPACE(sizeof(int) * 16)];
        struct cmsghdr align;
    } control;
    struct cmsghdr *header;
    ssize_t got;
    *count = 0;
    *passed = -1;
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
    for (header = CMSG_FIRSTHDR(&message); header != NULL;
         header = CMSG_NXTHDR(&message, header)) {
        size_t index;
        size_t held;
        if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS) {
            continue;
        }
        held = (header->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (index = 0; index < held; index++) {
            int one;
            memcpy(&one, CMSG_DATA(header) + index * sizeof(int), sizeof(int));
            if (*passed < 0) {
                *passed = one;
            } else {
                (void)close(one);
            }
        }
    }
    *count = (uint64_t)got;
    return 0;
}

void linux_descriptor_close(int32_t descriptor) {
    if (descriptor >= 0) {
        (void)close(descriptor);
    }
}
