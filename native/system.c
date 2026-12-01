#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/klog.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/utsname.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "foundation/library.h"

#define LINUX_TEXT 4096

static int linux_text(const fdn_string *value, char *out, size_t size) {
    if (value == NULL || value->length >= size ||
        memchr(value->data, '\0', value->length) != NULL) {
        return ENAMETOOLONG;
    }
    memcpy(out, value->data, value->length);
    out[value->length] = '\0';
    return 0;
}

static int32_t linux_result(int status) {
    return status == 0 ? 0 : errno;
}

int32_t linux_mount(const fdn_string *source, const fdn_string *target,
                    const fdn_string *type, uint64_t flags,
                    const fdn_string *data) {
    char src[LINUX_TEXT];
    char dst[LINUX_TEXT];
    char kind[256];
    char options[LINUX_TEXT];
    if (linux_text(source, src, sizeof(src)) != 0 ||
        linux_text(target, dst, sizeof(dst)) != 0 ||
        linux_text(type, kind, sizeof(kind)) != 0 ||
        linux_text(data, options, sizeof(options)) != 0) {
        return ENAMETOOLONG;
    }
    return linux_result(mount(src, dst, kind[0] != '\0' ? kind : NULL,
                              (unsigned long)flags,
                              options[0] != '\0' ? options : NULL));
}

int32_t linux_unmount(const fdn_string *target, int32_t flags) {
    char dst[LINUX_TEXT];
    if (linux_text(target, dst, sizeof(dst)) != 0) {
        return ENAMETOOLONG;
    }
    return linux_result(umount2(dst, flags));
}

void linux_sync(void) {
    sync();
}

int32_t linux_reboot(uint32_t command) {
    return linux_result(reboot((int)command));
}

int32_t linux_make_node(const fdn_string *path, uint32_t mode, uint32_t major,
                        uint32_t minor) {
    char node[LINUX_TEXT];
    if (linux_text(path, node, sizeof(node)) != 0) {
        return ENAMETOOLONG;
    }
    return linux_result(mknod(node, (mode_t)mode, makedev(major, minor)));
}

int32_t linux_change_root(const fdn_string *path) {
    char root[LINUX_TEXT];
    if (linux_text(path, root, sizeof(root)) != 0) {
        return ENAMETOOLONG;
    }
    return linux_result(chroot(root));
}

int32_t linux_change_directory(const fdn_string *path) {
    char directory[LINUX_TEXT];
    if (linux_text(path, directory, sizeof(directory)) != 0) {
        return ENAMETOOLONG;
    }
    return linux_result(chdir(directory));
}

int32_t linux_standard_streams(const fdn_string *path) {
    char device[LINUX_TEXT];
    int descriptor;
    int target;
    if (linux_text(path, device, sizeof(device)) != 0) {
        return ENAMETOOLONG;
    }
    descriptor = open(device, O_RDWR | O_CLOEXEC);
    if (descriptor < 0) {
        return errno;
    }
    for (target = 0; target <= 2; ++target) {
        if (descriptor != target) {
            (void)dup3(descriptor, target, 0);
        }
    }
    if (descriptor > 2) {
        (void)close(descriptor);
    }
    return 0;
}

/* arguments holds the argument vector as NUL terminated entries. */
int32_t linux_execute(const fdn_string *path, const fdn_string *arguments) {
    char program[LINUX_TEXT];
    char *vector[256];
    char *copy;
    size_t offset = 0;
    size_t count = 0;
    if (linux_text(path, program, sizeof(program)) != 0 || arguments == NULL) {
        return ENAMETOOLONG;
    }
    copy = fdn_alloc(arguments->length + 1);
    memcpy(copy, arguments->data, arguments->length);
    copy[arguments->length] = '\0';
    while (offset < arguments->length && count < 255) {
        vector[count++] = copy + offset;
        offset += strlen(copy + offset) + 1;
    }
    vector[count] = NULL;
    (void)execv(program, vector);
    {
        const int failure = errno;
        fdn_dealloc(copy);
        return failure;
    }
}

int32_t linux_status(const fdn_string *path, int32_t follow, uint32_t *mode,
                     uint64_t *size, uint64_t *device, uint32_t *major,
                     uint32_t *minor) {
    char name[LINUX_TEXT];
    struct stat info;
    int status;
    if (linux_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    status = follow != 0 ? stat(name, &info) : lstat(name, &info);
    if (status != 0) {
        return errno;
    }
    *mode = (uint32_t)info.st_mode;
    *size = (uint64_t)info.st_size;
    *device = (uint64_t)info.st_dev;
    *major = major(info.st_rdev);
    *minor = minor(info.st_rdev);
    return 0;
}

int32_t linux_filesystem_magic(const fdn_string *path, uint64_t *magic) {
    char name[LINUX_TEXT];
    struct statfs info;
    if (linux_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    if (statfs(name, &info) != 0) {
        return errno;
    }
    *magic = (uint64_t)(unsigned long)info.f_type;
    return 0;
}

int32_t linux_change_mode(const fdn_string *path, uint32_t mode) {
    char name[LINUX_TEXT];
    if (linux_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    return linux_result(chmod(name, (mode_t)mode));
}

int32_t linux_symbolic_link(const fdn_string *target, const fdn_string *path) {
    char destination[LINUX_TEXT];
    char name[LINUX_TEXT];
    if (linux_text(target, destination, sizeof(destination)) != 0 ||
        linux_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    return linux_result(symlink(destination, name));
}

int32_t linux_hard_link(const fdn_string *source, const fdn_string *path) {
    char origin[LINUX_TEXT];
    char name[LINUX_TEXT];
    if (linux_text(source, origin, sizeof(origin)) != 0 ||
        linux_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    return linux_result(link(origin, name));
}

int32_t linux_file_number(const fdn_string *path, uint64_t *number) {
    char name[LINUX_TEXT];
    struct stat info;
    if (linux_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    if (stat(name, &info) != 0) {
        return errno;
    }
    *number = (uint64_t)info.st_ino;
    return 0;
}

int32_t linux_sync_file(const fdn_string *path) {
    char name[LINUX_TEXT];
    int descriptor;
    int status;
    if (linux_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    descriptor = open(name, O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) {
        return errno;
    }
    status = fsync(descriptor) != 0 && errno != EINVAL && errno != ENOTSUP ? errno : 0;
    close(descriptor);
    return status;
}

static fdn_string linux_owned_text(const char *source, size_t length) {
    fdn_string value;
    char *copy = fdn_alloc(length + 1);
    size_t index;
    for (index = 0; index < length; ++index) {
        const unsigned char byte = (unsigned char)source[index];
        copy[index] = (byte == 0 || byte >= 0x80) ? '?' : (char)byte;
    }
    copy[length] = '\0';
    value.data = copy;
    value.length = length;
    value.owned = 1;
    return value;
}

/* Returns where a symbolic link points, or the empty text with a code. */
fdn_string linux_read_link(const fdn_string *path, int32_t *code) {
    char name[LINUX_TEXT];
    char target[LINUX_TEXT];
    ssize_t length;
    *code = 0;
    if (linux_text(path, name, sizeof(name)) != 0) {
        *code = ENAMETOOLONG;
        return fdn_string_static("", 0);
    }
    length = readlink(name, target, sizeof(target));
    if (length < 0) {
        *code = errno;
        return fdn_string_static("", 0);
    }
    if ((size_t)length >= sizeof(target)) {
        *code = ENAMETOOLONG;
        return fdn_string_static("", 0);
    }
    return linux_owned_text(target, (size_t)length);
}

/* Returns the path with every symbolic link followed. */
fdn_string linux_resolve_path(const fdn_string *path, int32_t *code) {
    char name[LINUX_TEXT];
    char resolved[PATH_MAX];
    *code = 0;
    if (linux_text(path, name, sizeof(name)) != 0) {
        *code = ENAMETOOLONG;
        return fdn_string_static("", 0);
    }
    if (realpath(name, resolved) == NULL) {
        *code = errno;
        return fdn_string_static("", 0);
    }
    return linux_owned_text(resolved, strlen(resolved));
}

static int linux_valid_utf8(const unsigned char *text, size_t length) {
    size_t index = 0;
    while (index < length) {
        unsigned char lead = text[index];
        size_t more = lead < 0x80 ? 0 : (lead >> 5) == 6 ? 1 : (lead >> 4) == 14 ? 2
                                    : (lead >> 3) == 30 ? 3 : 4;
        if (more == 4 || index + more >= length + (more == 0)) {
            return 0;
        }
        for (size_t step = 1; step <= more; step++) {
            if ((text[index + step] >> 6) != 2) {
                return 0;
            }
        }
        index += more + 1;
    }
    return 1;
}

/* Returns the names of the directories inside a directory, a NUL byte
   after each, in the order the kernel lists them. Symbolic links are not
   followed, and a name that is not UTF-8 is left out. */
fdn_string linux_subdirectories(const fdn_string *path, int32_t *code) {
    char name[LINUX_TEXT];
    *code = 0;
    if (linux_text(path, name, sizeof(name)) != 0) {
        *code = ENAMETOOLONG;
        return fdn_string_static("", 0);
    }
    DIR *directory = opendir(name);
    if (directory == NULL) {
        *code = errno;
        return fdn_string_static("", 0);
    }
    size_t capacity = 1024;
    size_t length = 0;
    char *names = malloc(capacity);
    if (names == NULL) {
        closedir(directory);
        *code = ENOMEM;
        return fdn_string_static("", 0);
    }
    struct dirent *entry;
    while ((entry = readdir(directory)) != NULL) {
        const char *child = entry->d_name;
        if (strcmp(child, ".") == 0 || strcmp(child, "..") == 0) {
            continue;
        }
        int is_directory = entry->d_type == DT_DIR;
        if (entry->d_type == DT_UNKNOWN) {
            struct stat status;
            is_directory = fstatat(dirfd(directory), child, &status, AT_SYMLINK_NOFOLLOW) == 0 &&
                           S_ISDIR(status.st_mode);
        }
        size_t size = strlen(child);
        if (!is_directory || !linux_valid_utf8((const unsigned char *)child, size)) {
            continue;
        }
        if (length + size + 2 > capacity) {
            capacity = (length + size + 2) * 2;
            char *grown = realloc(names, capacity);
            if (grown == NULL) {
                free(names);
                closedir(directory);
                *code = ENOMEM;
                return fdn_string_static("", 0);
            }
            names = grown;
        }
        memcpy(names + length, child, size);
        names[length + size] = '\0';
        length += size + 1;
    }
    closedir(directory);
    fdn_string value;
    char *copy = fdn_alloc(length + 1);
    memcpy(copy, names, length);
    copy[length] = '\0';
    free(names);
    value.data = copy;
    value.length = length;
    value.owned = 1;
    return value;
}

fdn_string linux_kernel_release(void) {
    struct utsname name;
    if (uname(&name) != 0) {
        return fdn_string_static("", 0);
    }
    return linux_owned_text(name.release, strlen(name.release));
}

/* Returns the name this program was started under, as its caller wrote
 * it: the first word of its command line. */
fdn_string linux_invoked_as(void) {
    const char *name = program_invocation_name;
    if (name == NULL) {
        return fdn_string_static("", 0);
    }
    return linux_owned_text(name, strlen(name));
}

fdn_string linux_kernel_name(void) {
    struct utsname name;
    if (uname(&name) != 0) {
        return fdn_string_static("", 0);
    }
    return linux_owned_text(name.sysname, strlen(name.sysname));
}

fdn_string linux_kernel_version(void) {
    struct utsname name;
    if (uname(&name) != 0) {
        return fdn_string_static("", 0);
    }
    return linux_owned_text(name.version, strlen(name.version));
}

fdn_string linux_host_name(void) {
    char name[256];
    if (gethostname(name, sizeof(name)) != 0) {
        return fdn_string_static("", 0);
    }
    name[sizeof(name) - 1] = '\0';
    return linux_owned_text(name, strlen(name));
}

int32_t linux_set_host_name(const fdn_string *name) {
    return sethostname(name->data, name->length) != 0 ? errno : 0;
}

/* Reads until the buffer is full or the file ends; returns the bytes read,
 * or -1 with errno set. */
static ssize_t linux_read_full(int descriptor, char *out, size_t size) {
    size_t done = 0;
    while (done < size) {
        const ssize_t got = read(descriptor, out + done, size - done);
        if (got < 0) {
            return -1;
        }
        if (got == 0) {
            break;
        }
        done += (size_t)got;
    }
    return (ssize_t)done;
}

/* Tells whether two files hold the same bytes. */
int32_t linux_same_content(const fdn_string *first, const fdn_string *second,
                           int32_t *same) {
    char one[LINUX_TEXT];
    char two[LINUX_TEXT];
    char left[32768];
    char right[32768];
    int a;
    int b;
    int status = 0;
    *same = 0;
    if (linux_text(first, one, sizeof(one)) != 0 ||
        linux_text(second, two, sizeof(two)) != 0) {
        return ENAMETOOLONG;
    }
    a = open(one, O_RDONLY | O_CLOEXEC);
    if (a < 0) {
        return errno;
    }
    b = open(two, O_RDONLY | O_CLOEXEC);
    if (b < 0) {
        status = errno;
        close(a);
        return status;
    }
    for (;;) {
        const ssize_t got = linux_read_full(a, left, sizeof(left));
        const ssize_t other = got < 0 ? -1
                                      : linux_read_full(b, right, sizeof(right));
        if (got < 0 || other < 0) {
            status = errno;
            break;
        }
        if (got != other || memcmp(left, right, (size_t)got) != 0) {
            break;
        }
        if (got == 0) {
            *same = 1;
            break;
        }
    }
    close(a);
    close(b);
    return status;
}

/* Copies up to limit bytes from one open file to another and tells how
 * many went across; none means the first one ended. */
int32_t linux_copy_some(int32_t from, int32_t to, uint64_t limit,
                        uint64_t *count) {
    char block[65536];
    *count = 0;
    while (*count < limit) {
        const uint64_t left = limit - *count;
        const size_t want = left < sizeof(block) ? (size_t)left : sizeof(block);
        ssize_t got = read(from, block, want);
        ssize_t done = 0;
        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (got < 0) {
            return errno;
        }
        if (got == 0) {
            break;
        }
        while (done < got) {
            const ssize_t put = write(to, block + done, (size_t)(got - done));
            if (put < 0 && errno == EINTR) {
                continue;
            }
            if (put < 0) {
                return errno;
            }
            done += put;
        }
        *count += (uint64_t)got;
    }
    return 0;
}

/* Removes a directory that holds nothing. */
int32_t linux_remove_empty_directory(const fdn_string *path) {
    char name[LINUX_TEXT];
    if (linux_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    return rmdir(name) != 0 ? errno : 0;
}

int32_t linux_sync_descriptor(int32_t descriptor) {
    return fsync(descriptor) != 0 ? errno : 0;
}

int32_t linux_duplicate_descriptor(int32_t descriptor, int32_t *out) {
    const int copy = fcntl(descriptor, F_DUPFD_CLOEXEC, 3);
    *out = -1;
    if (copy < 0) {
        return errno;
    }
    *out = copy;
    return 0;
}

/* Copies the bytes of a file into a new file with the given mode. */
int32_t linux_copy_file(const fdn_string *from, const fdn_string *to,
                        uint32_t mode) {
    char source[LINUX_TEXT];
    char target[LINUX_TEXT];
    char block[65536];
    int in;
    int out;
    int status = 0;
    if (linux_text(from, source, sizeof(source)) != 0 ||
        linux_text(to, target, sizeof(target)) != 0) {
        return ENAMETOOLONG;
    }
    in = open(source, O_RDONLY | O_CLOEXEC);
    if (in < 0) {
        return errno;
    }
    out = open(target, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (out < 0) {
        status = errno;
        close(in);
        return status;
    }
    while (status == 0) {
        ssize_t got = read(in, block, sizeof(block));
        ssize_t done = 0;
        if (got < 0) {
            status = errno;
        }
        if (got <= 0) {
            break;
        }
        while (done < got) {
            ssize_t put = write(out, block + done, (size_t)(got - done));
            if (put < 0) {
                status = errno;
                break;
            }
            done += put;
        }
    }
    if (status == 0 && fchmod(out, (mode_t)mode) != 0) {
        status = errno;
    }
    close(in);
    if (close(out) != 0 && status == 0) {
        status = errno;
    }
    return status;
}

/* Returns the abbreviation of the local time zone in force at a time, such
 * as CET or CEST. */
fdn_string linux_zone_name(int64_t seconds) {
    struct tm broken;
    const time_t stamp = (time_t)seconds;
    tzset();
    if (localtime_r(&stamp, &broken) == NULL || broken.tm_zone == NULL) {
        return fdn_string_static("", 0);
    }
    return linux_owned_text(broken.tm_zone, strlen(broken.tm_zone));
}

int32_t linux_utc_time(int64_t seconds, int64_t *year, int64_t *month,
                       int64_t *day, int64_t *hour, int64_t *minute,
                       int64_t *second, int64_t *weekday) {
    struct tm broken;
    const time_t stamp = (time_t)seconds;
    if (gmtime_r(&stamp, &broken) == NULL) {
        return errno != 0 ? errno : EINVAL;
    }
    *year = broken.tm_year + 1900;
    *month = broken.tm_mon + 1;
    *day = broken.tm_mday;
    *hour = broken.tm_hour;
    *minute = broken.tm_min;
    *second = broken.tm_sec;
    *weekday = broken.tm_wday;
    return 0;
}

int32_t linux_utc_stamp(int64_t year, int64_t month, int64_t day,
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
    errno = 0;
    stamp = timegm(&broken);
    if (stamp == (time_t)-1 && errno != 0) {
        return errno;
    }
    *seconds = (int64_t)stamp;
    return 0;
}

int32_t linux_set_clock(int64_t seconds, int64_t nanoseconds) {
    struct timespec moment;
    moment.tv_sec = (time_t)seconds;
    moment.tv_nsec = (long)nanoseconds;
    return clock_settime(CLOCK_REALTIME, &moment) != 0 ? errno : 0;
}

uint64_t linux_clock_microseconds(void) {
    struct timespec moment;
    if (clock_gettime(CLOCK_REALTIME, &moment) != 0 || moment.tv_sec < 0) {
        return 0;
    }
    return (uint64_t)moment.tv_sec * 1000000u +
           (uint64_t)moment.tv_nsec / 1000u;
}

/* Makes the C library read the time zone of the system again. It keeps the
 * zone it read first for as long as TZ does not change, so TZ is changed
 * and put back. */
void linux_reload_zone(void) {
    const char *current = getenv("TZ");
    char *kept = current != NULL ? strdup(current) : NULL;
    setenv("TZ", "UTC0", 1);
    tzset();
    if (kept != NULL) {
        setenv("TZ", kept, 1);
        free(kept);
    } else {
        unsetenv("TZ");
    }
    tzset();
}

fdn_string linux_machine(void) {
    struct utsname name;
    if (uname(&name) != 0) {
        return fdn_string_static("", 0);
    }
    return linux_owned_text(name.machine, strlen(name.machine));
}

/* Counts the processors this process may run on, at least one. */
uint64_t linux_processors(void) {
    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof(set), &set) != 0) {
        return 1;
    }
    const int count = CPU_COUNT(&set);
    return count > 0 ? (uint64_t)count : 1;
}

/* Returns the tail of the kernel log, at most limit bytes, as ASCII. */
fdn_string linux_kernel_log(uint64_t limit) {
    const int total = klogctl(10, NULL, 0);
    char *buffer;
    int length;
    fdn_string value;
    size_t start = 0;
    if (total <= 0) {
        return fdn_string_static("", 0);
    }
    buffer = fdn_alloc((size_t)total);
    length = klogctl(3, buffer, total);
    if (length <= 0) {
        fdn_dealloc(buffer);
        return fdn_string_static("", 0);
    }
    if ((uint64_t)length > limit) {
        start = (size_t)length - (size_t)limit;
    }
    value = linux_owned_text(buffer + start, (size_t)length - start);
    fdn_dealloc(buffer);
    return value;
}

int32_t linux_open(const fdn_string *path, int32_t flags, int32_t *descriptor) {
    char name[LINUX_TEXT];
    int opened;
    if (linux_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    opened = open(name, flags | O_CLOEXEC);
    if (opened < 0) {
        return errno;
    }
    *descriptor = opened;
    return 0;
}

void linux_close(int32_t descriptor) {
    (void)close(descriptor);
}

int64_t linux_read_at(int32_t descriptor, uint8_t *buffer, uint64_t length,
                      uint64_t offset) {
    const ssize_t count = pread(descriptor, buffer, (size_t)length,
                                (off_t)offset);
    return count < 0 ? -(int64_t)errno : (int64_t)count;
}

int64_t linux_write_at(int32_t descriptor, const uint8_t *buffer,
                       uint64_t length, uint64_t offset) {
    const ssize_t count = pwrite(descriptor, buffer, (size_t)length,
                                 (off_t)offset);
    return count < 0 ? -(int64_t)errno : (int64_t)count;
}

int32_t linux_control(int32_t descriptor, uint64_t request, uint8_t *argument) {
    return ioctl(descriptor, (unsigned long)request, argument) < 0 ? errno : 0;
}

int32_t linux_control_value(int32_t descriptor, uint64_t request,
                            uint64_t value, int64_t *result) {
    const int status = ioctl(descriptor, (unsigned long)request,
                             (unsigned long)value);
    if (status < 0) {
        return errno;
    }
    *result = status;
    return 0;
}

int32_t linux_control_read64(int32_t descriptor, uint64_t request,
                             uint64_t *value) {
    return ioctl(descriptor, (unsigned long)request, value) < 0 ? errno : 0;
}

int32_t linux_fsync(int32_t descriptor) {
    return linux_result(fsync(descriptor));
}

uint32_t linux_user(void) {
    return (uint32_t)getuid();
}

uint32_t linux_effective_user(void) {
    return (uint32_t)geteuid();
}

/* Reads up to length bytes at offset into fresh storage owned by the caller,
 * to be released with linux_release. Returns NULL and sets *status on error. */
uint8_t *linux_read_range(const fdn_string *path, uint64_t offset,
                          uint64_t length, uint64_t *count, int32_t *status) {
    char name[LINUX_TEXT];
    uint8_t *buffer;
    uint64_t done = 0;
    int descriptor;
    *count = 0;
    *status = 0;
    if (linux_text(path, name, sizeof(name)) != 0) {
        *status = ENAMETOOLONG;
        return NULL;
    }
    descriptor = open(name, O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) {
        *status = errno;
        return NULL;
    }
    buffer = fdn_alloc(length > 0 ? (size_t)length : 1);
    while (done < length) {
        const ssize_t got = pread(descriptor, buffer + done,
                                  (size_t)(length - done),
                                  (off_t)(offset + done));
        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (got < 0) {
            *status = errno;
            break;
        }
        if (got == 0) {
            break;
        }
        done += (uint64_t)got;
    }
    (void)close(descriptor);
    if (*status != 0) {
        fdn_dealloc(buffer);
        return NULL;
    }
    *count = done;
    return buffer;
}

void linux_release(uint8_t *buffer) {
    fdn_dealloc(buffer);
}

uint8_t *linux_buffer(uint64_t size) {
    uint8_t *buffer = fdn_alloc(size > 0 ? (size_t)size : 1);
    memset(buffer, 0, (size_t)size);
    return buffer;
}

void linux_pause(uint64_t milliseconds) {
    struct timespec wait;
    wait.tv_sec = (time_t)(milliseconds / 1000);
    wait.tv_nsec = (long)(milliseconds % 1000) * 1000000L;
    while (nanosleep(&wait, &wait) != 0 && errno == EINTR) {
    }
}

int32_t linux_load_module(const fdn_string *path, const fdn_string *parameters) {
    char name[LINUX_TEXT];
    char options[LINUX_TEXT];
    int descriptor;
    long status;
    int failure = 0;
    if (linux_text(path, name, sizeof(name)) != 0 ||
        linux_text(parameters, options, sizeof(options)) != 0) {
        return ENAMETOOLONG;
    }
    descriptor = open(name, O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) {
        return errno;
    }
    status = syscall(SYS_finit_module, descriptor, options, 0);
    if (status != 0) {
        failure = errno;
    }
    (void)close(descriptor);
    return failure;
}

struct linux_nvme_admin {
    uint8_t opcode;
    uint8_t flags;
    uint16_t reserved;
    uint32_t nsid;
    uint32_t cdw2;
    uint32_t cdw3;
    uint64_t metadata;
    uint64_t address;
    uint32_t metadata_length;
    uint32_t data_length;
    uint32_t cdw10;
    uint32_t cdw11;
    uint32_t cdw12;
    uint32_t cdw13;
    uint32_t cdw14;
    uint32_t cdw15;
    uint32_t timeout_ms;
    uint32_t result;
};

/* Reads the 512 byte SMART log of an NVMe controller into fresh storage,
 * released with linux_release. Returns NULL and sets *status on failure. */
uint8_t *linux_nvme_health(const fdn_string *path, int32_t *status) {
    char name[LINUX_TEXT];
    struct linux_nvme_admin command;
    uint8_t *buffer;
    int descriptor;
    *status = 0;
    if (linux_text(path, name, sizeof(name)) != 0) {
        *status = ENAMETOOLONG;
        return NULL;
    }
    descriptor = open(name, O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) {
        *status = errno;
        return NULL;
    }
    buffer = fdn_alloc(512);
    memset(buffer, 0, 512);
    memset(&command, 0, sizeof(command));
    command.opcode = 0x02;
    command.nsid = 0xffffffffU;
    command.address = (uint64_t)(uintptr_t)buffer;
    command.data_length = 512;
    command.cdw10 = ((512U / 4U - 1U) << 16) | 0x02U;
    command.timeout_ms = 2000;
    if (ioctl(descriptor, 0xC0484E41UL, &command) < 0) {
        *status = errno;
    }
    (void)close(descriptor);
    if (*status != 0) {
        fdn_dealloc(buffer);
        return NULL;
    }
    return buffer;
}

/* Runs a program with this process's standard streams and waits for it.
 * arguments is the argument vector as NUL terminated entries. Returns the
 * exit status, 128 plus the signal number, or a negative errno. */
int32_t linux_run_attached(const fdn_string *path, const fdn_string *arguments) {
    char program[LINUX_TEXT];
    char *vector[256];
    char *copy;
    size_t offset = 0;
    size_t count = 0;
    pid_t child;
    int status = 0;
    if (linux_text(path, program, sizeof(program)) != 0 || arguments == NULL) {
        return -ENAMETOOLONG;
    }
    copy = fdn_alloc(arguments->length + 1);
    memcpy(copy, arguments->data, arguments->length);
    copy[arguments->length] = '\0';
    while (offset < arguments->length && count < 255) {
        vector[count++] = copy + offset;
        offset += strlen(copy + offset) + 1;
    }
    vector[count] = NULL;
    child = fork();
    if (child < 0) {
        const int failure = errno;
        fdn_dealloc(copy);
        return -failure;
    }
    if (child == 0) {
        (void)execv(program, vector);
        _exit(127);
    }
    fdn_dealloc(copy);
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) {
            return -errno;
        }
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    return WEXITSTATUS(status);
}

/* Runs a program, feeds it input on standard input and collects standard
 * output followed by standard error, at most limit bytes. arguments is the
 * argument vector as NUL terminated entries. Returns storage to be released
 * with linux_release and sets *exit_status to the exit status or 128 plus
 * the signal number. Returns NULL and sets *status on error. The input must
 * fit a pipe buffer, since it is written before any output is read. */
uint8_t *linux_run_fed(const fdn_string *path, const fdn_string *arguments,
                       const uint8_t *input, uint64_t input_length,
                       uint64_t limit, uint64_t *count, int32_t *exit_status,
                       int32_t *status) {
    char program[LINUX_TEXT];
    char *vector[256];
    char *copy;
    uint8_t *buffer;
    size_t offset = 0;
    size_t entries = 0;
    int feed[2];
    int collect[2];
    pid_t child;
    int waited = 0;
    uint64_t done = 0;
    *count = 0;
    *exit_status = 0;
    *status = 0;
    if (linux_text(path, program, sizeof(program)) != 0 || arguments == NULL ||
        input_length > 4096) {
        *status = EINVAL;
        return NULL;
    }
    if (pipe2(feed, O_CLOEXEC) != 0) {
        *status = errno;
        return NULL;
    }
    if (pipe2(collect, O_CLOEXEC) != 0) {
        *status = errno;
        close(feed[0]);
        close(feed[1]);
        return NULL;
    }
    copy = fdn_alloc(arguments->length + 1);
    memcpy(copy, arguments->data, arguments->length);
    copy[arguments->length] = '\0';
    while (offset < arguments->length && entries < 255) {
        vector[entries++] = copy + offset;
        offset += strlen(copy + offset) + 1;
    }
    vector[entries] = NULL;
    child = fork();
    if (child < 0) {
        *status = errno;
        fdn_dealloc(copy);
        close(feed[0]);
        close(feed[1]);
        close(collect[0]);
        close(collect[1]);
        return NULL;
    }
    if (child == 0) {
        if (dup2(feed[0], 0) < 0 || dup2(collect[1], 1) < 0 ||
            dup2(collect[1], 2) < 0) {
            _exit(127);
        }
        (void)execv(program, vector);
        _exit(127);
    }
    fdn_dealloc(copy);
    close(feed[0]);
    close(collect[1]);
    while (done < input_length) {
        ssize_t written = write(feed[1], input + done, (size_t)(input_length - done));
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            break;
        }
        done += (uint64_t)written;
    }
    close(feed[1]);
    buffer = fdn_alloc(limit > 0 ? (size_t)limit : 1);
    for (;;) {
        uint8_t spill[4096];
        const int room = *count < limit;
        ssize_t got = read(collect[0], room ? buffer + *count : spill,
                           room ? (size_t)(limit - *count) : sizeof(spill));
        if (got < 0 && errno == EINTR) {
            continue;
        }
        if (got <= 0) {
            break;
        }
        if (room) {
            *count += (uint64_t)got;
        }
    }
    close(collect[0]);
    while (waitpid(child, &waited, 0) < 0) {
        if (errno != EINTR) {
            *status = errno;
            fdn_dealloc(buffer);
            return NULL;
        }
    }
    *exit_status = WIFSIGNALED(waited) ? 128 + WTERMSIG(waited) : WEXITSTATUS(waited);
    return buffer;
}

/* Reports the bytes an unprivileged process may still write under path. */
int32_t linux_free_space(const fdn_string *path, uint64_t *bytes) {
    char name[LINUX_TEXT];
    struct statfs info;
    if (linux_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    if (statfs(name, &info) != 0) {
        return errno;
    }
    *bytes = (uint64_t)info.f_bavail * (uint64_t)info.f_bsize;
    return 0;
}

/* Changes the owner and group of a file; -1 leaves one of them alone. */
int32_t linux_change_owner(const fdn_string *path, int64_t user, int64_t group) {
    char name[LINUX_TEXT];
    if (linux_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    return linux_result(chown(name, (uid_t)user, (gid_t)group));
}

/* Changes the owner and group of a path itself, never of what a symbolic
 * link points at; -1 leaves one of them alone. */
int32_t linux_change_link_owner(const fdn_string *path, int64_t user, int64_t group) {
    char name[LINUX_TEXT];
    if (linux_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    return linux_result(lchown(name, (uid_t)user, (gid_t)group));
}

/* Reports the owner and group of the file a path leads to. */
int32_t linux_owner(const fdn_string *path, uint32_t *user, uint32_t *group) {
    char name[LINUX_TEXT];
    struct stat info;
    if (linux_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    if (stat(name, &info) != 0) {
        return errno;
    }
    *user = (uint32_t)info.st_uid;
    *group = (uint32_t)info.st_gid;
    return 0;
}

/* Reports the user at the other end of a connected Unix socket. The handle
 * is the runtime's connection, whose first member is the socket. */
int32_t linux_peer_user(uint64_t handle, uint32_t *user) {
    const int *descriptor = (const int *)(uintptr_t)handle;
    struct ucred peer;
    socklen_t length = sizeof(peer);
    if (descriptor == NULL) {
        return EBADF;
    }
    if (getsockopt(*descriptor, SOL_SOCKET, SO_PEERCRED, &peer, &length) != 0) {
        return errno;
    }
    *user = (uint32_t)peer.uid;
    return 0;
}

uint32_t linux_process(void) {
    return (uint32_t)getpid();
}

/* Creates or truncates a file and writes the bytes with one write call, as
 * efivarfs requires. */
int32_t linux_write_whole(const fdn_string *path, const uint8_t *data,
                          uint64_t length) {
    char name[LINUX_TEXT];
    int descriptor;
    ssize_t written;
    int failure = 0;
    if (linux_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    descriptor = open(name, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    if (descriptor < 0) {
        return errno;
    }
    written = write(descriptor, data, (size_t)length);
    if (written < 0) {
        failure = errno;
    } else if ((uint64_t)written != length) {
        failure = EIO;
    }
    if (close(descriptor) != 0 && failure == 0) {
        failure = errno;
    }
    return failure;
}

/* Writes the bytes at an offset of a file, creating the file when absent. */
int32_t linux_write_range(const fdn_string *path, uint64_t offset,
                          const uint8_t *data, uint64_t length) {
    char name[LINUX_TEXT];
    int descriptor;
    uint64_t done = 0;
    int failure = 0;
    if (linux_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    descriptor = open(name, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    if (descriptor < 0) {
        return errno;
    }
    while (done < length && failure == 0) {
        ssize_t written = pwrite(descriptor, data + done, (size_t)(length - done),
                                 (off_t)(offset + done));
        if (written < 0 && errno != EINTR) {
            failure = errno;
        } else if (written == 0) {
            failure = EIO;
        } else if (written > 0) {
            done += (uint64_t)written;
        }
    }
    if (close(descriptor) != 0 && failure == 0) {
        failure = errno;
    }
    return failure;
}

/* Clears the immutable attribute efivarfs sets on a variable. */
int32_t linux_clear_immutable(const fdn_string *path) {
    char name[LINUX_TEXT];
    int descriptor;
    int flags = 0;
    if (linux_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    descriptor = open(name, O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) {
        return errno;
    }
    if (ioctl(descriptor, 0x80086601UL, &flags) == 0) {
        flags &= ~0x00000010;
        (void)ioctl(descriptor, 0x40086602UL, &flags);
    }
    (void)close(descriptor);
    return 0;
}
