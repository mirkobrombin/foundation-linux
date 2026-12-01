#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>

#include "foundation/library.h"

/* Reads from a place in a file without moving where the next read starts. */
int32_t linux_descriptor_read_at(int32_t descriptor, uint8_t *data,
                                 uint64_t limit, uint64_t offset,
                                 uint64_t *count) {
    ssize_t got;
    *count = 0;
    do {
        got = pread(descriptor, data, (size_t)limit, (off_t)offset);
    } while (got < 0 && errno == EINTR);
    if (got < 0) {
        return errno;
    }
    *count = (uint64_t)got;
    return 0;
}

int32_t linux_descriptor_seek_end(int32_t descriptor) {
    return lseek(descriptor, 0, SEEK_END) < 0 ? errno : 0;
}

int32_t linux_descriptor_sync_data(int32_t descriptor) {
    return fdatasync(descriptor) != 0 ? errno : 0;
}

int32_t linux_descriptor_empty(int32_t descriptor) {
    if (ftruncate(descriptor, 0) != 0 || lseek(descriptor, 0, SEEK_SET) < 0) {
        return errno;
    }
    return 0;
}

int32_t linux_descriptor_size(int32_t descriptor, uint64_t *size) {
    struct stat status;
    if (fstat(descriptor, &status) != 0) {
        return errno;
    }
    *size = (uint64_t)status.st_size;
    return 0;
}

/* A negative user or group keeps the one the file has. */
int32_t linux_descriptor_own(int32_t descriptor, int64_t user, int64_t group) {
    const uid_t owner = user < 0 ? (uid_t)-1 : (uid_t)user;
    const gid_t members = group < 0 ? (gid_t)-1 : (gid_t)group;
    return fchown(descriptor, owner, members) != 0 ? errno : 0;
}

int32_t linux_descriptor_mode(int32_t descriptor, uint32_t mode) {
    return fchmod(descriptor, (mode_t)mode) != 0 ? errno : 0;
}

int32_t linux_watch_open(int32_t *descriptor) {
    const int opened = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (opened < 0) {
        return errno;
    }
    *descriptor = opened;
    return 0;
}

int32_t linux_watch_add(int32_t descriptor, const fdn_string *path,
                        uint32_t events, int32_t *watch) {
    char name[PATH_MAX];
    int added;
    if (path->length >= sizeof(name) ||
        memchr(path->data, '\0', path->length) != NULL) {
        return ENAMETOOLONG;
    }
    memcpy(name, path->data, path->length);
    name[path->length] = '\0';
    added = inotify_add_watch(descriptor, name, events);
    if (added < 0) {
        return errno;
    }
    *watch = added;
    return 0;
}

/* Makes this process the last to get the processor and the disk. */
void linux_idle_priority(void) {
    (void)setpriority(PRIO_PROCESS, 0, 19);
    (void)syscall(SYS_ioprio_set, 1, 0, 3 << 13);
}

int32_t linux_space(const fdn_string *path, uint64_t *total, uint64_t *free) {
    char name[PATH_MAX];
    struct statfs status;
    if (path->length >= sizeof(name) ||
        memchr(path->data, '\0', path->length) != NULL) {
        return ENAMETOOLONG;
    }
    memcpy(name, path->data, path->length);
    name[path->length] = '\0';
    if (statfs(name, &status) != 0) {
        return errno;
    }
    *total = (uint64_t)status.f_blocks * (uint64_t)status.f_bsize;
    *free = (uint64_t)status.f_bavail * (uint64_t)status.f_bsize;
    return 0;
}

static int linux_path(const fdn_string *path, char *name) {
    if (path->length >= PATH_MAX ||
        memchr(path->data, '\0', path->length) != NULL) {
        return ENAMETOOLONG;
    }
    memcpy(name, path->data, path->length);
    name[path->length] = '\0';
    return 0;
}

int32_t linux_make_directory(const fdn_string *path, uint32_t mode) {
    char name[PATH_MAX];
    const int code = linux_path(path, name);
    if (code != 0) {
        return code;
    }
    return mkdir(name, (mode_t)mode) != 0 ? errno : 0;
}

int32_t linux_rename(const fdn_string *from, const fdn_string *to) {
    char source[PATH_MAX];
    char target[PATH_MAX];
    int code = linux_path(from, source);
    if (code == 0) {
        code = linux_path(to, target);
    }
    if (code != 0) {
        return code;
    }
    return rename(source, target) != 0 ? errno : 0;
}

/* Removes a file or an empty directory as Go's os.Remove does: the error
 * of unlink, unless rmdir says more than that the path is no directory. */
int32_t linux_remove(const fdn_string *path) {
    char name[PATH_MAX];
    int unlinked;
    const int code = linux_path(path, name);
    if (code != 0) {
        return code;
    }
    if (unlink(name) == 0) {
        return 0;
    }
    unlinked = errno;
    if (rmdir(name) == 0) {
        return 0;
    }
    return errno == ENOTDIR ? unlinked : errno;
}

/* Opens a path to read without following a final link, without waiting
 * for a device or a pipe and without taking a terminal. */
int32_t linux_open_inspect(const fdn_string *path, int32_t *descriptor) {
    char name[PATH_MAX];
    int opened;
    const int code = linux_path(path, name);
    if (code != 0) {
        return code;
    }
    opened = open(name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY |
                            O_CLOEXEC);
    if (opened < 0) {
        return errno;
    }
    *descriptor = opened;
    return 0;
}

int32_t linux_create_new(const fdn_string *path, uint32_t mode,
                         int32_t *descriptor) {
    char name[PATH_MAX];
    int opened;
    const int code = linux_path(path, name);
    if (code != 0) {
        return code;
    }
    opened = open(name, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, (mode_t)mode);
    if (opened < 0) {
        return errno;
    }
    *descriptor = opened;
    return 0;
}

int32_t linux_descriptor_status(int32_t descriptor, uint32_t *mode,
                                uint64_t *size, uint32_t *user,
                                uint32_t *group) {
    struct stat info;
    if (fstat(descriptor, &info) != 0) {
        return errno;
    }
    *mode = (uint32_t)info.st_mode;
    *size = (uint64_t)info.st_size;
    *user = (uint32_t)info.st_uid;
    *group = (uint32_t)info.st_gid;
    return 0;
}

int32_t linux_descriptor_device(int32_t descriptor, uint64_t *device) {
    struct stat info;
    if (fstat(descriptor, &info) != 0) {
        return errno;
    }
    *device = (uint64_t)info.st_dev;
    return 0;
}

int32_t linux_modified_time(const fdn_string *path, int64_t *nanoseconds) {
    char name[PATH_MAX];
    struct stat info;
    const int code = linux_path(path, name);
    if (code != 0) {
        return code;
    }
    if (stat(name, &info) != 0) {
        return errno;
    }
    *nanoseconds = (int64_t)info.st_mtim.tv_sec * 1000000000 +
                   (int64_t)info.st_mtim.tv_nsec;
    return 0;
}
