#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "foundation/library.h"

#define ROOT_TEXT 4096

static int root_text(const fdn_string *value, char *out, size_t size) {
    if (value == NULL || value->length >= size ||
        memchr(value->data, '\0', value->length) != NULL) {
        return ENAMETOOLONG;
    }
    memcpy(out, value->data, value->length);
    out[value->length] = '\0';
    return 0;
}

/* Counts the bytes of the UTF-8 sequence at the start of data, or 0 when
 * it is not one. */
static size_t root_rune(const unsigned char *data, size_t length) {
    size_t width;
    size_t index;
    uint32_t code;
    if (data[0] < 0x80) {
        return 1;
    }
    if (data[0] >= 0xc2 && data[0] <= 0xdf) {
        width = 2;
        code = data[0] & 0x1f;
    } else if (data[0] >= 0xe0 && data[0] <= 0xef) {
        width = 3;
        code = data[0] & 0x0f;
    } else if (data[0] >= 0xf0 && data[0] <= 0xf4) {
        width = 4;
        code = data[0] & 0x07;
    } else {
        return 0;
    }
    if (width > length) {
        return 0;
    }
    for (index = 1; index < width; ++index) {
        if ((data[index] & 0xc0) != 0x80) {
            return 0;
        }
        code = (code << 6) | (data[index] & 0x3f);
    }
    if ((width == 3 && (code < 0x800 || (code >= 0xd800 && code <= 0xdfff))) ||
        (width == 4 && (code < 0x10000 || code > 0x10ffff))) {
        return 0;
    }
    return width;
}

static int root_valid(const char *data, size_t length) {
    size_t index = 0;
    while (index < length) {
        const size_t width =
            root_rune((const unsigned char *)data + index, length - index);
        if (width == 0) {
            return 0;
        }
        index += width;
    }
    return 1;
}

static fdn_string root_owned(const char *source, size_t length) {
    fdn_string value;
    char *copy = fdn_alloc(length + 1);
    memcpy(copy, source, length);
    copy[length] = '\0';
    value.data = copy;
    value.length = length;
    value.owned = 1;
    return value;
}

/* Opens a path beneath a root directory the way openat2 does with
 * RESOLVE_BENEATH: no absolute paths, no ".." above the root, no symbolic
 * link that leads out of it, no magic links. */
static int root_beneath(int root, const char *name, int flags, mode_t mode) {
    struct open_how how;
    long descriptor;
    memset(&how, 0, sizeof(how));
    how.flags = (uint64_t)(flags | O_CLOEXEC);
    if ((flags & O_CREAT) != 0) {
        how.mode = mode & 07777;
    }
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS;
    descriptor = syscall(SYS_openat2, root, name, &how, sizeof(how));
    if (descriptor < 0) {
        return -1;
    }
    return (int)descriptor;
}

/* Splits a name into the directory that holds it, opened beneath the root,
 * and its last component. A name ending in "." or ".." has no usable last
 * component and is refused. */
static int root_parent(int root, const fdn_string *value, char *leaf,
                       size_t size, int *parent) {
    char name[ROOT_TEXT];
    char *slash;
    const char *directory = ".";
    size_t length;
    if (root_text(value, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    length = strlen(name);
    while (length > 1 && name[length - 1] == '/') {
        name[--length] = '\0';
    }
    if (length == 0) {
        return ENOENT;
    }
    slash = strrchr(name, '/');
    if (slash == NULL) {
        snprintf(leaf, size, "%s", name);
    } else {
        snprintf(leaf, size, "%s", slash + 1);
        *slash = '\0';
        directory = name[0] == '\0' ? "/" : name;
    }
    if (strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0) {
        return EINVAL;
    }
    *parent = root_beneath(root, directory, O_PATH | O_DIRECTORY, 0);
    if (*parent < 0) {
        return errno;
    }
    return 0;
}

int32_t linux_root_open(const fdn_string *path, int32_t *descriptor) {
    char name[ROOT_TEXT];
    int opened;
    *descriptor = -1;
    if (root_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    opened = open(name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (opened < 0) {
        return errno;
    }
    *descriptor = opened;
    return 0;
}

int32_t linux_root_open_file(int32_t root, const fdn_string *path,
                             int32_t flags, uint32_t mode,
                             int32_t *descriptor) {
    char name[ROOT_TEXT];
    int opened;
    *descriptor = -1;
    if (root_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    opened = root_beneath(root, name, flags, (mode_t)mode);
    if (opened < 0) {
        return errno;
    }
    *descriptor = opened;
    return 0;
}

int32_t linux_root_status(int32_t root, const fdn_string *path,
                          uint32_t *mode, uint64_t *size, int64_t *seconds,
                          int64_t *nanoseconds) {
    char leaf[ROOT_TEXT];
    struct stat facts;
    int parent = -1;
    int code;
    char name[ROOT_TEXT];
    if (root_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    if (strcmp(name, ".") == 0) {
        if (fstat(root, &facts) != 0) {
            return errno;
        }
    } else {
        code = root_parent(root, path, leaf, sizeof(leaf), &parent);
        if (code != 0) {
            return code;
        }
        if (fstatat(parent, leaf, &facts, AT_SYMLINK_NOFOLLOW) != 0) {
            code = errno;
            close(parent);
            return code;
        }
        close(parent);
    }
    *mode = (uint32_t)facts.st_mode;
    *size = (uint64_t)facts.st_size;
    *seconds = (int64_t)facts.st_mtim.tv_sec;
    *nanoseconds = (int64_t)facts.st_mtim.tv_nsec;
    return 0;
}

fdn_string linux_root_read_link(int32_t root, const fdn_string *path,
                                int32_t *code) {
    char leaf[ROOT_TEXT];
    char target[ROOT_TEXT];
    int parent = -1;
    ssize_t length;
    *code = root_parent(root, path, leaf, sizeof(leaf), &parent);
    if (*code != 0) {
        return fdn_string_static("", 0);
    }
    length = readlinkat(parent, leaf, target, sizeof(target));
    if (length < 0) {
        *code = errno;
        close(parent);
        return fdn_string_static("", 0);
    }
    close(parent);
    if ((size_t)length >= sizeof(target)) {
        *code = ENAMETOOLONG;
        return fdn_string_static("", 0);
    }
    if (!root_valid(target, (size_t)length)) {
        *code = EILSEQ;
        return fdn_string_static("", 0);
    }
    return root_owned(target, (size_t)length);
}

int32_t linux_root_make_directory(int32_t root, const fdn_string *path,
                                  uint32_t mode) {
    char leaf[ROOT_TEXT];
    int parent = -1;
    int code = root_parent(root, path, leaf, sizeof(leaf), &parent);
    if (code != 0) {
        return code;
    }
    code = mkdirat(parent, leaf, (mode_t)mode) != 0 ? errno : 0;
    close(parent);
    return code;
}

int32_t linux_root_change_owner(int32_t root, const fdn_string *path,
                                int64_t user, int64_t group) {
    char leaf[ROOT_TEXT];
    int parent = -1;
    int code = root_parent(root, path, leaf, sizeof(leaf), &parent);
    if (code != 0) {
        return code;
    }
    code = fchownat(parent, leaf, (uid_t)user, (gid_t)group,
                    AT_SYMLINK_NOFOLLOW) != 0
               ? errno
               : 0;
    close(parent);
    return code;
}

/* Acts on the file a name leads to, following a final symbolic link only
 * while it stays beneath the root, through the descriptor's /proc path. */
static int root_through(int root, const fdn_string *path, char *place,
                        size_t size, int *held) {
    char name[ROOT_TEXT];
    if (root_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    *held = root_beneath(root, name, O_PATH, 0);
    if (*held < 0) {
        return errno;
    }
    snprintf(place, size, "/proc/self/fd/%d", *held);
    return 0;
}

int32_t linux_root_change_mode(int32_t root, const fdn_string *path,
                               uint32_t mode) {
    char place[64];
    int held = -1;
    int code = root_through(root, path, place, sizeof(place), &held);
    if (code != 0) {
        return code;
    }
    code = chmod(place, (mode_t)mode) != 0 ? errno : 0;
    close(held);
    return code;
}

int32_t linux_root_set_times(int32_t root, const fdn_string *path,
                             int64_t seconds, int64_t nanoseconds) {
    char place[64];
    struct timespec times[2];
    int held = -1;
    int code = root_through(root, path, place, sizeof(place), &held);
    if (code != 0) {
        return code;
    }
    times[0].tv_sec = (time_t)seconds;
    times[0].tv_nsec = (long)nanoseconds;
    times[1] = times[0];
    code = utimensat(AT_FDCWD, place, times, 0) != 0 ? errno : 0;
    close(held);
    return code;
}

int32_t linux_root_symbolic_link(int32_t root, const fdn_string *target,
                                 const fdn_string *path) {
    char leaf[ROOT_TEXT];
    char aim[ROOT_TEXT];
    int parent = -1;
    int code;
    if (root_text(target, aim, sizeof(aim)) != 0) {
        return ENAMETOOLONG;
    }
    code = root_parent(root, path, leaf, sizeof(leaf), &parent);
    if (code != 0) {
        return code;
    }
    code = symlinkat(aim, parent, leaf) != 0 ? errno : 0;
    close(parent);
    return code;
}

int32_t linux_root_remove(int32_t root, const fdn_string *path) {
    char leaf[ROOT_TEXT];
    int parent = -1;
    int code = root_parent(root, path, leaf, sizeof(leaf), &parent);
    int again;
    if (code != 0) {
        return code;
    }
    if (unlinkat(parent, leaf, 0) == 0) {
        close(parent);
        return 0;
    }
    code = errno;
    if (unlinkat(parent, leaf, AT_REMOVEDIR) == 0) {
        close(parent);
        return 0;
    }
    again = errno;
    close(parent);
    /* Like Go's os.Remove: the error of rmdir unless it says the path is
     * not a directory. */
    return again != ENOTDIR ? again : code;
}

int32_t linux_root_rename(int32_t root, const fdn_string *from,
                          const fdn_string *to) {
    char old_leaf[ROOT_TEXT];
    char new_leaf[ROOT_TEXT];
    int old_parent = -1;
    int new_parent = -1;
    int code = root_parent(root, from, old_leaf, sizeof(old_leaf), &old_parent);
    if (code != 0) {
        return code;
    }
    code = root_parent(root, to, new_leaf, sizeof(new_leaf), &new_parent);
    if (code != 0) {
        close(old_parent);
        return code;
    }
    code = renameat(old_parent, old_leaf, new_parent, new_leaf) != 0 ? errno : 0;
    close(old_parent);
    close(new_parent);
    return code;
}

static int root_compare(const void *left, const void *right) {
    return strcmp(*(char *const *)left, *(char *const *)right);
}

/* Lists the names in a directory beneath the root, sorted bytewise, each
 * followed by a NUL byte. A name that is not UTF-8 fails the listing with
 * EILSEQ. */
fdn_string linux_root_list(int32_t root, const fdn_string *path,
                           int32_t *code) {
    char name[ROOT_TEXT];
    char **names = NULL;
    size_t count = 0;
    size_t room = 0;
    size_t total = 0;
    size_t index;
    size_t offset = 0;
    int descriptor;
    DIR *directory;
    struct dirent *entry;
    char *joined;
    fdn_string result;
    *code = 0;
    if (root_text(path, name, sizeof(name)) != 0) {
        *code = ENAMETOOLONG;
        return fdn_string_static("", 0);
    }
    descriptor = root_beneath(root, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW, 0);
    if (descriptor < 0) {
        *code = errno;
        return fdn_string_static("", 0);
    }
    directory = fdopendir(descriptor);
    if (directory == NULL) {
        *code = errno;
        close(descriptor);
        return fdn_string_static("", 0);
    }
    errno = 0;
    while ((entry = readdir(directory)) != NULL) {
        const size_t length = strlen(entry->d_name);
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        if (!root_valid(entry->d_name, length)) {
            *code = EILSEQ;
            break;
        }
        if (count == room) {
            char **grown;
            room = room == 0 ? 64 : room * 2;
            grown = realloc(names, room * sizeof(char *));
            if (grown == NULL) {
                *code = ENOMEM;
                break;
            }
            names = grown;
        }
        names[count] = strdup(entry->d_name);
        if (names[count] == NULL) {
            *code = ENOMEM;
            break;
        }
        total += length + 1;
        count += 1;
        errno = 0;
    }
    if (*code == 0 && errno != 0) {
        *code = errno;
    }
    closedir(directory);
    if (*code != 0) {
        for (index = 0; index < count; ++index) {
            free(names[index]);
        }
        free(names);
        return fdn_string_static("", 0);
    }
    if (count > 1) {
        qsort(names, count, sizeof(char *), root_compare);
    }
    joined = fdn_alloc(total + 1);
    for (index = 0; index < count; ++index) {
        const size_t length = strlen(names[index]);
        memcpy(joined + offset, names[index], length);
        offset += length;
        joined[offset++] = '\0';
        free(names[index]);
    }
    free(names);
    joined[total] = '\0';
    result.data = joined;
    result.length = total;
    result.owned = 1;
    return result;
}

int32_t linux_lock_descriptor(int32_t descriptor) {
    return flock(descriptor, LOCK_EX) != 0 ? errno : 0;
}

int32_t linux_open_file(const fdn_string *path, int32_t flags, uint32_t mode,
                        int32_t *descriptor) {
    char name[ROOT_TEXT];
    int opened;
    *descriptor = -1;
    if (root_text(path, name, sizeof(name)) != 0) {
        return ENAMETOOLONG;
    }
    opened = open(name, flags | O_CLOEXEC, (mode_t)mode);
    if (opened < 0) {
        return errno;
    }
    *descriptor = opened;
    return 0;
}
