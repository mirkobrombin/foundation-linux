#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "foundation/library.h"

#define KEY_SPEC_SIZE 40
#define KEY_ARG_SIZE (KEY_SPEC_SIZE + 4 + 4 + 32)
#define KEY_IDENTIFIER_SIZE 16
#define KEY_SPEC_TYPE_IDENTIFIER 2
#define ADD_ENCRYPTION_KEY _IOWR('f', 23, uint8_t[KEY_ARG_SIZE])
#define REMOVE_ENCRYPTION_KEY _IOWR('f', 24, uint8_t[64])
#define SET_ENCRYPTION_POLICY _IOR('f', 19, uint8_t[12])
#define POLICY_V2 2
#define MODE_AES_256_XTS 1
#define MODE_AES_256_CTS 4
#define POLICY_FLAGS_PAD_16 2

#ifndef SYS_open_tree
#define SYS_open_tree 428
#endif
#ifndef SYS_move_mount
#define SYS_move_mount 429
#endif
#ifndef SYS_mount_setattr
#define SYS_mount_setattr 442
#endif
#define TREE_CLONE 1
#define TREE_CLOEXEC O_CLOEXEC
#define EMPTY_PATH 0x1000
#define MOVE_FROM_EMPTY_PATH 0x00000004
#define ATTR_NOSUID 0x00000002
#define ATTR_NODEV 0x00000004
#define ATTR_IDMAP 0x00100000

struct mount_attributes {
    uint64_t set;
    uint64_t clear;
    uint64_t propagation;
    uint64_t namespace;
};

static int name_of(const fdn_string *path, char *name) {
    if (path->length >= PATH_MAX ||
        memchr(path->data, '\0', path->length) != NULL) {
        return ENAMETOOLONG;
    }
    memcpy(name, path->data, path->length);
    name[path->length] = '\0';
    return 0;
}

static int open_directory(const fdn_string *path, int *descriptor) {
    char name[PATH_MAX];
    int code = name_of(path, name);
    if (code != 0) {
        return code;
    }
    *descriptor = open(name, O_RDONLY | O_CLOEXEC);
    return *descriptor < 0 ? errno : 0;
}

static void wipe(volatile uint8_t *data, size_t size) {
    while (size > 0) {
        data[--size] = 0;
    }
}

/* Adds a raw fscrypt key to the file system of a directory and writes its
 * 16-byte identifier. The key bytes are wiped, in the caller's buffer too. */
int32_t linux_fscrypt_add_key(const fdn_string *path, uint8_t *key,
                              uint64_t size, uint8_t *identifier) {
    uint8_t argument[KEY_ARG_SIZE + 64];
    int descriptor;
    int code;
    memset(argument, 0, sizeof(argument));
    if (size > 64) {
        wipe(key, (size_t)size);
        return EINVAL;
    }
    code = open_directory(path, &descriptor);
    if (code != 0) {
        wipe(key, (size_t)size);
        return code;
    }
    *(uint32_t *)(argument) = KEY_SPEC_TYPE_IDENTIFIER;
    *(uint32_t *)(argument + KEY_SPEC_SIZE) = (uint32_t)size;
    memcpy(argument + KEY_ARG_SIZE, key, (size_t)size);
    wipe(key, (size_t)size);
    code = ioctl(descriptor, ADD_ENCRYPTION_KEY, argument) != 0 ? errno : 0;
    if (code == 0) {
        memcpy(identifier, argument + 8, KEY_IDENTIFIER_SIZE);
    }
    wipe(argument, sizeof(argument));
    close(descriptor);
    return code;
}

/* Removes the fscrypt key with a 16-byte identifier from the file system of
 * a directory. */
int32_t linux_fscrypt_remove_key(const fdn_string *path,
                                 const uint8_t *identifier) {
    uint8_t argument[64];
    int descriptor;
    int code = open_directory(path, &descriptor);
    if (code != 0) {
        return code;
    }
    memset(argument, 0, sizeof(argument));
    *(uint32_t *)(argument) = KEY_SPEC_TYPE_IDENTIFIER;
    memcpy(argument + 8, identifier, KEY_IDENTIFIER_SIZE);
    code = ioctl(descriptor, REMOVE_ENCRYPTION_KEY, argument) != 0 ? errno : 0;
    close(descriptor);
    return code;
}

/* Sets a v2 policy on an empty directory: AES-256-XTS contents, AES-256-CTS
 * names, padding to 16 bytes, and the key with a 16-byte identifier. */
int32_t linux_fscrypt_set_policy(const fdn_string *path,
                                 const uint8_t *identifier) {
    uint8_t policy[24];
    int descriptor;
    int code = open_directory(path, &descriptor);
    if (code != 0) {
        return code;
    }
    memset(policy, 0, sizeof(policy));
    policy[0] = POLICY_V2;
    policy[1] = MODE_AES_256_XTS;
    policy[2] = MODE_AES_256_CTS;
    policy[3] = POLICY_FLAGS_PAD_16;
    memcpy(policy + 8, identifier, KEY_IDENTIFIER_SIZE);
    code = ioctl(descriptor, SET_ENCRYPTION_POLICY, policy) != 0 ? errno : 0;
    close(descriptor);
    return code;
}

static int write_file(const char *name, const char *text) {
    int descriptor = open(name, O_WRONLY | O_CLOEXEC);
    ssize_t written;
    int code;
    if (descriptor < 0) {
        return errno;
    }
    written = write(descriptor, text, strlen(text));
    code = written < 0 ? errno : 0;
    close(descriptor);
    return code;
}

static int map_user(pid_t child, uint32_t inside_user, uint32_t inside_group,
                    uint32_t user, uint32_t group) {
    char name[64];
    char line[64];
    int code;
    snprintf(name, sizeof(name), "/proc/%d/uid_map", (int)child);
    snprintf(line, sizeof(line), "%u %u 1\n", inside_user, user);
    code = write_file(name, line);
    if (code != 0) {
        return code;
    }
    snprintf(name, sizeof(name), "/proc/%d/setgroups", (int)child);
    code = write_file(name, "deny");
    if (code != 0 && code != ENOENT) {
        return code;
    }
    snprintf(name, sizeof(name), "/proc/%d/gid_map", (int)child);
    snprintf(line, sizeof(line), "%u %u 1\n", inside_group, group);
    return write_file(name, line);
}

static void hold(int ready, int release) {
    char signal_byte = 1;
    if (unshare(CLONE_NEWUSER) != 0) {
        _exit(1);
    }
    if (write(ready, &signal_byte, 1) != 1) {
        _exit(1);
    }
    while (read(release, &signal_byte, 1) > 0) {
    }
    _exit(0);
}

static int attach(pid_t child, const char *source, const char *target,
                  int32_t *step) {
    char name[64];
    struct mount_attributes attributes;
    int space;
    int tree;
    int code = 0;
    snprintf(name, sizeof(name), "/proc/%d/ns/user", (int)child);
    *step = 1;
    space = open(name, O_RDONLY | O_CLOEXEC);
    if (space < 0) {
        return errno;
    }
    *step = 2;
    tree = (int)syscall(SYS_open_tree, AT_FDCWD, source,
                        TREE_CLONE | TREE_CLOEXEC);
    if (tree < 0) {
        code = errno;
        close(space);
        return code;
    }
    memset(&attributes, 0, sizeof(attributes));
    attributes.set = ATTR_IDMAP | ATTR_NOSUID | ATTR_NODEV;
    attributes.namespace = (uint64_t)space;
    *step = 3;
    if (syscall(SYS_mount_setattr, tree, "", EMPTY_PATH, &attributes,
                sizeof(attributes)) != 0) {
        code = errno;
    }
    if (code == 0) {
        *step = 4;
        if (syscall(SYS_move_mount, tree, "", AT_FDCWD, target,
                    MOVE_FROM_EMPTY_PATH) != 0) {
            code = errno;
        }
    }
    close(tree);
    close(space);
    return code;
}

/* Mounts a tree again at a target with its owners mapped: files of
 * inside_user and inside_group on the source belong to user and group at
 * the target. The mapping lives in a user namespace held by a child for
 * the time of the call. step tells which stage failed: 0 the namespace, 1
 * opening it, 2 open_tree, 3 mount_setattr, 4 move_mount. */
int32_t linux_mount_mapped(const fdn_string *source, const fdn_string *target,
                           uint32_t inside_user, uint32_t inside_group,
                           uint32_t user, uint32_t group, int32_t *step) {
    char from[PATH_MAX];
    char to[PATH_MAX];
    int ready[2];
    int release[2];
    char signal_byte;
    pid_t child;
    int status;
    int code;
    *step = 0;
    code = name_of(source, from);
    if (code == 0) {
        code = name_of(target, to);
    }
    if (code != 0) {
        return code;
    }
    if (pipe2(ready, O_CLOEXEC) != 0) {
        return errno;
    }
    if (pipe2(release, O_CLOEXEC) != 0) {
        code = errno;
        close(ready[0]);
        close(ready[1]);
        return code;
    }
    child = fork();
    if (child == 0) {
        close(ready[0]);
        close(release[1]);
        hold(ready[1], release[0]);
    }
    close(ready[1]);
    close(release[0]);
    if (child < 0) {
        code = errno;
        close(ready[0]);
        close(release[1]);
        return code;
    }
    if (read(ready[0], &signal_byte, 1) != 1) {
        code = ECHILD;
    } else {
        code = map_user(child, inside_user, inside_group, user, group);
    }
    close(ready[0]);
    if (code == 0) {
        code = attach(child, from, to, step);
    }
    close(release[1]);
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
    }
    return code;
}
