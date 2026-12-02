/* The environment of this program, which the C library keeps. */

#define _GNU_SOURCE

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "foundation/library.h"

#define TOOL_TEXT 4096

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
