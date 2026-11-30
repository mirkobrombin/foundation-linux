#define _GNU_SOURCE

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <unistd.h>

static void linux_termination_set(sigset_t *set) {
    sigemptyset(set);
    sigaddset(set, SIGTERM);
    sigaddset(set, SIGINT);
}

int32_t linux_hold_termination(void) {
    sigset_t set;
    linux_termination_set(&set);
    return pthread_sigmask(SIG_BLOCK, &set, NULL);
}

int32_t linux_wait_termination(void) {
    sigset_t set;
    int received = 0;
    linux_termination_set(&set);
    (void)pthread_sigmask(SIG_BLOCK, &set, NULL);
    for (;;) {
        const int status = sigwait(&set, &received);
        if (status == 0) {
            return received;
        }
        if (status != EINTR) {
            return -status;
        }
    }
}

int32_t linux_raise_termination(void) {
    return kill(getpid(), SIGTERM) == 0 ? 0 : errno;
}
