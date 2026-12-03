#define _GNU_SOURCE
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <signal.h>
#include <setjmp.h>
#include <unistd.h>
#include <sys/resource.h>
#include <pthread.h>
#include <string.h>

static pthread_mutex_t guardio_handler_lock = PTHREAD_MUTEX_INITIALIZER;
static struct sigaction guardio_old_sa;
static int guardio_old_sa_valid = 0;

_Thread_local sigjmp_buf guardio_jmp_buf;
_Thread_local volatile sig_atomic_t guardio_active = 0;
_Thread_local uintptr_t guardio_lo = 0;
_Thread_local uintptr_t guardio_hi = 0;

static void guardio_chain_previous(int sig, siginfo_t *info, void *ucontext) {
    if (guardio_old_sa_valid) {
        if (guardio_old_sa.sa_handler == SIG_DFL) {
            struct sigaction dfl;
            memset(&dfl, 0, sizeof(dfl));
            dfl.sa_handler = SIG_DFL;
            sigemptyset(&dfl.sa_mask);
            sigaction(SIGBUS, &dfl, NULL);
        } else if (guardio_old_sa.sa_handler != SIG_IGN) {
            if (guardio_old_sa.sa_flags & SA_SIGINFO) {
                if (guardio_old_sa.sa_sigaction) {
                    guardio_old_sa.sa_sigaction(sig, info, ucontext);
                }
            } else {
                if (guardio_old_sa.sa_handler) {
                    guardio_old_sa.sa_handler(sig);
                }
            }
        }
    } else {
        struct sigaction dfl;
        memset(&dfl, 0, sizeof(dfl));
        dfl.sa_handler = SIG_DFL;
        sigemptyset(&dfl.sa_mask);
        sigaction(SIGBUS, &dfl, NULL);
    }
}

static void guardio_sigbus_handler(int sig, siginfo_t *info, void *ucontext) {
    uintptr_t addr = 0;
    if (info) {
        addr = (uintptr_t)info->si_addr;
    }
    if (!guardio_active || guardio_lo == 0 || addr < guardio_lo || addr >= guardio_hi) {
        guardio_chain_previous(sig, info, ucontext);
        return;
    }
    siglongjmp(guardio_jmp_buf, 1);
}

int guardio_prefault_with_savemask(void *ptr, size_t len, int savemask) {
    struct rlimit rlim;
    if (getrlimit(RLIMIT_MEMLOCK, &rlim) == 0) {
        if (rlim.rlim_cur != RLIM_INFINITY && rlim.rlim_cur < (rlim_t)len) {
            return -1;
        }
    }

    pthread_mutex_lock(&guardio_handler_lock);

    struct sigaction old_sa;
    memset(&old_sa, 0, sizeof(old_sa));
    if (sigaction(SIGBUS, NULL, &old_sa) != 0) {
        pthread_mutex_unlock(&guardio_handler_lock);
        return -1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = guardio_sigbus_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO;

    if (sigaction(SIGBUS, &sa, NULL) != 0) {
        pthread_mutex_unlock(&guardio_handler_lock);
        return -1;
    }

    struct sigaction prev_sa = guardio_old_sa;
    int prev_valid = guardio_old_sa_valid;

    guardio_old_sa = old_sa;
    guardio_old_sa_valid = 1;

    guardio_lo = (uintptr_t)ptr;
    guardio_hi = (uintptr_t)ptr + len;
    guardio_active = 1;

    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) page_size = 4096;

    int failed = 0;
    if (sigsetjmp(guardio_jmp_buf, savemask) == 0) {
        for (size_t offset = 0; offset < len; offset += (size_t)page_size) {
            volatile unsigned char *p = (volatile unsigned char *)ptr + offset;
            *p = 0;
        }
    } else {
        failed = 1;
    }

    guardio_active = 0;
    guardio_lo = 0;
    guardio_hi = 0;

    if (sigaction(SIGBUS, &old_sa, NULL) != 0) {
        pthread_mutex_unlock(&guardio_handler_lock);
        return -1;
    }

    guardio_old_sa = prev_sa;
    guardio_old_sa_valid = prev_valid;

    pthread_mutex_unlock(&guardio_handler_lock);

    return failed ? -1 : 0;
}

int guardio_prefault(void *ptr, size_t len) {
    return guardio_prefault_with_savemask(ptr, len, 1);
}

int guardio_test_get_sigbus(struct sigaction *sa) {
    return sigaction(SIGBUS, NULL, sa);
}

int guardio_test_install_sentinel(void (*handler)(int, siginfo_t *, void *), struct sigaction *old_sa) {
    struct sigaction sentinel;
    memset(&sentinel, 0, sizeof(sentinel));
    sentinel.sa_sigaction = handler;
    sentinel.sa_flags = SA_SIGINFO;
    sigemptyset(&sentinel.sa_mask);
    return sigaction(SIGBUS, &sentinel, old_sa);
}

int guardio_test_restore_sigaction(const struct sigaction *sa) {
    return sigaction(SIGBUS, sa, NULL);
}

pthread_mutex_t *guardio_test_get_lock(void) {
    return &guardio_handler_lock;
}
